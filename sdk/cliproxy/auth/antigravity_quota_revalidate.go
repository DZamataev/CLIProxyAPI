package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	log "github.com/sirupsen/logrus"
)

// Antigravity quota revalidation (fork-only).
//
// Google's 429 QUOTA_EXHAUSTED can carry a multi-day reset that later turns out
// to be wrong or out of date, and MarkResult holds such a model cooldown until it
// expires. When antigravity.quota-revalidate-interval is set, a background pass
// asks retrieveUserQuotaSummary for every Antigravity auth with a long plain
// quota cooldown and releases exactly the model states whose quota family still
// has quota left.

// antigravityQuotaSummaryURL is a variable only so tests can point it at a local server.
var antigravityQuotaSummaryURL = "https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary"

const (
	antigravityQuotaRevalidateTick        = time.Minute
	antigravityQuotaRevalidateAuthTimeout = 30 * time.Second
	// Longer than the executor's 5 min request safety window, so the executor never
	// refreshes on its own (and uncommitted) while serving the summary request.
	antigravityQuotaTokenMargin        = 10 * time.Minute
	antigravityQuotaSummaryMaxBytes    = 1 << 20
	antigravityQuotaDefaultMinCooldown = 10 * time.Minute
	antigravityQuotaDefaultMinLeft     = 0.02
)

type antigravityQuotaRevalidateSettings struct {
	interval    time.Duration
	minCooldown time.Duration
	minLeft     float64
	// reserve carries antigravity.quota-reserve*: a cooldown is released only above
	// max(minLeft, reserve.reserve), so the revalidator never undoes what the reserve would hold.
	reserve antigravityQuotaReserveSettings
}

// antigravityQuotaRevalidateSettingsFromConfig resolves the antigravity.quota-revalidate-*
// keys. Invalid values never fail config load: a bad interval disables revalidation and
// a bad threshold falls back to its default; the returned warning describes what was ignored.
func antigravityQuotaRevalidateSettingsFromConfig(cfg *internalconfig.Config) (antigravityQuotaRevalidateSettings, string) {
	settings := antigravityQuotaRevalidateSettings{
		minCooldown: antigravityQuotaDefaultMinCooldown,
		minLeft:     antigravityQuotaDefaultMinLeft,
	}
	if cfg == nil {
		return settings, ""
	}
	var warnings []string
	raw := strings.TrimSpace(cfg.Antigravity.QuotaRevalidateInterval)
	switch strings.ToLower(raw) {
	case "", "0", "off", "false", "none", "disabled":
	default:
		interval, errParse := time.ParseDuration(raw)
		if errParse != nil || interval <= 0 {
			warnings = append(warnings, fmt.Sprintf("quota-revalidate-interval %q is invalid, revalidation disabled", raw))
		} else {
			settings.interval = interval
			if interval < antigravityQuotaRevalidateTick {
				// The worker wakes once per tick, so a shorter interval runs once per tick.
				warnings = append(warnings, fmt.Sprintf("quota-revalidate-interval %q is below the %s check tick, revalidating every %s", raw, antigravityQuotaRevalidateTick, antigravityQuotaRevalidateTick))
			}
		}
	}
	if raw := strings.TrimSpace(cfg.Antigravity.QuotaRevalidateMinCooldown); raw != "" {
		minCooldown, errParse := time.ParseDuration(raw)
		if errParse != nil || minCooldown < 0 {
			warnings = append(warnings, fmt.Sprintf("quota-revalidate-min-cooldown %q is invalid, using %s", raw, antigravityQuotaDefaultMinCooldown))
		} else {
			settings.minCooldown = minCooldown
		}
	}
	if minLeft := cfg.Antigravity.QuotaRevalidateMinLeft; minLeft != nil {
		if math.IsNaN(*minLeft) || *minLeft < 0 || *minLeft > 1 {
			warnings = append(warnings, fmt.Sprintf("quota-revalidate-min-left %v is outside [0,1], using %v", *minLeft, antigravityQuotaDefaultMinLeft))
		} else {
			settings.minLeft = *minLeft
		}
	}
	return settings, strings.Join(warnings, "; ")
}

// antigravityQuotaModelFamily maps a ModelStates key to the quota family Google reports it under.
func antigravityQuotaModelFamily(modelKey string) string {
	key := canonicalModelLookupKey(modelKey)
	if i := strings.LastIndex(key, "/"); i >= 0 {
		key = key[i+1:]
	}
	switch {
	case strings.HasPrefix(key, "gemini-argon-"), strings.HasPrefix(key, "gemini-4-argon"):
		return "argon"
	case strings.HasPrefix(key, "gemini-carbon-"), strings.HasPrefix(key, "gemini-4-carbon"):
		return "carbon"
	case strings.HasPrefix(key, "claude"), strings.HasPrefix(key, "gpt"):
		return "3p"
	}
	return "gemini"
}

// antigravityQuotaBucketFamily maps a retrieveUserQuotaSummary bucketId to its quota family.
func antigravityQuotaBucketFamily(bucketID string) string {
	id := strings.ToLower(strings.TrimSpace(bucketID))
	switch {
	case strings.HasPrefix(id, "gemini-argon-"):
		return "argon"
	case strings.HasPrefix(id, "gemini-carbon-"):
		return "carbon"
	case strings.HasPrefix(id, "3p-"):
		return "3p"
	}
	return "gemini"
}

type antigravityQuotaBucket struct {
	BucketID          string   `json:"bucketId"`
	Window            string   `json:"window"`
	RemainingFraction *float64 `json:"remainingFraction"`
	ResetTime         string   `json:"resetTime"`
	Disabled          bool     `json:"disabled"`
}

type antigravityQuotaSummary struct {
	Groups []struct {
		Buckets []antigravityQuotaBucket `json:"buckets"`
	} `json:"groups"`
	Buckets []antigravityQuotaBucket `json:"buckets"`
}

// antigravityQuotaBucketState is one bucket of a summary as cached for the reserve and the
// revalidator; resetTime is zero when missing or unparseable.
type antigravityQuotaBucketState struct {
	bucketID  string
	family    string
	window    string
	fraction  float64
	resetTime time.Time
	disabled  bool
}

// parseAntigravityQuotaBuckets decodes groups[].buckets and top-level buckets; a missing
// remainingFraction counts as 0.
func parseAntigravityQuotaBuckets(body []byte) ([]antigravityQuotaBucketState, error) {
	var summary antigravityQuotaSummary
	if errUnmarshal := json.Unmarshal(body, &summary); errUnmarshal != nil {
		return nil, fmt.Errorf("%w: %w", errAntigravityQuotaDecode, errUnmarshal)
	}
	var buckets []antigravityQuotaBucketState
	add := func(raw []antigravityQuotaBucket) {
		for _, bucket := range raw {
			state := antigravityQuotaBucketState{
				bucketID: strings.TrimSpace(bucket.BucketID),
				family:   antigravityQuotaBucketFamily(bucket.BucketID),
				window:   strings.TrimSpace(bucket.Window),
				disabled: bucket.Disabled,
			}
			if bucket.RemainingFraction != nil {
				state.fraction = *bucket.RemainingFraction
			}
			if resetTime, errParse := time.Parse(time.RFC3339, strings.TrimSpace(bucket.ResetTime)); errParse == nil {
				state.resetTime = resetTime
			}
			buckets = append(buckets, state)
		}
	}
	for _, group := range summary.Groups {
		add(group.Buckets)
	}
	add(summary.Buckets)
	return buckets, nil
}

// antigravityQuotaFamilyMinimums returns, per family, the minimum remaining fraction over
// its non-disabled buckets; a family without one is absent.
func antigravityQuotaFamilyMinimums(buckets []antigravityQuotaBucketState) map[string]float64 {
	families := make(map[string]float64)
	for _, bucket := range buckets {
		if bucket.disabled {
			continue
		}
		if current, ok := families[bucket.family]; !ok || bucket.fraction < current {
			families[bucket.family] = bucket.fraction
		}
	}
	return families
}

// antigravityQuotaFamilies parses a summary body into family minimums.
func antigravityQuotaFamilies(body []byte) (map[string]float64, error) {
	buckets, errParse := parseAntigravityQuotaBuckets(body)
	if errParse != nil {
		return nil, errParse
	}
	return antigravityQuotaFamilyMinimums(buckets), nil
}

// antigravityQuotaAuthUnblocked reports whether auth has no active auth-level block:
// not disabled or unauthorized, no credential quota, force, quota-force, credential retry
// or non-quota layer.
func antigravityQuotaAuthUnblocked(auth *Auth, now time.Time) bool {
	if auth == nil || auth.Disabled || auth.Status == StatusDisabled || hasUnauthorizedAuthFailure(auth) {
		return false
	}
	if auth.Quota.Exceeded && auth.Quota.Reason == "credential_quota" && auth.Quota.NextRecoverAt.After(now) {
		return false
	}
	return !effectiveAuthForceUntil(auth).After(now) && !auth.quotaForceCooldownUntil.After(now) &&
		!auth.credentialRetryAfter.After(now) && !auth.nonQuotaCooldownUntil.After(now)
}

// antigravityQuotaModelLayersClear reports whether state has no shadow, propagation, force,
// quota-force or non-quota layer.
func antigravityQuotaModelLayersClear(state *ModelState, now time.Time) bool {
	if state.credentialQuotaShadow != nil || state.credentialQuotaPropagated {
		return false
	}
	return !effectiveModelForceUntil(state).After(now) && !state.quotaForceCooldownUntil.After(now) && !state.nonQuotaCooldownUntil.After(now)
}

// releasableModelQuotaCooldown reports whether state's only active block is its own plain
// "quota" cooldown, and returns that cooldown's deadline. Any other active layer on the
// model or the credential (force, quota-force, non-quota, credential retry, credential
// quota, shadow/propagation, disabled, unauthorized) keeps the state as is.
func releasableModelQuotaCooldown(auth *Auth, state *ModelState, now time.Time) (time.Time, bool) {
	if state == nil || !antigravityQuotaAuthUnblocked(auth, now) {
		return time.Time{}, false
	}
	if state.Status == StatusDisabled || !state.Quota.Exceeded || strings.TrimSpace(state.Quota.Reason) != "quota" {
		return time.Time{}, false
	}
	if !antigravityQuotaModelLayersClear(state, now) {
		return time.Time{}, false
	}
	if state.LastError != nil && (state.LastError.HTTPStatus != http.StatusTooManyRequests || state.LastError.Code == ErrorCodeForceCooldown) {
		return time.Time{}, false
	}
	if !isModelStateQuotaCooldown(state, now) {
		return time.Time{}, false
	}
	deadline := state.NextRetryAfter
	if state.Quota.NextRecoverAt.After(deadline) {
		deadline = state.Quota.NextRecoverAt
	}
	if !deadline.After(now) {
		return time.Time{}, false
	}
	return deadline, true
}

// modelQuotaFence identifies one model cooldown; any MarkResult on the model changes it.
type modelQuotaFence struct {
	nextRetryAfter time.Time
	nextRecoverAt  time.Time
	updatedAt      time.Time
	recordedSeq    uint64
	backoffLevel   int
}

func modelQuotaFenceOf(state *ModelState) modelQuotaFence {
	return modelQuotaFence{
		nextRetryAfter: state.NextRetryAfter,
		nextRecoverAt:  state.Quota.NextRecoverAt,
		updatedAt:      state.UpdatedAt,
		recordedSeq:    state.cooldownRecordedSeq,
		backoffLevel:   state.Quota.BackoffLevel,
	}
}

func (f modelQuotaFence) equal(other modelQuotaFence) bool {
	return f.nextRetryAfter.Equal(other.nextRetryAfter) &&
		f.nextRecoverAt.Equal(other.nextRecoverAt) &&
		f.updatedAt.Equal(other.updatedAt) &&
		f.recordedSeq == other.recordedSeq &&
		f.backoffLevel == other.backoffLevel
}

// quotaReleaseFence is the state a quota answer was fetched for. A release commits only
// for model states that still match it. auth.Generation is deliberately not part of it:
// it moves on every result for any model of the auth and would starve releases.
type quotaReleaseFence struct {
	registrationEpoch uint64
	credentialVersion uint64
	projectID         string
	models            map[string]modelQuotaFence // keyed by the exact ModelStates key
}

func antigravityQuotaProjectID(auth *Auth) string {
	if auth == nil || auth.Metadata == nil {
		return ""
	}
	projectID, _ := auth.Metadata["project_id"].(string)
	return strings.TrimSpace(projectID)
}

// quotaReleaseFenceFor snapshots every model state of authID that is releasable with at
// least minCooldown left, together with a clone of the auth taken under the same lock.
func (m *Manager) quotaReleaseFenceFor(authID string, now time.Time, minCooldown time.Duration) (quotaReleaseFence, *Auth, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	auth := m.auths[authID]
	if auth == nil {
		return quotaReleaseFence{}, nil, false
	}
	fence := quotaReleaseFence{
		registrationEpoch: auth.RegistrationEpoch,
		credentialVersion: auth.CredentialVersion,
		projectID:         antigravityQuotaProjectID(auth),
		models:            make(map[string]modelQuotaFence),
	}
	for key, state := range auth.ModelStates {
		if strings.TrimSpace(key) == "" {
			continue
		}
		deadline, ok := releasableModelQuotaCooldown(auth, state, now)
		if !ok || deadline.Sub(now) < minCooldown || m.antigravityReserveOwnsLocked(authID, key, state) ||
			m.antigravityStrikeBreakerActiveLocked(auth, key, now) {
			continue
		}
		fence.models[key] = modelQuotaFenceOf(state)
	}
	if len(fence.models) == 0 {
		return quotaReleaseFence{}, nil, false
	}
	return fence, auth.Clone(), true
}

// releaseModelQuotaCooldowns clears the plain quota cooldown of exactly the listed
// ModelStates keys, for those still matching fence and still releasable, and publishes
// the result the way ResetQuota does. It returns the keys actually released; with none
// it changes nothing.
func (m *Manager) releaseModelQuotaCooldowns(ctx context.Context, authID string, fence quotaReleaseFence, keys []string) ([]string, error) {
	if m == nil || len(keys) == 0 {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now()

	releaseMutation := m.lockAuthMutation(authID)
	defer releaseMutation()
	m.mu.Lock()
	auth := m.auths[authID]
	if auth == nil || auth.RegistrationEpoch != fence.registrationEpoch ||
		auth.CredentialVersion != fence.credentialVersion || antigravityQuotaProjectID(auth) != fence.projectID {
		m.mu.Unlock()
		return nil, nil
	}

	var cooldownRecordsBefore []CooldownStateRecord
	trackCooldownState := m.cooldownStore != nil
	if trackCooldownState {
		cooldownRecordsBefore = m.cooldownStateRecordsForAuthLocked(auth, now)
	}
	released := make([]string, 0, len(keys))
	for _, key := range keys {
		want, okFence := fence.models[key]
		state := auth.ModelStates[key]
		if !okFence || state == nil || !modelQuotaFenceOf(state).equal(want) {
			continue
		}
		// The strike-breaker veto is checked here, under the release lock, so a strike
		// committed after the fence was taken still wins.
		if _, ok := releasableModelQuotaCooldown(auth, state, now); !ok || m.antigravityReserveOwnsLocked(authID, key, state) ||
			m.antigravityStrikeBreakerActiveLocked(auth, key, now) {
			continue
		}
		// Safe: the predicate proved every layer besides the plain quota cooldown is inactive.
		resetModelState(state, now)
		released = append(released, key)
	}
	if len(released) == 0 {
		m.mu.Unlock()
		return nil, nil
	}
	updateAggregatedAvailability(auth, now)
	if !auth.Disabled && auth.Status != StatusDisabled && !hasUnauthorizedAuthFailure(auth) &&
		!hasModelError(auth, now) && !effectiveAuthForceUntil(auth).After(now) {
		auth.LastError = nil
		auth.StatusMessage = ""
		auth.Status = StatusActive
	}
	_, errPersist := m.commitModelQuotaChangeLocked(ctx, auth, cooldownRecordsBefore, trackCooldownState, now, releaseMutation)
	return released, errPersist
}

// fetchAntigravityQuotaBuckets asks retrieveUserQuotaSummary through the registered
// Antigravity executor, which sets its own User-Agent, bearer token and proxy. Callers go
// through antigravityQuotaSnapshotFor, which enforces the per-auth call budget.
func (m *Manager) fetchAntigravityQuotaBuckets(ctx context.Context, auth *Auth, projectID string) ([]antigravityQuotaBucketState, error) {
	body, errMarshal := json.Marshal(map[string]string{"project": projectID})
	if errMarshal != nil {
		return nil, errMarshal
	}
	if rt := m.roundTripperFor(auth); rt != nil {
		ctx = context.WithValue(ctx, roundTripperContextKey{}, rt)
		ctx = context.WithValue(ctx, "cliproxy.roundtripper", rt)
	}
	req, errReq := http.NewRequestWithContext(ctx, http.MethodPost, antigravityQuotaSummaryURL, bytes.NewReader(body))
	if errReq != nil {
		return nil, errReq
	}
	req.Header.Set("Content-Type", "application/json")
	// The Hub identity: with the runtime User-Agent Google leaves the Gemini groups out of
	// the summary (since 2026-12-01; the management panel and T3 send the Hub one too).
	req.Header.Set("User-Agent", misc.AntigravityUserAgent())
	resp, errDo := m.HttpRequest(ctx, auth, req)
	if errDo != nil {
		return nil, errDo
	}
	defer func() { _ = resp.Body.Close() }()
	data, errRead := io.ReadAll(io.LimitReader(resp.Body, antigravityQuotaSummaryMaxBytes))
	status := resp.StatusCode
	if status >= http.StatusOK && status < http.StatusMultipleChoices {
		if errRead != nil {
			return nil, fmt.Errorf("read quota summary: %w", errRead)
		}
		if rpcErr, hasErr := antigravity.ParseGoogleInBandRPCError(data); hasErr {
			status = antigravity.MapGoogleRPCErrorToHTTPCode(rpcErr.Code, rpcErr.Status, rpcErr.IsScopeInsufficient)
		} else {
			return parseAntigravityQuotaBuckets(data)
		}
	}
	if status == http.StatusForbidden && isAntigravityValidationRequiredError(&Error{HTTPStatus: status, Message: string(data)}) {
		return nil, antigravityQuotaValidationRequiredError{} // the body itself is never kept
	}
	return nil, antigravityQuotaStatusError(status)
}

var errAntigravityQuotaDecode = errors.New("decode quota summary")

type antigravityQuotaStatusError int

func (e antigravityQuotaStatusError) Error() string {
	return fmt.Sprintf("quota summary returned HTTP %d", int(e))
}
func (e antigravityQuotaStatusError) StatusCode() int { return int(e) }

// antigravityQuotaErrorCategory describes err for a log line without its text: executor
// and token-endpoint errors carry upstream response bodies, which must never be logged.
func antigravityQuotaErrorCategory(err error) string {
	if errors.As(err, new(antigravityQuotaValidationRequiredError)) {
		return "HTTP 403 VALIDATION_REQUIRED"
	}
	var withStatus interface{ StatusCode() int }
	if errors.As(err, &withStatus) && withStatus.StatusCode() > 0 {
		return fmt.Sprintf("HTTP %d", withStatus.StatusCode())
	}
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, errAntigravityQuotaDecode):
		return "decode error"
	case errors.As(err, &netErr):
		if netErr.Timeout() {
			return "timeout"
		}
		return "network error"
	}
	return "error"
}

// revalidateAntigravityAuthQuota checks one auth: a summary through the shared per-auth
// slot (cached when younger than the fetch budget), fence, decision, compare-and-release.
func (m *Manager) revalidateAntigravityAuthQuota(ctx context.Context, authID string, settings antigravityQuotaRevalidateSettings) {
	snapshot := m.antigravityQuotaSnapshotFor(ctx, authID, antigravityQuotaFetchBudget, settings.reserve, "revalidate")
	if snapshot == nil {
		return
	}
	fence, current, ok := m.quotaReleaseFenceFor(authID, time.Now(), settings.minCooldown)
	if !ok {
		return
	}
	identity := formatAuthIdentity(current, "antigravity")
	// Same identity rule as the summary cache (registration + project); the release itself
	// still fences the credential version.
	if (antigravityQuotaIdentity{registrationEpoch: fence.registrationEpoch, projectID: fence.projectID}) != snapshot.identity {
		log.Debugf("antigravity quota revalidate: %s: registration or project changed since the quota check, cooldowns kept", identity)
		return
	}
	families := antigravityQuotaFamilyMinimums(snapshot.buckets)
	threshold := math.Max(settings.minLeft, settings.reserve.reserve)

	keys := make([]string, 0, len(fence.models))
	for key := range fence.models {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	toRelease := make([]string, 0, len(keys))
	for _, key := range keys {
		want := fence.models[key]
		family := antigravityQuotaModelFamily(key)
		left, present := families[family]
		// A summary can only release cooldowns that were recorded before its request started.
		if present && left > threshold && want.updatedAt.Before(snapshot.startedAt) {
			toRelease = append(toRelease, key)
			continue
		}
		cooldownLeft := time.Until(want.nextRecoverAt)
		if want.nextRetryAfter.After(want.nextRecoverAt) {
			cooldownLeft = time.Until(want.nextRetryAfter)
		}
		switch {
		case !present:
			log.Debugf("antigravity quota revalidate: %s: kept %s (family %s not in summary, cooldown %s)", identity, key, family, cooldownLeft.Round(time.Second))
		case left > threshold:
			log.Debugf("antigravity quota revalidate: %s: kept %s (cooldown newer than the quota check, cooldown %s)", identity, key, cooldownLeft.Round(time.Second))
		default:
			log.Debugf("antigravity quota revalidate: %s: kept %s (%s %.0f%% left, cooldown %s)", identity, key, family, left*100, cooldownLeft.Round(time.Second))
		}
	}
	if len(toRelease) == 0 {
		return
	}

	released, errRelease := m.releaseModelQuotaCooldowns(context.WithoutCancel(ctx), authID, fence, toRelease)
	if len(released) < len(toRelease) {
		log.Debugf("antigravity quota revalidate: %s: %d of %d cooldowns changed during the check, kept", identity, len(toRelease)-len(released), len(toRelease))
	}
	if len(released) > 0 {
		seen := make(map[string]struct{})
		remaining := make([]string, 0, 2)
		for _, key := range released {
			family := antigravityQuotaModelFamily(key)
			if _, dup := seen[family]; dup {
				continue
			}
			seen[family] = struct{}{}
			remaining = append(remaining, fmt.Sprintf("%s %.0f%%", family, families[family]*100))
		}
		log.Infof("antigravity quota revalidate: released %s models=[%s] remaining=%s", identity, strings.Join(released, " "), strings.Join(remaining, ", "))
	}
	if errRelease != nil {
		log.Warnf("antigravity quota revalidate: %s: persisting released cooldowns failed: %s", identity, antigravityQuotaErrorCategory(errRelease))
	}
}

// antigravityQuotaCandidates lists Antigravity auths with at least one releasable quota
// cooldown that has minCooldown or more left.
func (m *Manager) antigravityQuotaCandidates(now time.Time, minCooldown time.Duration) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := make([]string, 0)
	for id, auth := range m.auths {
		if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity") {
			continue
		}
		for key, state := range auth.ModelStates {
			if deadline, ok := releasableModelQuotaCooldown(auth, state, now); ok && deadline.Sub(now) >= minCooldown && !m.antigravityReserveOwnsLocked(id, key, state) &&
				!m.antigravityStrikeBreakerActiveLocked(auth, key, now) {
				ids = append(ids, id)
				break
			}
		}
	}
	sort.Strings(ids)
	return ids
}

// revalidateAntigravityQuotaCooldowns runs one pass over all candidates, sequentially. It
// returns false without doing anything when another pass of this Manager is running.
func (m *Manager) revalidateAntigravityQuotaCooldowns(ctx context.Context, settings antigravityQuotaRevalidateSettings) bool {
	if !m.antigravityQuotaRevalidateMu.TryLock() {
		return false
	}
	defer m.antigravityQuotaRevalidateMu.Unlock()
	for _, authID := range m.antigravityQuotaCandidates(time.Now(), settings.minCooldown) {
		if ctx.Err() != nil {
			break
		}
		m.revalidateAntigravityAuthQuota(ctx, authID, settings)
	}
	return true
}

// runAntigravityQuotaRevalidate is the worker started with the auto-refresh loop; it stops
// with the same context. Each tick runs the quota reserve pass (when on, or to lift its
// holds after it was turned off), the validation-hold pass (always) and, when due, the
// revalidation pass. Config is re-read
// every tick, so enabling, disabling or changing a setting takes effect within one tick.
func (m *Manager) runAntigravityQuotaRevalidate(ctx context.Context) {
	m.runAntigravityQuotaRevalidateEvery(ctx, antigravityQuotaRevalidateTick)
}

func (m *Manager) runAntigravityQuotaRevalidateEvery(ctx context.Context, tick time.Duration) {
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	m.runAntigravityQuotaRevalidateTicks(ctx, ticker.C)
}

func (m *Manager) runAntigravityQuotaRevalidateTicks(ctx context.Context, ticks <-chan time.Time) {
	if m == nil || ctx == nil {
		return
	}
	var lastRun time.Time
	lastWarning := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
		}
		if m.HomeEnabled() {
			continue
		}
		cfg := m.runtimeConfigSnapshot()
		settings, warning := antigravityQuotaRevalidateSettingsFromConfig(cfg)
		reserve, reserveWarning := antigravityQuotaReserveSettingsFromConfig(cfg)
		settings.reserve = reserve
		if reserveWarning != "" {
			warning = strings.Trim(warning+"; "+reserveWarning, "; ")
		}
		if warning != lastWarning {
			if warning != "" {
				log.Warnf("antigravity quota: %s", warning)
			}
			lastWarning = warning
		}
		if m.antigravityQuotaRevalidateMu.TryLock() {
			m.pollAntigravityQuotaResetFeed(ctx, cfg, time.Now())
			m.antigravityQuotaRevalidateMu.Unlock()
		}
		m.runAntigravityQuotaReservePass(ctx, reserve)
		m.runAntigravityValidationHoldPass(ctx, reserve)
		if settings.interval <= 0 {
			lastRun = time.Time{}
			continue
		}
		now := time.Now()
		if !lastRun.IsZero() && now.Sub(lastRun) < settings.interval {
			continue
		}
		if m.revalidateAntigravityQuotaCooldowns(ctx, settings) {
			lastRun = now
		}
	}
}
