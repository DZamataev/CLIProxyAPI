package auth

import (
	"context"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	log "github.com/sirupsen/logrus"
)

// Antigravity strike-breaker (fork-only).
//
// Google sometimes answers one model of an account with a quota 429 ("Individual quota
// reached", QUOTA_EXHAUSTED) while the account's quota summary still shows plenty left. The
// quota revalidator then trusts the summary and releases the cooldown, the next request
// gets the same 429, and the pair flaps. The breaker counts such strikes per (auth,
// ModelStates key): a strike is a quota 429 the ordinary cooldown writer accepted while the
// summary was "optimistic" (present, not stale, the model's family above
// max(quota-revalidate-min-left, quota-reserve)). Strikes are consecutive: an accepted
// inference success of the pair clears them; a revalidate release does not (that is the
// flap being counted). Each dispatch counts once (a dispatch made before the previous
// strike was counted does not count again). The counter forgets after
// antigravityStrikeExpiry without a strike.
//
// At the antigravityStrikeLimit-th strike the cooldown becomes at least
// antigravityStrikeHold (a longer one is kept) and for antigravityStrikeWindow the
// revalidator may not release the pair early; the counter restarts. Everything else
// (reserve holds, validation holds, upstream backoff of other 429s, session affinity) is
// untouched. A new account identity, a global quota reset from the feed, or the expiry
// clears the state. Without quota-revalidate and quota-reserve there is no summary and the
// breaker never counts. State lives in the quota record under antigravityQuotaMu, outside
// ModelState, so resetModelState does not erase it.

const (
	antigravityStrikeLimit  = 3
	antigravityStrikeHold   = 15 * time.Minute
	antigravityStrikeWindow = 2 * time.Hour
	antigravityStrikeExpiry = 6 * time.Hour
)

type antigravityStrikeState struct {
	accountIdentity string
	count           int
	lastStrikeAt    time.Time
	// countedSeq is the execution sequence issued when the last strike was counted: a
	// result of a dispatch up to it predates that strike and does not count again.
	countedSeq uint64
	// breakerUntil ends the window in which the revalidator may not release the pair early.
	breakerUntil time.Time
	// holdUntil is the quota deadline the trip set (at least antigravityStrikeHold); the paid
	// credits admission refuses the pair only until then (D3), not for the whole window.
	holdUntil time.Time
}

// The quota record already fences the registration and project. Within that record,
// identify the Google account using its binding, or the legacy account metadata.
func antigravityStrikeAccountIdentity(auth *Auth) string {
	if binding := authMetadataString(auth, antigravity.LoginAccountBindingKey); binding != "" {
		return "binding:" + binding
	}
	if email := authMetadataString(auth, "email"); email != "" {
		return "email:" + strings.ToLower(email)
	}
	if grant := authRefreshToken(auth); grant != "" {
		return "grant:" + stableAuthIndex(grant)
	}
	return ""
}

// isAntigravityStrikeResult reports whether a result the cooldown writer is applying is a
// candidate strike: an Antigravity inference quota exhaustion on one model by structured
// signal. Capacity, rate limits, generic request-dependent 429s, credential-scoped,
// transient, forced, count-tokens and the reserve's synthetic 429 never are.
func isAntigravityStrikeResult(auth *Auth, result Result, disableCooling bool) bool {
	if auth == nil || !isAntigravityProvider(auth.Provider) || disableCooling || result.CredentialScope ||
		result.Error == nil || result.ExecutionSeq == 0 || isCountTokensResult(result) {
		return false
	}
	err := result.Error
	if err.HTTPStatus != http.StatusTooManyRequests || err.Code == ErrorCodeForceCooldown ||
		isTransientRateLimitResultError(err) || strings.HasPrefix(err.Message, "quota reserve:") {
		return false
	}
	// Structured signal only: a typed quota reason (and no capacity or rate-limit reason), or, without any
	// typed reason, the "Individual quota reached" body. The generic "Resource has been
	// exhausted (e.g. check quota)" 429 depends on the request and never counts.
	body := antigravityGoogleRPCErrorBodyFromError(err)
	if rpcErr, ok := antigravity.ParseGoogleInBandRPCError([]byte(body)); ok && len(rpcErr.ErrorInfoReasons) > 0 {
		quota := false
		for _, reason := range rpcErr.ErrorInfoReasons {
			switch reason {
			case "MODEL_CAPACITY_EXHAUSTED", "RATE_LIMIT_EXCEEDED":
				// Either reason vetoes, whatever else the envelope carries.
				return false
			case "QUOTA_EXHAUSTED", "QUOTA_ENDPOINT_EXHAUSTED", "QUOTA_PRODUCT_EXHAUSTED", "QUOTA_RECIPE_EXHAUSTED":
				quota = true
			}
		}
		return quota
	}
	if body == "" {
		body = err.Message
	}
	return strings.Contains(strings.ToLower(body), "individual quota reached")
}

// antigravityStrikeThreshold returns the family fraction above which a summary is
// optimistic, and false when neither quota-revalidate nor quota-reserve is on.
func (m *Manager) antigravityStrikeThreshold() (float64, bool) {
	if m == nil || m.HomeEnabled() {
		return 0, false
	}
	cfg := m.runtimeConfigSnapshot()
	settings, _ := antigravityQuotaRevalidateSettingsFromConfig(cfg)
	reserve, _ := antigravityQuotaReserveSettingsFromConfig(cfg)
	if settings.interval <= 0 && reserve.reserve <= 0 {
		return 0, false
	}
	return math.Max(settings.minLeft, reserve.reserve), true
}

// recordAntigravityStrikeLocked counts a strike result for (auth, key) and reports whether
// it tripped the breaker. Caller holds the auth mutation lock and m.mu (the cooldown
// writer), never antigravityQuotaMu.
func (m *Manager) recordAntigravityStrikeLocked(auth *Auth, key string, seq uint64, now, deadline time.Time) bool {
	threshold, active := m.antigravityStrikeThreshold()
	if !active || strings.TrimSpace(key) == "" {
		return false
	}
	m.antigravityQuotaMu.Lock()
	defer m.antigravityQuotaMu.Unlock()
	record := m.antigravityQuotaRecordLocked(auth)
	summary := record.summary
	if summary == nil || record.summaryStale || summary.identity != record.identity {
		return false
	}
	left, present := antigravityQuotaFamilyMinimums(summary.buckets)[antigravityQuotaModelFamily(key)]
	if !present || left <= threshold {
		return false
	}
	if record.strikes == nil {
		record.strikes = make(map[string]*antigravityStrikeState)
	}
	state := record.strikes[key]
	accountIdentity := antigravityStrikeAccountIdentity(auth)
	if state == nil || state.accountIdentity != accountIdentity || now.Sub(state.lastStrikeAt) >= antigravityStrikeExpiry {
		state = &antigravityStrikeState{accountIdentity: accountIdentity}
		record.strikes[key] = state
	}
	if seq <= state.countedSeq {
		return false
	}
	state.count++
	state.lastStrikeAt = now
	state.countedSeq = m.currentExecutionSeq()
	if state.count < antigravityStrikeLimit {
		return false
	}
	state.count = 0
	state.breakerUntil = now.Add(antigravityStrikeWindow)
	state.holdUntil = now.Add(antigravityStrikeHold)
	if deadline.After(state.holdUntil) {
		state.holdUntil = deadline
	}
	// auth_index (an opaque hash, as in the management panel), never the file name or email.
	authIndex := strings.TrimSpace(auth.Index)
	if authIndex == "" {
		authIndex = stableAuthIndex("id:" + auth.ID)
	}
	log.Infof("antigravity strike breaker: auth_index=%s model=%s held at least %s after %d quota 429s in a row with quota left in the summary; no early release until %s",
		authIndex, key, antigravityStrikeHold, antigravityStrikeLimit, state.breakerUntil.UTC().Format(time.RFC3339))
	return true
}

// applyAntigravityStrikeLocked is the cooldown writer's hook for a model-scoped failure
// already written to state: a tripping strike raises the deadline to at least
// antigravityStrikeHold from now. Caller holds the auth mutation lock and m.mu.
func (m *Manager) applyAntigravityStrikeLocked(auth *Auth, key string, state *ModelState, result Result, disableCooling bool, now time.Time) {
	if state == nil || !isAntigravityStrikeResult(auth, result, disableCooling) {
		return
	}
	deadline := state.NextRetryAfter
	if state.Quota.NextRecoverAt.After(deadline) {
		deadline = state.Quota.NextRecoverAt
	}
	if !m.recordAntigravityStrikeLocked(auth, key, result.ExecutionSeq, now, deadline) {
		return
	}
	hold := now.Add(antigravityStrikeHold)
	if hold.After(state.NextRetryAfter) {
		state.NextRetryAfter = hold
	}
	if state.Quota.Exceeded && hold.After(state.Quota.NextRecoverAt) {
		state.Quota.NextRecoverAt = hold
	}
	state.Unavailable = true
}

// clearAntigravityStrikesLocked forgets the strikes of (authID, key) after an accepted
// inference success of that pair from dispatch seq. A success of a dispatch made before the
// last strike was counted proves nothing (a revalidate release resets the model's own
// watermark, so the breaker's countedSeq decides). Caller holds m.mu.
func (m *Manager) clearAntigravityStrikesLocked(authID, key string, seq uint64) {
	m.antigravityQuotaMu.Lock()
	defer m.antigravityQuotaMu.Unlock()
	if record := m.antigravityQuotaRecords[authID]; record != nil {
		if state := record.strikes[key]; state != nil && seq > state.countedSeq {
			delete(record.strikes, key)
		}
	}
}

// antigravityStrikeBreakerActiveLocked reports whether the breaker of (auth, key) forbids
// an early release now. Caller holds m.mu (read or write), never antigravityQuotaMu.
func (m *Manager) antigravityStrikeBreakerActiveLocked(auth *Auth, key string, now time.Time) bool {
	if auth == nil {
		return false
	}
	m.antigravityQuotaMu.Lock()
	defer m.antigravityQuotaMu.Unlock()
	record := m.antigravityQuotaRecords[auth.ID]
	if record == nil || record.identity != antigravityQuotaIdentityOf(auth) {
		return false
	}
	state := record.strikes[key]
	return state != nil && state.accountIdentity == antigravityStrikeAccountIdentity(auth) && state.breakerUntil.After(now)
}

// antigravityStrikeHoldActiveForModel reports whether the quota hold a trip set on auth's
// state for model is still running (the ModelStates key matched like existingModelState
// does). Per D3 a tripped pair is quota exhaustion evidence, so the paid credits admission
// refuses it until then, even after a later non-strike error replaced its LastError; after
// the hold ordinary paid rules apply again (the 2 h window binds only the revalidator).
// Caller holds no lock or m.mu, never antigravityQuotaMu.
func (m *Manager) antigravityStrikeHoldActiveForModel(auth *Auth, model string, now time.Time) bool {
	if m == nil || auth == nil {
		return false
	}
	key, lookup := canonicalModelKey(model), canonicalModelLookupKey(model)
	m.antigravityQuotaMu.Lock()
	defer m.antigravityQuotaMu.Unlock()
	record := m.antigravityQuotaRecords[auth.ID]
	if record == nil || record.identity != antigravityQuotaIdentityOf(auth) {
		return false
	}
	accountIdentity := antigravityStrikeAccountIdentity(auth)
	for stateKey, state := range record.strikes {
		if state == nil || state.accountIdentity != accountIdentity || !state.holdUntil.After(now) {
			continue
		}
		if stateKey == key || (lookup != "" && modelStateLookupKey(auth, stateKey) == lookup) {
			return true
		}
	}
	return false
}

// antigravityCreditsCandidateModel returns the model antigravityCreditsAllowsCandidateModel
// judges for a paid candidate (the observed or resolved late variant), or "" when that
// admission defers to the live check at dispatch (an interceptor may still change the
// variant, or there is no payload to resolve it). The strike hold veto follows it, so a
// tripped source model never blocks paid credits on a different, eligible variant.
func antigravityCreditsCandidateModel(ctx context.Context, auth *Auth, routeModel, targetModel string, opts cliproxyexecutor.Options, cfg *internalconfig.Config) string {
	if observed := antigravityAttemptedModelForAuth(ctx, auth.ID); observed != "" {
		return observed
	}
	if opts.RequestAfterAuthInterceptor != nil && antigravityModelHasThinkingGroup(ctx, auth, targetModel) {
		return ""
	}
	if requested := antigravityRequestedTargetModel(ctx, auth, routeModel, targetModel, opts, cfg); requested != "" {
		return requested
	}
	if len(opts.OriginalRequest) == 0 && antigravityModelHasThinkingGroup(ctx, auth, targetModel) {
		return ""
	}
	return targetModel
}
