package auth

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MoeForge/moego/ojson"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// Antigravity replay guard (fork-only).
//
// When every account of the pool refused an ordinary Antigravity request with a
// business 429, the same client tends to resend the identical request at once,
// which only burns more upstream quota checks. With
// oauth.providers.antigravity.replay-guard-window set, the HTTP handler answers
// such an identical repeat locally with 429 for a short window.
//
// The Manager never looks the guard up and never blocks anything: it only
// reports, per Execute/ExecuteStream call, whether the final 429 qualifies
// (AntigravityReplayCall). The handler owns lookup and recording, outside its
// own stream bootstrap retries.

// AntigravityReplayGuardErrorCode identifies the local 429 of a replay-guard hit.
const AntigravityReplayGuardErrorCode = "antigravity_replay_guard"

const antigravityReplayGuardMaxEntries = 256

// AntigravityReplayGuardWindow is the configured replay-guard window; 0 means off.
func (m *Manager) AntigravityReplayGuardWindow() time.Duration {
	cfg := m.runtimeConfigSnapshot()
	if cfg == nil {
		return 0
	}
	window, _ := cfg.Antigravity.ReplayGuardWindowDuration()
	return window
}

// AntigravityReplayEvidence proves that the pool refused a request: its final
// 429 was the business answer of an Antigravity upstream attempt and no healthy
// untried account was left.
type AntigravityReplayEvidence struct {
	// retryAfter is the upstream hint of that refusal, nil when absent.
	retryAfter *time.Duration
}

// AntigravityReplayCall collects the replay evidence of one Manager call. The
// handler installs it with WithAntigravityReplayCall only for requests the
// guard covers; without it the Manager tracks nothing.
type AntigravityReplayCall struct {
	mu            sync.Mutex
	business      map[uint64]struct{}
	evidence      *AntigravityReplayEvidence
	localCooldown bool
}

type antigravityReplayCallKey struct{}

type antigravityReplayAttemptKey struct{}

// antigravityReplayAttempt records whether one upstream attempt crossed the
// Antigravity business-send boundary (RecordAntigravityBusinessExecutionAttempt).
type antigravityReplayAttempt struct {
	businessSent atomic.Bool
}

// WithAntigravityReplayCall returns ctx carrying a fresh evidence collector.
func WithAntigravityReplayCall(ctx context.Context) (context.Context, *AntigravityReplayCall) {
	if ctx == nil {
		ctx = context.Background()
	}
	call := &AntigravityReplayCall{}
	return context.WithValue(ctx, antigravityReplayCallKey{}, call), call
}

func antigravityReplayCallFromContext(ctx context.Context) *AntigravityReplayCall {
	if ctx == nil {
		return nil
	}
	call, _ := ctx.Value(antigravityReplayCallKey{}).(*AntigravityReplayCall)
	return call
}

// Evidence returns the evidence of the call's final error, nil when it does not qualify.
func (c *AntigravityReplayCall) Evidence() *AntigravityReplayEvidence {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evidence
}

// EndedOnLocalCooldown reports that the call ended on a purely local cooldown 429:
// no upstream attempt, every account already cooling.
func (c *AntigravityReplayCall) EndedOnLocalCooldown() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.localCooldown
}

func (c *AntigravityReplayCall) noteBusinessAttempt(id uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.business == nil {
		c.business = make(map[uint64]struct{})
	}
	c.business[id] = struct{}{}
}

func (c *AntigravityReplayCall) isBusinessAttempt(id uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.business[id]
	return ok
}

// withAntigravityReplayAttempt gives every upstream attempt of a guarded call its
// own business-send flag, so provenance stays attempt-local.
func withAntigravityReplayAttempt(ctx context.Context) context.Context {
	if antigravityReplayCallFromContext(ctx) == nil {
		return ctx
	}
	return context.WithValue(ctx, antigravityReplayAttemptKey{}, &antigravityReplayAttempt{})
}

func markAntigravityReplayBusinessSend(ctx context.Context) {
	if ctx == nil {
		return
	}
	if attempt, ok := ctx.Value(antigravityReplayAttemptKey{}).(*antigravityReplayAttempt); ok && attempt != nil {
		attempt.businessSent.Store(true)
	}
}

// noteAntigravityReplayAttemptError ties the attempt marker of err to the
// business-send flag of the attempt that produced it.
func noteAntigravityReplayAttemptError(ctx context.Context, err error) {
	call := antigravityReplayCallFromContext(ctx)
	if call == nil || err == nil {
		return
	}
	attempt, ok := ctx.Value(antigravityReplayAttemptKey{}).(*antigravityReplayAttempt)
	if !ok || attempt == nil || !attempt.businessSent.Load() {
		return
	}
	var marked *upstreamExecutionAttemptError
	if errors.As(err, &marked) && marked != nil && marked.attemptID != 0 {
		call.noteBusinessAttempt(marked.attemptID)
	}
}

// antigravityReplayCandidate is what the final error showed before the
// execution boundary wrappers (which carry the attempt marker) were removed.
type antigravityReplayCandidate struct {
	business      bool
	retryAfter    *time.Duration
	localCooldown bool
}

func antigravityReplayCandidateOf(ctx context.Context, err error) antigravityReplayCandidate {
	call := antigravityReplayCallFromContext(ctx)
	if call == nil || err == nil {
		return antigravityReplayCandidate{}
	}
	var marked *upstreamExecutionAttemptError
	if errors.As(err, &marked) && marked != nil {
		if call.isBusinessAttempt(marked.attemptID) &&
			canonicalSchedulingProvider(marked.provider) == "antigravity" &&
			// Antigravity token errors are credential scoped: a refresh 429 after a business send is no refusal.
			!isCredentialScopedError(err) {
			return antigravityReplayCandidate{business: true, retryAfter: retryAfterFromError(err)}
		}
		return antigravityReplayCandidate{}
	}
	var cooldown *modelCooldownError
	if errors.As(err, &cooldown) && cooldown != nil {
		return antigravityReplayCandidate{localCooldown: true}
	}
	return antigravityReplayCandidate{}
}

// settleAntigravityReplayCall decides, at the normal end of a local call, whether
// its final error is replay evidence. normalEnd is false for scheduler-rejected
// rounds, terminated continuity sessions and pinned threads.
func (m *Manager) settleAntigravityReplayCall(ctx context.Context, candidate antigravityReplayCandidate, finalErr error, providers []string, model string, opts cliproxyexecutor.Options, normalEnd bool) {
	call := antigravityReplayCallFromContext(ctx)
	if call == nil || !normalEnd || m.HomeEnabled() {
		return
	}
	if len(providers) != 1 || providers[0] != "antigravity" || pinnedAuthIDFromMetadata(opts.Metadata) != "" {
		return
	}
	// Credential-bound material (continuation tokens, unscrubbable signatures, a 401 lock)
	// commits the request to one account, so the pool never refused it as a whole.
	if attempts := requestAttemptedAuthsFromContext(ctx); attempts == nil || !attempts.ordinaryFailoverAllowed() {
		return
	}
	if statusCodeFromError(finalErr) != http.StatusTooManyRequests {
		return
	}
	if candidate.localCooldown {
		call.mu.Lock()
		call.localCooldown = true
		call.mu.Unlock()
		return
	}
	if !candidate.business {
		return
	}
	dispatched := requestAttemptedAuthsFromContext(ctx).executedSnapshot()
	// A healthy account this request never sent upstream (a retry cap ended the round,
	// or it was only refused locally and has recovered) would likely serve the repeat.
	if len(dispatched) == 0 || m.antigravityReplayHasUndispatchedHealthyAccount(ctx, model, opts, dispatched) {
		return
	}
	call.mu.Lock()
	call.evidence = &AntigravityReplayEvidence{retryAfter: candidate.retryAfter}
	call.mu.Unlock()
}

func (s *requestAuthIDSet) executedSnapshot() map[string]struct{} {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.executedIDs)
}

// antigravityReplayHasUndispatchedHealthyAccount reports an Antigravity account outside
// dispatched that selection would pick now (the filters of inspectPoolAvailabilityForModelAt)
// and that has an executable model for the route, as dispatch filters it.
func (m *Manager) antigravityReplayHasUndispatchedHealthyAccount(ctx context.Context, model string, opts cliproxyexecutor.Options, dispatched map[string]struct{}) bool {
	now := time.Now()
	excludeZeroWeight := selectorExcludesZeroWeight(m.Selector())
	registryRef := registry.GetGlobalRegistry()
	var untried []*Auth
	m.mu.RLock()
	eligibility := authSelectionEligibilityForRequest(ctx, opts)
	for _, candidate := range m.auths {
		if _, done := dispatched[candidate.ID]; done || isAuthDisabled(candidate) || (excludeZeroWeight && authWeight(candidate) <= 0) {
			continue
		}
		rawProvider := executorKeyFromAuth(candidate)
		if canonicalSchedulingProvider(rawProvider) != "antigravity" {
			continue
		}
		if _, hasExec := m.executorLocked(rawProvider); !hasExec {
			if _, hasExec = m.executorLocked("antigravity"); !hasExec {
				continue
			}
		}
		if !eligibility.allows(candidate, model) || !m.authSupportsRouteModel(registryRef, candidate, model) {
			continue
		}
		if blocked, _, _ := isAuthBlockedForModelForRequest(ctx, candidate, m.selectionModelForAuth(candidate, model), now, opts.Headers); blocked {
			continue
		}
		untried = append(untried, candidate.Clone())
	}
	m.mu.RUnlock()
	for _, candidate := range untried {
		if models, _, _, _ := m.preparedExecutionModelsWithAliasForRequest(ctx, candidate, model, opts.Headers); len(models) > 0 {
			return true
		}
	}
	return false
}

// IsAntigravityCredentialBoundRequest reports material the Manager binds to one
// Antigravity credential (keepalive, continuation tokens, unscrubbable signatures)
// in any of the given payloads; the replay guard never covers such requests.
func IsAntigravityCredentialBoundRequest(sourceFormat sdktranslator.Format, payloads ...[]byte) bool {
	for _, payload := range payloads {
		if bound, _ := classifyAntigravityRequestMaterialForFormat(sourceFormat, payload); bound {
			return true
		}
	}
	return false
}

// AntigravityReplayKey is the field-delimited sha256 identifying a repeat of the
// same request by the same caller over the same route. Resolved models identify
// the execution and selection targets when routing can change them.
func AntigravityReplayKey(callerScope, operation, entryProtocol, requestPath, alt, requestedModel, sourceFormat string, payload []byte, resolvedModels ...string) string {
	h := sha256.New()
	var size [8]byte
	fields := [][]byte{[]byte(callerScope), []byte(operation), []byte(entryProtocol), []byte(requestPath), []byte(alt), []byte(requestedModel), []byte(sourceFormat), payload}
	for _, model := range resolvedModels {
		fields = append(fields, []byte(model))
	}
	for _, field := range fields {
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		h.Write(size[:])
		h.Write(field)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// antigravityReplayWindow is the upstream Retry-After rounded up to whole
// seconds and clamped to [10s, configured]; without a hint it is configured.
func antigravityReplayWindow(configured time.Duration, retryAfter *time.Duration) time.Duration {
	if retryAfter == nil || *retryAfter <= 0 {
		return configured
	}
	window := time.Duration(math.Ceil(retryAfter.Seconds())) * time.Second
	if window < internalconfig.AntigravityReplayGuardMinWindow {
		window = internalconfig.AntigravityReplayGuardMinWindow
	}
	if window > configured {
		window = configured
	}
	return window
}

type antigravityReplayEntry struct {
	recordedAt time.Time
	expiresAt  time.Time
	logged     bool
}

// AntigravityReplayGuard holds recently refused request keys. Bounded, evicted on
// access, no background goroutine.
type AntigravityReplayGuard struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]*antigravityReplayEntry
}

// NewAntigravityReplayGuard returns an empty guard; now defaults to time.Now.
func NewAntigravityReplayGuard(now func() time.Time) *AntigravityReplayGuard {
	if now == nil {
		now = time.Now
	}
	return &AntigravityReplayGuard{now: now, entries: make(map[string]*antigravityReplayEntry)}
}

func (g *AntigravityReplayGuard) evictExpiredLocked(now time.Time) {
	for key, entry := range g.entries {
		if !now.Before(entry.expiresAt) {
			delete(g.entries, key)
		}
	}
}

// Check reports the remaining window of key, capped by the current window when
// supplied. firstHit is true only for the first hit of an entry.
func (g *AntigravityReplayGuard) Check(key string, currentWindow ...time.Duration) (remaining time.Duration, firstHit bool, hit bool) {
	if g == nil || key == "" {
		return 0, false, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.evictExpiredLocked(now)
	entry, ok := g.entries[key]
	if !ok {
		return 0, false, false
	}
	if len(currentWindow) != 0 {
		deadline := entry.recordedAt.Add(currentWindow[0])
		if deadline.Before(entry.expiresAt) {
			entry.expiresAt = deadline
		}
		if !now.Before(entry.expiresAt) {
			delete(g.entries, key)
			return 0, false, false
		}
	}
	firstHit = !entry.logged
	entry.logged = true
	return entry.expiresAt.Sub(now), firstHit, true
}

// Record remembers key for the window derived from evidence; nil evidence or a
// disabled window records nothing.
func (g *AntigravityReplayGuard) Record(key string, configured time.Duration, evidence *AntigravityReplayEvidence) {
	if g == nil || key == "" || evidence == nil || configured <= 0 {
		return
	}
	window := antigravityReplayWindow(configured, evidence.retryAfter)
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.evictExpiredLocked(now)
	previous, exists := g.entries[key]
	if !exists && len(g.entries) >= antigravityReplayGuardMaxEntries {
		oldestKey := ""
		var oldest time.Time
		for k, entry := range g.entries {
			if oldestKey == "" || entry.expiresAt.Before(oldest) {
				oldestKey, oldest = k, entry.expiresAt
			}
		}
		delete(g.entries, oldestKey)
	}
	entry := &antigravityReplayEntry{recordedAt: now, expiresAt: now.Add(window)}
	if exists {
		// A concurrent refusal of the same request must not re-arm the hit log line.
		entry.logged = previous.logged
	}
	g.entries[key] = entry
}

type antigravityReplayGuardError struct {
	remaining time.Duration
}

// NewAntigravityReplayGuardError is the local 429 answered on a replay-guard hit.
func NewAntigravityReplayGuardError(remaining time.Duration) error {
	return &antigravityReplayGuardError{remaining: remaining}
}

// IsAntigravityReplayGuardError reports a local replay-guard 429, for writers that
// rebuild the error envelope and must keep its code.
func IsAntigravityReplayGuardError(err error) bool {
	var guardErr *antigravityReplayGuardError
	return errors.As(err, &guardErr) && guardErr != nil
}

func (e *antigravityReplayGuardError) seconds() int64 {
	seconds := int64(math.Ceil(e.remaining.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	return seconds
}

func (e *antigravityReplayGuardError) Error() string {
	doc := ojson.NewDoc([]byte("{}"))
	_ = doc.Set("error.code", AntigravityReplayGuardErrorCode)
	_ = doc.Set("error.message", fmt.Sprintf("every Antigravity account refused this identical request with 429; retry after %d seconds", e.seconds()))
	_ = doc.Set("error.reset_seconds", e.seconds())
	return doc.String()
}

func (e *antigravityReplayGuardError) StatusCode() int { return http.StatusTooManyRequests }

func (e *antigravityReplayGuardError) RetryAfter() *time.Duration {
	d := time.Duration(e.seconds()) * time.Second
	return &d
}

func (e *antigravityReplayGuardError) SafeResponseHeaders() http.Header {
	return safeRetryAfterHeader(time.Duration(e.seconds()) * time.Second)
}
