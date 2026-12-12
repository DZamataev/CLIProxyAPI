package auth

import (
	"context"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	log "github.com/sirupsen/logrus"
)

// Antigravity validation hold (fork-only).
//
// Google answers an account that has to be verified in a browser with 403
// PERMISSION_DENIED, ErrorInfo reason VALIDATION_REQUIRED ("Verify your account to
// continue", validation_url in the metadata). That is the state of one account, not of
// the request: the request fails over to another pool account (helps.ParseAntigravityPolicyError
// and isAntigravityTerminalPolicyStopError no longer stop it), and MarkResult cools the
// whole credential for antigravityValidationHoldTTL instead of the generic 30 minutes,
// with StatusMessage "validation_required". The hold is the existing non-auth credential
// cooldown layer, so it covers every model, survives the access-token refresh (and a
// restart with save-cooldown-status) and never disables the account: verifying it in the
// browser is the only operator action needed.
//
// Recovery is noticed in the background, never with a client request. While an account
// is held, the quota worker (runAntigravityQuotaRevalidateEvery, which runs whether or not
// quota-reserve is configured) asks retrieveUserQuotaSummary for it at most every
// antigravityValidationHoldRecheck, through the shared per-auth slot of
// antigravityQuotaSnapshotFor (one call per antigravityQuotaFetchBudget for all callers
// together), regardless of whether the account served traffic. A check by the reserve
// pass counts too. A summary requested after the hold started lifts it; a 403
// VALIDATION_REQUIRED renews it to that check + TTL; any other failure keeps it until the
// next check.
//
// An account held before it has a project_id (the challenge came from project discovery)
// cannot ask for a summary, which needs the project; the worker asks loadCodeAssist for it
// instead, on the same recheck cadence: an answer lifts the hold (the next request
// discovers the project as usual), VALIDATION_REQUIRED renews it.
//
// Home mode: a Home-dispatched result is only reported to the control plane
// (reportHomeResult) and the worker does not run, so neither the local hold nor the
// recheck applies; the control plane decides the account's cooldown and recovery.
//
// The hold keeps no memory of its own: it is recognised from the cooldown state (an active
// deadline paired with a validation_required error), and it started at deadline − TTL, so
// it survives restarts. Lock order as in antigravity_quota_reserve.go.

const (
	antigravityValidationHoldStatus = "validation_required"
	antigravityValidationHoldTTL    = 6 * time.Hour
)

// antigravityValidationHoldRecheck is the minimum gap between two checks of a held
// account; a variable only so tests can shorten it.
var antigravityValidationHoldRecheck = 30 * time.Minute

// antigravityQuotaFetchOutcome is the result of the summary call that took the slot at
// antigravityQuotaRecord.lastFetchAt.
type antigravityQuotaFetchOutcome int

const (
	antigravityQuotaFetchNone antigravityQuotaFetchOutcome = iota
	antigravityQuotaFetchOK
	antigravityQuotaFetchValidationRequired
	antigravityQuotaFetchFailed
)

// antigravityQuotaValidationRequiredError is a summary call answered with 403
// VALIDATION_REQUIRED; it carries no upstream text.
type antigravityQuotaValidationRequiredError struct{}

func (antigravityQuotaValidationRequiredError) Error() string {
	return "quota summary returned HTTP 403 VALIDATION_REQUIRED"
}
func (antigravityQuotaValidationRequiredError) StatusCode() int   { return http.StatusForbidden }
func (antigravityQuotaValidationRequiredError) ErrorCode() string { return "validation_required" }

// isAntigravityValidationHoldError reports a stored 403 VALIDATION_REQUIRED that is not
// a TOS violation (which disables the account instead).
func isAntigravityValidationHoldError(err *Error) bool {
	return err != nil && !isTOSViolationResultError(err) && isAntigravityValidationRequiredError(err)
}

// antigravityValidationHoldFor reports whether MarkResult should hold auth for err.
func antigravityValidationHoldFor(auth *Auth, err *Error) bool {
	return auth != nil && isAntigravityProvider(auth.Provider) && isAntigravityValidationHoldError(err)
}

// antigravityValidationHoldOf returns the deadline of the validation hold of auth active at
// now, if any. Caller holds m.mu (or owns auth).
func antigravityValidationHoldOf(auth *Auth, now time.Time) (time.Time, bool) {
	if auth == nil || !isAntigravityProvider(auth.Provider) || auth.Disabled || auth.Status == StatusDisabled {
		return time.Time{}, false
	}
	var deadline time.Time
	consider := func(err *Error, until time.Time) {
		if until.After(now) && until.After(deadline) && isAntigravityValidationHoldError(err) {
			deadline = until
		}
	}
	consider(auth.nonAuthCredentialLastError, auth.nonAuthCredentialRetryAfter)
	consider(auth.LastError, auth.NextRetryAfter)
	for _, state := range auth.ModelStates {
		if state != nil {
			consider(state.LastError, state.NextRetryAfter)
		}
	}
	return deadline, !deadline.IsZero()
}

type antigravityValidationHold struct {
	authID   string
	heldAt   time.Time // deadline − TTL: when the hold was placed or last renewed
	deadline time.Time
}

// antigravityValidationHolds lists the held Antigravity auths and logs holds that started
// or ended without a check since the last pass.
func (m *Manager) antigravityValidationHolds(now time.Time) []antigravityValidationHold {
	type logLine struct {
		identity string
		deadline time.Time
	}
	var holds []antigravityValidationHold
	var started, ended []logLine
	m.mu.RLock()
	m.antigravityQuotaMu.Lock()
	for id, auth := range m.auths {
		if auth == nil || !isAntigravityProvider(auth.Provider) {
			continue
		}
		deadline, held := antigravityValidationHoldOf(auth, now)
		if !held {
			if record := m.antigravityQuotaRecords[id]; record != nil && record.validationHeld {
				record.validationHeld = false
				ended = append(ended, logLine{identity: formatAuthIdentity(auth, "antigravity")})
			}
			continue
		}
		record := m.antigravityQuotaRecordLocked(auth)
		if !record.validationHeld {
			record.validationHeld = true
			started = append(started, logLine{identity: formatAuthIdentity(auth, "antigravity"), deadline: deadline})
		}
		holds = append(holds, antigravityValidationHold{authID: id, heldAt: deadline.Add(-antigravityValidationHoldTTL), deadline: deadline})
	}
	m.antigravityQuotaMu.Unlock()
	m.mu.RUnlock()

	sort.Slice(holds, func(i, j int) bool { return holds[i].authID < holds[j].authID })
	sort.Slice(started, func(i, j int) bool { return started[i].identity < started[j].identity })
	sort.Slice(ended, func(i, j int) bool { return ended[i].identity < ended[j].identity })
	for _, line := range started {
		log.Infof("antigravity validation hold: hold %s (403 VALIDATION_REQUIRED, verify the account in a browser); checked every %s, held at most until %s unless confirmed",
			line.identity, antigravityValidationHoldRecheck, line.deadline.UTC().Format(time.RFC3339))
	}
	for _, line := range ended {
		log.Infof("antigravity validation hold: %s is no longer held (expired or cleared without a check)", line.identity)
	}
	return holds
}

// checkAntigravityValidationHold acts on the newest summary outcome for a held auth,
// asking Google first when the last check (by anyone) is antigravityValidationHoldRecheck
// old and no conclusive answer arrived since the hold started.
func (m *Manager) checkAntigravityValidationHold(ctx context.Context, hold antigravityValidationHold, settings antigravityQuotaReserveSettings) {
	readOutcome := func() (time.Time, antigravityQuotaFetchOutcome, time.Time, bool) {
		m.antigravityQuotaMu.Lock()
		defer m.antigravityQuotaMu.Unlock()
		record := m.antigravityQuotaRecords[hold.authID]
		if record == nil || record.inFlight != nil {
			return time.Time{}, antigravityQuotaFetchNone, time.Time{}, false
		}
		return record.lastFetchAt, record.lastFetchOutcome, record.validationCheckedAt, true
	}
	lastFetch, outcome, lastAttempt, ok := readOutcome()
	if !ok {
		return
	}
	conclusive := lastFetch.After(hold.heldAt) && (outcome == antigravityQuotaFetchOK || outcome == antigravityQuotaFetchValidationRequired)
	if !conclusive {
		since := hold.heldAt
		for _, at := range []time.Time{lastFetch, lastAttempt} {
			if at.After(since) {
				since = at
			}
		}
		if time.Since(since) < antigravityValidationHoldRecheck {
			return
		}
		m.antigravityQuotaMu.Lock()
		if record := m.antigravityQuotaRecords[hold.authID]; record != nil {
			// A check that cannot even start (token refresh failed, no project) waits a full
			// recheck too, instead of being retried every tick.
			record.validationCheckedAt = time.Now()
		}
		m.antigravityQuotaMu.Unlock()
		if m.recheckAntigravityHoldWithoutProject(ctx, hold.authID) {
			return
		}
		m.antigravityQuotaSnapshotFor(ctx, hold.authID, 0, settings, "validation")
		if lastFetch, outcome, _, ok = readOutcome(); !ok || !lastFetch.After(hold.heldAt) {
			return
		}
	}
	switch outcome {
	case antigravityQuotaFetchOK:
		m.liftAntigravityValidationHold(ctx, hold.authID, lastFetch, nil)
	case antigravityQuotaFetchValidationRequired:
		m.renewAntigravityValidationHold(ctx, hold.authID, lastFetch, nil)
	}
}

// liftAntigravityValidationHold clears the validation hold of authID after a summary
// requested at checkedAt answered, unless the hold was placed or renewed after that.
// Other cooldowns (quota, other models) stay as they are.
func (m *Manager) liftAntigravityValidationHold(ctx context.Context, authID string, checkedAt time.Time, expected *antigravityQuotaIdentity) {
	now := time.Now()
	releaseMutation := m.lockAuthMutation(authID)
	defer releaseMutation()
	m.mu.Lock()
	auth := m.auths[authID]
	deadline, held := antigravityValidationHoldOf(auth, now)
	if !held || !checkedAt.After(deadline.Add(-antigravityValidationHoldTTL)) ||
		(expected != nil && antigravityQuotaIdentityOf(auth) != *expected) {
		m.mu.Unlock()
		return
	}
	var cooldownRecordsBefore []CooldownStateRecord
	trackCooldownState := m.cooldownStore != nil
	if trackCooldownState {
		cooldownRecordsBefore = m.cooldownStateRecordsForAuthLocked(auth, now)
	}
	for _, state := range auth.ModelStates {
		if state != nil && isAntigravityValidationHoldError(state.LastError) {
			resetModelState(state, now)
		}
	}
	if isAntigravityValidationHoldError(auth.nonAuthCredentialLastError) {
		auth.nonAuthCredentialRetryAfter = time.Time{}
		auth.nonAuthCredentialLastError = nil
		if !auth.credentialRetryAfter.After(deadline) {
			auth.credentialRetryAfter = time.Time{}
		}
		if !auth.nonQuotaCooldownUntil.After(deadline) {
			auth.nonQuotaCooldownUntil = time.Time{}
		}
	}
	if isAntigravityValidationHoldError(auth.LastError) {
		auth.LastError = nil
		if auth.StatusMessage == antigravityValidationHoldStatus {
			auth.StatusMessage = ""
		}
		if !auth.NextRetryAfter.After(deadline) {
			auth.NextRetryAfter = time.Time{}
			auth.Unavailable = false
		}
	}
	updateAggregatedAvailability(auth, now)
	if !auth.Disabled && auth.Status != StatusDisabled && !hasUnauthorizedAuthFailure(auth) &&
		!hasModelError(auth, now) && !effectiveAuthForceUntil(auth).After(now) {
		auth.LastError = nil
		auth.StatusMessage = ""
		auth.Status = StatusActive
	}
	m.antigravityQuotaMu.Lock()
	if record := m.antigravityQuotaRecords[authID]; record != nil {
		record.validationHeld = false
	}
	m.antigravityQuotaMu.Unlock()
	identity := formatAuthIdentity(auth, "antigravity")
	_, errPersist := m.commitModelQuotaChangeLocked(context.WithoutCancel(ctx), auth, cooldownRecordsBefore, trackCooldownState, now, releaseMutation)
	log.Infof("antigravity validation hold: lifted %s (quota summary answered: account verified)", identity)
	if errPersist != nil {
		log.Warnf("antigravity validation hold: %s: persisting the change failed: %s", identity, antigravityQuotaErrorCategory(errPersist))
	}
}

// renewAntigravityValidationHold moves the deadline of an active validation hold of authID
// to checkedAt + TTL after a summary requested at checkedAt was refused with
// VALIDATION_REQUIRED, so an unverified account never comes back on its own.
func (m *Manager) renewAntigravityValidationHold(ctx context.Context, authID string, checkedAt time.Time, expected *antigravityQuotaIdentity) {
	now := time.Now()
	until := checkedAt.Add(antigravityValidationHoldTTL)
	releaseMutation := m.lockAuthMutation(authID)
	defer releaseMutation()
	m.mu.Lock()
	auth := m.auths[authID]
	deadline, held := antigravityValidationHoldOf(auth, now)
	if !held || !until.After(deadline) || (expected != nil && antigravityQuotaIdentityOf(auth) != *expected) {
		m.mu.Unlock()
		return
	}
	var cooldownRecordsBefore []CooldownStateRecord
	trackCooldownState := m.cooldownStore != nil
	if trackCooldownState {
		cooldownRecordsBefore = m.cooldownStateRecordsForAuthLocked(auth, now)
	}
	extend := func(at *time.Time) {
		if until.After(*at) {
			*at = until
		}
	}
	for _, state := range auth.ModelStates {
		if state == nil || !state.NextRetryAfter.After(now) || !isAntigravityValidationHoldError(state.LastError) {
			continue
		}
		extend(&state.NextRetryAfter)
		extend(&state.nonQuotaCooldownUntil)
		extend(&state.nonCapacityCooldownUntil)
	}
	if auth.nonAuthCredentialRetryAfter.After(now) && isAntigravityValidationHoldError(auth.nonAuthCredentialLastError) {
		extend(&auth.nonAuthCredentialRetryAfter)
		extend(&auth.credentialRetryAfter)
		extend(&auth.nonQuotaCooldownUntil)
	}
	if auth.NextRetryAfter.After(now) && isAntigravityValidationHoldError(auth.LastError) {
		extend(&auth.NextRetryAfter)
	}
	updateAggregatedAvailability(auth, now)
	identity := formatAuthIdentity(auth, "antigravity")
	_, errPersist := m.commitModelQuotaChangeLocked(context.WithoutCancel(ctx), auth, cooldownRecordsBefore, trackCooldownState, now, releaseMutation)
	log.Debugf("antigravity validation hold: %s still needs verification, held until %s", identity, until.UTC().Format(time.RFC3339))
	if errPersist != nil {
		log.Warnf("antigravity validation hold: %s: persisting the change failed: %s", identity, antigravityQuotaErrorCategory(errPersist))
	}
}

// runAntigravityValidationHoldPass is one validation-hold tick. It returns false when
// another quota pass of this Manager is running.
func (m *Manager) runAntigravityValidationHoldPass(ctx context.Context, settings antigravityQuotaReserveSettings) bool {
	if !m.antigravityQuotaRevalidateMu.TryLock() {
		return false
	}
	defer m.antigravityQuotaRevalidateMu.Unlock()
	for _, hold := range m.antigravityValidationHolds(time.Now()) {
		if ctx.Err() != nil {
			break
		}
		m.checkAntigravityValidationHold(ctx, hold, settings)
	}
	return true
}

// antigravityLoadCodeAssistURL is the fixed discovery endpoint upstream's project discovery
// uses too (internal/auth/antigravity doLoadCodeAssist).
var antigravityLoadCodeAssistURL = antigravity.DailyAPIEndpoint + "/" + antigravity.APIVersion + ":loadCodeAssist"

// recheckAntigravityHoldWithoutProject checks a held auth that has no project_id with
// loadCodeAssist and reports whether it handled the auth (false: it has a project, the
// summary path applies). It works like the summary fetch: one live lookup (a removed auth
// is skipped), the shared per-auth slot and budget (a concurrent fetch or a recent call of
// any caller skips the check), a token close to expiry refreshed first (only that is time
// bounded), and the outcome committed only for the identity the call was made for.
func (m *Manager) recheckAntigravityHoldWithoutProject(ctx context.Context, authID string) bool {
	refreshed := false
	for {
		now := time.Now()
		m.mu.RLock()
		auth := m.auths[authID]
		if auth == nil {
			m.mu.RUnlock()
			return true
		}
		identity := antigravityQuotaIdentityOf(auth)
		if identity.projectID != "" {
			m.mu.RUnlock()
			return false
		}
		m.antigravityQuotaMu.Lock()
		record := m.antigravityQuotaRecordLocked(auth)
		if record.inFlight != nil || (!record.lastFetchAt.IsZero() && now.Sub(record.lastFetchAt) < antigravityQuotaFetchBudget) {
			m.antigravityQuotaMu.Unlock()
			m.mu.RUnlock()
			return true
		}
		if exp, okExp := auth.AccessTokenExpirationTime(); !refreshed && (!okExp || exp.Before(now.Add(antigravityQuotaTokenMargin))) {
			m.antigravityQuotaMu.Unlock()
			m.mu.RUnlock()
			refreshCtx, cancel := context.WithTimeout(ctx, antigravityQuotaRevalidateAuthTimeout)
			_, errRefresh := m.refreshAuthForRequest(refreshCtx, authID, "")
			cancel()
			if errRefresh != nil {
				log.Warnf("antigravity validation hold: %s: token refresh failed, still held: %s", formatAuthIdentity(auth, "antigravity"), antigravityQuotaErrorCategory(errRefresh))
				return true
			}
			refreshed = true
			continue
		}
		done := make(chan struct{})
		record.inFlight = done
		record.lastFetchAt = now
		snapshot := auth.Clone()
		m.antigravityQuotaMu.Unlock()
		m.mu.RUnlock()

		outcome := m.probeAntigravityLoadCodeAssist(ctx, snapshot)

		m.mu.RLock()
		if live := m.auths[authID]; live == nil || antigravityQuotaIdentityOf(live) != identity {
			outcome = antigravityQuotaFetchFailed
		}
		m.antigravityQuotaMu.Lock()
		record.inFlight = nil
		record.lastFetchOutcome = outcome
		close(done)
		m.antigravityQuotaMu.Unlock()
		m.mu.RUnlock()
		switch outcome {
		case antigravityQuotaFetchOK:
			m.liftAntigravityValidationHold(ctx, authID, now, &identity)
		case antigravityQuotaFetchValidationRequired:
			m.renewAntigravityValidationHold(ctx, authID, now, &identity)
		}
		return true
	}
}

// probeAntigravityLoadCodeAssist asks loadCodeAssist through the Antigravity executor
// (token, proxy, User-Agent) and reads the answer the way upstream's project discovery
// does (internal/auth/antigravity doLoadCodeAssist): only a fully read 2xx JSON object
// without an in-band RPC error is an answer; an in-band error takes its mapped status. The
// body is never logged or kept.
func (m *Manager) probeAntigravityLoadCodeAssist(ctx context.Context, auth *Auth) antigravityQuotaFetchOutcome {
	identity := formatAuthIdentity(auth, "antigravity")
	body := ojson.NewDocString("{}")
	_ = body.Set("metadata.ideType", "ANTIGRAVITY")
	_ = body.Set("mode", antigravity.LoadCodeAssistModeFullEligibilityCheck)
	if rt := m.roundTripperFor(auth); rt != nil {
		ctx = context.WithValue(ctx, roundTripperContextKey{}, rt)
		ctx = context.WithValue(ctx, "cliproxy.roundtripper", rt)
	}
	req, errReq := http.NewRequestWithContext(ctx, http.MethodPost, antigravityLoadCodeAssistURL, strings.NewReader(body.String()))
	if errReq != nil {
		return antigravityQuotaFetchFailed
	}
	req.Header.Set("Content-Type", "application/json")
	resp, errDo := m.HttpRequest(ctx, auth, req)
	if errDo != nil {
		log.Debugf("antigravity validation hold: %s: loadCodeAssist failed, still held: %s", identity, antigravityQuotaErrorCategory(errDo))
		return antigravityQuotaFetchFailed
	}
	defer func() { _ = resp.Body.Close() }()
	data, errRead := io.ReadAll(io.LimitReader(resp.Body, antigravityQuotaSummaryMaxBytes+1))
	if errRead != nil || len(data) > antigravityQuotaSummaryMaxBytes {
		log.Debugf("antigravity validation hold: %s: loadCodeAssist answer unreadable, still held", identity)
		return antigravityQuotaFetchFailed
	}
	status := resp.StatusCode
	if status >= http.StatusOK && status < http.StatusMultipleChoices {
		if rpcErr, hasErr := antigravity.ParseGoogleInBandRPCError(data); hasErr {
			status = antigravity.MapGoogleRPCErrorToHTTPCode(rpcErr.Code, rpcErr.Status, rpcErr.IsScopeInsufficient)
		} else if !ojson.ValidBytes(data) || !ojson.ParseBytes(data).IsObject() {
			log.Debugf("antigravity validation hold: %s: loadCodeAssist answer is no JSON object, still held", identity)
			return antigravityQuotaFetchFailed
		} else {
			return antigravityQuotaFetchOK
		}
	}
	if status == http.StatusForbidden && isAntigravityValidationRequiredError(&Error{HTTPStatus: status, Message: string(data)}) {
		return antigravityQuotaFetchValidationRequired
	}
	log.Debugf("antigravity validation hold: %s: loadCodeAssist answered HTTP %d, still held", identity, status)
	return antigravityQuotaFetchFailed
}
