package auth

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	log "github.com/sirupsen/logrus"
)

// Antigravity quota reserve (fork-only).
//
// With antigravity.quota-reserve set, a quota family (gemini, argon, carbon, 3p) of an
// Antigravity account whose remaining fraction falls to the reserve is held: every model
// of that family on that account gets a plain-quota-shaped cooldown until the bucket
// resets, so the selector switches to another pool account, and clients get the normal
// all-candidates-cooling 429 when every account is held.
//
// retrieveUserQuotaSummary is called rarely (the operator worries that frequent quota
// checks get accounts banned): one shared per-auth record allows at most one call per
// antigravityQuotaFetchBudget for the reserve and the revalidator together, only for an
// account that served traffic since its last check, and burn rates learned from
// consecutive summaries decide when the next check is due or when to hold early.
//
// Lock order: lockAuthMutation → m.mu → m.antigravityQuotaMu (innermost, short, never
// held across a fetch or a publication).

// antigravityQuotaFetchBudget is the sliding minimum gap between two summary calls for
// one auth; a variable only so tests can shorten it.
var antigravityQuotaFetchBudget = 15 * time.Minute

const (
	antigravityQuotaReserveDefaultInterval = 30 * time.Minute
	// Deadline for a bucket at or below the reserve that reports no reset time, counted
	// from the fetch; the next check decides again.
	antigravityQuotaReserveUnknownReset = 10 * time.Minute

	// antigravityReserveHoldRecheck is how often a confirmed hold is checked against
	// Google before its deadline: Google resets quotas for everyone now and then
	// (announced, not scheduled), and a weekly hold would otherwise sit for days.
	antigravityReserveHoldRecheck = time.Hour
)

type antigravityQuotaReserveSettings struct {
	reserve  float64
	interval time.Duration
}

// antigravityQuotaReserveSettingsFromConfig resolves antigravity.quota-reserve and
// quota-reserve-interval. Invalid values never fail config load: a bad reserve turns the
// reserve off, a bad interval uses the default, a short one the fetch budget.
func antigravityQuotaReserveSettingsFromConfig(cfg *internalconfig.Config) (antigravityQuotaReserveSettings, string) {
	settings := antigravityQuotaReserveSettings{interval: antigravityQuotaReserveDefaultInterval}
	if cfg == nil {
		return settings, ""
	}
	var warnings []string
	if reserve := cfg.Antigravity.QuotaReserve; reserve != nil {
		if math.IsNaN(*reserve) || *reserve < 0 || *reserve >= 1 {
			warnings = append(warnings, fmt.Sprintf("quota-reserve %v is outside [0,1), reserve disabled", *reserve))
		} else {
			settings.reserve = *reserve
		}
	}
	if raw := strings.TrimSpace(cfg.Antigravity.QuotaReserveInterval); raw != "" {
		interval, errParse := time.ParseDuration(raw)
		switch {
		case errParse != nil || interval <= 0:
			warnings = append(warnings, fmt.Sprintf("quota-reserve-interval %q is invalid, using %s", raw, antigravityQuotaReserveDefaultInterval))
		case interval < antigravityQuotaFetchBudget:
			warnings = append(warnings, fmt.Sprintf("quota-reserve-interval %q is below the %s minimum gap between quota checks, using %s", raw, antigravityQuotaFetchBudget, antigravityQuotaFetchBudget))
			settings.interval = antigravityQuotaFetchBudget
		default:
			settings.interval = interval
		}
	}
	return settings, strings.Join(warnings, "; ")
}

// antigravityQuotaIdentity is what a summary belongs to: the registration and the Google
// project. A summary is stored and acted on only while the auth still has the same
// identity. The credential version is deliberately not part of it: the hourly access-token
// refresh is the same account and project, and must not erase the summary, burn rates or
// served flag (nor strand a hold that needs a check to be lifted).
type antigravityQuotaIdentity struct {
	registrationEpoch uint64
	projectID         string
}

func antigravityQuotaIdentityOf(auth *Auth) antigravityQuotaIdentity {
	return antigravityQuotaIdentity{
		registrationEpoch: auth.RegistrationEpoch,
		projectID:         antigravityQuotaProjectID(auth),
	}
}

// antigravityQuotaSnapshot is one detailed summary as fetched.
type antigravityQuotaSnapshot struct {
	identity  antigravityQuotaIdentity
	startedAt time.Time
	fetchedAt time.Time
	buckets   []antigravityQuotaBucketState
}

type antigravityReserveHold struct {
	fence  modelQuotaFence
	family string
	// predicted: placed only by the burn-rate prediction, not yet confirmed by a summary at
	// or below the reserve, so the auth is checked at its next due time even without traffic.
	predicted bool
}

// antigravityQuotaRecord is the per-auth state shared by the reserve and the revalidator.
// All fields are guarded by m.antigravityQuotaMu.
type antigravityQuotaRecord struct {
	identity    antigravityQuotaIdentity
	lastFetchAt time.Time // when the last call slot was taken (successful or not)
	nextDueAt   time.Time
	summary     *antigravityQuotaSnapshot
	rates       map[string]float64 // bucketID → fraction burned per second
	inFlight    chan struct{}      // closed when the running fetch is done
	// served is sticky: the auth served traffic (any MarkResult) since the last fetch.
	served     bool
	servedMark int64 // Success+Failed when the last slot was taken
	// holdExpired: a reserve hold of this auth has run out, so fresh data is needed even
	// though the hold kept the auth from serving. holdPredicted: a hold awaits confirmation.
	holdExpired   bool
	holdPredicted bool
	// holdActive: the reserve owns a hold of this auth that has not run out yet; a
	// confirmed hold is re-checked every antigravityReserveHoldRecheck, so an early quota
	// reset at Google is noticed within that time instead of at the hold's deadline.
	holdActive bool
	// summaryStale: the summary no longer tells the truth, because another writer took a
	// hold over (reset-quota, a success, a real 429) or a quota reset was announced after
	// it was fetched. A stale summary places no hold and is not served from the cache;
	// the auth is due for a fresh check. A stored fetch clears it.
	summaryStale bool
	// resetLift: an announced quota reset makes the holds of this auth baseless; the next
	// reserve pass lifts them without waiting for a fetch.
	resetLift            bool
	holds                map[string]antigravityReserveHold // ModelStates key → the hold as committed
	heldFamilies         map[string]bool                   // families with a logged hold start
	missingProjectWarned bool
	// lastFetchOutcome is the result of the call that took the slot at lastFetchAt (valid
	// once inFlight is nil); the validation hold reads it (antigravity_validation_hold.go).
	lastFetchOutcome antigravityQuotaFetchOutcome
	// validationHeld: a validation hold of this auth was seen (and its start logged);
	// validationCheckedAt: when the validation hold last tried a check of its own.
	validationHeld      bool
	validationCheckedAt time.Time
	// strikes: strike-breaker state per ModelStates key (antigravity_strike_breaker.go).
	strikes map[string]*antigravityStrikeState
}

func authServedCount(auth *Auth) int64 { return auth.Success + auth.Failed }

// antigravityQuotaRecordLocked returns the record for auth, creating it or dropping the
// previous registration's or project's data when the identity changed. The call budget
// (lastFetchAt) and the holds survive: the budget is per account and a hold is owned by
// its fence. Caller holds m.mu (read or write) and m.antigravityQuotaMu.
func (m *Manager) antigravityQuotaRecordLocked(auth *Auth) *antigravityQuotaRecord {
	if m.antigravityQuotaRecords == nil {
		m.antigravityQuotaRecords = make(map[string]*antigravityQuotaRecord)
	}
	identity := antigravityQuotaIdentityOf(auth)
	record := m.antigravityQuotaRecords[auth.ID]
	if record == nil {
		record = &antigravityQuotaRecord{identity: identity, servedMark: authServedCount(auth)}
		m.antigravityQuotaRecords[auth.ID] = record
		return record
	}
	if record.identity != identity {
		if record.identity.projectID != identity.projectID {
			record.missingProjectWarned = false
		}
		record.identity = identity
		record.strikes = nil
		record.summary = nil
		record.rates = nil
		record.served = false
		record.servedMark = authServedCount(auth)
	}
	return record
}

// antigravityReserveOwnsLocked reports whether state is still exactly the hold the reserve
// committed under key. Caller holds m.mu.
func (m *Manager) antigravityReserveOwnsLocked(authID, key string, state *ModelState) bool {
	if state == nil {
		return false
	}
	m.antigravityQuotaMu.Lock()
	defer m.antigravityQuotaMu.Unlock()
	record := m.antigravityQuotaRecords[authID]
	if record == nil {
		return false
	}
	hold, ok := record.holds[key]
	return ok && hold.fence.equal(modelQuotaFenceOf(state))
}

// antigravityQuotaSnapshotFor returns a summary for authID no older than maxAge, fetching it
// through the shared per-auth slot when allowed: at most one call per
// antigravityQuotaFetchBudget counting every caller, single-flight (a concurrent caller
// waits for the running fetch and uses its result). A token close to expiry is refreshed
// through the manager first (not counted). It returns nil when no usable summary exists;
// caller names the log prefix.
func (m *Manager) antigravityQuotaSnapshotFor(ctx context.Context, authID string, maxAge time.Duration, reserve antigravityQuotaReserveSettings, caller string) *antigravityQuotaSnapshot {
	authCtx, cancel := context.WithTimeout(ctx, antigravityQuotaRevalidateAuthTimeout)
	defer cancel()
	refreshed, waited := false, false
	var waitStart time.Time
	for {
		now := time.Now()
		m.mu.RLock()
		auth := m.auths[authID]
		if auth == nil {
			m.mu.RUnlock()
			return nil
		}
		identity := formatAuthIdentity(auth, "antigravity")
		m.antigravityQuotaMu.Lock()
		record := m.antigravityQuotaRecordLocked(auth)
		// After waiting, only the result of the flight waited for counts (a failed flight
		// leaves the previous summary, which must still pass the caller's maxAge).
		if cached := record.summary; cached != nil && cached.identity == record.identity && !record.summaryStale &&
			((waited && !cached.fetchedAt.Before(waitStart)) || now.Sub(cached.fetchedAt) < maxAge) {
			m.antigravityQuotaMu.Unlock()
			m.mu.RUnlock()
			return cached
		}
		if wait := record.inFlight; wait != nil && !waited {
			waitStart = now
			m.antigravityQuotaMu.Unlock()
			m.mu.RUnlock()
			select {
			case <-wait:
			case <-authCtx.Done():
				return nil
			}
			waited = true
			continue
		}
		if waited || record.inFlight != nil || (!record.lastFetchAt.IsZero() && now.Sub(record.lastFetchAt) < antigravityQuotaFetchBudget) {
			m.antigravityQuotaMu.Unlock()
			m.mu.RUnlock()
			return nil
		}
		if exp, okExp := auth.AccessTokenExpirationTime(); !refreshed && (!okExp || exp.Before(now.Add(antigravityQuotaTokenMargin))) {
			m.antigravityQuotaMu.Unlock()
			m.mu.RUnlock()
			if _, errRefresh := m.refreshAuthForRequest(authCtx, authID, ""); errRefresh != nil {
				log.Warnf("antigravity quota %s: %s: token refresh failed, nothing changed: %s", caller, identity, antigravityQuotaErrorCategory(errRefresh))
				return nil
			}
			refreshed = true
			continue
		}
		if record.identity.projectID == "" {
			warn := !record.missingProjectWarned
			record.missingProjectWarned = true
			m.antigravityQuotaMu.Unlock()
			m.mu.RUnlock()
			if warn {
				log.Warnf("antigravity quota %s: %s: auth has no project_id, skipped", caller, identity)
			}
			return nil
		}
		// Take the slot and the request snapshot under one lock, so token, project and the
		// identity the result is fenced with belong together.
		done := make(chan struct{})
		record.inFlight = done
		record.lastFetchAt = time.Now()
		slotMark := authServedCount(auth)
		fetched := &antigravityQuotaSnapshot{identity: record.identity, startedAt: record.lastFetchAt}
		snapshotAuth := auth.Clone()
		m.antigravityQuotaMu.Unlock()
		m.mu.RUnlock()
		return m.finishAntigravityQuotaFetch(authCtx, authID, identity, record, done, slotMark, fetched, snapshotAuth, reserve, caller)
	}
}

func (m *Manager) finishAntigravityQuotaFetch(ctx context.Context, authID, identity string, record *antigravityQuotaRecord, done chan struct{}, slotMark int64, fetched *antigravityQuotaSnapshot, snapshotAuth *Auth, reserve antigravityQuotaReserveSettings, caller string) *antigravityQuotaSnapshot {
	buckets, errFetch := m.fetchAntigravityQuotaBuckets(ctx, snapshotAuth, fetched.identity.projectID)
	fetched.buckets = buckets
	fetched.fetchedAt = time.Now()

	m.mu.RLock()
	m.antigravityQuotaMu.Lock()
	record.inFlight = nil
	close(done)
	stored := false
	record.lastFetchOutcome = antigravityQuotaFetchFailed
	if errFetch != nil {
		// A failed fetch spends the slot and waits a full interval, never just the floor.
		record.nextDueAt = record.lastFetchAt.Add(antigravityQuotaCheckInterval(reserve))
		if isAntigravityValidationRequiredError(errFetch) {
			record.lastFetchOutcome = antigravityQuotaFetchValidationRequired
		}
	}
	live := m.auths[authID]
	var refilled []antigravityQuotaRefill
	rechecked := 0
	if errFetch == nil && live != nil && m.antigravityQuotaRecords[authID] == record && antigravityQuotaIdentityOf(live) == fetched.identity && record.identity == fetched.identity {
		if previous := record.summary; previous != nil && previous.identity == fetched.identity {
			refilled = antigravityQuotaEarlyRefills(previous, fetched)
			rechecked = m.markHoldsStaleAfterRefillLocked(record, refilled, fetched.fetchedAt)
		}
		if record.summaryStale {
			record.rates = nil // a reset or a takeover in between: no burn rate across it
		} else {
			record.rates = antigravityQuotaBurnRates(record.summary, fetched)
		}
		record.summary = fetched
		record.summaryStale = false
		record.served = authServedCount(live) > slotMark
		record.servedMark = slotMark
		record.nextDueAt = record.lastFetchAt.Add(antigravityQuotaNextCheckDelay(fetched, record.rates, reserve))
		record.lastFetchOutcome = antigravityQuotaFetchOK
		stored = true
	}
	m.antigravityQuotaMu.Unlock()
	m.mu.RUnlock()

	if errFetch != nil {
		log.Warnf("antigravity quota %s: %s: quota summary failed, nothing changed: %s", caller, identity, antigravityQuotaErrorCategory(errFetch))
		return nil
	}
	if !stored {
		log.Debugf("antigravity quota %s: %s: registration or project changed during the quota check, result dropped", caller, identity)
		return nil
	}
	for _, refill := range refilled {
		log.Infof("antigravity quota %s: %s: %s refilled before its reset time (%.0f%% → %.0f%%), looks like a quota reset at Google; %d held account(s) will be checked afresh",
			caller, identity, refill.bucketID, refill.before*100, refill.after*100, rechecked)
	}
	return fetched
}

// antigravityQuotaRefillMinRise is how much a bucket must gain before its own reset time
// to count as an early (unannounced) quota reset at Google.
const antigravityQuotaRefillMinRise = 0.5

type antigravityQuotaRefill struct {
	bucketID, family string
	before, after    float64
}

// antigravityQuotaEarlyRefills finds the buckets that refilled between two summaries of one
// account although the previous window had not reached its reset time yet: Google reset
// the quota out of schedule (2026-12-05: the feed never announced it and the other held
// accounts sat until their hourly recheck).
func antigravityQuotaEarlyRefills(previous, current *antigravityQuotaSnapshot) []antigravityQuotaRefill {
	before := make(map[string]antigravityQuotaBucketState, len(previous.buckets))
	for _, bucket := range previous.buckets {
		before[bucket.bucketID] = bucket
	}
	var refills []antigravityQuotaRefill
	for _, bucket := range current.buckets {
		prev, ok := before[bucket.bucketID]
		if !ok || bucket.disabled || prev.disabled || prev.resetTime.IsZero() || !prev.resetTime.After(current.fetchedAt) {
			continue
		}
		if bucket.fraction-prev.fraction < antigravityQuotaRefillMinRise {
			continue
		}
		refills = append(refills, antigravityQuotaRefill{bucketID: bucket.bucketID, family: bucket.family, before: prev.fraction, after: bucket.fraction})
	}
	return refills
}

// markHoldsStaleAfterRefillLocked makes every other account holding a reserve hold of a
// refilled family due for a fresh check now: its summary predates the reset and says
// nothing any more. Holds are not lifted on this word; the fresh summary decides (the fetch
// budget still applies). It returns the number of accounts marked. Caller holds
// m.antigravityQuotaMu.
func (m *Manager) markHoldsStaleAfterRefillLocked(source *antigravityQuotaRecord, refills []antigravityQuotaRefill, fetchedAt time.Time) int {
	if len(refills) == 0 {
		return 0
	}
	families := make(map[string]bool, len(refills))
	for _, refill := range refills {
		families[refill.family] = true
	}
	marked := 0
	for _, record := range m.antigravityQuotaRecords {
		if record == source || (record.summary != nil && !record.summary.fetchedAt.Before(fetchedAt)) {
			continue
		}
		held := false
		for _, hold := range record.holds {
			held = held || families[hold.family]
		}
		if !held {
			continue
		}
		record.summaryStale = true
		record.rates = nil
		record.nextDueAt = time.Time{} // due in this very pass, not only from its fetch time on
		marked++
	}
	return marked
}

// antigravityQuotaBurnRates learns, per bucket, the fraction burned per second between two
// consecutive summaries of the same window (same resetTime, lower fraction). A rise or a
// changed or missing resetTime means the window reset, so the rate is forgotten.
func antigravityQuotaBurnRates(previous, current *antigravityQuotaSnapshot) map[string]float64 {
	next := make(map[string]float64)
	if previous == nil || current == nil {
		return next
	}
	elapsed := current.fetchedAt.Sub(previous.fetchedAt).Seconds()
	if elapsed <= 0 {
		return next
	}
	before := make(map[string]antigravityQuotaBucketState, len(previous.buckets))
	for _, bucket := range previous.buckets {
		before[bucket.bucketID] = bucket
	}
	for _, bucket := range current.buckets {
		prev, ok := before[bucket.bucketID]
		if !ok || bucket.resetTime.IsZero() || !prev.resetTime.Equal(bucket.resetTime) || bucket.fraction >= prev.fraction {
			continue
		}
		next[bucket.bucketID] = (prev.fraction - bucket.fraction) / elapsed
	}
	return next
}

// antigravityQuotaNextCheckDelay is the time from a fetch to the next regular check: the
// predicted time until the fastest-burning bucket reaches the reserve, clamped to
// [fetch budget, reserve interval]; without a rate, the interval.
func antigravityQuotaNextCheckDelay(snapshot *antigravityQuotaSnapshot, rates map[string]float64, reserve antigravityQuotaReserveSettings) time.Duration {
	delay := antigravityQuotaCheckInterval(reserve)
	for _, bucket := range snapshot.buckets {
		rate := rates[bucket.bucketID]
		if bucket.disabled || rate <= 0 || bucket.fraction <= reserve.reserve {
			continue
		}
		if predicted := time.Duration((bucket.fraction - reserve.reserve) / rate * float64(time.Second)); predicted < delay {
			delay = predicted
		}
	}
	if delay < antigravityQuotaFetchBudget {
		delay = antigravityQuotaFetchBudget
	}
	return delay
}

// antigravityQuotaCheckInterval is quota-reserve-interval, never below the fetch budget.
func antigravityQuotaCheckInterval(reserve antigravityQuotaReserveSettings) time.Duration {
	if reserve.interval < antigravityQuotaFetchBudget {
		return antigravityQuotaFetchBudget
	}
	return reserve.interval
}

// antigravityReserveFamily is the reserve decision for one family at a given time.
type antigravityReserveFamily struct {
	present   bool // at least one usable (non-disabled, not yet reset) bucket
	inReserve bool
	deadline  time.Time // latest reset among the buckets in reserve
	left      float64   // lowest observed fraction among usable buckets
	predicted bool      // in reserve only by the burn-rate prediction
}

// antigravityReserveFamilies decides, from one summary, which families are in reserve at
// now. A bucket whose reset time has passed no longer says anything (the window reset).
// A bucket at or below the reserve without a reset time holds until fetch + 10 min. When
// served, a bucket whose observed burn rate says it reached the reserve by now counts as
// in reserve too (predictive hold, until its reset; the next check confirms or lifts).
func antigravityReserveFamilies(snapshot *antigravityQuotaSnapshot, rates map[string]float64, reserve float64, served bool, now time.Time) map[string]antigravityReserveFamily {
	families := make(map[string]antigravityReserveFamily)
	if snapshot == nil {
		return families
	}
	for _, bucket := range snapshot.buckets {
		if bucket.disabled || (!bucket.resetTime.IsZero() && !bucket.resetTime.After(now)) {
			continue
		}
		inReserve, predicted, deadline := false, false, bucket.resetTime
		if bucket.fraction <= reserve {
			if deadline.IsZero() {
				deadline = snapshot.fetchedAt.Add(antigravityQuotaReserveUnknownReset)
				if !deadline.After(now) {
					continue // its grace is over: no word from this bucket until the next check
				}
			}
			inReserve = true
		} else if rate := rates[bucket.bucketID]; served && rate > 0 && !deadline.IsZero() {
			crossing := snapshot.fetchedAt.Add(time.Duration((bucket.fraction - reserve) / rate * float64(time.Second)))
			inReserve, predicted = !crossing.After(now), true
		}
		decision := families[bucket.family]
		if !decision.present || bucket.fraction < decision.left {
			decision.left = bucket.fraction
		}
		decision.present = true
		if inReserve {
			decision.predicted = predicted && (!decision.inReserve || decision.predicted)
			decision.inReserve = true
			if deadline.After(decision.deadline) {
				decision.deadline = deadline
			}
		}
		families[bucket.family] = decision
	}
	return families
}

// antigravityReserveHoldable reports whether the reserve may place a hold on state: the
// auth has no active auth-level block and the state has no active block or layer at all,
// so a hold never covers, shortens or replaces anything else.
func antigravityReserveHoldable(auth *Auth, state *ModelState, now time.Time) bool {
	if !antigravityQuotaAuthUnblocked(auth, now) {
		return false
	}
	if state == nil {
		return true
	}
	if state.Status == StatusDisabled || isModelStateActiveCooldown(state, now) {
		return false
	}
	if state.Unavailable && (state.NextRetryAfter.IsZero() || state.NextRetryAfter.After(now)) {
		return false
	}
	return antigravityQuotaModelLayersClear(state, now)
}

// antigravityReserveCoveredKeys maps every model the registry lists for the auth to the
// ModelStates key the selector uses for it, grouped by that key's quota family.
func (m *Manager) antigravityReserveCoveredKeys(auth *Auth) map[string][]string {
	byFamily := make(map[string][]string)
	seen := make(map[string]struct{})
	for _, model := range registry.GetGlobalRegistry().GetModelsForClient(auth.ID) {
		if model == nil || strings.TrimSpace(model.ID) == "" {
			continue
		}
		key := m.selectionModelKeyForAuth(auth, model.ID)
		if key == "" {
			key = canonicalModelKey(model.ID)
		}
		if _, dup := seen[key]; dup || key == "" {
			continue
		}
		seen[key] = struct{}{}
		family := antigravityQuotaModelFamily(key)
		byFamily[family] = append(byFamily[family], key)
	}
	for family := range byFamily {
		sort.Strings(byFamily[family])
	}
	return byFamily
}

// commitModelQuotaChangeLocked finishes a model-state change made under lockAuthMutation +
// m.mu: aggregate availability, generation, persistence. It unlocks both and then
// publishes like ResetQuota (cooldown store, registry projections, scheduler).
func (m *Manager) commitModelQuotaChangeLocked(ctx context.Context, auth *Auth, cooldownRecordsBefore []CooldownStateRecord, trackCooldownState bool, now time.Time, releaseMutation func()) (*Auth, error) {
	authID := auth.ID
	updateAggregatedAvailability(auth, now)
	auth.Generation++
	auth.UpdatedAt = now
	snapshot := auth.Clone()
	cooldownStateChanged := false
	if trackCooldownState {
		cooldownStateChanged = !cooldownStateRecordsEqual(cooldownRecordsBefore, m.cooldownStateRecordsForAuthLocked(auth, now))
	}
	errPersist := m.persistLocked(ctx, auth)
	m.mu.Unlock()
	releaseMutation()

	// Known window, same as ResetQuota: a RestoreCooldownStates (config reload with
	// save-cooldown-status on) between the unlock above and this save can bring an old
	// record back; the next pass corrects it again.
	if cooldownStateChanged {
		m.persistCooldownStates(context.Background())
	}
	supportedModels, regEpoch := registry.GetGlobalRegistry().GetModelsAndEpochForClient(authID)
	projections := make([]registry.ClientModelProjection, 0, len(supportedModels))
	for _, sm := range supportedModels {
		if sm == nil || strings.TrimSpace(sm.ID) == "" {
			continue
		}
		projections = append(projections, m.clientModelProjectionForAuth(snapshot, sm.ID, now))
	}
	registry.GetGlobalRegistry().ApplyClientModelProjections(authID, regEpoch, snapshot.Generation, projections)
	if m.scheduler != nil {
		m.scheduler.upsertAuth(snapshot)
	}
	return snapshot, errPersist
}

// writeAntigravityReserveHold shapes state exactly like a plain quota cooldown (so the
// selector, scheduler shards, registry and cooldown view treat it as one) and stamps the
// execution watermark so a success dispatched before the hold cannot clear it.
func (m *Manager) writeAntigravityReserveHold(state *ModelState, family string, left float64, predicted bool, reserve float64, deadline, now time.Time) {
	message := fmt.Sprintf("quota reserve: %s %.0f%% left", family, left*100)
	if predicted {
		message = fmt.Sprintf("quota reserve: %s %.0f%% left at the last check, predicted to reach %.0f%% by now", family, left*100, reserve*100)
	}
	state.Status = StatusError
	state.StatusMessage = message
	state.Unavailable = true
	state.NextRetryAfter = deadline
	state.LastError = &Error{HTTPStatus: 429, Message: message}
	applyCooldownFields(&state.Quota, QuotaState{Exceeded: true, Reason: "quota", NextRecoverAt: deadline})
	state.cooldownRecordedSeq = m.currentExecutionSeq()
	state.UpdatedAt = now
}

// applyAntigravityReserve places, renews and lifts the reserve holds of one auth from its
// cached summary. A hold goes only on a fully unblocked state; a state the reserve does not
// own (by fence) is never touched. A family absent from the summary changes nothing.
func (m *Manager) applyAntigravityReserve(ctx context.Context, authID string, reserve float64, liftAll bool) {
	clone, ok := m.GetByID(authID)
	if !ok || clone == nil {
		return
	}
	covered := m.antigravityReserveCoveredKeys(clone)
	now := time.Now()

	releaseMutation := m.lockAuthMutation(authID)
	defer releaseMutation()
	m.mu.Lock()
	auth := m.auths[authID]
	if auth == nil {
		m.mu.Unlock()
		return
	}
	m.antigravityQuotaMu.Lock()
	record := m.antigravityQuotaRecordLocked(auth)
	// An announced reset lifts the holds blindly only while no fresh summary came in since;
	// a summary fetched in this pass decides on its own.
	resetLift := record.resetLift && record.summaryStale && !liftAll
	record.resetLift = false
	liftAll = liftAll || resetLift
	// Forget holds another writer (a real 429, a success, reset-quota) has taken over since
	// refreshAntigravityReserveRecords swept them. A summary fetched after the takeover is
	// still the truth; an older one is not, and places nothing until a fresh one.
	for key, hold := range record.holds {
		state := auth.ModelStates[key]
		if state != nil && hold.fence.equal(modelQuotaFenceOf(state)) {
			continue
		}
		delete(record.holds, key)
		if state == nil || record.summary == nil || record.summary.fetchedAt.Before(state.UpdatedAt) {
			record.summaryStale = true
		}
	}
	var families map[string]antigravityReserveFamily
	if !liftAll && !record.summaryStale && record.summary != nil && record.summary.identity == record.identity {
		families = antigravityReserveFamilies(record.summary, record.rates, reserve, record.served, now)
	}
	if record.holds == nil {
		record.holds = make(map[string]antigravityReserveHold)
	}
	if record.heldFamilies == nil {
		record.heldFamilies = make(map[string]bool)
	}
	type familyLog struct {
		family, kind string
		left         float64
		deadline     time.Time
		predicted    bool
		reserveOff   bool
		quotaReset   bool
	}
	var logs []familyLog
	var cooldownRecordsBefore []CooldownStateRecord
	trackCooldownState := m.cooldownStore != nil
	if trackCooldownState {
		cooldownRecordsBefore = m.cooldownStateRecordsForAuthLocked(auth, now)
	}
	changed := false
	lifted := make(map[string]bool)
	for key, hold := range record.holds {
		decision, known := families[hold.family]
		if !liftAll && (!known || !decision.present || decision.inReserve) {
			continue
		}
		resetModelState(auth.ModelStates[key], now)
		delete(record.holds, key)
		lifted[hold.family] = true
		changed = true
	}
	for family := range lifted {
		if record.heldFamilies[family] {
			logs = append(logs, familyLog{family: family, kind: "lifted", left: families[family].left, reserveOff: liftAll && !resetLift, quotaReset: resetLift})
			delete(record.heldFamilies, family)
		}
	}
	for family, decision := range families {
		if !decision.inReserve {
			continue
		}
		held := false
		for _, key := range covered[family] {
			state := auth.ModelStates[key]
			if hold, own := record.holds[key]; own && hold.fence.equal(modelQuotaFenceOf(state)) {
				held = true
				if state.NextRetryAfter.Equal(decision.deadline) {
					hold.predicted = decision.predicted // a summary may now confirm it
					record.holds[key] = hold
					continue
				}
			} else if !antigravityReserveHoldable(auth, state, now) {
				continue
			}
			if state == nil {
				if auth.ModelStates == nil {
					auth.ModelStates = make(map[string]*ModelState)
				}
				state = &ModelState{}
				auth.ModelStates[key] = state
			}
			m.writeAntigravityReserveHold(state, family, decision.left, decision.predicted, reserve, decision.deadline, now)
			record.holds[key] = antigravityReserveHold{fence: modelQuotaFenceOf(state), family: family, predicted: decision.predicted}
			held = true
			changed = true
		}
		if held && !record.heldFamilies[family] {
			record.heldFamilies[family] = true
			logs = append(logs, familyLog{family: family, kind: "hold", left: decision.left, deadline: decision.deadline, predicted: decision.predicted})
		}
	}
	for family := range record.heldFamilies {
		owned := false
		for _, hold := range record.holds {
			owned = owned || hold.family == family
		}
		if !owned {
			delete(record.heldFamilies, family)
		}
	}
	m.antigravityQuotaMu.Unlock()
	if !changed {
		m.mu.Unlock()
		return
	}
	identity := formatAuthIdentity(auth, "antigravity")
	_, errPersist := m.commitModelQuotaChangeLocked(context.WithoutCancel(ctx), auth, cooldownRecordsBefore, trackCooldownState, now, releaseMutation)

	sort.Slice(logs, func(i, j int) bool { return logs[i].family < logs[j].family })
	for _, entry := range logs {
		if entry.kind == "hold" {
			suffix := ""
			if entry.predicted {
				suffix = " (predicted from burn rate)"
			}
			log.Infof("antigravity quota reserve: hold %s family=%s left=%.0f%% until %s%s", identity, entry.family, entry.left*100, entry.deadline.UTC().Format(time.RFC3339), suffix)
		} else if entry.quotaReset {
			log.Infof("antigravity quota reserve: lifted %s family=%s (quota reset announced)", identity, entry.family)
		} else if entry.reserveOff {
			log.Infof("antigravity quota reserve: lifted %s family=%s (reserve turned off)", identity, entry.family)
		} else {
			log.Infof("antigravity quota reserve: lifted %s family=%s left=%.0f%%", identity, entry.family, entry.left*100)
		}
	}
	if errPersist != nil {
		log.Warnf("antigravity quota reserve: %s: persisting the change failed: %s", identity, antigravityQuotaErrorCategory(errPersist))
	}
}

// refreshAntigravityReserveRecords prepares the per-auth records for one reserve pass:
// creates missing ones (their first checks spread over one fetch budget), updates the
// sticky served flag from the Manager's own per-auth result counters, notes expired
// holds, forgets removed auths, and returns the enabled Antigravity auths in order.
func (m *Manager) refreshAntigravityReserveRecords(now time.Time) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	m.antigravityQuotaMu.Lock()
	defer m.antigravityQuotaMu.Unlock()
	ids := make([]string, 0)
	var created []string
	for id, auth := range m.auths {
		if auth == nil || auth.Disabled || auth.Status == StatusDisabled || !strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity") {
			continue
		}
		ids = append(ids, id)
		_, existed := m.antigravityQuotaRecords[id]
		record := m.antigravityQuotaRecordLocked(auth)
		if !existed {
			created = append(created, id)
		}
		if authServedCount(auth) > record.servedMark {
			record.served = true
		}
		record.holdExpired, record.holdPredicted, record.holdActive = false, false, false
		for key, hold := range record.holds {
			state := auth.ModelStates[key]
			if state == nil || !hold.fence.equal(modelQuotaFenceOf(state)) {
				// Taken over by another writer (reset-quota, a success, a real 429) before
				// this pass fetched anything: the summary the hold came from is no longer
				// the truth, and the account is due for a fresh one in this very pass.
				delete(record.holds, key)
				record.summaryStale = true
				continue
			}
			if !state.NextRetryAfter.After(now) {
				record.holdExpired = true
			} else {
				record.holdActive = true
			}
			if hold.predicted {
				record.holdPredicted = true
			}
		}
	}
	for id := range m.antigravityQuotaRecords {
		if auth := m.auths[id]; auth == nil {
			delete(m.antigravityQuotaRecords, id)
		}
	}
	sort.Strings(ids)
	sort.Strings(created)
	for i, id := range created {
		m.antigravityQuotaRecords[id].nextDueAt = now.Add(time.Duration(i) * antigravityQuotaFetchBudget / time.Duration(len(created)))
	}
	return ids
}

// antigravityReserveDue reports whether the reserve should check authID now: its slot is
// free, its next check is due and it served traffic since the last check, or a hold of it
// ran out or is only predicted (a hold keeps the auth from serving, so traffic cannot be
// the trigger), or its summary went stale. A confirmed hold is re-checked every
// antigravityReserveHoldRecheck regardless of nextDueAt.
func (m *Manager) antigravityReserveDue(authID string, now time.Time) bool {
	m.antigravityQuotaMu.Lock()
	defer m.antigravityQuotaMu.Unlock()
	record := m.antigravityQuotaRecords[authID]
	if record == nil || record.inFlight != nil {
		return false
	}
	if !record.lastFetchAt.IsZero() && now.Sub(record.lastFetchAt) < antigravityQuotaFetchBudget {
		return false
	}
	if record.holdActive && !record.lastFetchAt.IsZero() && now.Sub(record.lastFetchAt) >= antigravityReserveHoldRecheck {
		return true // a confirmed hold, re-checked rarely: Google may reset quotas early
	}
	if now.Before(record.nextDueAt) {
		return false
	}
	return record.served || record.holdExpired || record.holdPredicted || record.summaryStale
}

// antigravityReserveHeldAuths lists the auths with a reserve hold record.
func (m *Manager) antigravityReserveHeldAuths() []string {
	m.antigravityQuotaMu.Lock()
	defer m.antigravityQuotaMu.Unlock()
	var ids []string
	for id, record := range m.antigravityQuotaRecords {
		if len(record.holds) > 0 {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// runAntigravityQuotaReservePass is one reserve tick. With the reserve off it lifts every
// hold the reserve still owns. It returns false when another pass is running.
func (m *Manager) runAntigravityQuotaReservePass(ctx context.Context, settings antigravityQuotaReserveSettings) bool {
	if !m.antigravityQuotaRevalidateMu.TryLock() {
		return false
	}
	defer m.antigravityQuotaRevalidateMu.Unlock()
	if settings.reserve <= 0 {
		for _, authID := range m.antigravityReserveHeldAuths() {
			m.applyAntigravityReserve(ctx, authID, 0, true)
		}
		return true
	}
	now := time.Now()
	for _, authID := range m.refreshAntigravityReserveRecords(now) {
		if ctx.Err() != nil {
			break
		}
		if m.antigravityReserveDue(authID, now) {
			m.antigravityQuotaSnapshotFor(ctx, authID, 0, settings, "reserve")
		}
		m.applyAntigravityReserve(ctx, authID, settings.reserve, false)
	}
	return true
}
