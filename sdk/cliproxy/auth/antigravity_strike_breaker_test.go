package auth

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

const (
	agStrikeModel = "gemini-4-neon-xhigh" // family gemini: 91% left in agQuotaSummaryGeminiOK
	agStrikeQuota = `{"error":{"code":429,"message":"Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 2h59m.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED","domain":"cloudcode-pa.googleapis.com"}]}}`
)

// newAGStrikeManager is a manager with quota-revalidate on, a fetch budget of 0 (every
// check asks the test server, which answers an optimistic summary) and one auth per id.
func newAGStrikeManager(t *testing.T, ids ...string) *Manager {
	t.Helper()
	previousBudget := antigravityQuotaFetchBudget
	antigravityQuotaFetchBudget = 0
	t.Cleanup(func() { antigravityQuotaFetchBudget = previousBudget })
	manager, _ := newAGQuotaTestManager(t, agQuotaSummaryHandler(agQuotaSummaryGeminiOK))
	manager.SetConfig(&internalconfig.Config{Antigravity: internalconfig.AntigravityConfig{QuotaRevalidateInterval: "15m", QuotaRevalidateMinCooldown: "0"}})
	for _, id := range ids {
		registerAGReserveAuth(t, manager, id, []string{agStrikeModel, "claude-sonnet-4-6"}, nil)
	}
	return manager
}

func agStrikeSettings() antigravityQuotaRevalidateSettings {
	return antigravityQuotaRevalidateSettings{interval: 15 * time.Minute, minCooldown: 0, minLeft: 0.02}
}

// agStrikeSummary fetches a fresh (optimistic) summary for id.
func agStrikeSummary(t *testing.T, manager *Manager, id string) {
	t.Helper()
	if manager.antigravityQuotaSnapshotFor(context.Background(), id, 0, antigravityQuotaReserveSettings{}, "test") == nil {
		t.Fatalf("%s: no summary", id)
	}
}

// agStrikeResult records one inference result of a new dispatch.
func agStrikeResult(manager *Manager, id, model string, status int, body string, retry time.Duration, mutate func(*Result)) {
	result := Result{AuthID: id, Provider: "antigravity", Model: model, ExecutionSeq: manager.nextExecutionSeq()}
	if auth, ok := manager.GetByID(id); ok {
		result.CredentialVersion, result.RegistrationEpoch = auth.CredentialVersion, auth.RegistrationEpoch
	}
	if status == 0 {
		result.Success = true
	} else {
		result.Error = &Error{HTTPStatus: status, Message: body}
		if retry > 0 {
			result.RetryAfter = &retry
		}
	}
	if mutate != nil {
		mutate(&result)
	}
	manager.MarkResult(context.Background(), result)
}

func agStrikeState(manager *Manager, id, key string) (antigravityStrikeState, bool) {
	manager.antigravityQuotaMu.Lock()
	defer manager.antigravityQuotaMu.Unlock()
	record := manager.antigravityQuotaRecords[id]
	if record == nil || record.strikes[key] == nil {
		return antigravityStrikeState{}, false
	}
	return *record.strikes[key], true
}

func agStrikeEdit(manager *Manager, id, key string, edit func(*antigravityStrikeState)) {
	manager.antigravityQuotaMu.Lock()
	defer manager.antigravityQuotaMu.Unlock()
	edit(manager.antigravityQuotaRecords[id].strikes[key])
}

func agStrikeAvailable(t *testing.T, manager *Manager, id string, at time.Time) bool {
	t.Helper()
	auth, ok := manager.GetByID(id)
	if !ok {
		t.Fatalf("%s missing", id)
	}
	return IsAuthAvailableForModel(auth, agStrikeModel, at)
}

// agStrikeExecutor 429s every inference on the struck account and serves on the others;
// HttpRequest (quota summary) is the shared test executor's.
type agStrikeExecutor struct {
	*agQuotaTestExecutor
	struck string
	calls  map[string]*atomic.Int32
}

func (e *agStrikeExecutor) Execute(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.calls[auth.ID].Add(1)
	if auth.ID == e.struck {
		retry := 30 * time.Second
		return cliproxyexecutor.Response{}, antigravityPolicyStopStatusErr{code: http.StatusTooManyRequests, msg: agStrikeQuota, retryAfter: &retry}
	}
	return cliproxyexecutor.Response{Payload: []byte("ok-" + auth.ID)}, nil
}

// Three quota 429s of one pair while the summary shows quota left (each released by the
// revalidator in between): the third holds the pair at least 15 min, selection skips it
// and the sibling serves; the revalidator may not release it inside the 2 h window.
func TestAntigravityStrikeBreakerHoldsPairAndSiblingServes(t *testing.T) {
	const a, b = "ag-strike-0a", "ag-strike-1b"
	manager := newAGStrikeManager(t, a, b)
	exec := &agStrikeExecutor{agQuotaTestExecutor: &agQuotaTestExecutor{}, struck: a, calls: map[string]*atomic.Int32{a: {}, b: {}}}
	manager.RegisterExecutor(exec)
	agStrikeSummary(t, manager, a)

	run := func() {
		t.Helper()
		resp, errExec := manager.Execute(context.Background(), []string{"antigravity"}, cliproxyexecutor.Request{Model: agStrikeModel}, cliproxyexecutor.Options{})
		if errExec != nil || string(resp.Payload) != "ok-"+b {
			t.Fatalf("Execute = (%q, %v), want the sibling to serve", resp.Payload, errExec)
		}
	}
	for strike := 1; strike <= antigravityStrikeLimit; strike++ {
		before := exec.calls[a].Load()
		run()
		if exec.calls[a].Load() != before+1 {
			t.Fatalf("strike %d: account A was not tried", strike)
		}
		manager.revalidateAntigravityAuthQuota(context.Background(), a, agStrikeSettings())
		released := agStrikeAvailable(t, manager, a, time.Now())
		if strike < antigravityStrikeLimit && !released {
			t.Fatalf("strike %d: the revalidator did not release the 30 s cooldown", strike)
		}
		if strike == antigravityStrikeLimit && released {
			t.Fatal("third strike: the revalidator released the pair inside the breaker window")
		}
	}
	if agStrikeAvailable(t, manager, a, time.Now().Add(antigravityStrikeHold-time.Minute)) {
		t.Fatal("pair not held for at least 15 min after the third strike")
	}
	before := exec.calls[a].Load()
	run()
	if exec.calls[a].Load() != before {
		t.Fatal("selection tried the held pair")
	}
}

// The hours-long hint flow (D4): 429 → release → 429 → release → 429 (third) → no early
// release for 2 h even with a fresh optimistic summary, the longer deadline is kept; after
// the window the revalidator releases again. Releases never clear strikes.
func TestAntigravityStrikeBreakerLongHintNoEarlyReleaseForTwoHours(t *testing.T) {
	const a = "ag-strike-long"
	manager := newAGStrikeManager(t, a)
	agStrikeSummary(t, manager, a)
	for strike := 1; strike <= antigravityStrikeLimit; strike++ {
		agStrikeResult(manager, a, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, 3*time.Hour, nil)
		state, _ := agStrikeState(manager, a, agStrikeModel)
		if strike < antigravityStrikeLimit && state.count != strike {
			t.Fatalf("after strike %d (a release in between) count = %d", strike, state.count)
		}
		manager.revalidateAntigravityAuthQuota(context.Background(), a, agStrikeSettings())
		released := agStrikeAvailable(t, manager, a, time.Now())
		if strike < antigravityStrikeLimit && !released {
			t.Fatalf("strike %d: not released", strike)
		}
		if strike == antigravityStrikeLimit && released {
			t.Fatal("released inside the breaker window")
		}
	}
	auth, _ := manager.GetByID(a)
	if until := time.Until(auth.ModelStates[agStrikeModel].NextRetryAfter); until < 2*time.Hour+59*time.Minute || until > 3*time.Hour {
		t.Fatalf("deadline in %s, want the 3 h hint of the third 429 kept as it was", until)
	}
	agStrikeEdit(manager, a, agStrikeModel, func(s *antigravityStrikeState) { s.breakerUntil = time.Now().Add(-time.Second) })
	manager.revalidateAntigravityAuthQuota(context.Background(), a, agStrikeSettings())
	if !agStrikeAvailable(t, manager, a, time.Now()) {
		t.Fatal("not released after the breaker window")
	}
}

// An accepted inference success clears the series; a count-tokens success does not.
func TestAntigravityStrikeBreakerInferenceSuccessClears(t *testing.T) {
	const a = "ag-strike-success"
	manager := newAGStrikeManager(t, a)
	agStrikeSummary(t, manager, a)
	agStrikeResult(manager, a, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, time.Second, nil)
	agStrikeResult(manager, a, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, time.Second, nil)
	agStrikeResult(manager, a, agStrikeModel, 0, "", 0, func(r *Result) { r.SkipQuotaObservation = true })
	if state, _ := agStrikeState(manager, a, agStrikeModel); state.count != 2 {
		t.Fatalf("count after a count-tokens success = %d, want 2", state.count)
	}
	agStrikeResult(manager, a, agStrikeModel, 0, "", 0, nil)
	if _, ok := agStrikeState(manager, a, agStrikeModel); ok {
		t.Fatal("an inference success did not clear the strikes")
	}
	agStrikeResult(manager, a, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, time.Second, nil)
	if state, _ := agStrikeState(manager, a, agStrikeModel); state.count != 1 || !state.breakerUntil.IsZero() {
		t.Fatalf("after the success a strike tripped: %+v", state)
	}
}

// Only a structured quota exhaustion counts; capacity, generic, rate-limit, the reserve's
// synthetic 429, count-tokens, credential-scoped and a pessimistic family never do.
func TestAntigravityStrikeBreakerIgnoresOtherFailures(t *testing.T) {
	cases := []struct {
		name   string
		model  string
		status int
		body   string
		mutate func(*Result)
	}{
		{"capacity_503", agStrikeModel, http.StatusServiceUnavailable, `{"error":{"code":503,"status":"UNAVAILABLE","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"MODEL_CAPACITY_EXHAUSTED"}]}}`, nil},
		{"capacity_with_quota_reason_429", agStrikeModel, http.StatusTooManyRequests, `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"MODEL_CAPACITY_EXHAUSTED"},{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"}]}}`, nil},
		{"rate_limit_then_quota_429", agStrikeModel, http.StatusTooManyRequests, `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"Individual quota reached.","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED"},{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"}]}}`, nil},
		{"quota_then_rate_limit_429", agStrikeModel, http.StatusTooManyRequests, `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"Individual quota reached.","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"},{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED"}]}}`, nil},
		{"generic_429", agStrikeModel, http.StatusTooManyRequests, `{"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota).","status":"RESOURCE_EXHAUSTED"}}`, nil},
		{"rate_limit_429", agStrikeModel, http.StatusTooManyRequests, `{"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota).","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED"}]}}`, nil},
		{"reserve_synthetic_429", agStrikeModel, http.StatusTooManyRequests, "quota reserve: gemini 2% left", nil},
		{"count_tokens_429", agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, func(r *Result) { r.SkipQuotaObservation = true }},
		{"credential_scoped_429", agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, func(r *Result) { r.CredentialScope = true }},
		{"pessimistic_family", "claude-sonnet-4-6", http.StatusTooManyRequests, agStrikeQuota, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := "ag-strike-ignore-" + tc.name
			manager := newAGStrikeManager(t, id)
			agStrikeSummary(t, manager, id)
			for i := 0; i < antigravityStrikeLimit+1; i++ {
				agStrikeResult(manager, id, tc.model, tc.status, tc.body, time.Second, tc.mutate)
			}
			if state, ok := agStrikeState(manager, id, tc.model); ok {
				t.Fatalf("counted as strikes: %+v", state)
			}
		})
	}
}

// No summary, a stale one, or neither quota-revalidate nor quota-reserve on: no counting.
func TestAntigravityStrikeBreakerNeedsOptimisticSummary(t *testing.T) {
	for _, name := range []string{"no_summary", "stale_summary", "features_off"} {
		t.Run(name, func(t *testing.T) {
			id := "ag-strike-" + name
			manager := newAGStrikeManager(t, id)
			switch name {
			case "stale_summary":
				agStrikeSummary(t, manager, id)
				manager.antigravityQuotaMu.Lock()
				manager.antigravityQuotaRecords[id].summaryStale = true
				manager.antigravityQuotaMu.Unlock()
			case "features_off":
				agStrikeSummary(t, manager, id)
				manager.SetConfig(&internalconfig.Config{})
			}
			for i := 0; i < antigravityStrikeLimit; i++ {
				agStrikeResult(manager, id, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, time.Second, nil)
			}
			if state, ok := agStrikeState(manager, id, agStrikeModel); ok {
				t.Fatalf("counted without an optimistic summary: %+v", state)
			}
		})
	}
}

// Dispatches in flight before strike N count once: their 429s arriving after it do not
// add strikes.
func TestAntigravityStrikeBreakerCountsEachDispatchOnce(t *testing.T) {
	const a = "ag-strike-inflight"
	manager := newAGStrikeManager(t, a)
	agStrikeSummary(t, manager, a)
	seqs := []uint64{manager.nextExecutionSeq(), manager.nextExecutionSeq(), manager.nextExecutionSeq()}
	for _, seq := range seqs {
		agStrikeResult(manager, a, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, time.Second, func(r *Result) { r.ExecutionSeq = seq })
	}
	if state, _ := agStrikeState(manager, a, agStrikeModel); state.count != 1 {
		t.Fatalf("three concurrent dispatches counted %d strikes, want 1", state.count)
	}
}

// The breaker keeps a 15 min hold only as a floor: a longer deadline stays as it is.
func TestAntigravityStrikeBreakerKeepsLongerDeadline(t *testing.T) {
	const a = "ag-strike-longer"
	manager := newAGStrikeManager(t, a)
	agStrikeSummary(t, manager, a)
	for i := 0; i < antigravityStrikeLimit; i++ {
		agStrikeResult(manager, a, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, 5*time.Hour, nil)
	}
	auth, _ := manager.GetByID(a)
	if until := auth.ModelStates[agStrikeModel].NextRetryAfter; until.Before(time.Now().Add(4*time.Hour + 59*time.Minute)) {
		t.Fatalf("deadline %v shortened below the 5 h hint", until)
	}
}

// A global reset from the feed clears strikes and breaker windows; 6 h without a strike
// forget the series.
func TestAntigravityStrikeBreakerResetFeedAndExpiryClear(t *testing.T) {
	const a = "ag-strike-reset"
	manager := newAGStrikeManager(t, a)
	agStrikeSummary(t, manager, a)
	for i := 0; i < antigravityStrikeLimit; i++ {
		agStrikeResult(manager, a, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, time.Hour, nil)
	}
	if state, _ := agStrikeState(manager, a, agStrikeModel); !state.breakerUntil.After(time.Now()) {
		t.Fatal("fixture: breaker did not trip")
	}
	manager.applyAntigravityQuotaReset(time.Now(), time.Now())
	if _, ok := agStrikeState(manager, a, agStrikeModel); ok {
		t.Fatal("the reset feed did not clear the breaker")
	}

	const b = "ag-strike-expiry"
	manager = newAGStrikeManager(t, b)
	agStrikeSummary(t, manager, b)
	agStrikeResult(manager, b, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, time.Second, nil)
	agStrikeResult(manager, b, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, time.Second, nil)
	agStrikeEdit(manager, b, agStrikeModel, func(s *antigravityStrikeState) { s.lastStrikeAt = s.lastStrikeAt.Add(-antigravityStrikeExpiry) })
	agStrikeResult(manager, b, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, time.Second, nil)
	if state, _ := agStrikeState(manager, b, agStrikeModel); state.count != 1 || !state.breakerUntil.IsZero() {
		t.Fatalf("after 6 h the series continued: %+v", state)
	}
}

func TestAntigravityStrikeBreakerSurvivesAccessTokenRefresh(t *testing.T) {
	const id, model = "ag-strike-refresh", "claude-sonnet-4-6"
	ctx := t.Context()
	manager := newAGStrikeCreditsManager(t, model, id)
	original, _ := manager.GetByID(id)
	original.Metadata["email"] = "first@example.test"
	original.Metadata["refresh_token"] = "original-grant"
	if _, errUpdate := manager.Update(ctx, original); errUpdate != nil {
		t.Fatal(errUpdate)
	}
	agStrikeSummary(t, manager, id)
	inFlight := manager.nextExecutionSeq()
	for range antigravityStrikeLimit {
		agStrikeResult(manager, id, model, http.StatusTooManyRequests, agStrikeQuota, time.Second, nil)
	}
	before, tripped := agStrikeState(manager, id, model)
	if !tripped || before.accountIdentity == "" || !before.holdUntil.After(time.Now()) {
		t.Fatalf("fixture did not trip for an identified account: %+v", before)
	}
	base, _ := manager.GetByID(id)
	updated := base.Clone()
	updated.Metadata["access_token"] = "new-bearer"
	updated.Metadata["refresh_token"] = "rotated-grant"
	refreshed, errRefresh := manager.UpdateRefreshedAuth(ctx, base, updated)
	if errRefresh != nil || refreshed == nil || refreshed.CredentialVersion == base.CredentialVersion ||
		authRefreshToken(refreshed) != "rotated-grant" {
		t.Fatalf("fixture: expected the credential version and grant to change: %v", errRefresh)
	}
	manager.revalidateAntigravityAuthQuota(ctx, id, agStrikeSettings())
	state := agQuotaState(t, manager, id, model)
	if !state.NextRetryAfter.Equal(before.holdUntil) {
		t.Errorf("refresh or revalidation changed the trip deadline to %s, want %s", state.NextRetryAfter, before.holdUntil)
	}
	manager.mu.RLock()
	vetoed := manager.antigravityStrikeBreakerActiveLocked(refreshed, model, before.holdUntil)
	manager.mu.RUnlock()
	if !vetoed {
		t.Error("refresh erased the revalidation veto after the minimum hold")
	}
	if !manager.antigravityStrikeHoldActiveForModel(refreshed, model, time.Now()) {
		t.Error("refresh erased the paid veto")
	}

	agStrikeResult(manager, id, model, http.StatusTooManyRequests, agStrikeRateLimit429, time.Minute,
		func(r *Result) { r.ExecutionSeq = inFlight })
	auth, _ := manager.GetByID(id)
	live := manager.withAntigravityModelState(ctx, auth)
	if CheckAntigravityDirectCreditsModel(live, auth, model, time.Now()) == nil ||
		CheckAntigravityTargetModel(live, auth, model, time.Now(), true) == nil {
		t.Error("refresh reopened paid credits during the hold")
	}
	candidates, _ := manager.findAllAntigravityCreditsCandidateAuths(ctx, model, cliproxyexecutor.Options{})
	if len(candidates) != 0 {
		t.Errorf("refresh reopened paid candidate selection: %d candidates", len(candidates))
	}

	// Switch Google accounts without changing the auth ID, project or registration.
	replacement := auth.Clone()
	replacement.Metadata["email"] = "second@example.test"
	replacement.Metadata["refresh_token"] = "replacement-grant"
	replacement.Metadata["access_token"] = "replacement-bearer"
	replaced, errUpdate := manager.Update(ctx, replacement)
	if errUpdate != nil || replaced == nil {
		t.Fatalf("replace account: %v", errUpdate)
	}
	if antigravityQuotaIdentityOf(replaced) != antigravityQuotaIdentityOf(auth) {
		t.Fatal("fixture changed the registration or project")
	}
	at := time.Now()
	manager.mu.RLock()
	vetoed = manager.antigravityStrikeBreakerActiveLocked(replaced, model, at)
	manager.mu.RUnlock()
	if vetoed || manager.antigravityStrikeHoldActiveForModel(replaced, model, at) {
		t.Error("replacement account inherited the old breaker's vetoes")
	}
	agStrikeSummary(t, manager, id)
	agStrikeResult(manager, id, model, http.StatusTooManyRequests, agStrikeQuota, time.Second, nil)
	if state, _ := agStrikeState(manager, id, model); state.count != 1 || !state.breakerUntil.IsZero() {
		t.Fatalf("replacement account continued the old strike series: %+v", state)
	}
}

// A replaced credential (new project / credential version) starts a new series.
func TestAntigravityStrikeBreakerIdentityChangeClears(t *testing.T) {
	const a = "ag-strike-identity"
	manager := newAGStrikeManager(t, a)
	agStrikeSummary(t, manager, a)
	agStrikeResult(manager, a, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, time.Second, nil)
	agStrikeResult(manager, a, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, time.Second, nil)
	current, _ := manager.GetByID(a)
	replaced := current.Clone()
	replaced.Metadata["project_id"] = "p2"
	replaced.Metadata["refresh_token"] = "rt-replaced"
	if _, errUpdate := manager.Update(context.Background(), replaced); errUpdate != nil {
		t.Fatal(errUpdate)
	}
	agStrikeSummary(t, manager, a)
	agStrikeResult(manager, a, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, time.Second, nil)
	if state, _ := agStrikeState(manager, a, agStrikeModel); state.count != 1 || !state.breakerUntil.IsZero() {
		t.Fatalf("the replaced credential continued the old series: %+v", state)
	}
}

// Review T2-R1-2: a success of a dispatch made before the last counted strike does not
// clear the series, even after a revalidate release reset the model's own watermark; a
// success of a newer dispatch does.
func TestAntigravityStrikeBreakerStaleSuccessKeepsSeries(t *testing.T) {
	const a = "ag-strike-stale-success"
	manager := newAGStrikeManager(t, a)
	agStrikeSummary(t, manager, a)
	older := manager.nextExecutionSeq()
	agStrikeResult(manager, a, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, 30*time.Minute, nil)
	manager.revalidateAntigravityAuthQuota(context.Background(), a, agStrikeSettings())
	if !agStrikeAvailable(t, manager, a, time.Now()) {
		t.Fatal("fixture: the revalidator did not release the cooldown")
	}
	agStrikeResult(manager, a, agStrikeModel, 0, "", 0, func(r *Result) { r.ExecutionSeq = older })
	if state, ok := agStrikeState(manager, a, agStrikeModel); !ok || state.count != 1 {
		t.Fatalf("a pre-strike success cleared the series: %+v (present %v)", state, ok)
	}
	agStrikeResult(manager, a, agStrikeModel, 0, "", 0, nil)
	if _, ok := agStrikeState(manager, a, agStrikeModel); ok {
		t.Fatal("a newer dispatch's success did not clear the series")
	}
}

// Review T2-R1-3 (D3): a tripped pair gets no paid credits for the breaker window, even
// after a late in-flight rate-limit 429 replaced its quota error with a credits-eligible
// one; a sibling that opened the lane with a capacity 503 still gets them.
func TestAntigravityStrikeBreakerTrippedPairGetsNoCredits(t *testing.T) {
	const model = "claude-sonnet-4-6" // family 3p
	const tripped, sibling = "ag-strike-credits-a", "ag-strike-credits-b"
	manager := newAGStrikeCreditsManager(t, model, tripped, sibling)
	agStrikeSummary(t, manager, tripped)
	inFlight := manager.nextExecutionSeq()
	for i := 0; i < antigravityStrikeLimit; i++ {
		agStrikeResult(manager, tripped, model, http.StatusTooManyRequests, agStrikeQuota, time.Minute, nil)
	}
	if state, _ := agStrikeState(manager, tripped, model); !state.breakerUntil.After(time.Now()) {
		t.Fatal("fixture: breaker did not trip")
	}
	agStrikeResult(manager, tripped, model, http.StatusTooManyRequests, agStrikeRateLimit429, 5*time.Minute, func(r *Result) { r.ExecutionSeq = inFlight })
	agStrikeResult(manager, sibling, model, http.StatusServiceUnavailable, `{"error":{"code":503,"status":"UNAVAILABLE","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"MODEL_CAPACITY_EXHAUSTED"}]}}`, 5*time.Second, nil)

	candidates, errCandidates := manager.findAllAntigravityCreditsCandidateAuths(context.Background(), model, cliproxyexecutor.Options{})
	if errCandidates != nil {
		t.Fatal(errCandidates)
	}
	var ids []string
	for _, c := range candidates {
		ids = append(ids, c.auth.ID)
	}
	if len(ids) != 1 || ids[0] != sibling {
		t.Fatalf("credits candidates = %v, want only the capacity sibling", ids)
	}
	auth, _ := manager.GetByID(tripped)
	ctx := manager.withAntigravityModelState(context.Background(), auth)
	if CheckAntigravityDirectCreditsModel(ctx, auth, model, time.Now()) == nil || CheckAntigravityTargetModel(ctx, auth, model, time.Now(), true) == nil {
		t.Fatal("live paid admission accepted the tripped pair")
	}
}

// Review T2-R1-4: the trip INFO line names the auth by its opaque auth_index, never by
// the file name (a legacy name carries the email).
func TestAntigravityStrikeBreakerTripLogHidesFileName(t *testing.T) {
	const a = "antigravity-someone_example_test.json"
	manager := newAGStrikeManager(t, a)
	agStrikeSummary(t, manager, a)
	hook := logtest.NewLocal(log.StandardLogger())
	for i := 0; i < antigravityStrikeLimit; i++ {
		agStrikeResult(manager, a, agStrikeModel, http.StatusTooManyRequests, agStrikeQuota, time.Second, nil)
	}
	auth, _ := manager.GetByID(a)
	if auth.Index == "" {
		t.Fatal("fixture: auth has no auth_index")
	}
	found := false
	for _, entry := range hook.AllEntries() {
		if !strings.HasPrefix(entry.Message, "antigravity strike breaker:") {
			continue
		}
		found = true
		if strings.Contains(entry.Message, "someone") || !strings.Contains(entry.Message, "auth_index="+auth.Index) {
			t.Fatalf("trip line = %q, want auth_index=%s and no file name", entry.Message, auth.Index)
		}
	}
	if !found {
		t.Fatal("no trip line logged")
	}
}

// newAGStrikeCreditsManager has credits on, quota-revalidate on, an optimistic summary for
// the 3p and gemini families and paid-eligible auths ids registered for model.
func newAGStrikeCreditsManager(t *testing.T, model string, ids ...string) *Manager {
	t.Helper()
	previousBudget := antigravityQuotaFetchBudget
	antigravityQuotaFetchBudget = 0
	t.Cleanup(func() { antigravityQuotaFetchBudget = previousBudget })
	manager, _ := newAGQuotaTestManager(t, agQuotaSummaryHandler(`{"groups":[{"buckets":[{"bucketId":"3p-weekly","remainingFraction":0.9},{"bucketId":"gemini-weekly","remainingFraction":0.9}]}]}`))
	manager.SetConfig(&internalconfig.Config{
		QuotaExceeded: internalconfig.QuotaExceeded{AntigravityCredits: true},
		Antigravity:   internalconfig.AntigravityConfig{QuotaRevalidateInterval: "15m", QuotaRevalidateMinCooldown: "0"},
	})
	for _, id := range ids {
		registerAGReserveAuth(t, manager, id, []string{model}, nil)
		SetAntigravityCreditsHint(id, AntigravityCreditsHint{Known: true, Available: true, UpdatedAt: time.Now()})
		cid := id
		t.Cleanup(func() { SetAntigravityCreditsHint(cid, AntigravityCreditsHint{}) })
	}
	return manager
}

const agStrikeRateLimit429 = `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"Resource has been exhausted (e.g. check quota).","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED"}]}}`

const agStrikeCapacity503 = `{"error":{"code":503,"status":"UNAVAILABLE","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"MODEL_CAPACITY_EXHAUSTED"}]}}`

// Review T2-R2-2: the paid veto lasts only as long as the trip's own quota hold. After it
// ran out, a capacity 503 of that pair follows the ordinary paid rules again, while the
// revalidator still may not release the pair early for the rest of the 2 h window.
func TestAntigravityStrikeBreakerPaidVetoEndsWithTheHold(t *testing.T) {
	const model = "claude-sonnet-4-6"
	const a = "ag-strike-paid-hold"
	manager := newAGStrikeCreditsManager(t, model, a)
	agStrikeSummary(t, manager, a)
	for i := 0; i < antigravityStrikeLimit; i++ {
		agStrikeResult(manager, a, model, http.StatusTooManyRequests, agStrikeQuota, time.Minute, nil)
	}
	state, _ := agStrikeState(manager, a, model)
	if !state.breakerUntil.After(time.Now()) || state.holdUntil.Sub(time.Now()) < antigravityStrikeHold-time.Minute {
		t.Fatalf("fixture: trip state %+v", state)
	}
	// The 15 min hold runs out naturally (explicit timestamps, no sleep).
	past := time.Now().Add(-time.Second)
	agStrikeEdit(manager, a, model, func(s *antigravityStrikeState) { s.holdUntil = past })
	manager.mu.Lock()
	ms := manager.auths[a].ModelStates[model]
	ms.NextRetryAfter, ms.Quota.NextRecoverAt, ms.antigravityHardQuotaUntil = past, past, past
	manager.mu.Unlock()
	agStrikeResult(manager, a, model, http.StatusServiceUnavailable, agStrikeCapacity503, 5*time.Second, nil)

	candidates, errCandidates := manager.findAllAntigravityCreditsCandidateAuths(context.Background(), model, cliproxyexecutor.Options{})
	if errCandidates != nil || len(candidates) != 1 || candidates[0].auth.ID != a {
		t.Fatalf("credits candidates = %d (%v), want the pair back under ordinary paid rules", len(candidates), errCandidates)
	}
	auth, _ := manager.GetByID(a)
	if errCheck := CheckAntigravityDirectCreditsModel(manager.withAntigravityModelState(context.Background(), auth), auth, model, time.Now()); errCheck != nil {
		t.Fatalf("live paid admission after the hold: %v", errCheck)
	}
	manager.mu.RLock()
	vetoed := manager.antigravityStrikeBreakerActiveLocked(auth, model, time.Now())
	manager.mu.RUnlock()
	if !vetoed {
		t.Fatal("the revalidator veto ended with the hold instead of the 2 h window")
	}
}

// agStrikeTrip writes a tripped strike state whose quota hold runs for (id, key).
func agStrikeTrip(manager *Manager, id, key string) {
	manager.mu.RLock()
	auth := manager.auths[id]
	manager.antigravityQuotaMu.Lock()
	record := manager.antigravityQuotaRecordLocked(auth)
	if record.strikes == nil {
		record.strikes = make(map[string]*antigravityStrikeState)
	}
	now := time.Now()
	record.strikes[key] = &antigravityStrikeState{accountIdentity: antigravityStrikeAccountIdentity(auth), lastStrikeAt: now,
		breakerUntil: now.Add(antigravityStrikeWindow), holdUntil: now.Add(antigravityStrikeHold)}
	manager.antigravityQuotaMu.Unlock()
	manager.mu.RUnlock()
}

// Review T2-R2-1: issue-8182 variant resolution. A tripped source model ("high") does not
// veto paid credits on the eligible variant the request actually runs ("low"); a tripped
// resolved variant does; with an interceptor the decision is left to the live check.
func TestAntigravityStrikeBreakerPaidVetoFollowsResolvedVariant(t *testing.T) {
	const group = "claude-strike-v8182"
	const high, low = group + "-high", group + "-low"
	future := time.Now().Add(15 * time.Minute)
	rateLimited := func() *ModelState {
		return &ModelState{Status: StatusError, Unavailable: true, NextRetryAfter: future,
			Quota: QuotaState{Exceeded: true, Reason: "quota", NextRecoverAt: future},
			LastError: &Error{HTTPStatus: http.StatusTooManyRequests, Metadata: map[string]string{antigravityCreditsRetryHintKey: strconv.FormatInt(int64(time.Hour), 10)},
				Message: `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED"}]}}`}}
	}
	lowEffort := []byte(`{"thinking":{"type":"adaptive"},"output_config":{"effort":"low"},"messages":[{"role":"user","content":"hi"}]}`)
	cases := []struct {
		name        string
		trip        string
		observed    string
		opts        cliproxyexecutor.Options
		want        int
		interceptor bool
	}{
		{name: "tripped_source_observed_low", trip: high, observed: low, opts: cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatClaude}, want: 1},
		{name: "tripped_source_inferred_low", trip: high, opts: cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatClaude, OriginalRequest: lowEffort}, want: 1},
		{name: "tripped_variant_observed_low", trip: low, observed: low, opts: cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatClaude}, want: 0},
		{name: "tripped_variant_interceptor_deferred", trip: low, opts: cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatClaude, OriginalRequest: lowEffort,
			RequestAfterAuthInterceptor: func(context.Context, cliproxyexecutor.RequestAfterAuthInterceptRequest) cliproxyexecutor.RequestAfterAuthInterceptResponse {
				return cliproxyexecutor.RequestAfterAuthInterceptResponse{}
			}}, want: 1, interceptor: true},
	}
	reg := registry.GetGlobalRegistry()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := "ag-strike-v8182-" + tc.name
			reg.RegisterClient(id, "antigravity", []*registry.ModelInfo{{ID: high}, {ID: low}})
			t.Cleanup(func() {
				reg.UnregisterClient(id)
				SetAntigravityCreditsHint(id, AntigravityCreditsHint{})
			})
			m := NewManager(nil, nil, nil)
			m.SetConfig(&internalconfig.Config{QuotaExceeded: internalconfig.QuotaExceeded{AntigravityCredits: true}})
			m.RegisterExecutor(schedulerTestExecutor{provider: "antigravity"})
			registered, errReg := m.Register(context.Background(), &Auth{ID: id, Provider: "antigravity", Status: StatusActive,
				Metadata:    map[string]any{"project_id": "p1"},
				ModelStates: map[string]*ModelState{high: rateLimited(), low: rateLimited()}})
			if errReg != nil {
				t.Fatal(errReg)
			}
			if !m.StoreAntigravityModelCatalog(context.Background(), registered, map[string]string{high: "HIGH", low: "LOW"}, map[string]map[string]int{group: {"low": 50000, "high": 60000}}, nil) {
				t.Fatal("failed to publish catalog")
			}
			agStrikeTrip(m, id, tc.trip)
			ctx := withAntigravityAttemptedModels(context.Background())
			if tc.observed != "" {
				recordAntigravityAttemptedModel(ctx, id, tc.observed)
			}
			candidates, errCandidates := m.findAllAntigravityCreditsCandidateAuths(ctx, high, tc.opts)
			if errCandidates != nil || len(candidates) != tc.want {
				t.Fatalf("credits candidates = %d (%v), want %d", len(candidates), errCandidates, tc.want)
			}
			if tc.interceptor {
				auth, _ := m.GetByID(id)
				if CheckAntigravityTargetModel(m.withAntigravityModelState(context.Background(), auth), auth, low, time.Now(), true) == nil {
					t.Fatal("deferred to dispatch, but the live check admitted the tripped variant")
				}
			}
		})
	}
}
