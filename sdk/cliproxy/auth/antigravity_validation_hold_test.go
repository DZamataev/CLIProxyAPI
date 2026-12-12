package auth

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

const agVRBody = `{"error":{"code":403,"message":"Verify your account to continue.","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"VALIDATION_REQUIRED","domain":"cloudcode-pa.googleapis.com","metadata":{"validation_url":"https://accounts.google.com/signin/continue","validation_url_link_text":"Verify your account"}}]}}`

const agTOSBody = `{"error":{"code":403,"message":"This service has been disabled in this account for violation of Terms of Service.","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TOS_VIOLATION","domain":"cloudcode-pa.googleapis.com","metadata":{"appeal_url":"https://support.google.com/appeal"}}]}}`

const (
	agVRModel   = "gemini-4-neon-xhigh"
	agVRSibling = "claude-sonnet-4-6"
)

// agVRServer answers the quota summary with a status and body tests can swap.
type agVRServer struct {
	status atomic.Int64
	body   atomic.Value
	calls  atomic.Int64
}

func (s *agVRServer) set(status int, body string) {
	s.status.Store(int64(status))
	s.body.Store(body)
}

func (s *agVRServer) handler(w http.ResponseWriter, _ *http.Request) {
	s.calls.Add(1)
	w.Header().Set("Content-Type", "application/json")
	if status := int(s.status.Load()); status != 0 && status != http.StatusOK {
		w.WriteHeader(status)
	}
	body, _ := s.body.Load().(string)
	_, _ = io.WriteString(w, body)
}

func newAGVRManager(t *testing.T) (*Manager, *agQuotaTestExecutor, *agVRServer) {
	t.Helper()
	server := &agVRServer{}
	server.set(http.StatusOK, agQuotaSummaryGeminiOK)
	manager, exec := newAGQuotaTestManager(t, server.handler)
	return manager, exec, server
}

func agVRRegister(t *testing.T, manager *Manager, id string) {
	t.Helper()
	registerAGReserveAuth(t, manager, id, []string{agVRModel, agVRSibling}, nil)
}

// agVRFail records a live 403 on model for id, as the conductor does after an attempt.
func agVRFail(manager *Manager, id, model, body string) {
	code := "validation_required"
	if strings.Contains(body, "TOS_VIOLATION") {
		code = "tos_violation"
	}
	manager.MarkResult(context.Background(), Result{
		AuthID:          id,
		Provider:        "antigravity",
		Model:           model,
		Success:         false,
		CredentialScope: true,
		Error:           &Error{Code: code, HTTPStatus: http.StatusForbidden, Message: body},
	})
}

func agVRAuth(t *testing.T, manager *Manager, id string) *Auth {
	t.Helper()
	auth, ok := manager.GetByID(id)
	if !ok || auth == nil {
		t.Fatalf("auth %s missing", id)
	}
	return auth
}

// agVRBlockedAt reports whether auth is out of selection for both models at the given time.
func agVRBlockedAt(auth *Auth, at time.Time) bool {
	return !IsAuthAvailableForModel(auth, agVRModel, at) && !IsAuthAvailableForModel(auth, agVRSibling, at)
}

func agVRDeadline(t *testing.T, manager *Manager, id string) time.Time {
	t.Helper()
	deadline, held := antigravityValidationHoldOf(agVRAuth(t, manager, id), time.Now())
	if !held {
		t.Fatalf("%s: no validation hold", id)
	}
	return deadline
}

// agVRAge moves the whole validation hold of id back by d, as if it had been placed d ago.
func agVRAge(t *testing.T, manager *Manager, id string, d time.Duration) {
	t.Helper()
	manager.mu.Lock()
	defer manager.mu.Unlock()
	auth := manager.auths[id]
	back := func(at *time.Time) {
		if !at.IsZero() {
			*at = at.Add(-d)
		}
	}
	for _, state := range auth.ModelStates {
		if state != nil && isAntigravityValidationHoldError(state.LastError) {
			back(&state.NextRetryAfter)
			back(&state.nonQuotaCooldownUntil)
			back(&state.nonCapacityCooldownUntil)
		}
	}
	back(&auth.credentialRetryAfter)
	back(&auth.nonAuthCredentialRetryAfter)
	back(&auth.nonQuotaCooldownUntil)
	back(&auth.NextRetryAfter)
}

func agVRSetRecheck(t *testing.T, d time.Duration) {
	t.Helper()
	previous := antigravityValidationHoldRecheck
	antigravityValidationHoldRecheck = d
	t.Cleanup(func() { antigravityValidationHoldRecheck = previous })
}

func TestAntigravityValidationHold_HoldsWholeCredentialPastGenericCooldown(t *testing.T) {
	manager, _, _ := newAGVRManager(t)
	agVRRegister(t, manager, "ag-vr-a")
	agVRRegister(t, manager, "ag-vr-b")

	agVRFail(manager, "ag-vr-a", agVRModel, agVRBody)

	held := agVRAuth(t, manager, "ag-vr-a")
	if held.StatusMessage != antigravityValidationHoldStatus {
		t.Fatalf("StatusMessage = %q, want %q", held.StatusMessage, antigravityValidationHoldStatus)
	}
	if held.Disabled || held.Status == StatusDisabled {
		t.Fatal("held account was disabled")
	}
	if state := held.ModelStates[agVRModel]; state == nil || state.StatusMessage != antigravityValidationHoldStatus {
		t.Fatalf("model state = %+v, want StatusMessage %q", state, antigravityValidationHoldStatus)
	}
	now := time.Now()
	for _, at := range []time.Duration{0, 31 * time.Minute, 5 * time.Hour} {
		if !agVRBlockedAt(held, now.Add(at)) {
			t.Fatalf("held account selectable %s after the 403 (want every model held until verified)", at)
		}
	}
	// The fallback deadline: without any check the hold runs out after the TTL (the
	// selector cannot be asked that far ahead: the test token expires earlier).
	if deadline := agVRDeadline(t, manager, "ag-vr-a"); deadline.Sub(now) > antigravityValidationHoldTTL || deadline.Sub(now) < antigravityValidationHoldTTL-time.Minute {
		t.Fatalf("hold deadline in %s, want the fallback %s", deadline.Sub(now), antigravityValidationHoldTTL)
	}
	for _, model := range []string{agVRModel, agVRSibling} {
		picked, errPick := agPick(t, manager, model)
		if errPick != nil || picked == nil || picked.ID != "ag-vr-b" {
			t.Fatalf("pick %s = %v, %v; want ag-vr-b", model, picked, errPick)
		}
	}
}

func TestAntigravityValidationHold_SurvivesTokenRefresh(t *testing.T) {
	manager, exec, _ := newAGVRManager(t)
	agVRRegister(t, manager, "ag-vr-refresh")
	agVRFail(manager, "ag-vr-refresh", agVRModel, agVRBody)

	if _, errRefresh := manager.refreshAuthForRequest(context.Background(), "ag-vr-refresh", ""); errRefresh != nil {
		t.Fatalf("refresh: %v", errRefresh)
	}
	exec.mu.Lock()
	refreshed := exec.refreshCalls
	exec.mu.Unlock()
	if refreshed == 0 {
		t.Fatal("fixture: the token was not refreshed")
	}
	after := agVRAuth(t, manager, "ag-vr-refresh")
	if !agVRBlockedAt(after, time.Now().Add(31*time.Minute)) {
		t.Fatal("token refresh lifted the validation hold")
	}
}

func TestAntigravityValidationHold_SuccessfulSummaryLifts(t *testing.T) {
	hook := logtest.NewLocal(log.StandardLogger())
	manager, _, server := newAGVRManager(t)
	agVRRegister(t, manager, "ag-vr-lift")
	// A real quota cooldown of another model is not the hold's to lift.
	agVRFail(manager, "ag-vr-lift", agVRModel, agVRBody)
	manager.mu.Lock()
	manager.auths["ag-vr-lift"].ModelStates["gemini-other"] = agQuotaCooldown(2 * time.Hour)
	manager.mu.Unlock()

	// Right after the hold nothing is asked: the account was just refused.
	if !manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{}) {
		t.Fatal("pass did not run")
	}
	if calls := server.calls.Load(); calls != 0 {
		t.Fatalf("summary calls right after the hold = %d, want 0", calls)
	}
	if !hasLogMessage(hook, "antigravity validation hold: hold") {
		t.Fatal("no INFO line for the placed hold")
	}

	// 31 minutes later, with quota-reserve off and no traffic served, it is checked.
	agVRAge(t, manager, "ag-vr-lift", 31*time.Minute)
	manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{})
	if calls := server.calls.Load(); calls != 1 {
		t.Fatalf("summary calls = %d, want 1", calls)
	}
	lifted := agVRAuth(t, manager, "ag-vr-lift")
	now := time.Now()
	if !IsAuthAvailableForModel(lifted, agVRModel, now) || !IsAuthAvailableForModel(lifted, agVRSibling, now) {
		t.Fatalf("hold not lifted: status=%q msg=%q next=%v credRetry=%v", lifted.Status, lifted.StatusMessage, lifted.NextRetryAfter, lifted.credentialRetryAfter)
	}
	if lifted.StatusMessage == antigravityValidationHoldStatus {
		t.Fatalf("StatusMessage still %q", lifted.StatusMessage)
	}
	if state := lifted.ModelStates["gemini-other"]; state == nil || !state.Quota.Exceeded || !state.NextRetryAfter.After(now) {
		t.Fatal("the lift released an unrelated quota cooldown")
	}
	if !hasLogMessage(hook, "antigravity validation hold: lifted") {
		t.Fatal("no INFO line for the lifted hold")
	}
	for _, entry := range hook.AllEntries() {
		if strings.Contains(entry.Message, "tok-") {
			t.Fatalf("log leaks a token: %q", entry.Message)
		}
	}
}

func TestAntigravityValidationHold_ValidationRequiredSummaryKeepsAndRenews(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"http_403", http.StatusForbidden, agVRBody},
		{"in_band_403", http.StatusOK, agVRBody},
		{"in_band_permission_denied", http.StatusOK, strings.Replace(agVRBody, `"code":403,`, "", 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manager, _, server := newAGVRManager(t)
			server.set(tc.status, tc.body)
			agVRRegister(t, manager, "ag-vr-keep")
			agVRFail(manager, "ag-vr-keep", agVRModel, agVRBody)
			agVRAge(t, manager, "ag-vr-keep", 5*time.Hour)
			before := agVRDeadline(t, manager, "ag-vr-keep")

			manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{})
			if calls := server.calls.Load(); calls != 1 {
				t.Fatalf("summary calls = %d, want 1", calls)
			}
			after := agVRDeadline(t, manager, "ag-vr-keep")
			if !after.After(before.Add(4 * time.Hour)) {
				t.Fatalf("deadline %v → %v, want renewed to the check + %s", before, after, antigravityValidationHoldTTL)
			}
			held := agVRAuth(t, manager, "ag-vr-keep")
			if !agVRBlockedAt(held, time.Now().Add(antigravityValidationHoldTTL-time.Minute)) {
				t.Fatal("renewed hold does not cover every model")
			}
			if held.StatusMessage != antigravityValidationHoldStatus {
				t.Fatalf("StatusMessage = %q", held.StatusMessage)
			}

			// The renewal is a fresh hold start: the next check waits a full recheck again.
			manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{})
			if calls := server.calls.Load(); calls != 1 {
				t.Fatalf("summary calls after the renewal = %d, want still 1", calls)
			}
		})
	}
}

func TestAntigravityValidationHold_OtherSummaryFailureKeepsAndRetriesLater(t *testing.T) {
	manager, _, server := newAGVRManager(t)
	server.set(http.StatusInternalServerError, `{"error":{"code":500,"status":"INTERNAL"}}`)
	previousBudget := antigravityQuotaFetchBudget
	antigravityQuotaFetchBudget = 0
	t.Cleanup(func() { antigravityQuotaFetchBudget = previousBudget })
	agVRRegister(t, manager, "ag-vr-500")
	agVRFail(manager, "ag-vr-500", agVRModel, agVRBody)
	agVRAge(t, manager, "ag-vr-500", 31*time.Minute)
	before := agVRDeadline(t, manager, "ag-vr-500")

	manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{})
	if calls := server.calls.Load(); calls != 1 {
		t.Fatalf("summary calls = %d, want 1", calls)
	}
	if after := agVRDeadline(t, manager, "ag-vr-500"); !after.Equal(before) {
		t.Fatalf("deadline changed %v → %v on a 500", before, after)
	}
	// Not again on the next tick (even with the fetch budget lifted) ...
	manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{})
	if calls := server.calls.Load(); calls != 1 {
		t.Fatalf("summary calls on the next tick = %d, want 1", calls)
	}
	// ... but once the recheck has passed, and then a verified account is lifted.
	agVRSetRecheck(t, 0)
	server.set(http.StatusOK, agQuotaSummaryGeminiOK)
	manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{})
	if calls := server.calls.Load(); calls != 2 {
		t.Fatalf("summary calls after the recheck = %d, want 2", calls)
	}
	if _, held := antigravityValidationHoldOf(agVRAuth(t, manager, "ag-vr-500"), time.Now()); held {
		t.Fatal("hold not lifted after a successful summary")
	}
}

func TestAntigravityValidationHold_RespectsFetchBudgetAndUsesReserveCheck(t *testing.T) {
	manager, _, server := newAGVRManager(t)
	agVRRegister(t, manager, "ag-vr-budget")
	agVRFail(manager, "ag-vr-budget", agVRModel, agVRBody)
	agVRSetRecheck(t, 0)

	// A summary call taken just before the hold (by the reserve) spends the budget: the
	// hold does not call again, and that older summary does not lift it.
	manager.antigravityQuotaMu.Lock()
	record := manager.antigravityQuotaRecordLocked(manager.auths["ag-vr-budget"])
	record.lastFetchAt = time.Now().Add(-time.Minute)
	record.lastFetchOutcome = antigravityQuotaFetchOK
	manager.antigravityQuotaMu.Unlock()
	agVRAge(t, manager, "ag-vr-budget", 30*time.Second) // the hold started after that summary
	manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{})
	if calls := server.calls.Load(); calls != 0 {
		t.Fatalf("summary calls inside the fetch budget = %d, want 0", calls)
	}
	if _, held := antigravityValidationHoldOf(agVRAuth(t, manager, "ag-vr-budget"), time.Now()); !held {
		t.Fatal("a summary older than the hold lifted it")
	}

	// A summary taken by the reserve pass after the hold started counts as the check.
	manager.antigravityQuotaMu.Lock()
	record.lastFetchAt = time.Now()
	manager.antigravityQuotaMu.Unlock()
	manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{})
	if calls := server.calls.Load(); calls != 0 {
		t.Fatalf("summary calls = %d, want 0 (reserve check reused)", calls)
	}
	if _, held := antigravityValidationHoldOf(agVRAuth(t, manager, "ag-vr-budget"), time.Now()); held {
		t.Fatal("a newer successful summary did not lift the hold")
	}
}

func TestAntigravityValidationHold_TOSViolationUnchanged(t *testing.T) {
	manager, _, server := newAGVRManager(t)
	agVRRegister(t, manager, "ag-vr-tos")
	agVRFail(manager, "ag-vr-tos", agVRModel, agTOSBody)

	auth := agVRAuth(t, manager, "ag-vr-tos")
	if !auth.Disabled || auth.Status != StatusDisabled || auth.StatusMessage != "tos_violation" {
		t.Fatalf("TOS: disabled=%v status=%q msg=%q, want disabled tos_violation", auth.Disabled, auth.Status, auth.StatusMessage)
	}
	if _, held := antigravityValidationHoldOf(auth, time.Now()); held {
		t.Fatal("TOS violation treated as a validation hold")
	}
	agVRSetRecheck(t, 0)
	manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{})
	if calls := server.calls.Load(); calls != 0 {
		t.Fatalf("summary calls for a TOS account = %d, want 0", calls)
	}

	tosErr := &Error{Code: "tos_violation", HTTPStatus: http.StatusForbidden, Message: agTOSBody}
	if !isAntigravityTerminalPolicyStopError("antigravity", tosErr) {
		t.Fatal("TOS_VIOLATION no longer stops the request")
	}
	vrErr := &Error{Code: "validation_required", HTTPStatus: http.StatusForbidden, Message: agVRBody}
	if isAntigravityTerminalPolicyStopError("antigravity", vrErr) || isTerminalRequestStopErrorForProvider("antigravity", vrErr) {
		t.Fatal("VALIDATION_REQUIRED still stops the request")
	}
}

func TestAntigravityQuotaFetch_ValidationRequiredIsTyped(t *testing.T) {
	manager, _, server := newAGVRManager(t)
	server.set(http.StatusForbidden, agVRBody)
	agVRRegister(t, manager, "ag-vr-typed")
	auth := agVRAuth(t, manager, "ag-vr-typed")
	_, errFetch := manager.fetchAntigravityQuotaBuckets(context.Background(), auth, "p1")
	if !isAntigravityValidationRequiredError(errFetch) {
		t.Fatalf("err = %v, want a typed VALIDATION_REQUIRED", errFetch)
	}
	if got := antigravityQuotaErrorCategory(errFetch); got != "HTTP 403 VALIDATION_REQUIRED" {
		t.Fatalf("category = %q", got)
	}
	if strings.Contains(errFetch.Error(), "validation_url") {
		t.Fatal("the typed error keeps upstream text")
	}
	server.set(http.StatusForbidden, `{"error":{"code":403,"status":"PERMISSION_DENIED"}}`)
	if _, errFetch = manager.fetchAntigravityQuotaBuckets(context.Background(), auth, "p1"); isAntigravityValidationRequiredError(errFetch) {
		t.Fatal("a plain 403 classified as VALIDATION_REQUIRED")
	}
}

func hasLogMessage(hook *logtest.Hook, prefix string) bool {
	for _, entry := range hook.AllEntries() {
		if entry.Level == log.InfoLevel && strings.HasPrefix(entry.Message, prefix) {
			return true
		}
	}
	return false
}

// The quota worker lifts a hold with no quota setting configured at all.
func TestAntigravityValidationHold_WorkerLiftsWithoutQuotaConfig(t *testing.T) {
	manager, _, server := newAGVRManager(t)
	agVRRegister(t, manager, "ag-vr-worker")
	agVRFail(manager, "ag-vr-worker", agVRModel, agVRBody)
	agVRSetRecheck(t, 0)

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		manager.runAntigravityQuotaRevalidateEvery(ctx, 5*time.Millisecond)
		close(stopped)
	}()
	t.Cleanup(func() {
		cancel()
		<-stopped
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, held := antigravityValidationHoldOf(agVRAuth(t, manager, "ag-vr-worker"), time.Now()); !held {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("worker did not lift the hold (summary calls %d)", server.calls.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if calls := server.calls.Load(); calls != 1 {
		t.Fatalf("summary calls = %d, want 1", calls)
	}
}

// homelab (review T1-R1-7): an account held during project discovery has no project_id,
// so no quota summary can be asked for it; the worker asks loadCodeAssist instead on the
// recheck cadence. VALIDATION_REQUIRED renews the hold, an answer lifts it.
func TestAntigravityValidationHold_NoProjectRecheckedThroughLoadCodeAssist(t *testing.T) {
	manager, exec, server := newAGVRManager(t)
	previousURL := antigravityLoadCodeAssistURL
	antigravityLoadCodeAssistURL = strings.TrimSuffix(antigravityQuotaSummaryURL, ":retrieveUserQuotaSummary") + ":loadCodeAssist"
	t.Cleanup(func() { antigravityLoadCodeAssistURL = previousURL })
	const id = "ag-vr-noproject"
	agVRRegister(t, manager, id)
	manager.mu.Lock()
	delete(manager.auths[id].Metadata, "project_id")
	manager.mu.Unlock()
	agVRFail(manager, id, agVRModel, agVRBody)

	// Not due yet: nothing is asked.
	manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{})
	if calls := server.calls.Load(); calls != 0 {
		t.Fatalf("calls before the recheck = %d, want 0", calls)
	}

	server.set(http.StatusForbidden, agVRBody)
	agVRAge(t, manager, id, 5*time.Hour)
	before := agVRDeadline(t, manager, id)
	manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{})
	if calls := server.calls.Load(); calls != 1 {
		t.Fatalf("loadCodeAssist calls = %d, want 1", calls)
	}
	if got := exec.bodies[len(exec.bodies)-1]; !strings.Contains(got, `"ideType":"ANTIGRAVITY"`) {
		t.Fatalf("probe body = %s, want a loadCodeAssist request", got)
	}
	if after := agVRDeadline(t, manager, id); !after.After(before.Add(4 * time.Hour)) {
		t.Fatalf("deadline %v → %v, want renewed", before, after)
	}

	server.set(http.StatusOK, `{"currentTier":{"id":"free-tier"},"paidTier":{"id":"g1-pro-tier"}}`)
	agVRAge(t, manager, id, 31*time.Minute)
	manager.antigravityQuotaMu.Lock()
	manager.antigravityQuotaRecords[id].validationCheckedAt = time.Now().Add(-31 * time.Minute)
	manager.antigravityQuotaRecords[id].lastFetchAt = time.Now().Add(-32 * time.Minute) // before the aged hold, outside the budget
	manager.antigravityQuotaMu.Unlock()
	manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{})
	if calls := server.calls.Load(); calls != 2 {
		t.Fatalf("loadCodeAssist calls = %d, want 2", calls)
	}
	if _, held := antigravityValidationHoldOf(agVRAuth(t, manager, id), time.Now()); held {
		t.Fatal("hold not lifted after loadCodeAssist answered")
	}
}

// newAGVRNoProjectManager is a validation-hold manager whose test server answers every call
// with handler, and one held auth without project_id whose recheck is due.
func newAGVRNoProjectManager(t *testing.T, id string, handler http.HandlerFunc) (*Manager, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	manager, _ := newAGQuotaTestManager(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		handler(w, r)
	})
	previousURL := antigravityLoadCodeAssistURL
	antigravityLoadCodeAssistURL = strings.TrimSuffix(antigravityQuotaSummaryURL, ":retrieveUserQuotaSummary") + ":loadCodeAssist"
	t.Cleanup(func() { antigravityLoadCodeAssistURL = previousURL })
	agVRRegister(t, manager, id)
	manager.mu.Lock()
	delete(manager.auths[id].Metadata, "project_id")
	manager.mu.Unlock()
	agVRFail(manager, id, agVRModel, agVRBody)
	agVRAge(t, manager, id, 31*time.Minute)
	return manager, &calls
}

// Review T1-R2-1: an auth removed between the worker's list of holds and the check is
// skipped (no lookup of a missing auth, no call).
func TestAntigravityValidationHold_NoProjectAuthRemovedBeforeCheck(t *testing.T) {
	const id = "ag-vr-np-removed"
	manager, calls := newAGVRNoProjectManager(t, id, agQuotaSummaryHandler(`{}`))
	holds := manager.antigravityValidationHolds(time.Now())
	if len(holds) != 1 {
		t.Fatalf("holds = %v", holds)
	}
	manager.Remove(context.Background(), id)
	manager.checkAntigravityValidationHold(context.Background(), holds[0], antigravityQuotaReserveSettings{})
	if calls.Load() != 0 {
		t.Fatalf("calls = %d for a removed auth", calls.Load())
	}
}

// Review T1-R2-2: only a fully read 2xx JSON object without an in-band error lifts the
// hold. An in-band VALIDATION_REQUIRED renews it; a truncated or unreadable answer keeps it.
func TestAntigravityValidationHold_NoProjectProbeReadsAnswerLikeDiscovery(t *testing.T) {
	inBand := strings.Replace(agVRBody, `{"error":`, `{"response":{"error":`, 1) + "}"
	cases := []struct {
		name    string
		handler http.HandlerFunc
		renewed bool
	}{
		{"in_band_validation_required", agQuotaSummaryHandler(inBand), true},
		{"top_level_in_band_validation_required", agQuotaSummaryHandler(agVRBody), true},
		{"truncated_json", agQuotaSummaryHandler(`{"currentTier":{"id":"free`), false},
		{"read_failure", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "4096")
			_, _ = io.WriteString(w, `{"currentTier":`)
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := "ag-vr-np-" + tc.name
			manager, calls := newAGVRNoProjectManager(t, id, tc.handler)
			before := agVRDeadline(t, manager, id)
			manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{})
			if calls.Load() != 1 {
				t.Fatalf("calls = %d, want 1", calls.Load())
			}
			after := agVRDeadline(t, manager, id) // fails when the hold was lifted
			if renewed := after.After(before.Add(time.Minute)); renewed != tc.renewed {
				t.Fatalf("deadline %v → %v, renewed = %v, want %v", before, after, renewed, tc.renewed)
			}
		})
	}
}

// The probe takes the shared per-account slot: within the fetch budget no summary call
// follows, even once the auth has a project.
func TestAntigravityValidationHold_NoProjectProbeCountsInBudget(t *testing.T) {
	const id = "ag-vr-np-budget"
	manager, calls := newAGVRNoProjectManager(t, id, agQuotaSummaryHandler(agVRBody))
	manager.runAntigravityValidationHoldPass(context.Background(), antigravityQuotaReserveSettings{})
	if calls.Load() != 1 {
		t.Fatalf("probe calls = %d, want 1", calls.Load())
	}
	manager.mu.Lock()
	manager.auths[id].Metadata["project_id"] = "p1"
	manager.mu.Unlock()
	if snapshot := manager.antigravityQuotaSnapshotFor(context.Background(), id, 0, antigravityQuotaReserveSettings{}, "test"); snapshot != nil || calls.Load() != 1 {
		t.Fatalf("summary within the budget: snapshot=%v calls=%d, want none", snapshot != nil, calls.Load())
	}
}
