package auth

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// homelab (D3): the paid credits lane never pays for a quota-exhausted model, also at the
// live dispatch gates. A credential admitted on another cause (here a capacity 503 that
// marked it credits-eligible) must still be refused on a QUOTA_EXHAUSTED model, direct and
// as a late variant, and when the model became exhausted after the candidate was taken.
// A typed long RATE_LIMIT_EXCEEDED 429 stays eligible.
func TestAntigravityCreditsLiveGatesRefuseQuotaExhaustedModel(t *testing.T) {
	const model, variant = "claude-d3-gate", "claude-d3-gate-low"
	now := time.Now()
	future := now.Add(time.Hour)
	longHint := map[string]string{antigravityCreditsRetryHintKey: strconv.FormatInt(int64(time.Hour), 10)}
	exhausted := func() *ModelState {
		return &ModelState{
			Status: StatusError, Unavailable: true, NextRetryAfter: future,
			Quota: QuotaState{Exceeded: true, Reason: "quota", NextRecoverAt: future},
			LastError: &Error{HTTPStatus: http.StatusTooManyRequests, Metadata: longHint,
				Message: `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"Individual quota reached. Resets in 2h.","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"}]}}`},
		}
	}
	rateLimited := func() *ModelState {
		return &ModelState{
			Status: StatusError, Unavailable: true, NextRetryAfter: future,
			Quota: QuotaState{Exceeded: true, Reason: "quota", NextRecoverAt: future},
			LastError: &Error{HTTPStatus: http.StatusTooManyRequests, Metadata: longHint,
				Message: `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"Resource has been exhausted (e.g. check quota).","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED"}]}}`},
		}
	}
	capacity := &ModelState{
		Status: StatusError, Unavailable: true, NextRetryAfter: now.Add(5 * time.Second), nonQuotaCooldownUntil: now.Add(5 * time.Second),
		LastError: &Error{HTTPStatus: http.StatusServiceUnavailable, Message: `{"error":{"code":503,"status":"UNAVAILABLE","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"MODEL_CAPACITY_EXHAUSTED"}]}}`},
	}

	// The credential that opened the lane on capacity, with a quota-exhausted variant.
	authA := &Auth{ID: "ag-d3-a", Provider: "antigravity", Status: StatusActive,
		ModelStates: map[string]*ModelState{model: capacity, variant: exhausted()}}
	// The eligible alternative: same shape, but its variant is rate limited.
	authB := &Auth{ID: "ag-d3-b", Provider: "antigravity", Status: StatusActive,
		ModelStates: map[string]*ModelState{model: rateLimited(), variant: rateLimited()}}

	if errA := CheckAntigravityTargetModel(context.Background(), authA, variant, now, true); errA == nil {
		t.Fatal("late variant: quota-exhausted variant of a credits-eligible credential was admitted to paid mode")
	}
	if errB := CheckAntigravityTargetModel(context.Background(), authB, variant, now, true); errB != nil {
		t.Fatalf("late variant: typed long rate limit refused: %v", errB)
	}
	if errA := CheckAntigravityDirectCreditsModel(context.Background(), authA, model, now); errA != nil {
		t.Fatalf("direct: capacity 503 must keep its credits admission: %v", errA)
	}
	if errB := CheckAntigravityDirectCreditsModel(context.Background(), authB, model, now); errB != nil {
		t.Fatalf("direct: typed long rate limit refused: %v", errB)
	}

	// Post-selection update: the candidate clone still shows a clean model, the live state
	// is quota-exhausted by the time of dispatch.
	m := NewManager(nil, nil, nil)
	registered, errReg := m.Register(context.Background(), &Auth{ID: "ag-d3-c", Provider: "antigravity", Status: StatusActive})
	if errReg != nil {
		t.Fatal(errReg)
	}
	candidate := registered.Clone()
	m.mu.Lock()
	m.auths[registered.ID].ModelStates = map[string]*ModelState{model: exhausted()}
	m.mu.Unlock()
	ctx := m.withAntigravityModelState(context.Background(), candidate)
	if errC := CheckAntigravityDirectCreditsModel(ctx, candidate, model, now); errC == nil {
		t.Fatal("direct: model exhausted after candidate selection was admitted to paid mode")
	}
}

// The per-credential predicate reads typed ErrorInfo first: Google's generic "check quota"
// message on a RATE_LIMIT_EXCEEDED error is no quota exhaustion.
func TestIsAntigravityQuotaExhausted429PrefersTypedReason(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"typed_quota_exhausted", `{"error":{"code":429,"message":"Individual quota reached.","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"}]}}`, true},
		{"typed_rate_limit_generic_message", `{"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota).","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED"}]}}`, false},
		{"typed_rate_limit_individual_quota_reached", `{"error":{"code":429,"message":"Individual quota reached. Resets in 2h.","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED"}]}}`, true},
		{"untyped_quota_text_fallback", `{"error":{"code":429,"message":"You have exhausted your daily quota on this model."}}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := &Error{HTTPStatus: http.StatusTooManyRequests, Message: tc.body}
			if got := isAntigravityQuotaExhausted429("antigravity", err); got != tc.want {
				t.Fatalf("isAntigravityQuotaExhausted429 = %v, want %v", got, tc.want)
			}
		})
	}
}

// homelab (review T1-R1-4): a VALIDATION_REQUIRED inside the paid credits loop holds that
// account and the loop moves on to the next paid candidate; the validation response reaches
// the client only when no candidate is left.
func TestAntigravityCreditsLoopSkipsValidationRequiredCandidate(t *testing.T) {
	validation := &Error{HTTPStatus: http.StatusForbidden, Message: `{"error":{"code":403,"message":"Verify your account to continue.","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"VALIDATION_REQUIRED"}]}}`}
	for _, stream := range []bool{false, true} {
		mode := "execute"
		if stream {
			mode = "stream"
		}
		for _, withSibling := range []bool{true, false} {
			name := mode + "/sibling"
			if !withSibling {
				name = mode + "/alone"
			}
			t.Run(name, func(t *testing.T) {
				model := "claude-d3-validation-loop-" + strings.ReplaceAll(name, "/", "-")
				authAID, authBID := "ag-vl-a-"+model, "ag-vl-b-"+model
				exec := &issue7658CreditsExecutor{
					executeFn: func(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
						if auth.ID == authAID {
							return cliproxyexecutor.Response{}, validation
						}
						return cliproxyexecutor.Response{Payload: []byte("ok-b")}, nil
					},
					streamFn: func(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
						if auth.ID == authAID {
							return nil, validation
						}
						ch := make(chan cliproxyexecutor.StreamChunk, 1)
						ch <- cliproxyexecutor.StreamChunk{Payload: []byte("ok-b")}
						close(ch)
						return &cliproxyexecutor.StreamResult{Chunks: ch}, nil
					},
				}
				manager := NewManager(nil, &FillFirstSelector{}, nil)
				manager.SetConfig(&internalconfig.Config{QuotaExceeded: internalconfig.QuotaExceeded{AntigravityCredits: true}})
				manager.RegisterExecutor(exec)
				ids := []string{authAID}
				if withSibling {
					ids = append(ids, authBID)
				}
				reg := registry.GetGlobalRegistry()
				var candidates []creditsCandidateEntry
				for _, id := range ids {
					reg.RegisterClient(id, "antigravity", []*registry.ModelInfo{{ID: model}})
					cid := id
					t.Cleanup(func() { reg.UnregisterClient(cid) })
					registered, errReg := manager.Register(context.Background(), &Auth{ID: id, Provider: "antigravity", Status: StatusActive})
					if errReg != nil {
						t.Fatal(errReg)
					}
					candidates = append(candidates, creditsCandidateEntry{auth: registered.Clone(), executor: exec, provider: "antigravity", targetModel: model})
				}

				var payload []byte
				var ok bool
				var errRun error
				if stream {
					var res *cliproxyexecutor.StreamResult
					res, ok, errRun = manager.tryAntigravityCreditsExecuteStreamCandidates(context.Background(), cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{Stream: true}, model, candidates)
					if res != nil {
						for chunk := range res.Chunks {
							payload = append(payload, chunk.Payload...)
						}
					}
				} else {
					var resp cliproxyexecutor.Response
					resp, ok, errRun = manager.tryAntigravityCreditsExecuteCandidates(context.Background(), cliproxyexecutor.Request{Model: model}, cliproxyexecutor.Options{}, model, candidates)
					payload = resp.Payload
				}
				if withSibling {
					if errRun != nil || !ok || string(payload) != "ok-b" {
						t.Fatalf("result = (%q, %v, %v), want the next paid candidate to serve", payload, ok, errRun)
					}
				} else if ok || !isAntigravityValidationRequiredError(errRun) {
					t.Fatalf("result = (%v, %v), want the validation response when no candidate is left", ok, errRun)
				}
				held, _ := manager.GetByID(authAID)
				if held == nil || held.StatusMessage != antigravityValidationHoldStatus {
					t.Fatalf("account A StatusMessage = %v, want the validation hold", held)
				}
			})
		}
	}
}

func TestAntigravityPaidCreditsKeepHardQuotaDeadlineAfterRateLimit(t *testing.T) {
	const model, exhausted, sibling = "claude-sonnet-4-6", "ag-hard-quota-a", "ag-hard-quota-b"
	manager := newAGStrikeCreditsManager(t, model, exhausted, sibling)
	store := &agQuotaMemoryStore{}
	manager.SetCooldownStateStore(store)
	inFlight := manager.nextExecutionSeq()
	agStrikeResult(manager, exhausted, model, http.StatusTooManyRequests, agStrikeQuota, time.Hour, nil)
	hardDeadline := agQuotaState(t, manager, exhausted, model).Quota.NextRecoverAt
	agStrikeResult(manager, exhausted, model, http.StatusTooManyRequests, agStrikeRateLimit429, 10*time.Minute,
		func(r *Result) { r.ExecutionSeq = inFlight })
	agStrikeResult(manager, sibling, model, http.StatusServiceUnavailable, agStrikeCapacity503, time.Second, nil)

	state := agQuotaState(t, manager, exhausted, model)
	if !state.Quota.NextRecoverAt.Equal(hardDeadline) ||
		!isAntigravityOwnCreditsQuota429(state.LastError, antigravityCreditsRetryHintFromError(state.LastError)) {
		t.Fatalf("fixture: wanted retained quota deadline with a credits-eligible latest error, got %+v", state)
	}
	ctx := context.Background()
	candidates, errCandidates := manager.findAllAntigravityCreditsCandidateAuths(ctx, model, cliproxyexecutor.Options{})
	if errCandidates != nil || len(candidates) != 1 || candidates[0].auth.ID != sibling {
		t.Errorf("credits candidates = %v (%v), want only the healthy credits lane on %s", candidates, errCandidates, sibling)
	}
	auth, _ := manager.GetByID(exhausted)
	live := manager.withAntigravityModelState(ctx, auth)
	if CheckAntigravityDirectCreditsModel(live, auth, model, time.Now()) == nil ||
		CheckAntigravityTargetModel(live, auth, model, time.Now(), true) == nil {
		t.Error("live paid admission accepted an active hard-quota hold")
	}
	if !antigravityCreditsAllowsModelState(auth, state, hardDeadline) {
		t.Error("expired hard-quota hold still blocks paid admission")
	}

	restored := NewManager(nil, &FillFirstSelector{}, nil)
	restored.SetCooldownStateStore(store)
	if _, err := restored.Register(ctx, agQuotaAuth(exhausted, nil)); err != nil {
		t.Fatal(err)
	}
	if err := restored.RestoreCooldownStates(ctx); err != nil {
		t.Fatal(err)
	}
	auth, _ = restored.GetByID(exhausted)
	if antigravityCreditsAllowsModelState(auth, auth.ModelStates[model], time.Now()) {
		t.Error("restoring the cooldown lost the hard-quota hold")
	}
}
