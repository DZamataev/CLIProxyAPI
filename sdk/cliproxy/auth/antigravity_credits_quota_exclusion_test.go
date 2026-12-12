package auth

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"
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
