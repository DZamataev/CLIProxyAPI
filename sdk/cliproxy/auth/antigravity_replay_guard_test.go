package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/google/uuid"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type replayGuardMode int

const (
	// replayBusiness429: the business request reached Google and was refused.
	replayBusiness429 replayGuardMode = iota
	// replayOAuth429: Google was reached before the business send (token, project discovery).
	replayOAuth429
	// replayLocal429: refused before any upstream contact.
	replayLocal429
	// replayBusinessThenToken429: the business send happened, then a token refresh got 429.
	replayBusinessThenToken429
	replayOK
)

type replayGuardCredentialErr struct{ replayGuardStatusErr }

func (replayGuardCredentialErr) IsCredentialScoped() bool { return true }

type replayGuardStatusErr struct{ retryAfter time.Duration }

func (e replayGuardStatusErr) Error() string {
	return `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"Resource has been exhausted"}}`
}
func (e replayGuardStatusErr) StatusCode() int { return http.StatusTooManyRequests }
func (e replayGuardStatusErr) RetryAfter() *time.Duration {
	d := e.retryAfter
	return &d
}

type replayGuardExecutor struct {
	mu                sync.Mutex
	modes             map[string]replayGuardMode
	firstChunk        bool
	calls             int
	continuationOwner string
	order             []string
	// afterBusiness429 runs when an account answers with a business 429.
	afterBusiness429 func()
}

func (*replayGuardExecutor) Identifier() string                      { return "antigravity" }
func (*replayGuardExecutor) ReportsAntigravityBusinessAttempt() bool { return true }

func (e *replayGuardExecutor) ContinuationAuth(req cliproxyexecutor.Request, _ cliproxyexecutor.Options) string {
	if bytes.Contains(req.Payload, []byte("continuation")) {
		return e.continuationOwner
	}
	return ""
}

func (e *replayGuardExecutor) outcome(ctx context.Context, auth *Auth) error {
	e.mu.Lock()
	e.calls++
	e.order = append(e.order, auth.ID)
	mode := e.modes[auth.ID]
	e.mu.Unlock()
	switch mode {
	case replayLocal429:
		return replayGuardStatusErr{retryAfter: 30 * time.Second}
	case replayOAuth429:
		cliproxyexecutor.MarkUpstreamAttempt(ctx)
		return replayGuardStatusErr{retryAfter: 30 * time.Second}
	}
	cliproxyexecutor.MarkUpstreamAttempt(ctx)
	RecordAntigravityBusinessExecutionAttempt(ctx, auth.ID)
	switch mode {
	case replayBusiness429:
		if e.afterBusiness429 != nil {
			e.afterBusiness429()
		}
		return replayGuardStatusErr{retryAfter: 30 * time.Second}
	case replayBusinessThenToken429:
		return replayGuardCredentialErr{replayGuardStatusErr{retryAfter: 30 * time.Second}}
	}
	return nil
}

func (e *replayGuardExecutor) Calls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls
}

func (e *replayGuardExecutor) Execute(ctx context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	if err := e.outcome(ctx, auth); err != nil {
		return cliproxyexecutor.Response{}, err
	}
	return cliproxyexecutor.Response{Payload: []byte(`{"ok":true}`)}, nil
}

func (e *replayGuardExecutor) ExecuteStream(ctx context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	chunks := make(chan cliproxyexecutor.StreamChunk, 1)
	if err := e.outcome(ctx, auth); err != nil {
		if !e.firstChunk {
			return nil, err
		}
		chunks <- cliproxyexecutor.StreamChunk{Err: err}
	} else {
		chunks <- cliproxyexecutor.StreamChunk{Payload: []byte("data: {}\n\n")}
	}
	close(chunks)
	return &cliproxyexecutor.StreamResult{Chunks: chunks}, nil
}

func (e *replayGuardExecutor) CountTokens(ctx context.Context, auth *Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return e.Execute(ctx, auth, req, opts)
}

func (*replayGuardExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) { return auth, nil }

func (*replayGuardExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, errors.New("not implemented")
}

func newReplayGuardManager(t *testing.T, exec *replayGuardExecutor, model string, authIDs ...string) *Manager {
	t.Helper()
	manager := NewManager(nil, nil, nil)
	manager.SetRetryConfig(0, 0, 0)
	manager.RegisterExecutor(exec)
	for _, authID := range authIDs {
		auth := &Auth{
			ID:         authID,
			Provider:   "antigravity",
			Attributes: map[string]string{"auth_kind": "oauth"},
			Metadata:   map[string]any{"access_token": "access-" + authID, "refresh_token": "refresh-" + authID},
		}
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatalf("Register(%s): %v", authID, errRegister)
		}
		registry.GetGlobalRegistry().RegisterClient(authID, "antigravity", []*registry.ModelInfo{{ID: model}})
	}
	t.Cleanup(func() {
		for _, authID := range authIDs {
			registry.GetGlobalRegistry().UnregisterClient(authID)
		}
	})
	return manager
}

func replayGuardIDs(prefix string) (string, string, string) {
	suffix := uuid.NewString()
	return prefix + "-model-" + suffix, prefix + "-a-" + suffix, prefix + "-b-" + suffix
}

// drainReplayStream returns the error a client sees before any payload.
func drainReplayStream(result *cliproxyexecutor.StreamResult, err error) error {
	if err != nil || result == nil {
		return err
	}
	for chunk := range result.Chunks {
		if chunk.Err != nil {
			return chunk.Err
		}
	}
	return nil
}

func TestAntigravityReplayEvidence_PoolWideBusiness429(t *testing.T) {
	for _, tc := range []struct {
		name       string
		firstChunk bool
		run        func(context.Context, *Manager, string) error
	}{
		{name: "execute", run: func(ctx context.Context, m *Manager, model string) error {
			_, err := m.Execute(ctx, []string{"antigravity"}, cliproxyexecutor.Request{Model: model, Payload: []byte(`{"q":1}`)}, cliproxyexecutor.Options{})
			return err
		}},
		{name: "stream start error", run: func(ctx context.Context, m *Manager, model string) error {
			return drainReplayStream(m.ExecuteStream(ctx, []string{"antigravity"}, cliproxyexecutor.Request{Model: model, Payload: []byte(`{"q":1}`)}, cliproxyexecutor.Options{Stream: true}))
		}},
		{name: "stream first chunk", firstChunk: true, run: func(ctx context.Context, m *Manager, model string) error {
			return drainReplayStream(m.ExecuteStream(ctx, []string{"antigravity"}, cliproxyexecutor.Request{Model: model, Payload: []byte(`{"q":1}`)}, cliproxyexecutor.Options{Stream: true}))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model, authA, authB := replayGuardIDs("replay-pool")
			exec := &replayGuardExecutor{modes: map[string]replayGuardMode{authA: replayBusiness429, authB: replayBusiness429}, firstChunk: tc.firstChunk}
			manager := newReplayGuardManager(t, exec, model, authA, authB)
			ctx, call := WithAntigravityReplayCall(context.Background())
			err := tc.run(ctx, manager, model)
			if statusCodeFromError(err) != http.StatusTooManyRequests {
				t.Fatalf("error = %v, want 429", err)
			}
			if exec.Calls() != 2 {
				t.Fatalf("executor calls = %d, want 2", exec.Calls())
			}
			// The pool-cooldown wrapper around a real business 429 still counts.
			var marker interface{ IsModelCooldown() bool }
			if !errors.As(err, &marker) || !marker.IsModelCooldown() {
				t.Fatalf("error %v is not cooldown-wrapped; the test lost its cooldown-wrapped case", err)
			}
			evidence := call.Evidence()
			if evidence == nil {
				t.Fatal("no replay evidence for a pool-wide business 429")
			}
			// The hint travels as a trusted deadline, so a few microseconds have passed.
			if evidence.retryAfter == nil || antigravityReplayWindow(time.Hour, evidence.retryAfter) != 30*time.Second {
				t.Fatalf("evidence retryAfter = %v, want the upstream 30s", evidence.retryAfter)
			}
		})
	}
}

func TestAntigravityReplayEvidence_NotRecorded(t *testing.T) {
	for _, tc := range []struct {
		name       string
		modeA      replayGuardMode
		modeB      replayGuardMode
		maxCreds   int
		providers  []string
		payload    string
		pinA       bool
		count      bool
		single     bool
		wantStatus int
	}{
		{name: "429 then 200 failover", modeA: replayBusiness429, modeB: replayOK},
		{name: "retry cap leaves a healthy untried sibling", modeA: replayBusiness429, modeB: replayBusiness429, maxCreds: 1, wantStatus: http.StatusTooManyRequests},
		{name: "oauth or project discovery 429", modeA: replayOAuth429, modeB: replayOAuth429, wantStatus: http.StatusTooManyRequests},
		{name: "local 429 before upstream", modeA: replayLocal429, modeB: replayLocal429, wantStatus: http.StatusTooManyRequests},
		{name: "token 429 after the business send", modeA: replayBusinessThenToken429, modeB: replayBusinessThenToken429, wantStatus: http.StatusTooManyRequests},
		{name: "mixed providers", modeA: replayBusiness429, modeB: replayBusiness429, providers: []string{"antigravity", "claude"}, wantStatus: http.StatusTooManyRequests},
		{name: "pinned auth", modeA: replayBusiness429, pinA: true, single: true, wantStatus: http.StatusTooManyRequests},
		{name: "continuation turn", modeA: replayBusiness429, payload: `{"continuation":"x"}`, single: true, wantStatus: http.StatusTooManyRequests},
		{name: "count tokens", modeA: replayBusiness429, modeB: replayBusiness429, count: true, wantStatus: http.StatusTooManyRequests},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model, authA, authB := replayGuardIDs("replay-none")
			exec := &replayGuardExecutor{modes: map[string]replayGuardMode{authA: tc.modeA, authB: tc.modeB}, continuationOwner: authA}
			ids := []string{authA, authB}
			if tc.single {
				ids = ids[:1]
			}
			manager := newReplayGuardManager(t, exec, model, ids...)
			if tc.maxCreds > 0 {
				manager.SetRetryConfig(0, 0, tc.maxCreds)
			}
			providers := tc.providers
			if providers == nil {
				providers = []string{"antigravity"}
			}
			payload := tc.payload
			if payload == "" {
				payload = `{"q":1}`
			}
			opts := cliproxyexecutor.Options{}
			if tc.pinA {
				opts.Metadata = map[string]any{cliproxyexecutor.PinnedAuthMetadataKey: authA}
			}
			ctx, call := WithAntigravityReplayCall(context.Background())
			req := cliproxyexecutor.Request{Model: model, Payload: []byte(payload)}
			var err error
			if tc.count {
				_, err = manager.ExecuteCount(ctx, providers, req, opts)
			} else {
				_, err = manager.Execute(ctx, providers, req, opts)
			}
			if got := statusCodeFromError(err); got != tc.wantStatus && !(tc.wantStatus == 0 && err == nil) {
				t.Fatalf("error = %v (status %d), want status %d", err, got, tc.wantStatus)
			}
			if call.Evidence() != nil {
				t.Fatalf("replay evidence recorded for %s", tc.name)
			}
		})
	}
}

func TestAntigravityReplayEvidence_CredentialBoundRequestNotRecorded(t *testing.T) {
	// One account: the business 429 reaches the normal final exit, but the request was
	// bound to that account, not refused by the pool.
	bound := []byte(`{"contents":[{"role":"model","parts":[{"text":"x","signature":"real-bound-sig"}]}]}`)
	if !IsAntigravityCredentialBoundRequest("", bound) {
		t.Fatal("test payload is not credential bound")
	}
	for _, tc := range []struct {
		name    string
		payload []byte
		opts    cliproxyexecutor.Options
	}{
		{name: "native unscrubbable signature", payload: bound},
		{name: "bound material added by the after-auth interceptor", payload: []byte(`{"q":1}`), opts: cliproxyexecutor.Options{
			RequestAfterAuthInterceptor: func(context.Context, cliproxyexecutor.RequestAfterAuthInterceptRequest) cliproxyexecutor.RequestAfterAuthInterceptResponse {
				return cliproxyexecutor.RequestAfterAuthInterceptResponse{Body: bound}
			},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model, authA, _ := replayGuardIDs("replay-bound")
			exec := &replayGuardExecutor{modes: map[string]replayGuardMode{authA: replayBusiness429}}
			manager := newReplayGuardManager(t, exec, model, authA)
			ctx, call := WithAntigravityReplayCall(context.Background())
			_, err := manager.Execute(ctx, []string{"antigravity"}, cliproxyexecutor.Request{Model: model, Payload: tc.payload}, tc.opts)
			if statusCodeFromError(err) != http.StatusTooManyRequests || exec.Calls() != 1 {
				t.Fatalf("error = %v, calls = %d; want one business 429", err, exec.Calls())
			}
			if call.Evidence() != nil {
				t.Fatal("a credential-bound request produced replay evidence")
			}
		})
	}
}

func TestAntigravityReplayEvidence_LocallyRefusedAccountThatRecoveredBlocksRecording(t *testing.T) {
	// B is selected first and refused locally (no business send); A then gets the final
	// business 429, by which time B has recovered. B never saw the request, so the
	// pool did not refuse it.
	model, authA, authB := replayGuardIDs("replay-recovered")
	exec := &replayGuardExecutor{modes: map[string]replayGuardMode{authA: replayBusiness429, authB: replayLocal429}}
	manager := newReplayGuardManager(t, exec, model)
	for id, priority := range map[string]string{authA: "0", authB: "1"} {
		auth := &Auth{ID: id, Provider: "antigravity", Attributes: map[string]string{"auth_kind": "oauth", "priority": priority}, Metadata: map[string]any{"access_token": "access-" + id}}
		if _, err := manager.Register(context.Background(), auth); err != nil {
			t.Fatalf("Register(%s): %v", id, err)
		}
		registry.GetGlobalRegistry().RegisterClient(id, "antigravity", []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
	}
	exec.afterBusiness429 = func() {
		if _, _, err := manager.ResetQuota(context.Background(), authB); err != nil {
			t.Errorf("ResetQuota(B): %v", err)
		}
	}
	ctx, call := WithAntigravityReplayCall(context.Background())
	_, err := manager.Execute(ctx, []string{"antigravity"}, cliproxyexecutor.Request{Model: model, Payload: []byte(`{"q":1}`)}, cliproxyexecutor.Options{})
	if statusCodeFromError(err) != http.StatusTooManyRequests {
		t.Fatalf("error = %v, want 429", err)
	}
	if len(exec.order) != 2 || exec.order[0] != authB || exec.order[1] != authA {
		t.Fatalf("attempt order = %v, want B (local refusal) then A (business 429)", exec.order)
	}
	if call.Evidence() != nil {
		t.Fatal("replay evidence recorded although B never sent the request and is healthy again")
	}
}

func TestAntigravityReplayEvidence_FinalOAuth429AfterBusiness429NotRecorded(t *testing.T) {
	// A sends the request and gets a business 429; B then fails on its token with 429,
	// and that OAuth 429 is what the client sees: not a business answer.
	model, authA, authB := replayGuardIDs("replay-mixed")
	exec := &replayGuardExecutor{modes: map[string]replayGuardMode{authA: replayBusiness429, authB: replayOAuth429}}
	manager := newReplayGuardManager(t, exec, model)
	for id, priority := range map[string]string{authA: "1", authB: "0"} {
		auth := &Auth{ID: id, Provider: "antigravity", Attributes: map[string]string{"auth_kind": "oauth", "priority": priority}, Metadata: map[string]any{"access_token": "access-" + id}}
		if _, err := manager.Register(context.Background(), auth); err != nil {
			t.Fatalf("Register(%s): %v", id, err)
		}
		registry.GetGlobalRegistry().RegisterClient(id, "antigravity", []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
	}
	ctx, call := WithAntigravityReplayCall(context.Background())
	_, err := manager.Execute(ctx, []string{"antigravity"}, cliproxyexecutor.Request{Model: model, Payload: []byte(`{"q":1}`)}, cliproxyexecutor.Options{})
	if statusCodeFromError(err) != http.StatusTooManyRequests {
		t.Fatalf("error = %v, want 429", err)
	}
	if len(exec.order) != 2 || exec.order[0] != authA || exec.order[1] != authB {
		t.Fatalf("attempt order = %v, want A (business 429) then B (OAuth 429)", exec.order)
	}
	if call.Evidence() != nil {
		t.Fatal("a final OAuth 429 produced replay evidence because another attempt had sent the request")
	}
}

func TestAntigravityReplayEvidence_PurelyLocalCooldown(t *testing.T) {
	model, authA, authB := replayGuardIDs("replay-local")
	exec := &replayGuardExecutor{modes: map[string]replayGuardMode{authA: replayBusiness429, authB: replayBusiness429}}
	manager := newReplayGuardManager(t, exec, model, authA, authB)
	req := cliproxyexecutor.Request{Model: model, Payload: []byte(`{"q":1}`)}
	if _, err := manager.Execute(context.Background(), []string{"antigravity"}, req, cliproxyexecutor.Options{}); err == nil {
		t.Fatal("cooling request succeeded")
	}
	calls := exec.Calls()

	ctx, call := WithAntigravityReplayCall(context.Background())
	_, err := manager.Execute(ctx, []string{"antigravity"}, req, cliproxyexecutor.Options{})
	if statusCodeFromError(err) != http.StatusTooManyRequests {
		t.Fatalf("error = %v, want local cooldown 429", err)
	}
	if exec.Calls() != calls {
		t.Fatal("executor called although the pool was already cooling")
	}
	if call.Evidence() != nil {
		t.Fatal("a purely local cooldown 429 produced replay evidence")
	}
	if !call.EndedOnLocalCooldown() {
		t.Fatal("EndedOnLocalCooldown = false for a purely local cooldown 429")
	}
}

func TestAntigravityReplayGuardWindow_Config(t *testing.T) {
	if got := NewManager(nil, nil, nil).AntigravityReplayGuardWindow(); got != 0 {
		t.Fatalf("window without config = %s, want 0 (off)", got)
	}
	for _, tc := range []struct {
		raw         string
		want        time.Duration
		wantWarning bool
	}{
		{raw: "", want: 0},
		{raw: "0", want: 0},
		{raw: "off", want: 0},
		{raw: "60s", want: 60 * time.Second},
		{raw: "5s", want: 10 * time.Second, wantWarning: true},
		{raw: "bogus", want: 0, wantWarning: true},
		{raw: "-1m", want: 0, wantWarning: true},
	} {
		manager := NewManager(nil, nil, nil)
		manager.SetConfig(&internalconfig.Config{Antigravity: internalconfig.AntigravityConfig{ReplayGuardWindow: tc.raw}})
		if got := manager.AntigravityReplayGuardWindow(); got != tc.want {
			t.Fatalf("replay-guard-window %q = %s, want %s", tc.raw, got, tc.want)
		}
		if _, warning := (internalconfig.AntigravityConfig{ReplayGuardWindow: tc.raw}).ReplayGuardWindowDuration(); (warning != "") != tc.wantWarning {
			t.Fatalf("replay-guard-window %q warning = %q, want warning %v", tc.raw, warning, tc.wantWarning)
		}
	}
}

func TestAntigravityReplayWindow_Clamp(t *testing.T) {
	d := func(v time.Duration) *time.Duration { return &v }
	for _, tc := range []struct {
		configured time.Duration
		hint       *time.Duration
		want       time.Duration
	}{
		{configured: time.Minute, hint: nil, want: time.Minute},
		{configured: time.Minute, hint: d(3200 * time.Millisecond), want: 10 * time.Second},
		{configured: time.Minute, hint: d(25100 * time.Millisecond), want: 26 * time.Second},
		{configured: time.Minute, hint: d(2 * time.Hour), want: time.Minute},
		{configured: 10 * time.Second, hint: d(time.Second), want: 10 * time.Second},
	} {
		if got := antigravityReplayWindow(tc.configured, tc.hint); got != tc.want {
			t.Fatalf("window(%s, %v) = %s, want %s", tc.configured, tc.hint, got, tc.want)
		}
	}
}

type replayFakeClock struct{ now time.Time }

func (c *replayFakeClock) Now() time.Time { return c.now }

func TestAntigravityReplayGuard_StoreExpiryAndHitLogging(t *testing.T) {
	clock := &replayFakeClock{now: time.Unix(1_700_000_000, 0)}
	guard := NewAntigravityReplayGuard(clock.Now)
	retry := 20 * time.Second
	guard.Record("k", time.Minute, nil)
	guard.Record("k", 0, &AntigravityReplayEvidence{})
	if _, _, hit := guard.Check("k"); hit {
		t.Fatal("nil evidence or a disabled window recorded a key")
	}
	guard.Record("k", time.Minute, &AntigravityReplayEvidence{retryAfter: &retry})
	clock.now = clock.now.Add(5 * time.Second)
	remaining, firstHit, hit := guard.Check("k")
	if !hit || !firstHit || remaining != 15*time.Second {
		t.Fatalf("Check = (%s, %v, %v), want (15s, true, true)", remaining, firstHit, hit)
	}
	if _, firstHit, hit = guard.Check("k"); !hit || firstHit {
		t.Fatalf("second Check firstHit = %v, hit = %v; want one log line per key per window", firstHit, hit)
	}
	// A concurrent refusal of the same request records again: still one log line per window.
	guard.Record("k", time.Minute, &AntigravityReplayEvidence{retryAfter: &retry})
	if _, firstHit, hit = guard.Check("k"); !hit || firstHit {
		t.Fatalf("Check after a repeated Record firstHit = %v, hit = %v; want the hit log kept off", firstHit, hit)
	}
	clock.now = clock.now.Add(20 * time.Second)
	if _, _, hit = guard.Check("k"); hit {
		t.Fatal("key still guarded after its window expired")
	}
}

func TestAntigravityReplayGuard_StoreIsBounded(t *testing.T) {
	clock := &replayFakeClock{now: time.Unix(1_700_000_000, 0)}
	guard := NewAntigravityReplayGuard(clock.Now)
	for i := 0; i < antigravityReplayGuardMaxEntries+10; i++ {
		guard.Record(fmt.Sprintf("k%d", i), time.Minute, &AntigravityReplayEvidence{})
		clock.now = clock.now.Add(time.Millisecond)
	}
	if got := len(guard.entries); got != antigravityReplayGuardMaxEntries {
		t.Fatalf("entries = %d, want %d", got, antigravityReplayGuardMaxEntries)
	}
	if _, _, hit := guard.Check("k0"); hit {
		t.Fatal("oldest entry survived the bound")
	}
	if _, _, hit := guard.Check(fmt.Sprintf("k%d", antigravityReplayGuardMaxEntries+9)); !hit {
		t.Fatal("newest entry was evicted")
	}
}

func TestAntigravityReplayKey_FieldsAreDistinct(t *testing.T) {
	base := AntigravityReplayKey("caller", "execute", "openai", "/v1/chat/completions", "", "gemini-3-pro", "openai", []byte(`{"q":1}`))
	variants := map[string]string{
		"caller":    AntigravityReplayKey("other", "execute", "openai", "/v1/chat/completions", "", "gemini-3-pro", "openai", []byte(`{"q":1}`)),
		"operation": AntigravityReplayKey("caller", "stream", "openai", "/v1/chat/completions", "", "gemini-3-pro", "openai", []byte(`{"q":1}`)),
		"protocol":  AntigravityReplayKey("caller", "execute", "claude", "/v1/chat/completions", "", "gemini-3-pro", "openai", []byte(`{"q":1}`)),
		"path":      AntigravityReplayKey("caller", "execute", "openai", "/v1/responses", "", "gemini-3-pro", "openai", []byte(`{"q":1}`)),
		"alt":       AntigravityReplayKey("caller", "execute", "openai", "/v1/chat/completions", "sse", "gemini-3-pro", "openai", []byte(`{"q":1}`)),
		"model":     AntigravityReplayKey("caller", "execute", "openai", "/v1/chat/completions", "", "gemini-3-flash", "openai", []byte(`{"q":1}`)),
		"format":    AntigravityReplayKey("caller", "execute", "openai", "/v1/chat/completions", "", "gemini-3-pro", "claude", []byte(`{"q":1}`)),
		"payload":   AntigravityReplayKey("caller", "execute", "openai", "/v1/chat/completions", "", "gemini-3-pro", "openai", []byte(`{"q":2}`)),
		"delimiter": AntigravityReplayKey("calle", "rexecute", "openai", "/v1/chat/completions", "", "gemini-3-pro", "openai", []byte(`{"q":1}`)),
	}
	for name, key := range variants {
		if key == base {
			t.Fatalf("%s change kept the same key", name)
		}
	}
	if base != AntigravityReplayKey("caller", "execute", "openai", "/v1/chat/completions", "", "gemini-3-pro", "openai", []byte(`{"q":1}`)) {
		t.Fatal("identical requests produced different keys")
	}
}

func TestAntigravityReplayGuardError_LocalTooManyRequests(t *testing.T) {
	err := NewAntigravityReplayGuardError(12300 * time.Millisecond)
	if statusCodeFromError(err) != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", statusCodeFromError(err))
	}
	if got := SafeResponseHeaders(err).Get("Retry-After"); got != "13" {
		t.Fatalf("Retry-After = %q, want whole remaining seconds 13", got)
	}
	body := []byte(err.Error())
	if !ojson.ValidBytes(body) {
		t.Fatalf("error body %s is not valid JSON", body)
	}
	if got := ojson.GetBytes(body, "error.code").String(); got != AntigravityReplayGuardErrorCode {
		t.Fatalf("error.code = %q, want %s", got, AntigravityReplayGuardErrorCode)
	}
	if got := ojson.GetBytes(body, "error.reset_seconds").Int(); got != 13 {
		t.Fatalf("error.reset_seconds = %d, want 13", got)
	}
}
