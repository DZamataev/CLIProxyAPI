package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

type replayGuardQuotaErr struct{}

func (replayGuardQuotaErr) Error() string {
	return `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"Resource has been exhausted"}}`
}
func (replayGuardQuotaErr) StatusCode() int { return http.StatusTooManyRequests }
func (replayGuardQuotaErr) RetryAfter() *time.Duration {
	d := 30 * time.Second
	return &d
}

// replayGuardAntigravityExecutor answers like the real Antigravity executor: it
// reports the business send, then Google refuses the first fail429 calls with 429.
type replayGuardAntigravityExecutor struct {
	mu         sync.Mutex
	calls      int
	fail429    int
	firstChunk bool
	// afterOutput sends a payload first and the 429 only afterwards.
	afterOutput bool
}

func (*replayGuardAntigravityExecutor) Identifier() string                      { return "antigravity" }
func (*replayGuardAntigravityExecutor) ReportsAntigravityBusinessAttempt() bool { return true }

func (e *replayGuardAntigravityExecutor) send(ctx context.Context, auth *coreauth.Auth) error {
	e.mu.Lock()
	e.calls++
	call := e.calls
	e.mu.Unlock()
	coreexecutor.MarkUpstreamAttempt(ctx)
	coreauth.RecordAntigravityBusinessExecutionAttempt(ctx, auth.ID)
	if call <= e.fail429 {
		return replayGuardQuotaErr{}
	}
	return nil
}

func (e *replayGuardAntigravityExecutor) Calls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls
}

func (e *replayGuardAntigravityExecutor) Execute(ctx context.Context, auth *coreauth.Auth, _ coreexecutor.Request, _ coreexecutor.Options) (coreexecutor.Response, error) {
	if err := e.send(ctx, auth); err != nil {
		return coreexecutor.Response{}, err
	}
	return coreexecutor.Response{Payload: []byte(`{"ok":true}`)}, nil
}

func (e *replayGuardAntigravityExecutor) ExecuteStream(ctx context.Context, auth *coreauth.Auth, _ coreexecutor.Request, _ coreexecutor.Options) (*coreexecutor.StreamResult, error) {
	chunks := make(chan coreexecutor.StreamChunk, 2)
	err := e.send(ctx, auth)
	switch {
	case e.afterOutput:
		chunks <- coreexecutor.StreamChunk{Payload: []byte("partial")}
		chunks <- coreexecutor.StreamChunk{Err: replayGuardQuotaErr{}}
	case err != nil && !e.firstChunk:
		return nil, err
	case err != nil:
		chunks <- coreexecutor.StreamChunk{Err: err}
	default:
		chunks <- coreexecutor.StreamChunk{Payload: []byte("ok")}
	}
	close(chunks)
	return &coreexecutor.StreamResult{Chunks: chunks}, nil
}

func (e *replayGuardAntigravityExecutor) CountTokens(ctx context.Context, auth *coreauth.Auth, req coreexecutor.Request, opts coreexecutor.Options) (coreexecutor.Response, error) {
	return e.Execute(ctx, auth, req, opts)
}

func (*replayGuardAntigravityExecutor) Refresh(_ context.Context, auth *coreauth.Auth) (*coreauth.Auth, error) {
	return auth, nil
}

func (*replayGuardAntigravityExecutor) HttpRequest(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
	return nil, errors.New("not implemented")
}

type replayGuardClock struct{ now time.Time }

func (c *replayGuardClock) Now() time.Time { return c.now }

type replayGuardFixture struct {
	handler *BaseAPIHandler
	exec    *replayGuardAntigravityExecutor
	clock   *replayGuardClock
	model   string
	model2  string
}

func newReplayGuardFixture(t *testing.T, exec *replayGuardAntigravityExecutor, cfg *internalconfig.Config, bootstrapRetries int) *replayGuardFixture {
	t.Helper()
	suffix := uuid.NewString()
	model, model2 := "replay-model-"+suffix, "replay-model2-"+suffix
	manager := coreauth.NewManager(nil, nil, nil)
	manager.SetRetryConfig(0, 0, 0)
	manager.SetConfig(cfg)
	manager.RegisterExecutor(exec)
	for _, id := range []string{"replay-a-" + suffix, "replay-b-" + suffix} {
		auth := &coreauth.Auth{ID: id, Provider: "antigravity", Status: coreauth.StatusActive, Attributes: map[string]string{"auth_kind": "oauth"}, Metadata: map[string]any{"access_token": "t-" + id}}
		if _, err := manager.Register(context.Background(), auth); err != nil {
			t.Fatalf("Register(%s): %v", id, err)
		}
		registry.GetGlobalRegistry().RegisterClient(id, "antigravity", []*registry.ModelInfo{{ID: model}, {ID: model2}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
	}
	handler := NewBaseAPIHandlers(&sdkconfig.SDKConfig{Streaming: sdkconfig.StreamingConfig{BootstrapRetries: bootstrapRetries}}, manager)
	clock := &replayGuardClock{now: time.Unix(1_700_000_000, 0)}
	handler.replayGuard = coreauth.NewAntigravityReplayGuard(clock.Now)
	return &replayGuardFixture{handler: handler, exec: exec, clock: clock, model: model, model2: model2}
}

func replayGuardConfig(window string) *internalconfig.Config {
	return &internalconfig.Config{Antigravity: internalconfig.AntigravityConfig{ReplayGuardWindow: window}}
}

func replayGuardRequestContext(apiKey, path string) context.Context {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, path, nil)
	if apiKey != "" {
		c.Set("userApiKey", apiKey)
	}
	return context.WithValue(context.Background(), "gin", c)
}

func isReplayGuardHit(msg *interfaces.ErrorMessage) bool {
	return msg != nil && msg.Error != nil && strings.Contains(msg.Error.Error(), coreauth.AntigravityReplayGuardErrorCode)
}

func (f *replayGuardFixture) unary(ctx context.Context, model, body string) *interfaces.ErrorMessage {
	_, _, msg := f.handler.ExecuteWithAuthManager(ctx, "openai", model, []byte(body), "")
	return msg
}

// stream returns the payload and the error the client receives.
func (f *replayGuardFixture) stream(ctx context.Context, model, body string) (string, *interfaces.ErrorMessage) {
	dataChan, _, errChan := f.handler.ExecuteStreamWithAuthManager(ctx, "openai", model, []byte(body), "")
	var got strings.Builder
	if dataChan != nil {
		for chunk := range dataChan {
			got.Write(chunk)
		}
	}
	var msg *interfaces.ErrorMessage
	for m := range errChan {
		if m != nil {
			msg = m
		}
	}
	return got.String(), msg
}

func TestAntigravityReplayGuard_UnaryRepeatAfterPoolWide429(t *testing.T) {
	f := newReplayGuardFixture(t, &replayGuardAntigravityExecutor{fail429: 1 << 30}, replayGuardConfig("60s"), 0)
	ctx := replayGuardRequestContext("client-1", "/v1/chat/completions")
	body := `{"messages":[{"role":"user","content":"hi"}]}`

	first := f.unary(ctx, f.model, body)
	if first == nil || first.StatusCode != http.StatusTooManyRequests || isReplayGuardHit(first) {
		t.Fatalf("first request = %+v, want the upstream 429", first)
	}
	calls := f.exec.Calls()

	repeat := f.unary(ctx, f.model, body)
	if !isReplayGuardHit(repeat) || repeat.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("identical repeat = %+v, want a local antigravity_replay_guard 429", repeat)
	}
	if f.exec.Calls() != calls {
		t.Fatal("the executor ran for a guarded repeat")
	}
	if got := coreauth.SafeResponseHeaders(repeat.Error).Get("Retry-After"); got != "30" {
		t.Fatalf("Retry-After = %q, want the upstream 30s", got)
	}

	// Any difference in caller, body, model, operation or route passes the guard.
	if msg := f.unary(replayGuardRequestContext("client-2", "/v1/chat/completions"), f.model, body); isReplayGuardHit(msg) {
		t.Fatal("another caller was guarded")
	}
	if msg := f.unary(ctx, f.model, `{"messages":[{"role":"user","content":"other"}]}`); isReplayGuardHit(msg) {
		t.Fatal("another body was guarded")
	}
	if msg := f.unary(ctx, f.model2, body); isReplayGuardHit(msg) {
		t.Fatal("another model was guarded")
	}
	if _, msg := f.stream(ctx, f.model, body); isReplayGuardHit(msg) {
		t.Fatal("the stream operation was guarded by a unary refusal")
	}
	if msg := f.unary(replayGuardRequestContext("client-1", "/v1/completions"), f.model, body); isReplayGuardHit(msg) {
		t.Fatal("another route was guarded")
	}
	if _, _, msg := f.handler.ExecuteCountWithAuthManager(ctx, "openai", f.model, []byte(body), ""); isReplayGuardHit(msg) {
		t.Fatal("count-tokens was guarded")
	}

	f.clock.now = f.clock.now.Add(31 * time.Second)
	if msg := f.unary(ctx, f.model, body); isReplayGuardHit(msg) {
		t.Fatal("the repeat is still guarded after the window expired")
	}
}

func TestAntigravityReplayGuard_DisabledByDefault(t *testing.T) {
	f := newReplayGuardFixture(t, &replayGuardAntigravityExecutor{fail429: 1 << 30}, &internalconfig.Config{}, 0)
	ctx := replayGuardRequestContext("client-1", "/v1/chat/completions")
	body := `{"q":1}`
	_ = f.unary(ctx, f.model, body)
	if msg := f.unary(ctx, f.model, body); isReplayGuardHit(msg) {
		t.Fatal("the replay guard acted without replay-guard-window")
	}
}

func TestAntigravityReplayGuard_StreamRecordsPrePayload429(t *testing.T) {
	for _, tc := range []struct {
		name       string
		firstChunk bool
	}{
		{name: "start error"},
		{name: "first chunk", firstChunk: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReplayGuardFixture(t, &replayGuardAntigravityExecutor{fail429: 1 << 30, firstChunk: tc.firstChunk}, replayGuardConfig("60s"), 0)
			ctx := replayGuardRequestContext("client-1", "/v1/chat/completions")
			if _, msg := f.stream(ctx, f.model, `{"q":1}`); msg == nil || msg.StatusCode != http.StatusTooManyRequests || isReplayGuardHit(msg) {
				t.Fatalf("first stream = %+v, want the upstream 429", msg)
			}
			calls := f.exec.Calls()
			if _, msg := f.stream(ctx, f.model, `{"q":1}`); !isReplayGuardHit(msg) {
				t.Fatalf("identical stream repeat = %+v, want a replay-guard hit", msg)
			}
			if f.exec.Calls() != calls {
				t.Fatal("the executor ran for a guarded stream repeat")
			}
		})
	}
}

func TestAntigravityReplayGuard_BootstrapRetryThatRecoversIsNotSuppressed(t *testing.T) {
	// Without cooling both accounts stay selectable, so the handler's bootstrap retry
	// reaches them again after a pool-wide first-chunk 429 and succeeds.
	cfg := replayGuardConfig("60s")
	cfg.DisableCooling = true
	f := newReplayGuardFixture(t, &replayGuardAntigravityExecutor{fail429: 2, firstChunk: true}, cfg, 1)
	ctx := replayGuardRequestContext("client-1", "/v1/chat/completions")
	got, msg := f.stream(ctx, f.model, `{"q":1}`)
	if msg != nil || got != "ok" {
		t.Fatalf("stream = (%q, %+v), want the recovered payload", got, msg)
	}
	if f.exec.Calls() != 3 {
		t.Fatalf("executor calls = %d, want 2 refusals and 1 recovered retry", f.exec.Calls())
	}
	if got, msg = f.stream(ctx, f.model, `{"q":1}`); msg != nil || got != "ok" {
		t.Fatalf("repeat after a recovered request = (%q, %+v), want it served", got, msg)
	}
}

func TestAntigravityReplayGuard_BootstrapRetryEndingOnLocalCooldownRecords(t *testing.T) {
	f := newReplayGuardFixture(t, &replayGuardAntigravityExecutor{fail429: 1 << 30, firstChunk: true}, replayGuardConfig("60s"), 1)
	ctx := replayGuardRequestContext("client-1", "/v1/chat/completions")
	if _, msg := f.stream(ctx, f.model, `{"q":1}`); msg == nil || msg.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("first stream = %+v, want 429", msg)
	}
	if f.exec.Calls() != 2 {
		t.Fatalf("executor calls = %d, want 2 (the retry met only cooling accounts)", f.exec.Calls())
	}
	if _, msg := f.stream(ctx, f.model, `{"q":1}`); !isReplayGuardHit(msg) {
		t.Fatalf("repeat = %+v, want a replay-guard hit from the first attempt's evidence", msg)
	}
}

func TestAntigravityReplayGuard_NothingRecordedAfterOutput(t *testing.T) {
	f := newReplayGuardFixture(t, &replayGuardAntigravityExecutor{afterOutput: true}, replayGuardConfig("60s"), 0)
	ctx := replayGuardRequestContext("client-1", "/v1/chat/completions")
	if got, _ := f.stream(ctx, f.model, `{"q":1}`); got != "partial" {
		t.Fatalf("payload = %q, want partial output", got)
	}
	if got, msg := f.stream(ctx, f.model, `{"q":1}`); isReplayGuardHit(msg) || got != "partial" {
		t.Fatalf("repeat = (%q, %+v), want it served after a mid-stream 429", got, msg)
	}
}

func TestAntigravityReplayGuard_Bypass(t *testing.T) {
	f := newReplayGuardFixture(t, &replayGuardAntigravityExecutor{}, replayGuardConfig("60s"), 0)
	body := []byte(`{"q":1}`)
	optsFor := func(payload []byte) coreexecutor.Options {
		return coreexecutor.Options{
			OriginalRequest: payload,
			SourceFormat:    sdktranslator.FromString("openai"),
			Metadata:        map[string]any{coreexecutor.RequestPathMetadataKey: "/v1/chat/completions"},
		}
	}
	begin := func(h *BaseAPIHandler, ctx context.Context, providers []string, payload []byte, execOptions modelExecutionOptions) (*antigravityReplayGuardRequest, *interfaces.ErrorMessage) {
		return h.beginAntigravityReplayGuard(ctx, "execute", "openai", f.model, providers, coreexecutor.Request{Model: f.model, Payload: payload}, optsFor(payload), execOptions)
	}
	ctx := replayGuardRequestContext("client-1", "/v1/chat/completions")
	guarded, hit := begin(f.handler, ctx, []string{"antigravity"}, body, modelExecutionOptions{})
	if guarded == nil || hit != nil {
		t.Fatal("the control request is not covered by the guard")
	}
	guarded.record(&coreauth.AntigravityReplayEvidence{}, &interfaces.ErrorMessage{StatusCode: http.StatusTooManyRequests})
	if _, hit = begin(f.handler, ctx, []string{"antigravity"}, body, modelExecutionOptions{}); hit == nil {
		t.Fatal("the control repeat was not guarded")
	}

	homeManager := coreauth.NewManager(nil, nil, nil)
	homeCfg := replayGuardConfig("60s")
	homeCfg.Home.Enabled = true
	homeManager.SetConfig(homeCfg)
	homeHandler := NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, homeManager)
	homeHandler.replayGuard = f.handler.replayGuard

	keepalive := []byte(`{"labels":{"prompt_cache_keep_alive":"true"}}`)

	for _, tc := range []struct {
		name        string
		handler     *BaseAPIHandler
		ctx         context.Context
		providers   []string
		payload     []byte
		execOptions modelExecutionOptions
	}{
		{name: "home", handler: homeHandler, ctx: ctx},
		{name: "mixed providers", ctx: ctx, providers: []string{"antigravity", "claude"}},
		{name: "pinned auth", ctx: WithPinnedAuthID(ctx, "replay-a")},
		{name: "excluded accounts", ctx: WithExcludedAuthIDs(ctx, []string{"replay-a"})},
		{name: "websocket", ctx: coreexecutor.WithDownstreamWebsocket(ctx)},
		{name: "no caller scope", ctx: replayGuardRequestContext("", "/v1/chat/completions")},
		{name: "internal source", ctx: ctx, execOptions: modelExecutionOptions{InternalSource: true}},
		{name: "explicit caller scope", ctx: ctx, execOptions: modelExecutionOptions{CallerScope: "plugin"}},
		{name: "keepalive", ctx: ctx, payload: keepalive},
		{name: "native continuation token", ctx: ctx, payload: []byte(`{"request":{"continuationToken":"tok-1"}}`)},
		{name: "unscrubbable signature", ctx: ctx, payload: []byte(`{"aicode":{"thoughtSignature":"bound-aicode-sig"}}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.handler
			if h == nil {
				h = f.handler
			}
			providers := tc.providers
			if providers == nil {
				providers = []string{"antigravity"}
			}
			payload := tc.payload
			if payload == nil {
				payload = body
			}
			if r, msg := begin(h, tc.ctx, providers, payload, tc.execOptions); r != nil || msg != nil {
				t.Fatalf("begin = (%v, %+v), want the guard bypassed", r, msg)
			}
		})
	}
}

func TestAntigravityReplayGuard_BypassWhenRequestInterceptorsActive(t *testing.T) {
	f := newReplayGuardFixture(t, &replayGuardAntigravityExecutor{}, replayGuardConfig("60s"), 0)
	ctx := replayGuardRequestContext("client-1", "/v1/chat/completions")
	body := []byte(`{"q":1}`)
	optsFor := func() coreexecutor.Options {
		return coreexecutor.Options{
			OriginalRequest: body,
			SourceFormat:    sdktranslator.FromString("openai"),
			Metadata:        map[string]any{coreexecutor.RequestPathMetadataKey: "/v1/chat/completions"},
		}
	}
	begin := func(opts coreexecutor.Options) (*antigravityReplayGuardRequest, *interfaces.ErrorMessage) {
		return f.handler.beginAntigravityReplayGuard(ctx, "execute", "openai", f.model, []string{"antigravity"}, coreexecutor.Request{Model: f.model, Payload: body}, opts, modelExecutionOptions{})
	}
	// An ordinary request with the same caller, route, model and body was refused.
	recorded, _ := begin(optsFor())
	if recorded == nil {
		t.Fatal("the ordinary request is not covered by the guard")
	}
	recorded.record(&coreauth.AntigravityReplayEvidence{}, &interfaces.ErrorMessage{StatusCode: http.StatusTooManyRequests})

	// The repeat would be bound to one credential by its interceptor (say, from a header
	// the key omits); a lookup before the interceptor runs must not refuse it.
	bind := func(context.Context, coreexecutor.RequestAfterAuthInterceptRequest) coreexecutor.RequestAfterAuthInterceptResponse {
		return coreexecutor.RequestAfterAuthInterceptResponse{Body: []byte(`{"request":{"continuationToken":"tok-1"}}`)}
	}
	afterAuth := optsFor()
	afterAuth.RequestAfterAuthInterceptor = bind
	if r, msg := begin(afterAuth); r != nil || msg != nil {
		t.Fatalf("after-auth interceptor: begin = (%v, %+v), want the guard bypassed", r, msg)
	}
	beforeAuth := optsFor()
	beforeAuth.RequestBeforeAuthInterceptor = bind
	if r, msg := begin(beforeAuth); r != nil || msg != nil {
		t.Fatalf("before-auth interceptor: begin = (%v, %+v), want the guard bypassed", r, msg)
	}
	if _, msg := begin(optsFor()); msg == nil {
		t.Fatal("the control repeat without interceptors was not guarded")
	}
}

type replayGuardModelRouter struct{ model string }

func (*replayGuardModelRouter) HasModelRouters() bool { return true }

func (r *replayGuardModelRouter) RouteModel(context.Context, pluginapi.ModelRouteRequest) (pluginapi.ModelRouteResponse, bool) {
	return pluginapi.ModelRouteResponse{
		Handled: true, TargetKind: pluginapi.ModelRouteTargetProvider,
		Target: "antigravity", TargetModel: r.model,
	}, true
}

func TestAntigravityReplayGuard_ScopesBlockToResolvedModel(t *testing.T) {
	f := newReplayGuardFixture(t, &replayGuardAntigravityExecutor{fail429: 2}, replayGuardConfig("60s"), 0)
	router := &replayGuardModelRouter{model: f.model}
	f.handler.ModelRouterHost = router
	ctx := replayGuardRequestContext("client-1", "/v1/chat/completions")
	const body = `{"messages":[{"role":"user","content":"hi"}]}`
	if first := f.unary(ctx, "public-alias", body); first == nil || first.StatusCode != 429 || isReplayGuardHit(first) {
		t.Fatalf("setup failed to record upstream 429: %+v", first)
	}
	if repeat := f.unary(ctx, "public-alias", body); !isReplayGuardHit(repeat) {
		t.Fatalf("repeat on the same target = %+v, want a replay-guard hit", repeat)
	}
	router.model = f.model2
	if repeat := f.unary(ctx, "public-alias", body); repeat != nil {
		t.Fatalf("the healthy resolved model received %+v", repeat)
	}
}

func TestAntigravityReplayGuard_HonorsReducedWindowOnReload(t *testing.T) {
	f := newReplayGuardFixture(t, &replayGuardAntigravityExecutor{fail429: 2}, replayGuardConfig("60s"), 0)
	ctx := replayGuardRequestContext("client-1", "/v1/chat/completions")
	const body = `{"messages":[{"role":"user","content":"hi"}]}`
	if first := f.unary(ctx, f.model, body); first == nil || first.StatusCode != 429 || isReplayGuardHit(first) {
		t.Fatalf("setup failed to record upstream 429: %+v", first)
	}
	f.handler.AuthManager.SetConfig(replayGuardConfig("10s"))
	f.clock.now = f.clock.now.Add(8 * time.Second)
	if early := f.unary(ctx, f.model, body); !isReplayGuardHit(early) || coreauth.SafeResponseHeaders(early.Error).Get("Retry-After") != "2" {
		t.Errorf("repeat before the new deadline = %+v, want a replay hit with Retry-After 2", early)
	}
	f.clock.now = f.clock.now.Add(4 * time.Second)
	if second := f.unary(ctx, f.model, body); isReplayGuardHit(second) {
		t.Fatalf("old replay block survived the new maximum: %v", second.Error)
	}
}
