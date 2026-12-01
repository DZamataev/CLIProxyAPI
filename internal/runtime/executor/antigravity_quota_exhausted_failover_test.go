package executor

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// A per-account 429 QUOTA_EXHAUSTED ("Individual quota reached") must fail over
// to another healthy account in the pool instead of being returned to the client.
func TestAntigravityQuotaExhausted429FailsOverToHealthyAccount(t *testing.T) {
	const quotaBody = `{"error":{"code":429,"message":"Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 17m24s.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED","domain":"cloudcode-pa.googleapis.com","metadata":{"model":"gemini-4-neon-xhigh"}}]}}`
	const okJSON = `{"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"finishReason":"STOP"}]}}`
	const model = "gemini-4-neon-xhigh"

	for _, stream := range []bool{true, false} {
		name := "non_stream"
		if stream {
			name = "stream"
		}
		t.Run(name, func(t *testing.T) {
			var aCalls, bCalls atomic.Int32
			srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				aCalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(quotaBody))
			}))
			t.Cleanup(srvA.Close)
			srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				bCalls.Add(1)
				if stream {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = fmt.Fprint(w, "data: "+okJSON+"\n\n")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, okJSON)
			}))
			t.Cleanup(srvB.Close)

			// Production-like: request-retry 0, antigravity-credits true,
			// session affinity over round-robin.
			cfg := &config.Config{}
			cfg.RequestRetry = 0
			cfg.QuotaExceeded.AntigravityCredits = true
			selector := cliproxyauth.NewSessionAffinitySelectorWithConfig(cliproxyauth.SessionAffinityConfig{
				Fallback: &cliproxyauth.RoundRobinSelector{},
				TTL:      time.Hour,
			})
			t.Cleanup(selector.Stop)
			mgr := cliproxyauth.NewManager(nil, selector, nil)
			mgr.SetConfig(cfg)
			mgr.RegisterExecutor(NewAntigravityExecutor(cfg))

			// "0-" sorts first so round-robin starts on the exhausted account.
			authA := qxNewAuth(srvA.URL, "0-quota-a-"+name, "proj-quota-a", "rt-quota-a")
			authB := qxNewAuth(srvB.URL, "1-quota-b-"+name, "proj-quota-b", "rt-quota-b")
			for _, a := range []*cliproxyauth.Auth{authA, authB} {
				if _, errReg := mgr.Register(t.Context(), a); errReg != nil {
					t.Fatalf("register %s: %v", a.ID, errReg)
				}
				qxRegisterModels(t, a.ID, model)
			}

			payload := []byte(`{"request":{"sessionId":"sess-quota-` + name + `","contents":[{"role":"user","parts":[{"text":"hi"}]}]}}`)
			req := cliproxyexecutor.Request{Model: model, Payload: payload}
			opts := cliproxyexecutor.Options{
				SourceFormat:    sdktranslator.FormatAntigravity,
				ResponseFormat:  sdktranslator.FormatAntigravity,
				Stream:          stream,
				OriginalRequest: payload,
			}
			var errReq error
			if stream {
				res, errStream := mgr.ExecuteStream(t.Context(), []string{"antigravity"}, req, opts)
				errReq = errStream
				if errStream == nil {
					for chunk := range res.Chunks {
						if chunk.Err != nil && errReq == nil {
							errReq = chunk.Err
						}
					}
				}
			} else {
				_, errReq = mgr.Execute(t.Context(), []string{"antigravity"}, req, opts)
			}
			if aCalls.Load() == 0 {
				t.Fatalf("fixture: exhausted account A was never tried (B calls=%d)", bCalls.Load())
			}
			if errReq != nil || bCalls.Load() == 0 {
				t.Fatalf("err=%v A calls=%d B calls=%d; want failover to B and success", errReq, aCalls.Load(), bCalls.Load())
			}
		})
	}
}

func qxNewAuth(baseURL, id, projectID, refreshToken string) *cliproxyauth.Auth {
	a := testAntigravityAuth(baseURL)
	a.ID = id
	a.Provider = "antigravity"
	a.Status = cliproxyauth.StatusActive
	a.Metadata["project_id"] = projectID
	a.Metadata["refresh_token"] = refreshToken
	return a
}

func qxRegisterModels(t *testing.T, authID string, modelIDs ...string) {
	t.Helper()
	models := make([]*registry.ModelInfo, 0, len(modelIDs))
	for _, id := range modelIDs {
		models = append(models, &registry.ModelInfo{ID: id})
	}
	registry.GetGlobalRegistry().RegisterClient(authID, "antigravity", models)
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authID) })
}
