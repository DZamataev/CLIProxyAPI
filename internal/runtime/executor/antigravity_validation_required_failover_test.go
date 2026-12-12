package executor

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// homelab: a 403 VALIDATION_REQUIRED belongs to one account ("Verify your account to
// continue"), so the live request must fail over to a healthy pool account instead of
// ending with the 403; the account itself is held until it is verified.
func TestAntigravityValidationRequiredFailsOverToHealthyAccount(t *testing.T) {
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
				if vrIsGenerate(r) {
					aCalls.Add(1)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(antigravityValidationRequiredBody))
			}))
			t.Cleanup(srvA.Close)
			srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if vrIsGenerate(r) {
					bCalls.Add(1)
				}
				if stream {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = fmt.Fprint(w, "data: "+okJSON+"\n\n")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, okJSON)
			}))
			t.Cleanup(srvB.Close)

			mgr, authA, _ := vrNewPool(t, srvA.URL, srvB.URL, "vr-"+name, model)

			errReq := vrRun(t, mgr, model, "sess-vr-"+name, stream)
			if aCalls.Load() == 0 {
				t.Fatalf("fixture: account A was never tried (B calls=%d)", bCalls.Load())
			}
			if errReq != nil || bCalls.Load() == 0 {
				t.Fatalf("err=%v A calls=%d B calls=%d; want failover to B and success", errReq, aCalls.Load(), bCalls.Load())
			}

			// The account is held (all models, beyond the generic 30 min) and says why.
			held, ok := mgr.GetByID(authA.ID)
			if !ok {
				t.Fatal("auth A vanished")
			}
			if held.StatusMessage != "validation_required" {
				t.Fatalf("auth A StatusMessage = %q, want validation_required", held.StatusMessage)
			}
			if held.Disabled || held.Status == cliproxyauth.StatusDisabled {
				t.Fatal("auth A was disabled; a validation hold must stay liftable")
			}

			// Neither the same session (rebound to B by the failover) nor a new one touches
			// the held account again.
			before, beforeB := aCalls.Load(), bCalls.Load()
			for _, session := range []string{"sess-vr-" + name, "sess-vr2-" + name} {
				if errReq := vrRun(t, mgr, model, session, stream); errReq != nil {
					t.Fatalf("request in %s err=%v", session, errReq)
				}
			}
			if aCalls.Load() != before || bCalls.Load() != beforeB+2 {
				t.Fatalf("after the hold: A calls %d → %d, B calls %d → %d; want only B", before, aCalls.Load(), beforeB, bCalls.Load())
			}
		})
	}
}

// homelab: the same challenge during project discovery (an account without project_id,
// loadCodeAssist answers 403 VALIDATION_REQUIRED) holds the account and fails over too;
// upstream 64e7647d4 made that path end the request.
func TestAntigravityValidationRequiredDuringProjectDiscoveryFailsOver(t *testing.T) {
	const okJSON = `{"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"finishReason":"STOP"}]}}`
	const model = "gemini-4-neon-xhigh"

	for _, stream := range []bool{true, false} {
		name := "non_stream"
		if stream {
			name = "stream"
		}
		t.Run(name, func(t *testing.T) {
			var aCalls, bCalls atomic.Int32
			// Project discovery goes to Google's own endpoint, so route by token, not by host.
			rt := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				if strings.Contains(r.Header.Get("Authorization"), "tok-vr-discovery-a") {
					aCalls.Add(1)
					return &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(strings.NewReader(antigravityValidationRequiredBody)), Request: r}, nil
				}
				if vrIsGenerate(r) {
					bCalls.Add(1)
				}
				if stream {
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/event-stream"}},
						Body: io.NopCloser(strings.NewReader("data: " + okJSON + "\n\n")), Request: r}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}},
					Body: io.NopCloser(strings.NewReader(okJSON)), Request: r}, nil
			})

			cfg := &config.Config{}
			cfg.RequestRetry = 0
			mgr := cliproxyauth.NewManager(nil, &cliproxyauth.RoundRobinSelector{}, nil)
			mgr.SetConfig(cfg)
			mgr.SetRoundTripperProvider(issue8943RoundTripperProvider{rt: rt})
			mgr.RegisterExecutor(NewAntigravityExecutor(cfg))
			// "0-" sorts first so round-robin starts on account A, which has no project yet.
			authA := qxNewAuth("https://a.invalid", "0-vr-discovery-a-"+name, "", "rt-vr-discovery-a")
			delete(authA.Metadata, "project_id")
			authA.Metadata["access_token"] = "tok-vr-discovery-a"
			authB := qxNewAuth("https://b.invalid", "1-vr-discovery-b-"+name, "proj-vr-discovery-b", "rt-vr-discovery-b")
			authB.Metadata["access_token"] = "tok-vr-discovery-b"
			for _, a := range []*cliproxyauth.Auth{authA, authB} {
				if _, errReg := mgr.Register(t.Context(), a); errReg != nil {
					t.Fatalf("register %s: %v", a.ID, errReg)
				}
				qxRegisterModels(t, a.ID, model)
			}

			errReq := vrRun(t, mgr, model, "sess-vr-discovery-"+name, stream)
			if aCalls.Load() == 0 {
				t.Fatalf("fixture: account A's project discovery was never tried (B calls=%d, err=%v)", bCalls.Load(), errReq)
			}
			if errReq != nil || bCalls.Load() == 0 {
				t.Fatalf("err=%v A calls=%d B calls=%d; want failover to B and success", errReq, aCalls.Load(), bCalls.Load())
			}
		})
	}
}

// With no healthy account left, the client gets the 403 with its validation metadata.
func TestAntigravityValidationRequiredLastAccountReturns403(t *testing.T) {
	const model = "gemini-4-neon-xhigh"
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if vrIsGenerate(r) {
			calls.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(antigravityValidationRequiredBody))
	}))
	t.Cleanup(srv.Close)

	mgr, _, _ := vrNewPool(t, srv.URL, srv.URL, "vr-last", model)
	errReq := vrRun(t, mgr, model, "sess-vr-last", false)
	if errReq == nil {
		t.Fatal("want an error when every account needs validation")
	}
	var withStatus interface{ StatusCode() int }
	if !errors.As(errReq, &withStatus) || withStatus.StatusCode() != http.StatusForbidden {
		t.Fatalf("err = %v, want HTTP 403", errReq)
	}
	if !strings.Contains(errReq.Error(), "validation_url") || !strings.Contains(errReq.Error(), "VALIDATION_REQUIRED") {
		t.Fatalf("err = %v, want the validation metadata kept", errReq)
	}
	if calls.Load() != 2 {
		t.Fatalf("upstream calls = %d, want 2 (both accounts tried once)", calls.Load())
	}
}

// vrIsGenerate tells a model call from the side calls (loadCodeAssist for the credits hint).
func vrIsGenerate(r *http.Request) bool {
	return strings.Contains(r.URL.Path, "generateContent") || strings.Contains(r.URL.Path, "GenerateContent")
}

func vrNewPool(t *testing.T, urlA, urlB, prefix, model string) (*cliproxyauth.Manager, *cliproxyauth.Auth, *cliproxyauth.Auth) {
	t.Helper()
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

	// "0-" sorts first so round-robin starts on account A.
	authA := qxNewAuth(urlA, "0-"+prefix+"-a", "proj-"+prefix+"-a", "rt-"+prefix+"-a")
	authB := qxNewAuth(urlB, "1-"+prefix+"-b", "proj-"+prefix+"-b", "rt-"+prefix+"-b")
	for _, a := range []*cliproxyauth.Auth{authA, authB} {
		if _, errReg := mgr.Register(t.Context(), a); errReg != nil {
			t.Fatalf("register %s: %v", a.ID, errReg)
		}
		qxRegisterModels(t, a.ID, model, "claude-sonnet-4-6")
	}
	return mgr, authA, authB
}

func vrRun(t *testing.T, mgr *cliproxyauth.Manager, model, session string, stream bool) error {
	t.Helper()
	payload := []byte(`{"request":{"sessionId":"` + session + `","contents":[{"role":"user","parts":[{"text":"hi"}]}]}}`)
	req := cliproxyexecutor.Request{Model: model, Payload: payload}
	opts := cliproxyexecutor.Options{
		SourceFormat:    sdktranslator.FormatAntigravity,
		ResponseFormat:  sdktranslator.FormatAntigravity,
		Stream:          stream,
		OriginalRequest: payload,
	}
	if !stream {
		_, errExec := mgr.Execute(t.Context(), []string{"antigravity"}, req, opts)
		return errExec
	}
	res, errStream := mgr.ExecuteStream(t.Context(), []string{"antigravity"}, req, opts)
	if errStream != nil {
		return errStream
	}
	var errChunk error
	for chunk := range res.Chunks {
		if chunk.Err != nil && errChunk == nil {
			errChunk = chunk.Err
		}
	}
	return errChunk
}
