package executor

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// homelab (review T1-R1-6): an upstream 401 whose token refresh is answered with 403
// VALIDATION_REQUIRED reports the validation challenge, not the earlier 401, so the
// conductor holds the account (antigravity_validation_hold.go); unary, stream and
// CountTokens.
func TestAntigravity401RefreshValidationRequiredSurfacesChallenge(t *testing.T) {
	for _, mode := range []string{"execute", "stream", "count"} {
		t.Run(mode, func(t *testing.T) {
			rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.String() == "https://oauth2.googleapis.com/token" {
					return &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(strings.NewReader(antigravityValidationRequiredBody)), Request: req}, nil
				}
				return &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{"Content-Type": []string{"application/json"}},
					Body: io.NopCloser(strings.NewReader(`{"error":{"code":401,"message":"expired","status":"UNAUTHENTICATED"}}`)), Request: req}, nil
			})
			exec := NewAntigravityExecutor(&config.Config{})
			auth := newAntigravity401TestAuth("auth-401-validation-"+mode, "https://ag-401-validation.test", "stale", "rt-v-"+mode)
			ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(rt))
			req := cliproxyexecutor.Request{Model: "gemini-4-carbon-high", Payload: []byte(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`)}
			opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatGemini, ResponseFormat: sdktranslator.FormatGemini}

			var errRun error
			switch mode {
			case "execute":
				_, errRun = exec.Execute(ctx, auth, req, opts)
			case "count":
				_, errRun = exec.CountTokens(ctx, auth, req, opts)
			default:
				opts.Stream = true
				res, errStream := exec.ExecuteStream(ctx, auth, req, opts)
				errRun = errStream
				if errStream == nil {
					for chunk := range res.Chunks {
						if chunk.Err != nil && errRun == nil {
							errRun = chunk.Err
						}
					}
				}
			}
			if !cliproxyauth.IsAntigravityValidationRequiredError(errRun) {
				t.Fatalf("err = %v, want the VALIDATION_REQUIRED challenge from the token refresh", errRun)
			}
			var withStatus interface{ StatusCode() int }
			if !errors.As(errRun, &withStatus) || withStatus.StatusCode() != http.StatusForbidden {
				t.Fatalf("err = %v, want HTTP 403", errRun)
			}
		})
	}
}

func TestAntigravity401RefreshValidationRequiredHoldsAccount(t *testing.T) {
	const okJSON = `{"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"finishReason":"STOP"}]}}`
	const model = "gemini-4-neon-xhigh"
	for _, tc := range []struct {
		name               string
		renewThenChallenge bool
		bound              bool
		pinned             bool
		stream             bool
	}{
		{name: "transferable"},
		{name: "transferable stream", stream: true},
		{name: "bound", bound: true},
		{name: "explicit pin", pinned: true},
		{name: "retry transferable", renewThenChallenge: true},
		{name: "retry transferable stream", renewThenChallenge: true, stream: true},
		{name: "retry bound", renewThenChallenge: true, bound: true},
		{name: "retry explicit pin", renewThenChallenge: true, pinned: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var aFreshCalls, bCalls int
			rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				switch {
				case req.URL.String() == "https://oauth2.googleapis.com/token":
					if tc.renewThenChallenge {
						return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}},
							Body: io.NopCloser(strings.NewReader(`{"access_token":"fresh-401v-a","expires_in":3600,"token_type":"Bearer"}`)), Request: req}, nil
					}
					fallthrough
				case req.Header.Get("Authorization") == "Bearer fresh-401v-a":
					if vrIsGenerate(req) {
						aFreshCalls++
					}
					return &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(strings.NewReader(antigravityValidationRequiredBody)), Request: req}, nil
				}
				if strings.Contains(req.Header.Get("Authorization"), "tok-401v-a") {
					return &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(strings.NewReader(`{"error":{"code":401,"message":"expired","status":"UNAUTHENTICATED"}}`)), Request: req}, nil
				}
				if vrIsGenerate(req) {
					bCalls++
				}
				body := okJSON
				if strings.Contains(req.URL.Path, "streamGenerateContent") {
					body = "data: " + body + "\n\n"
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}},
					Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			})
			cfg := &config.Config{}
			mgr := cliproxyauth.NewManager(nil, &cliproxyauth.RoundRobinSelector{}, nil)
			mgr.SetConfig(cfg)
			mgr.SetRoundTripperProvider(issue8943RoundTripperProvider{rt: rt})
			mgr.RegisterExecutor(NewAntigravityExecutor(cfg))
			authA := qxNewAuth("https://a.invalid", "0-401v-a", "proj-401v-a", "rt-401v-a")
			authA.Metadata["access_token"] = "tok-401v-a"
			authB := qxNewAuth("https://b.invalid", "1-401v-b", "proj-401v-b", "rt-401v-b")
			authB.Metadata["access_token"] = "tok-401v-b"
			for _, a := range []*cliproxyauth.Auth{authA, authB} {
				if _, errReg := mgr.Register(t.Context(), a); errReg != nil {
					t.Fatal(errReg)
				}
				qxRegisterModels(t, a.ID, model)
			}

			binding := ""
			if tc.bound {
				binding = `"encrypted_content":"bound-token",`
			}
			payload := []byte(`{"request":{` + binding + `"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}`)
			opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatAntigravity, ResponseFormat: sdktranslator.FormatAntigravity, OriginalRequest: payload}
			if tc.pinned {
				opts.Metadata = map[string]any{cliproxyexecutor.PinnedAuthMetadataKey: authA.ID}
			}
			req := cliproxyexecutor.Request{Model: model, Payload: payload}
			var errFirst error
			if tc.stream {
				errFirst = vrRun(t, mgr, model, "sess-401v-1", true)
			} else {
				_, errFirst = mgr.Execute(t.Context(), []string{"antigravity"}, req, opts)
			}
			if tc.renewThenChallenge && aFreshCalls != 1 {
				t.Fatalf("retried with the renewed bearer %d times, want one", aFreshCalls)
			}
			if tc.bound || tc.pinned {
				if !cliproxyauth.IsAntigravityValidationRequiredError(errFirst) || bCalls != 0 {
					t.Errorf("first request err=%v B calls=%d, want the challenge and zero calls to B", errFirst, bCalls)
				}
			} else if errFirst != nil || bCalls != 1 {
				t.Errorf("first request err=%v B calls=%d, want success on B", errFirst, bCalls)
			}
			held, ok := mgr.GetByID(authA.ID)
			if !ok || held.StatusMessage != "validation_required" {
				t.Fatalf("auth A StatusMessage = %q, want validation_required", held.StatusMessage)
			}
			before := bCalls
			if errReq := vrRun(t, mgr, model, "sess-401v-2", false); errReq != nil || bCalls != before+1 {
				t.Fatalf("next request err=%v B calls %d→%d, want it served by B", errReq, before, bCalls)
			}
		})
	}
}
