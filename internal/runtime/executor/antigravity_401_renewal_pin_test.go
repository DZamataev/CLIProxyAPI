package executor

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// After a successful 401 renewal the retry fails with something other than
// VALIDATION_REQUIRED; the post-renewal pin must stay (B never called).
func TestAntigravity401RenewalPinKeptForNonValidationErrors(t *testing.T) {
	const okJSON = `{"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"finishReason":"STOP"}]}}`
	const model = "gemini-4-neon-xhigh"
	const rateLimit = `{"error":{"code":429,"message":"rate","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED","domain":"cloudcode-pa.googleapis.com"}]}}`
	const denied = `{"error":{"code":403,"message":"denied","status":"PERMISSION_DENIED"}}`
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		stream    bool
		bound     bool
		wantBCall int
	}{
		{name: "429 rate limit", status: 429, body: rateLimit},
		{name: "429 rate limit stream", status: 429, body: rateLimit, stream: true},
		{name: "403 non-validation", status: 403, body: denied},
		{name: "403 non-validation stream", status: 403, body: denied, stream: true},
		{name: "VR bound stream", status: 403, body: antigravityValidationRequiredBody, stream: true, bound: true},
		{name: "VR transferable stream direct", status: 403, body: antigravityValidationRequiredBody, stream: true, wantBCall: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var aFresh, bCalls int
			rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				switch {
				case req.URL.String() == "https://oauth2.googleapis.com/token":
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(strings.NewReader(`{"access_token":"fresh-p-a","expires_in":3600,"token_type":"Bearer"}`)), Request: req}, nil
				case req.Header.Get("Authorization") == "Bearer fresh-p-a":
					if vrIsGenerate(req) {
						aFresh++
					}
					return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(strings.NewReader(tc.body)), Request: req}, nil
				case strings.Contains(req.Header.Get("Authorization"), "tok-p-a"):
					return &http.Response{StatusCode: 401, Header: http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(strings.NewReader(`{"error":{"code":401,"message":"expired","status":"UNAUTHENTICATED"}}`)), Request: req}, nil
				}
				if vrIsGenerate(req) {
					bCalls++
				}
				body := okJSON
				if strings.Contains(req.URL.Path, "streamGenerateContent") {
					body = "data: " + body + "\n\n"
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}},
					Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			})
			cfg := &config.Config{}
			mgr := cliproxyauth.NewManager(nil, &cliproxyauth.RoundRobinSelector{}, nil)
			mgr.SetConfig(cfg)
			mgr.SetRoundTripperProvider(issue8943RoundTripperProvider{rt: rt})
			mgr.RegisterExecutor(NewAntigravityExecutor(cfg))
			authA := qxNewAuth("https://a.invalid", "0-p-a", "proj-p-a", "rt-p-a")
			authA.Metadata["access_token"] = "tok-p-a"
			authB := qxNewAuth("https://b.invalid", "1-p-b", "proj-p-b", "rt-p-b")
			authB.Metadata["access_token"] = "tok-p-b"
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
			opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatAntigravity, ResponseFormat: sdktranslator.FormatAntigravity, OriginalRequest: payload, Stream: tc.stream}
			req := cliproxyexecutor.Request{Model: model, Payload: payload}
			var errRun error
			if tc.stream {
				res, errS := mgr.ExecuteStream(t.Context(), []string{"antigravity"}, req, opts)
				errRun = errS
				if errS == nil {
					for c := range res.Chunks {
						if c.Err != nil && errRun == nil {
							errRun = c.Err
						}
					}
				}
			} else {
				_, errRun = mgr.Execute(t.Context(), []string{"antigravity"}, req, opts)
			}
			t.Logf("err=%v aFresh=%d bCalls=%d", errRun, aFresh, bCalls)
			if aFresh < 1 {
				t.Fatalf("renewed retry never happened")
			}
			if bCalls != tc.wantBCall {
				t.Errorf("B calls=%d, want %d", bCalls, tc.wantBCall)
			}
			if tc.wantBCall == 0 && errRun == nil {
				t.Errorf("want an error")
			}
			if tc.bound && !cliproxyauth.IsAntigravityValidationRequiredError(errRun) {
				t.Errorf("bound stream: want VR error, got %v", errRun)
			}
		})
	}
}
