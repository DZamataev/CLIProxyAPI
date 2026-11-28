package executor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

// TestAntigravityProjectDiscoveryFailureLogsNoUpstreamBody covers the executor's
// "ensure project id failed" warning: the project-discovery error carries the
// upstream response body, and only its status may reach the log.
func TestAntigravityProjectDiscoveryFailureLogsNoUpstreamBody(t *testing.T) {
	resetAntigravityRefreshGroupForTest()
	t.Cleanup(resetAntigravityRefreshGroupForTest)
	resetAntigravityCreditsRetryState()
	t.Cleanup(resetAntigravityCreditsRetryState)

	const (
		authID = "antigravity-project-redaction"
		jwt    = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiJsZWFrIn0" + "." + "c2lnbmF0dXJlLXNlY3JldA" // fake test JWT, split so secret scanners skip it
		secret = "SECRET-VALUE"
		body   = `{"error":{"status":"PERMISSION_DENIED"},"access_token":"` + secret + `","id_token":"` + jwt + `"}`
	)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"new-access","refresh_token":"new-refresh","token_type":"Bearer","expires_in":3600}`)
		case "/v1internal:loadCodeAssist":
			http.Error(w, body, http.StatusForbidden)
		default:
			http.Error(w, "unexpected path", http.StatusNotFound)
		}
	}))
	defer server.Close()

	serverURL, errParse := url.Parse(server.URL)
	if errParse != nil {
		t.Fatalf("parse test server URL: %v", errParse)
	}
	useAntigravityRefreshTestTransport(t, serverURL.Host)

	logger := log.StandardLogger()
	previousLevel := logger.GetLevel()
	previousHooks := logger.ReplaceHooks(make(log.LevelHooks))
	previousOutput := logger.Out
	logger.SetLevel(log.DebugLevel)
	logger.SetOutput(io.Discard)
	hook := logtest.NewLocal(logger)
	t.Cleanup(func() {
		logger.ReplaceHooks(previousHooks)
		logger.SetLevel(previousLevel)
		logger.SetOutput(previousOutput)
	})

	executor := &AntigravityExecutor{}
	auth := &cliproxyauth.Auth{
		ID:       authID,
		Provider: "antigravity",
		Metadata: map[string]any{"refresh_token": "stale-refresh"},
	}
	if _, errRefresh := executor.Refresh(context.Background(), auth); errRefresh != nil {
		t.Fatalf("refresh must succeed despite project discovery failure: %v", errRefresh)
	}
	// Refresh still kicks off an optional background credits refresh; let it finish
	// before the test's transport and logger are restored.
	if value, ok := antigravityCreditsHintRefreshByID.Load(authID); ok {
		if state, _ := value.(*antigravityCreditsHintRefreshState); state != nil {
			waitForAntigravityCreditsRefresh(t, state)
		}
	}
	if pid, _ := auth.Metadata["project_id"].(string); pid != "" {
		t.Fatalf("project_id = %q, want unset after discovery failure", pid)
	}

	sawWarning := false
	for _, entry := range hook.AllEntries() {
		line, _ := entry.String()
		if strings.Contains(line, jwt) || strings.Contains(line, secret) {
			t.Fatalf("project discovery error text logged raw: %s", line)
		}
		if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "ensure project id failed") {
			if !strings.Contains(entry.Message, "HTTP 403") {
				t.Fatalf("project discovery warning must report the status: %s", line)
			}
			if !strings.Contains(entry.Message, authID) {
				t.Fatalf("project discovery warning must keep the auth id: %s", line)
			}
			sawWarning = true
		}
	}
	if !sawWarning {
		t.Fatalf("no project discovery warning captured among %d entries", len(hook.AllEntries()))
	}
}
