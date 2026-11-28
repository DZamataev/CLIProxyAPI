package auth

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

// refreshBodyError mimics the executor's statusErr: Error() returns the upstream body.
type refreshBodyError struct {
	status int
	body   string
}

func (e refreshBodyError) Error() string   { return e.body }
func (e refreshBodyError) StatusCode() int { return e.status }

// captureRefreshLogs routes the standard logger into a debug-level hook for one test.
func captureRefreshLogs(t *testing.T) *logtest.Hook {
	t.Helper()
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
	return hook
}

// TestRefreshFailureLogsRedactedError covers both refresh debug lines in
// conductor_refresh.go: they used to print the token endpoint's error text (the
// response body) raw at debug level.
func TestRefreshFailureLogsRedactedError(t *testing.T) {
	const (
		authID = "antigravity-redaction-auth"
		jwt    = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiJsZWFrIn0" + "." + "c2lnbmF0dXJlLXNlY3JldA" // fake test JWT, split so secret scanners skip it
		secret = "SECRET-VALUE"
		body   = `{"error":"invalid_grant","error_description":"bad token","access_token":"` + secret + `","id_token":"` + jwt + `"}`
	)

	manager := NewManager(nil, nil, nil)
	executor := &unauthorizedRefreshExecutor{
		id:         "antigravity",
		refreshErr: refreshBodyError{status: http.StatusBadRequest, body: body},
	}
	manager.RegisterExecutor(executor)
	auth := &Auth{
		ID:       authID,
		Provider: "antigravity",
		Status:   StatusActive,
		Metadata: map[string]any{
			"access_token":  "stale-access-token",
			"refresh_token": "stale-refresh-token",
			"expired":       time.Now().Add(-time.Minute).Format(time.RFC3339),
		},
	}
	if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("register auth: %v", errRegister)
	}

	hook := captureRefreshLogs(t)

	if _, retried := manager.RefreshAfterUnauthorized(context.Background(), auth, &Error{HTTPStatus: http.StatusUnauthorized, Message: "401"}, false); retried {
		t.Fatal("failed refresh must not report the request as retried")
	}

	var sawFallbackDebug, sawRefreshedDebug, sawAuthID, sawRedaction bool
	for _, entry := range hook.AllEntries() {
		line, _ := entry.String()
		if strings.Contains(line, jwt) || strings.Contains(line, secret) {
			t.Fatalf("refresh error text logged raw: %s", line)
		}
		if strings.Contains(entry.Message, authID) {
			sawAuthID = true
		}
		if strings.Contains(entry.Message, "credential refresh before fallback failed") {
			sawFallbackDebug = true
		}
		if strings.Contains(entry.Message, "refreshed antigravity") {
			sawRefreshedDebug = true
		}
		if strings.Contains(strings.ToUpper(entry.Message), "[REDACTED") {
			sawRedaction = true
		}
	}
	if !sawFallbackDebug || !sawRefreshedDebug {
		t.Fatalf("expected both refresh debug lines; fallback=%v refreshed=%v", sawFallbackDebug, sawRefreshedDebug)
	}
	if !sawAuthID {
		t.Fatal("refresh log lines must keep the auth id")
	}
	if !sawRedaction {
		t.Fatal("expected the sanitizer to redact tokens in the refresh error")
	}
}
