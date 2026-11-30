package antigravity

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type refreshRoundTrip func(*http.Request) (*http.Response, error)

func (f refreshRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func refreshTestClient(status int, body string, seen *url.Values) *http.Client {
	return &http.Client{Transport: refreshRoundTrip(func(r *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(r.Body)
		if seen != nil {
			*seen, _ = url.ParseQuery(string(raw))
		}
		rec := httptest.NewRecorder()
		rec.WriteHeader(status)
		_, _ = rec.WriteString(body)
		return rec.Result(), nil
	})}
}

func TestRefreshAccessTokenSendsRefreshGrant(t *testing.T) {
	var seen url.Values
	auth := NewAntigravityAuth(nil, refreshTestClient(http.StatusOK, `{"access_token":"ya29.x","expires_in":3599,"token_type":"Bearer"}`, &seen))
	token, err := auth.RefreshAccessToken(context.Background(), " 1//0secret-refresh ")
	if err != nil {
		t.Fatal(err)
	}
	if token.AccessToken != "ya29.x" || token.ExpiresIn != 3599 {
		t.Fatalf("token = %+v", token)
	}
	if seen.Get("grant_type") != "refresh_token" || seen.Get("refresh_token") != "1//0secret-refresh" || seen.Get("client_id") != ClientID {
		t.Fatalf("form = %v", seen)
	}
}

func TestRefreshAccessTokenErrorKeepsOnlyStatusAndCode(t *testing.T) {
	body := `{"error":"invalid_grant","error_description":"Token has been expired or revoked. 1//0secret-refresh"}`
	auth := NewAntigravityAuth(nil, refreshTestClient(http.StatusBadRequest, body, nil))
	_, err := auth.RefreshAccessToken(context.Background(), "1//0secret-refresh")
	if err == nil {
		t.Fatal("want error")
	}
	if msg := err.Error(); strings.Contains(msg, "secret") || !strings.Contains(msg, "invalid_grant") || !strings.Contains(msg, "400") {
		t.Fatalf("error = %q", msg)
	}
}

func TestRefreshAccessTokenRejectsEmptyAccessToken(t *testing.T) {
	auth := NewAntigravityAuth(nil, refreshTestClient(http.StatusOK, `{"expires_in":3599}`, nil))
	if _, err := auth.RefreshAccessToken(context.Background(), "1//0x"); err == nil {
		t.Fatal("want error for a response without access_token")
	}
}

func TestTierIDsFromLoadCodeAssist(t *testing.T) {
	current, paid := TierIDsFromLoadCodeAssist(map[string]any{
		"currentTier": map[string]any{"id": "free-tier"},
		"paidTier":    map[string]any{"id": " g1-pro-tier "},
	})
	if current != "free-tier" || paid != "g1-pro-tier" {
		t.Fatalf("current %q paid %q", current, paid)
	}
	if c, p := TierIDsFromLoadCodeAssist(map[string]any{}); c != "" || p != "" {
		t.Fatalf("empty: %q %q", c, p)
	}
}
