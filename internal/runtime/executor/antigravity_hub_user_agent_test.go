package executor

import (
	"testing"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestAntigravityHTTPRequestUserAgentKeepsOnlyHubIdentity(t *testing.T) {
	auth := &cliproxyauth.Auth{Provider: "antigravity"}
	runtime := resolveUserAgent(auth)
	hub := "antigravity/hub/2.36.0 (aidev_client; os_type=darwin; arch=arm64; cl=1)"
	if got := antigravityHTTPRequestUserAgent(hub, auth, nil); got != hub {
		t.Fatalf("hub UA replaced: %q", got)
	}
	for _, incoming := range []string{"", "curl/8.0", "antigravity/2.36.0 linux/amd64", "Mozilla/5.0 antigravity/hub/1"} {
		if got := antigravityHTTPRequestUserAgent(incoming, auth, nil); got != runtime {
			t.Fatalf("incoming %q: got %q, want the runtime UA %q", incoming, got, runtime)
		}
	}
}
