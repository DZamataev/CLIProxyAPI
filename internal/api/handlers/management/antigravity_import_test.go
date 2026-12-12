package management

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"golang.org/x/crypto/bcrypt"
)

const (
	importTestKey   = "import-key-for-tests"
	importTestToken = "1//0fake-refresh-token-for-import-tests"
	importTestEmail = "someone@example.test"
	// Google account ids are numeric strings.
	importTestSubject = "108765432109876543210"
)

type fakeImportService struct {
	refreshErr   error
	email        string
	loadResp     map[string]any
	loadErr      error
	onboardID    string
	onboardErr   error
	onboardCalls int
	onboardTier  string
	gotRefresh   string
	scope        string
	subject      string
}

func (f *fakeImportService) RefreshAccessToken(_ context.Context, refreshToken string) (*antigravity.TokenResponse, error) {
	f.gotRefresh = refreshToken
	if f.refreshErr != nil {
		return nil, f.refreshErr
	}
	return &antigravity.TokenResponse{AccessToken: "ya29.access", ExpiresIn: 3599, TokenType: "Bearer", Scope: f.scope}, nil
}

func (f *fakeImportService) FetchLoginIdentity(context.Context, string) (string, string, error) {
	subject := f.subject
	if subject == "" {
		subject = importTestSubject
	}
	return f.email, subject, nil
}

func (f *fakeImportService) LoadCodeAssist(context.Context, string) (map[string]any, error) {
	return f.loadResp, f.loadErr
}

func (f *fakeImportService) OnboardUser(_ context.Context, _ string, tierID string) (string, error) {
	f.onboardCalls++
	f.onboardTier = tierID
	return f.onboardID, f.onboardErr
}

func proLoadResp(project string) map[string]any {
	resp := map[string]any{
		"currentTier":  map[string]any{"id": "free-tier"},
		"paidTier":     map[string]any{"id": "g1-pro-tier"},
		"allowedTiers": []any{map[string]any{"id": "standard-tier", "isDefault": true}},
	}
	if project != "" {
		resp["cloudaicompanionProject"] = project
	}
	return resp
}

type importTestEnv struct {
	t       *testing.T
	authDir string
	manager *coreauth.Manager
	handler *Handler
	router  *gin.Engine
	svc     *fakeImportService
}

func newImportTestEnv(t *testing.T, key string) *importTestEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	env := &importTestEnv{t: t, authDir: t.TempDir(), manager: coreauth.NewManager(nil, nil, nil)}
	env.svc = &fakeImportService{email: importTestEmail, loadResp: proLoadResp("proj-123")}

	origFactory := newAntigravityImportService
	newAntigravityImportService = func(*config.Config) antigravityImportService { return env.svc }
	t.Cleanup(func() { newAntigravityImportService = origFactory })

	origWait := antigravityImportRegisterWait
	antigravityImportRegisterWait = 50 * time.Millisecond
	t.Cleanup(func() { antigravityImportRegisterWait = origWait })

	origLimiter := antigravityImportLimiter
	antigravityImportLimiter = &antigravityImportGuard{fails: map[string][]time.Time{}, now: time.Now}
	t.Cleanup(func() { antigravityImportLimiter = origLimiter })

	cfg := &config.Config{AuthDir: env.authDir, Port: 8317}
	cfg.Antigravity.AccountImportKey = key
	env.handler = NewHandlerWithoutConfigFilePath(cfg, env.manager)
	env.router = gin.New()
	env.router.GET(AntigravityImportPath, env.handler.ServeAntigravityImportPage)
	env.router.POST(AntigravityImportPath, env.handler.PostAntigravityImport)
	return env
}

func (e *importTestEnv) post(body map[string]any) (*httptest.ResponseRecorder, antigravityImportResponse) {
	e.t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, AntigravityImportPath, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.7:51000"
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	var resp antigravityImportResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if strings.Contains(rec.Body.String(), importTestToken) {
		e.t.Fatalf("response leaks the refresh token: %s", rec.Body.String())
	}
	return rec, resp
}

func (e *importTestEnv) savedFile() map[string]any {
	e.t.Helper()
	raw, err := os.ReadFile(filepath.Join(e.authDir, antigravity.CredentialFileName(importTestEmail)))
	if err != nil {
		return nil
	}
	var data map[string]any
	if errJSON := json.Unmarshal(raw, &data); errJSON != nil {
		e.t.Fatalf("saved file is not JSON: %v", errJSON)
	}
	return data
}

func TestAntigravityImportPageDisabledWithoutKey(t *testing.T) {
	env := newImportTestEnv(t, "")
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, AntigravityImportPath, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET without key: status %d, want 404", rec.Code)
	}
	rec, _ = env.post(map[string]any{"key": "", "refresh_token": importTestToken})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("POST without key: status %d, want 404", rec.Code)
	}
}

func TestAntigravityImportPageServed(t *testing.T) {
	env := newImportTestEnv(t, importTestKey)
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, AntigravityImportPath, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Refresh-токен") {
		t.Fatalf("GET: status %d", rec.Code)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP = %q", csp)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
}

func TestAntigravityImportWrongKeyIsLimited(t *testing.T) {
	env := newImportTestEnv(t, importTestKey)
	for i := 0; i < antigravityImportFailsPerIP; i++ {
		rec, _ := env.post(map[string]any{"key": "wrong", "refresh_token": importTestToken})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status %d, want 401", i, rec.Code)
		}
	}
	rec, _ := env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("after %d wrong keys: status %d, want 429", antigravityImportFailsPerIP, rec.Code)
	}
	if env.svc.gotRefresh != "" {
		t.Fatal("a blocked request reached Google")
	}
}

func TestAntigravityImportLimiterIgnoresForwardedFor(t *testing.T) {
	env := newImportTestEnv(t, importTestKey)
	for i := 0; i < antigravityImportFailsPerIP+1; i++ {
		raw, _ := json.Marshal(map[string]any{"key": "wrong", "refresh_token": importTestToken})
		req := httptest.NewRequest(http.MethodPost, AntigravityImportPath, strings.NewReader(string(raw)))
		req.RemoteAddr = "203.0.113.7:51000"
		req.Header.Set("X-Forwarded-For", "198.51.100."+string(rune('1'+i)))
		rec := httptest.NewRecorder()
		env.router.ServeHTTP(rec, req)
		if i == antigravityImportFailsPerIP && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("spoofed X-Forwarded-For escaped the limit: status %d", rec.Code)
		}
	}
}

func TestAntigravityImportBcryptKey(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte(importTestKey), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	env := newImportTestEnv(t, string(hash))
	rec, resp := env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken, "check_only": true})
	if rec.Code != http.StatusOK || resp.Status != "checked" {
		t.Fatalf("bcrypt key: status %d %+v", rec.Code, resp)
	}
	rec, _ = env.post(map[string]any{"key": string(hash), "refresh_token": importTestToken, "check_only": true})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("the hash itself must not work as the key: status %d", rec.Code)
	}
}

func TestAntigravityImportAddsAccount(t *testing.T) {
	env := newImportTestEnv(t, importTestKey)
	rec, resp := env.post(map[string]any{"key": importTestKey, "refresh_token": "  " + importTestToken + "\n"})
	if rec.Code != http.StatusOK || resp.Status != "added" || !resp.OK {
		t.Fatalf("status %d %+v", rec.Code, resp)
	}
	if env.svc.gotRefresh != importTestToken {
		t.Fatal("refresh token was not trimmed before the exchange")
	}
	data := env.savedFile()
	if data == nil {
		t.Fatal("credential file not written")
	}
	for key, want := range map[string]string{"type": "antigravity", "refresh_token": importTestToken, "email": importTestEmail, "project_id": "proj-123", "access_token": "ya29.access"} {
		if got, _ := data[key].(string); got != want {
			t.Fatalf("%s = %q, want %q", key, got, want)
		}
	}
	info, err := os.Stat(filepath.Join(env.authDir, antigravity.CredentialFileName(importTestEmail)))
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("credential file mode %v, err %v", info.Mode(), err)
	}
	if env.svc.onboardCalls != 0 {
		t.Fatal("onboardUser called for an account that already has a project")
	}
}

// The imported record carries the scope and tier fields upstream's OAuth login writes.
func TestAntigravityImportPersistsScopeAndTiers(t *testing.T) {
	env := newImportTestEnv(t, importTestKey)
	env.svc.scope = "openid https://www.googleapis.com/auth/cloud-platform " + antigravity.AICodeScope
	if rec, resp := env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken}); rec.Code != http.StatusOK {
		t.Fatalf("status %d %+v", rec.Code, resp)
	}
	data := env.savedFile()
	if got, _ := data["scope"].(string); got != env.svc.scope {
		t.Fatalf("scope = %q, want %q", got, env.svc.scope)
	}
	if granted, ok := data["aicode_scope_granted"].(bool); !ok || !granted {
		t.Fatalf("aicode_scope_granted = %v, want true", data["aicode_scope_granted"])
	}
	if got, _ := data["paid_tier"].(string); got != "g1-pro-tier" {
		t.Fatalf("paid_tier = %q, want g1-pro-tier", got)
	}
	if got, _ := data["current_tier"].(string); got != "free-tier" {
		t.Fatalf("current_tier = %q, want free-tier", got)
	}

	// Without a scope in the grant response nothing is guessed: no explicit false.
	env2 := newImportTestEnv(t, importTestKey)
	env2.svc.loadResp = map[string]any{"currentTier": map[string]any{"id": "free-tier"}, "paidTier": map[string]any{"id": "free-tier"}, "cloudaicompanionProject": "proj-1"}
	if rec, resp := env2.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken}); rec.Code != http.StatusOK {
		t.Fatalf("status %d %+v", rec.Code, resp)
	}
	data = env2.savedFile()
	for _, key := range []string{"scope", "aicode_scope_granted", "paid_tier"} {
		if _, present := data[key]; present {
			t.Fatalf("%s = %v, want absent (no scope reported, free-tier is no paid tier)", key, data[key])
		}
	}
}

func TestAntigravityImportOnboardsAccountWithoutProject(t *testing.T) {
	env := newImportTestEnv(t, importTestKey)
	env.svc.loadResp = proLoadResp("")
	env.svc.onboardID = "proj-new"
	rec, resp := env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken})
	if rec.Code != http.StatusOK || resp.ProjectID != "proj-new" {
		t.Fatalf("status %d %+v", rec.Code, resp)
	}
	if env.svc.onboardTier != "standard-tier" {
		t.Fatalf("onboard tier = %q", env.svc.onboardTier)
	}
	if got, _ := env.savedFile()["project_id"].(string); got != "proj-new" {
		t.Fatalf("saved project_id = %q", got)
	}
}

func TestAntigravityImportOnboardFailureStillSaves(t *testing.T) {
	env := newImportTestEnv(t, importTestKey)
	env.svc.loadResp = proLoadResp("")
	env.svc.onboardErr = errors.New("boom")
	rec, resp := env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken})
	if rec.Code != http.StatusOK || resp.Status != "added" || !strings.Contains(resp.Message, "project_id") {
		t.Fatalf("status %d %+v", rec.Code, resp)
	}
	if _, has := env.savedFile()["project_id"]; has {
		t.Fatal("project_id saved although onboarding failed")
	}
}

func TestAntigravityImportCheckOnlyWritesNothing(t *testing.T) {
	env := newImportTestEnv(t, importTestKey)
	env.svc.loadResp = proLoadResp("")
	rec, resp := env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken, "check_only": true})
	if rec.Code != http.StatusOK || resp.Status != "checked" || resp.PaidTier != "g1-pro-tier" || resp.CurrentTier != "free-tier" {
		t.Fatalf("status %d %+v", rec.Code, resp)
	}
	if env.savedFile() != nil || env.svc.onboardCalls != 0 {
		t.Fatal("check_only wrote a file or onboarded")
	}
}

func TestAntigravityImportRejectsNoPaidTier(t *testing.T) {
	env := newImportTestEnv(t, importTestKey)
	env.svc.loadResp = map[string]any{"currentTier": map[string]any{"id": "free-tier"}, "cloudaicompanionProject": "p"}
	rec, resp := env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken})
	if rec.Code != http.StatusUnprocessableEntity || resp.Status != "no_paid_tier" || env.savedFile() != nil {
		t.Fatalf("status %d %+v", rec.Code, resp)
	}
	rec, resp = env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken, "allow_no_pro": true})
	if rec.Code != http.StatusOK || resp.Status != "added" || env.savedFile() == nil {
		t.Fatalf("allow_no_pro: status %d %+v", rec.Code, resp)
	}
}

func TestAntigravityImportDuplicateAndReplace(t *testing.T) {
	env := newImportTestEnv(t, importTestKey)
	fileName := "antigravity-legacy-name.json"
	fullPath := filepath.Join(env.authDir, fileName)
	oldMeta := map[string]any{"type": "antigravity", "email": strings.ToUpper(importTestEmail), "refresh_token": "1//old", "project_id": "proj-old"}
	raw, _ := json.Marshal(oldMeta)
	if err := os.WriteFile(fullPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := env.manager.Register(context.Background(), &coreauth.Auth{
		ID: fileName, FileName: fileName, Provider: "antigravity", Metadata: oldMeta,
		Attributes: map[string]string{coreauth.AttributePath: fullPath},
	}); err != nil {
		t.Fatal(err)
	}

	rec, resp := env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken})
	if rec.Code != http.StatusConflict || resp.Status != "exists" || resp.AuthID != fileName {
		t.Fatalf("duplicate: status %d %+v", rec.Code, resp)
	}
	if env.svc.onboardCalls != 0 || env.savedFile() != nil {
		t.Fatal("duplicate wrote a new file")
	}

	rec, resp = env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken, "replace": true})
	if rec.Code != http.StatusOK || resp.Status != "replaced" || resp.AuthID != fileName {
		t.Fatalf("replace: status %d %+v", rec.Code, resp)
	}
	updated, err := os.ReadFile(fullPath)
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	_ = json.Unmarshal(updated, &data)
	if data["refresh_token"] != importTestToken {
		t.Fatal("replace did not write the new token into the existing file")
	}
	if env.savedFile() != nil {
		t.Fatal("replace created a second file under the canonical name")
	}
}

func TestAntigravityImportTokenRejected(t *testing.T) {
	env := newImportTestEnv(t, importTestKey)
	env.svc.refreshErr = &antigravity.HTTPStatusError{StatusCodeValue: 400, Message: "antigravity token refresh: request failed: status 400: invalid_grant"}
	rec, resp := env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken})
	if rec.Code != http.StatusBadRequest || resp.Status != "token_rejected" || !strings.Contains(resp.Message, "invalid_grant") {
		t.Fatalf("status %d %+v", rec.Code, resp)
	}
}

func TestAntigravityImportBadTokenShape(t *testing.T) {
	env := newImportTestEnv(t, importTestKey)
	for _, token := range []string{"short", "1//0abc def ghi jkl mno pqr", strings.Repeat("x", antigravityImportMaxTokenLen+1)} {
		rec, resp := env.post(map[string]any{"key": importTestKey, "refresh_token": token})
		if rec.Code != http.StatusBadRequest || resp.Status != "bad_token" {
			t.Fatalf("token %.10q: status %d %+v", token, rec.Code, resp)
		}
	}
	if env.svc.gotRefresh != "" {
		t.Fatal("a malformed token reached Google")
	}
}

func TestAntigravityImportValidationRequired(t *testing.T) {
	env := newImportTestEnv(t, importTestKey)
	env.svc.loadErr = &antigravity.HTTPStatusError{StatusCodeValue: 403,
		Message: `request failed with status 403: {"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"reason":"VALIDATION_REQUIRED","metadata":{"validation_url":"https://accounts.google.com/verify?x=1&y=2"}}]}}`}
	rec, resp := env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken})
	if rec.Code != http.StatusBadGateway || resp.ValidationURL != "https://accounts.google.com/verify?x=1&y=2" {
		t.Fatalf("status %d %+v", rec.Code, resp)
	}
}

func TestAntigravityImportMaskEmail(t *testing.T) {
	if got := antigravityImportMaskEmail("someone@example.test"); got != "some…@example.test" {
		t.Fatalf("mask = %q", got)
	}
	if got := antigravityImportMaskEmail("ab"); got != "ab…" {
		t.Fatalf("mask = %q", got)
	}
}

// importExisting writes and registers an existing pool credential.
func (e *importTestEnv) importExisting(fileName string, meta map[string]any) string {
	e.t.Helper()
	fullPath := filepath.Join(e.authDir, fileName)
	raw, _ := json.Marshal(meta)
	if err := os.WriteFile(fullPath, raw, 0o600); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.manager.Register(context.Background(), &coreauth.Auth{
		ID: fileName, FileName: fileName, Provider: "antigravity", Metadata: meta,
		Attributes: map[string]string{coreauth.AttributePath: fullPath},
	}); err != nil {
		e.t.Fatal(err)
	}
	return fullPath
}

func readImportFile(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	if errJSON := json.Unmarshal(raw, &data); errJSON != nil {
		t.Fatal(errJSON)
	}
	return data
}

// Review T1-R1-1: the import uses the verified Google identity and binds the credential
// like upstream's login; a legacy unbound email-named file is replaced and becomes bound.
func TestAntigravityImportBindsVerifiedAccount(t *testing.T) {
	binding := antigravity.LoginAccountBinding(importTestSubject)
	env := newImportTestEnv(t, importTestKey)
	if rec, resp := env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken}); rec.Code != http.StatusOK {
		t.Fatalf("status %d %+v", rec.Code, resp)
	}
	if got, _ := env.savedFile()[antigravity.LoginAccountBindingKey].(string); got != binding {
		t.Fatalf("binding = %q, want %q", got, binding)
	}

	legacy := newImportTestEnv(t, importTestKey)
	path := legacy.importExisting("antigravity-legacy-name.json", map[string]any{"type": "antigravity", "email": importTestEmail, "refresh_token": "1//old", "project_id": "proj-old"})
	if rec, resp := legacy.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken, "replace": true}); rec.Code != http.StatusOK || resp.Status != "replaced" {
		t.Fatalf("legacy replace: status %d %+v", rec.Code, resp)
	}
	data := readImportFile(t, path)
	if data["refresh_token"] != importTestToken || data[antigravity.LoginAccountBindingKey] != binding {
		t.Fatalf("legacy file after replace = %v, want the new token and the binding", data)
	}
}

// A credential bound to the same Google account is replaced; one bound to another
// account under the same email is refused and left untouched, even with replace.
func TestAntigravityImportReplaceChecksBinding(t *testing.T) {
	binding := antigravity.LoginAccountBinding(importTestSubject)
	same := newImportTestEnv(t, importTestKey)
	path := same.importExisting("antigravity-"+binding+".json", map[string]any{"type": "antigravity", "email": importTestEmail, "refresh_token": "1//old", antigravity.LoginAccountBindingKey: binding})
	if rec, resp := same.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken, "replace": true}); rec.Code != http.StatusOK || resp.Status != "replaced" {
		t.Fatalf("same account: status %d %+v", rec.Code, resp)
	}
	if readImportFile(t, path)["refresh_token"] != importTestToken {
		t.Fatal("same account: token not replaced")
	}

	other := newImportTestEnv(t, importTestKey)
	otherBinding := antigravity.LoginAccountBinding("100000000000000000001")
	path = other.importExisting("antigravity-"+otherBinding+".json", map[string]any{"type": "antigravity", "email": importTestEmail, "refresh_token": "1//old", antigravity.LoginAccountBindingKey: otherBinding})
	rec, resp := other.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken, "replace": true})
	if rec.Code != http.StatusConflict || resp.Status != "other_account" {
		t.Fatalf("other account: status %d %+v", rec.Code, resp)
	}
	if data := readImportFile(t, path); data["refresh_token"] != "1//old" || data[antigravity.LoginAccountBindingKey] != otherBinding {
		t.Fatalf("other account's file changed: %v", data)
	}
	if other.savedFile() != nil {
		t.Fatal("other account: a second file was written")
	}
}

// Review T1-R1-2: replacing a Pro credential with a grant without a paid tier (allowed
// with allow_no_pro) clears paid_tier, and a grant that reports no scope leaves no scope
// or aicode_scope_granted of the old grant behind.
func TestAntigravityImportReplaceClearsOldTierAndScope(t *testing.T) {
	env := newImportTestEnv(t, importTestKey)
	path := env.importExisting("antigravity-legacy-pro.json", map[string]any{
		"type": "antigravity", "email": importTestEmail, "refresh_token": "1//old", "project_id": "proj-old",
		"paid_tier": "g1-pro-tier", "scope": antigravity.AICodeScope, "aicode_scope_granted": true,
	})
	env.svc.loadResp = map[string]any{"currentTier": map[string]any{"id": "free-tier"}, "cloudaicompanionProject": "proj-old"}
	if rec, resp := env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken, "replace": true, "allow_no_pro": true}); rec.Code != http.StatusOK {
		t.Fatalf("status %d %+v", rec.Code, resp)
	}
	data := readImportFile(t, path)
	for _, key := range []string{"paid_tier", "scope", "aicode_scope_granted"} {
		if value, present := data[key]; present {
			t.Fatalf("%s = %v survived the replace", key, value)
		}
	}
	if data["current_tier"] != "free-tier" {
		t.Fatalf("current_tier = %v, want free-tier", data["current_tier"])
	}
}

// Review T1-R2-4: an add is create-only. A stored credential for the same account that the
// watcher has not registered yet (bound and subject-named, or a legacy email-named file)
// answers 409 like a duplicate and is left untouched.
func TestAntigravityImportAddDoesNotOverwriteUnregisteredFile(t *testing.T) {
	binding := antigravity.LoginAccountBinding(importTestSubject)
	for name, meta := range map[string]map[string]any{
		"antigravity-" + binding + ".json":              {"type": "antigravity", "email": importTestEmail, "refresh_token": "1//stored", antigravity.LoginAccountBindingKey: binding},
		antigravity.CredentialFileName(importTestEmail): {"type": "antigravity", "email": importTestEmail, "refresh_token": "1//stored", "access_token": "ya29.stored"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newImportTestEnv(t, importTestKey)
			path := filepath.Join(env.authDir, name)
			raw, _ := json.Marshal(meta)
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			rec, resp := env.post(map[string]any{"key": importTestKey, "refresh_token": importTestToken})
			if rec.Code != http.StatusConflict || resp.Status != "exists" {
				t.Fatalf("status %d %+v, want 409 exists", rec.Code, resp)
			}
			if got := readImportFile(t, path)["refresh_token"]; got != "1//stored" {
				t.Fatalf("stored file overwritten: refresh_token = %v", got)
			}
		})
	}
}
