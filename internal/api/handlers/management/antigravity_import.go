package management

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/regexp"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"
)

// AntigravityImportPath serves the page that adds an Antigravity account by its refresh
// token. It starts with /management so the request logger never records the body.
const AntigravityImportPath = "/management/antigravity/add"

//go:embed antigravity_import_page.html
var antigravityImportPage []byte

type antigravityImportService interface {
	RefreshAccessToken(ctx context.Context, refreshToken string) (*antigravity.TokenResponse, error)
	FetchUserInfo(ctx context.Context, accessToken string) (string, error)
	LoadCodeAssist(ctx context.Context, accessToken string) (map[string]any, error)
	OnboardUser(ctx context.Context, accessToken, tierID string) (string, error)
}

var newAntigravityImportService = func(cfg *config.Config) antigravityImportService {
	return antigravity.NewAntigravityAuth(cfg, nil)
}

const (
	antigravityImportMaxBody       = 16 << 10
	antigravityImportTimeout       = 2 * time.Minute
	antigravityImportFailWindow    = 30 * time.Minute
	antigravityImportFailsPerIP    = 5
	antigravityImportFailsGlobal   = 20
	antigravityImportRegisterPoll  = 250 * time.Millisecond
	antigravityImportMinTokenLen   = 20
	antigravityImportMaxTokenLen   = 1024
	antigravityImportMaxKeyLen     = 512
	antigravityImportPaidTierProID = "g1-pro-tier"
)

// antigravityImportGuard limits wrong-key attempts (per client address and overall) and
// lets one import run at a time.
type antigravityImportGuard struct {
	mu      sync.Mutex
	fails   map[string][]time.Time
	global  []time.Time
	running bool
	now     func() time.Time
}

// antigravityImportRegisterWait bounds how long the reply waits for cpapi to pick up the file.
var antigravityImportRegisterWait = 10 * time.Second

var antigravityImportLimiter = &antigravityImportGuard{fails: map[string][]time.Time{}, now: time.Now}

func pruneTimes(times []time.Time, cutoff time.Time) []time.Time {
	kept := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	return kept
}

func (g *antigravityImportGuard) blocked(addr string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	cutoff := g.now().Add(-antigravityImportFailWindow)
	g.global = pruneTimes(g.global, cutoff)
	g.fails[addr] = pruneTimes(g.fails[addr], cutoff)
	if len(g.fails[addr]) == 0 {
		delete(g.fails, addr)
	}
	return len(g.global) >= antigravityImportFailsGlobal || len(g.fails[addr]) >= antigravityImportFailsPerIP
}

func (g *antigravityImportGuard) fail(addr string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.global = append(g.global, now)
	g.fails[addr] = append(g.fails[addr], now)
}

func (g *antigravityImportGuard) start() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.running {
		return false
	}
	g.running = true
	return true
}

func (g *antigravityImportGuard) finish() {
	g.mu.Lock()
	g.running = false
	g.mu.Unlock()
}

// antigravityImportRemoteAddr is the TCP peer address. X-Forwarded-For is ignored on
// purpose: cpapi faces the internet directly, so the header would let a client pick
// its own rate-limit bucket.
func antigravityImportRemoteAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

func antigravityImportKeyMatches(configured, provided string) bool {
	configured = strings.TrimSpace(configured)
	if configured == "" || provided == "" {
		return false
	}
	if strings.HasPrefix(configured, "$2a$") || strings.HasPrefix(configured, "$2b$") || strings.HasPrefix(configured, "$2y$") {
		return bcrypt.CompareHashAndPassword([]byte(configured), []byte(provided)) == nil
	}
	want := sha256.Sum256([]byte(configured))
	got := sha256.Sum256([]byte(provided))
	return subtle.ConstantTimeCompare(want[:], got[:]) == 1
}

func (h *Handler) antigravityImportKey() string {
	cfg := h.configSnapshot()
	if cfg == nil {
		return ""
	}
	return strings.TrimSpace(cfg.Antigravity.AccountImportKey)
}

func setAntigravityImportHeaders(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("X-Frame-Options", "DENY")
}

// ServeAntigravityImportPage serves the page; 404 while account-import-key is unset.
func (h *Handler) ServeAntigravityImportPage(c *gin.Context) {
	if h.antigravityImportKey() == "" {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	setAntigravityImportHeaders(c)
	c.Header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
	c.Data(http.StatusOK, "text/html; charset=utf-8", antigravityImportPage)
}

type antigravityImportRequest struct {
	Key          string `json:"key"`
	RefreshToken string `json:"refresh_token"`
	CheckOnly    bool   `json:"check_only"`
	AllowNoPro   bool   `json:"allow_no_pro"`
	Replace      bool   `json:"replace"`
}

type antigravityImportResponse struct {
	OK            bool   `json:"ok"`
	Status        string `json:"status"`
	Message       string `json:"message"`
	Email         string `json:"email,omitempty"`
	CurrentTier   string `json:"current_tier,omitempty"`
	PaidTier      string `json:"paid_tier,omitempty"`
	ProjectID     string `json:"project_id,omitempty"`
	Exists        bool   `json:"exists,omitempty"`
	ValidationURL string `json:"validation_url,omitempty"`
	AuthID        string `json:"auth_id,omitempty"`
	Registered    bool   `json:"registered,omitempty"`
	ModelCount    int    `json:"model_count,omitempty"`
}

func antigravityImportReply(c *gin.Context, code int, resp antigravityImportResponse) {
	setAntigravityImportHeaders(c)
	c.JSON(code, resp)
}

// antigravityImportMaskEmail keeps the first 4 characters of the local part for logs.
func antigravityImportMaskEmail(email string) string {
	local, domain, ok := strings.Cut(email, "@")
	if !ok {
		domain = ""
	}
	runes := []rune(local)
	if len(runes) > 4 {
		runes = runes[:4]
	}
	masked := string(runes) + "…"
	if domain != "" {
		masked += "@" + domain
	}
	return masked
}

var antigravityValidationURLPattern = regexp.MustCompile(`"validation_?[uU]rl"\s*:\s*("(?:[^"\\]|\\.)*")`)

// antigravityImportValidationURL pulls Google's "verify your account" link out of a
// VALIDATION_REQUIRED error, so the page can show it.
func antigravityImportValidationURL(err error) string {
	if err == nil {
		return ""
	}
	match := antigravityValidationURLPattern.FindStringSubmatch(err.Error())
	if len(match) < 2 {
		return ""
	}
	var link string
	if json.Unmarshal([]byte(match[1]), &link) != nil || !strings.HasPrefix(link, "https://") {
		return ""
	}
	return link
}

func antigravityImportStatusCode(err error) int {
	var statusErr *antigravity.HTTPStatusError
	if errors.As(err, &statusErr) {
		return statusErr.StatusCode()
	}
	return 0
}

// findAntigravityAuthByEmail returns the pool's Antigravity credential for the email.
func (h *Handler) findAntigravityAuthByEmail(email string) *coreauth.Auth {
	if h == nil || h.authManager == nil {
		return nil
	}
	fileName := antigravity.CredentialFileName(email)
	for _, auth := range h.authManager.List() {
		if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity") {
			continue
		}
		if strings.EqualFold(auth.ID, fileName) || strings.EqualFold(auth.FileName, fileName) {
			return auth
		}
		if existing, _ := auth.Metadata["email"].(string); strings.EqualFold(strings.TrimSpace(existing), email) {
			return auth
		}
	}
	return nil
}

// PostAntigravityImport adds (or, with replace, re-keys) an Antigravity account from a
// refresh token: exchange it, read the email, refuse a duplicate, check the paid tier
// with loadCodeAssist, onboard when the account has no project yet, and save it the same
// way the OAuth login does. check_only stops before onboarding and saving.
func (h *Handler) PostAntigravityImport(c *gin.Context) {
	configuredKey := h.antigravityImportKey()
	if configuredKey == "" {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	addr := antigravityImportRemoteAddr(c.Request)
	if antigravityImportLimiter.blocked(addr) {
		antigravityImportReply(c, http.StatusTooManyRequests, antigravityImportResponse{Status: "blocked",
			Message: "Слишком много попыток с неверным ключом. Попробуйте через 30 минут."})
		return
	}

	var req antigravityImportRequest
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, antigravityImportMaxBody)
	if errDecode := json.NewDecoder(c.Request.Body).Decode(&req); errDecode != nil {
		antigravityImportReply(c, http.StatusBadRequest, antigravityImportResponse{Status: "bad_request", Message: "Неверный запрос."})
		return
	}
	if len(req.Key) > antigravityImportMaxKeyLen || !antigravityImportKeyMatches(configuredKey, req.Key) {
		antigravityImportLimiter.fail(addr)
		log.Warnf("antigravity account import: wrong key from %s", addr)
		antigravityImportReply(c, http.StatusUnauthorized, antigravityImportResponse{Status: "unauthorized", Message: "Неверный ключ доступа."})
		return
	}

	refreshToken := strings.TrimSpace(req.RefreshToken)
	if len(refreshToken) < antigravityImportMinTokenLen || len(refreshToken) > antigravityImportMaxTokenLen || strings.ContainsAny(refreshToken, " \t\r\n\"'") {
		antigravityImportReply(c, http.StatusBadRequest, antigravityImportResponse{Status: "bad_token",
			Message: "Это не похоже на refresh-токен Google (обычно начинается с 1//)."})
		return
	}

	if !antigravityImportLimiter.start() {
		antigravityImportReply(c, http.StatusConflict, antigravityImportResponse{Status: "busy", Message: "Уже идёт другое добавление, подождите."})
		return
	}
	defer antigravityImportLimiter.finish()

	ctx, cancel := context.WithTimeout(c.Request.Context(), antigravityImportTimeout)
	defer cancel()
	svc := newAntigravityImportService(h.configSnapshot())

	token, errRefresh := svc.RefreshAccessToken(ctx, refreshToken)
	if errRefresh != nil {
		log.Warnf("antigravity account import: refresh token rejected: %v", errRefresh)
		antigravityImportReply(c, http.StatusBadRequest, antigravityImportResponse{Status: "token_rejected",
			Message: "Google не принял refresh-токен: " + errRefresh.Error()})
		return
	}
	accessToken := strings.TrimSpace(token.AccessToken)

	email, errInfo := svc.FetchUserInfo(ctx, accessToken)
	email = strings.TrimSpace(email)
	if errInfo != nil || email == "" {
		log.Warnf("antigravity account import: userinfo failed (status %d)", antigravityImportStatusCode(errInfo))
		antigravityImportReply(c, http.StatusBadGateway, antigravityImportResponse{Status: "userinfo_failed",
			Message: "Не удалось узнать email аккаунта у Google. У токена должен быть доступ userinfo.email (токен Antigravity)."})
		return
	}
	resp := antigravityImportResponse{Email: email}

	existing := h.findAntigravityAuthByEmail(email)
	resp.Exists = existing != nil
	if existing != nil && !req.Replace {
		resp.Status = "exists"
		resp.AuthID = existing.ID
		resp.Message = "Этот аккаунт уже есть в пуле. Чтобы заменить его токен, отметьте «Заменить токен»."
		antigravityImportReply(c, http.StatusConflict, resp)
		return
	}

	loadResp, errLoad := svc.LoadCodeAssist(ctx, accessToken)
	if errLoad != nil {
		resp.Status = "load_code_assist_failed"
		resp.ValidationURL = antigravityImportValidationURL(errLoad)
		status := antigravityImportStatusCode(errLoad)
		log.Warnf("antigravity account import: loadCodeAssist for %s failed (status %d)", antigravityImportMaskEmail(email), status)
		if resp.ValidationURL != "" {
			resp.Message = "Google просит подтвердить аккаунт (VALIDATION_REQUIRED). Откройте ссылку в браузере, где вошли в этот аккаунт, и повторите."
		} else {
			resp.Message = "Google не ответил на проверку тарифа (loadCodeAssist)."
			if status != 0 {
				resp.Message += " HTTP " + http.StatusText(status) + "."
			}
		}
		antigravityImportReply(c, http.StatusBadGateway, resp)
		return
	}
	resp.CurrentTier, resp.PaidTier = antigravity.TierIDsFromLoadCodeAssist(loadResp)
	resp.ProjectID = antigravity.ProjectIDFromLoadCodeAssist(loadResp)
	if resp.PaidTier == "" && !req.AllowNoPro {
		resp.Status = "no_paid_tier"
		resp.Message = "У аккаунта нет платного тарифа (paidTier). Студенческий или бесплатный аккаунт без Gemini 4 в пул не добавлен. Если всё же нужно — отметьте «Добавить без Pro»."
		antigravityImportReply(c, http.StatusUnprocessableEntity, resp)
		return
	}

	if req.CheckOnly {
		resp.OK = true
		resp.Status = "checked"
		resp.Message = "Проверка пройдена, ничего не записано."
		if resp.PaidTier != "" && resp.PaidTier != antigravityImportPaidTierProID {
			resp.Message += " Тариф не " + antigravityImportPaidTierProID + ", как у остальных аккаунтов пула."
		}
		antigravityImportReply(c, http.StatusOK, resp)
		return
	}

	projectNote := ""
	if resp.ProjectID == "" {
		projectID, errOnboard := svc.OnboardUser(ctx, accessToken, antigravity.DefaultTierIDFromLoadCodeAssist(loadResp))
		if errOnboard != nil || strings.TrimSpace(projectID) == "" {
			log.Warnf("antigravity account import: onboardUser for %s failed (status %d); cpapi will retry on first use", antigravityImportMaskEmail(email), antigravityImportStatusCode(errOnboard))
			projectNote = " project_id пока не получен — cpapi запросит его при первом обращении."
		} else {
			resp.ProjectID = strings.TrimSpace(projectID)
		}
	}

	savedRefresh := refreshToken
	if rotated := strings.TrimSpace(token.RefreshToken); rotated != "" {
		savedRefresh = rotated
	}
	now := time.Now()
	metadata := map[string]any{
		"type":          "antigravity",
		"access_token":  accessToken,
		"refresh_token": savedRefresh,
		"expires_in":    token.ExpiresIn,
		"timestamp":     now.UnixMilli(),
		"expired":       now.Add(time.Duration(token.ExpiresIn) * time.Second).Format(time.RFC3339),
		"email":         email,
	}
	if resp.ProjectID != "" {
		metadata["project_id"] = resp.ProjectID
	}
	// The fields upstream's OAuth login persists (sdk/auth BuildAntigravityAuthWithTier,
	// BuildAntigravityLoginAuth): the refresh grant reports the granted scopes too.
	if scope := strings.TrimSpace(token.Scope); scope != "" {
		metadata["scope"] = scope
		metadata["aicode_scope_granted"] = antigravity.HasAICodeScope(scope)
	}
	if resp.PaidTier != "" && !strings.EqualFold(resp.PaidTier, "free-tier") {
		metadata["paid_tier"] = resp.PaidTier
	}
	if resp.CurrentTier != "" {
		metadata["current_tier"] = resp.CurrentTier
	}
	fileName := antigravity.CredentialFileName(email)
	record := &coreauth.Auth{ID: fileName, Provider: "antigravity", FileName: fileName, Label: email, Metadata: metadata}
	if existing != nil {
		record.ID = existing.ID
		if strings.TrimSpace(existing.FileName) != "" {
			record.FileName = existing.FileName
		}
		if existing.Attributes != nil {
			if path := strings.TrimSpace(existing.Attributes[coreauth.AttributePath]); path != "" {
				record.Attributes = map[string]string{coreauth.AttributePath: path}
			}
		}
	}

	if _, errSave := h.saveTokenRecord(ctx, record); errSave != nil {
		log.Errorf("antigravity account import: save %s failed: %v", antigravityImportMaskEmail(email), errSave)
		resp.Status = "save_failed"
		resp.Message = "Не удалось сохранить аккаунт. Подробности — в журнале cpapi."
		antigravityImportReply(c, http.StatusInternalServerError, resp)
		return
	}
	resp.AuthID = record.ID
	log.Infof("antigravity account import: saved %s (paid tier %q, project %s, replace %t)",
		antigravityImportMaskEmail(email), resp.PaidTier, util.HideAPIKey(resp.ProjectID), existing != nil)

	resp.Registered, resp.ModelCount = h.waitAntigravityImportRegistered(ctx, record.ID, existing)
	resp.OK = true
	if existing != nil {
		resp.Status = "replaced"
		resp.Message = "Токен аккаунта заменён."
	} else {
		resp.Status = "added"
		resp.Message = "Аккаунт добавлен в пул."
	}
	if !resp.Registered {
		resp.Message += " cpapi ещё не подхватил файл — проверьте список аккаунтов в панели через минуту."
	}
	resp.Message += projectNote
	antigravityImportReply(c, http.StatusOK, resp)
}

// waitAntigravityImportRegistered waits until the auth manager holds the saved credential
// (the file watcher registers it) and reports its model count from the registry.
func (h *Handler) waitAntigravityImportRegistered(ctx context.Context, authID string, previous *coreauth.Auth) (bool, int) {
	if h == nil || h.authManager == nil {
		return false, 0
	}
	var previousVersion uint64
	if previous != nil {
		previousVersion = previous.CredentialVersion
	}
	deadline := time.NewTimer(antigravityImportRegisterWait)
	defer deadline.Stop()
	ticker := time.NewTicker(antigravityImportRegisterPoll)
	defer ticker.Stop()
	registered, models := false, 0
	for {
		if auth, ok := h.authManager.GetByID(authID); ok && auth != nil && (previous == nil || auth.CredentialVersion != previousVersion) {
			registered = true
			models = len(registry.GetGlobalRegistry().GetModelsForClient(authID))
			if models > 0 {
				return registered, models
			}
		}
		select {
		case <-ctx.Done():
			return registered, models
		case <-deadline.C:
			return registered, models
		case <-ticker.C:
		}
	}
}
