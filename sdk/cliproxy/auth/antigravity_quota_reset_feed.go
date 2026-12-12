package auth

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
	log "github.com/sirupsen/logrus"
)

// Fork-only: Google resets Antigravity quotas for everyone now and then, announced (on X)
// rather than scheduled. A quota summary fetched before such a reset says nothing about
// the account any more, and a reserve hold placed from it keeps a full account idle. The
// feed (quota-reset-feed) tells when that happened.

var (
	antigravityQuotaResetFeedInterval = 15 * time.Minute
	antigravityQuotaResetFeedTimeout  = 15 * time.Second
	antigravityQuotaResetFeedClient   = &http.Client{}
)

const (
	antigravityQuotaResetFeedMaxBytes = 2 << 20
	// antigravityQuotaResetFeedWarnEvery limits feed failure warnings.
	antigravityQuotaResetFeedWarnEvery = 6 * time.Hour
)

type antigravityQuotaResetFeedState struct {
	url       string
	polledAt  time.Time
	warnedAt  time.Time
	latest    time.Time // newest announced Antigravity reset seen so far
	etag      string
	announced bool // latest has been applied to the records
}

type antigravityQuotaResetFeedDoc struct {
	Data []struct {
		Kind        string `json:"kind"`
		Scope       string `json:"scope"`
		Product     string `json:"product"`
		AnnouncedAt string `json:"announced_at"`
	} `json:"data"`
}

// latestAntigravityQuotaReset returns the newest announcement of a full Antigravity quota
// reset in the feed (kind "reset", product "antigravity", scope "all" or empty).
func latestAntigravityQuotaReset(body []byte) (time.Time, error) {
	var doc antigravityQuotaResetFeedDoc
	if errDecode := json.Unmarshal(body, &doc); errDecode != nil {
		return time.Time{}, errDecode
	}
	var latest time.Time
	for _, entry := range doc.Data {
		if !strings.EqualFold(strings.TrimSpace(entry.Kind), "reset") || !strings.EqualFold(strings.TrimSpace(entry.Product), "antigravity") {
			continue
		}
		if scope := strings.TrimSpace(entry.Scope); scope != "" && !strings.EqualFold(scope, "all") {
			continue
		}
		at, errParse := time.Parse(time.RFC3339, strings.TrimSpace(entry.AnnouncedAt))
		if errParse != nil {
			continue
		}
		if at.After(latest) {
			latest = at
		}
	}
	return latest, nil
}

// pollAntigravityQuotaResetFeed runs from the revalidate loop every tick, under
// antigravityQuotaRevalidateMu (the state is not otherwise synchronized); it fetches the
// feed when due and applies a newly announced reset.
func (m *Manager) pollAntigravityQuotaResetFeed(ctx context.Context, cfg *internalconfig.Config, now time.Time) {
	feedURL := ""
	if cfg != nil {
		feedURL = strings.TrimSpace(cfg.Antigravity.QuotaResetFeed)
	}
	state := &m.antigravityQuotaFeed
	if feedURL != state.url {
		*state = antigravityQuotaResetFeedState{url: feedURL}
	}
	if feedURL == "" || (!state.polledAt.IsZero() && now.Sub(state.polledAt) < antigravityQuotaResetFeedInterval) {
		return
	}
	state.polledAt = now
	latest, notModified, errFetch := fetchAntigravityQuotaResetFeed(ctx, cfg, feedURL, state)
	if errFetch != nil {
		if state.warnedAt.IsZero() || now.Sub(state.warnedAt) >= antigravityQuotaResetFeedWarnEvery {
			state.warnedAt = now
			log.Warnf("antigravity quota reset feed: %s", errFetch)
		}
		return
	}
	if notModified || !latest.After(state.latest) {
		return
	}
	state.latest = latest
	if latest.After(now) {
		latest = now // a clock skew must not make every future summary stale
	}
	affected := m.applyAntigravityQuotaReset(latest, now)
	if affected > 0 {
		log.Infof("antigravity quota reset feed: reset announced at %s; %d account(s) will be checked afresh", latest.UTC().Format(time.RFC3339), affected)
	}
	checked := m.recheckAntigravityCooldownsAfterReset(ctx, cfg, latest, now)
	if checked > 0 {
		log.Infof("antigravity quota reset feed: rechecked %d account(s) with quota cooldowns older than the reset", checked)
	}
	if affected > 0 || checked > 0 {
	} else if !state.announced {
		log.Debugf("antigravity quota reset feed: newest reset %s, no account affected", latest.UTC().Format(time.RFC3339))
	}
	state.announced = true
}

// recheckAntigravityCooldownsAfterReset asks Google right away (through the shared call
// budget) about every Antigravity auth holding a plain quota cooldown (a real 429)
// recorded before resetAt, and releases what the fresh summary says has quota again. The
// feed is a third party and a reset may not cover every family, so nothing is released
// on its word alone. It returns the number of auths checked.
func (m *Manager) recheckAntigravityCooldownsAfterReset(ctx context.Context, cfg *internalconfig.Config, resetAt, now time.Time) int {
	settings, _ := antigravityQuotaRevalidateSettingsFromConfig(cfg)
	settings.reserve, _ = antigravityQuotaReserveSettingsFromConfig(cfg)
	settings.minCooldown = 0
	checked := 0
	for _, authID := range m.antigravityQuotaCandidates(now, 0) {
		if ctx.Err() != nil {
			break
		}
		fence, _, ok := m.quotaReleaseFenceFor(authID, now, 0)
		if !ok {
			continue
		}
		older := false
		for _, want := range fence.models {
			older = older || want.updatedAt.Before(resetAt)
		}
		if !older {
			continue
		}
		m.antigravityQuotaMu.Lock()
		if record := m.antigravityQuotaRecords[authID]; record != nil && record.summary != nil && record.summary.fetchedAt.Before(resetAt) {
			record.summaryStale = true
		}
		m.antigravityQuotaMu.Unlock()
		m.revalidateAntigravityAuthQuota(ctx, authID, settings)
		checked++
	}
	return checked
}

func fetchAntigravityQuotaResetFeed(ctx context.Context, cfg *internalconfig.Config, feedURL string, state *antigravityQuotaResetFeedState) (time.Time, bool, error) {
	reqCtx, cancel := context.WithTimeout(ctx, antigravityQuotaResetFeedTimeout)
	defer cancel()
	req, errReq := http.NewRequestWithContext(reqCtx, http.MethodGet, feedURL, nil)
	if errReq != nil {
		return time.Time{}, false, errReq
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "cliproxyapi-quota-reset-feed")
	if state.etag != "" {
		req.Header.Set("If-None-Match", state.etag)
	}
	client := antigravityQuotaResetFeedClient
	if cfg != nil && strings.TrimSpace(cfg.ProxyURL) != "" {
		transport, _, errProxy := proxyutil.BuildHTTPTransport(cfg.ProxyURL)
		if errProxy != nil {
			return time.Time{}, false, errProxy
		}
		if transport != nil {
			client = &http.Client{Transport: transport}
		}
	}
	resp, errDo := client.Do(req)
	if errDo != nil {
		return time.Time{}, false, errDo
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified {
		return time.Time{}, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, false, antigravityQuotaStatusError(resp.StatusCode)
	}
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, antigravityQuotaResetFeedMaxBytes))
	if errRead != nil {
		return time.Time{}, false, errRead
	}
	latest, errParse := latestAntigravityQuotaReset(body)
	if errParse != nil {
		return time.Time{}, false, errAntigravityQuotaDecode
	}
	state.etag = resp.Header.Get("ETag")
	return latest, false, nil
}

// applyAntigravityQuotaReset marks every record whose summary predates resetAt as stale and
// due now, and has the next reserve pass lift its holds (the hold came from pre-reset data).
// It returns the number of records affected.
func (m *Manager) applyAntigravityQuotaReset(resetAt, now time.Time) int {
	m.antigravityQuotaMu.Lock()
	defer m.antigravityQuotaMu.Unlock()
	affected := 0
	for _, record := range m.antigravityQuotaRecords {
		// A global reset makes earlier strikes meaningless (antigravity_strike_breaker.go).
		record.strikes = nil
		staleSummary := record.summary != nil && record.summary.fetchedAt.Before(resetAt)
		holds := len(record.holds) > 0 && (record.summary == nil || staleSummary)
		if !staleSummary && !holds {
			continue
		}
		affected++
		record.summaryStale = true
		record.rates = nil
		record.resetLift = record.resetLift || holds
		record.nextDueAt = now
	}
	return affected
}
