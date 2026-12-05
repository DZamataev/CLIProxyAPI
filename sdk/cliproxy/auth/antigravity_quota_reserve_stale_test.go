package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func agZeroBudget(t *testing.T) {
	t.Helper()
	previous := antigravityQuotaFetchBudget
	antigravityQuotaFetchBudget = 0
	t.Cleanup(func() { antigravityQuotaFetchBudget = previous })
}

// 2026-12-01: reset-quota cleared the holds and the very next pass put them back from the
// cached (pre-reset) summary without asking Google.
func TestAntigravityQuotaReserve_ResetQuotaMakesSummaryStaleNoRehold(t *testing.T) {
	reset := time.Now().Add(48 * time.Hour)
	manager, _, server := newAGReserveManager(t, agSummary(agBucket("gemini-weekly", 0.01, reset)))
	const id, key = "ag-stale-reset-quota", "gemini-4-neon-xhigh"
	registerAGReserveAuth(t, manager, id, []string{key}, nil)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if !agReserveHeld(t, manager, id, key) {
		t.Fatalf("no hold")
	}
	calls := server.calls.Load()

	if _, _, errReset := manager.ResetQuota(context.Background(), id); errReset != nil {
		t.Fatalf("reset-quota: %v", errReset)
	}
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if agReserveHeld(t, manager, id, key) {
		t.Fatalf("reserve re-placed the hold from the summary reset-quota overrode")
	}
	if server.calls.Load() != calls {
		t.Fatalf("Google asked although the call budget was spent")
	}
	if !agReserveRecord(manager, id).summaryStale {
		t.Fatalf("summary not marked stale after the takeover")
	}

	// The next allowed check decides with fresh data: still exhausted → hold again.
	agZeroBudget(t)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if !agReserveHeld(t, manager, id, key) {
		t.Fatalf("fresh summary at 1%% placed no hold")
	}
	if agReserveRecord(manager, id).summaryStale {
		t.Fatalf("a stored fetch did not clear the stale mark")
	}
	server.body.Store(agSummary(agBucket("gemini-weekly", 1, reset)))
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if agReserveHeld(t, manager, id, key) {
		t.Fatalf("hold not lifted at 100%%")
	}
}

func TestAntigravityQuotaReserve_StaleSummaryIsDueWithoutTraffic(t *testing.T) {
	reset := time.Now().Add(48 * time.Hour)
	manager, _, _ := newAGReserveManager(t, agSummary(agBucket("gemini-weekly", 0.01, reset)))
	const id, key = "ag-stale-due", "gemini-4-neon-xhigh"
	registerAGReserveAuth(t, manager, id, []string{key}, nil)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if _, _, errReset := manager.ResetQuota(context.Background(), id); errReset != nil {
		t.Fatal(errReset)
	}
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)

	now := time.Now()
	manager.refreshAntigravityReserveRecords(now)
	manager.antigravityQuotaMu.Lock()
	record := manager.antigravityQuotaRecords[id]
	record.served = false
	record.lastFetchAt = now.Add(-antigravityQuotaFetchBudget - time.Second)
	record.nextDueAt = now.Add(-time.Second)
	manager.antigravityQuotaMu.Unlock()
	if !manager.antigravityReserveDue(id, now) {
		t.Fatalf("a stale summary did not make the idle account due")
	}
}

func TestAntigravityQuotaReserve_ConfirmedHoldRecheckedHourly(t *testing.T) {
	reset := time.Now().Add(72 * time.Hour)
	manager, _, server := newAGReserveManager(t, agSummary(agBucket("gemini-weekly", 0.0, reset)))
	const id, key = "ag-hold-recheck", "gemini-4-neon-xhigh"
	registerAGReserveAuth(t, manager, id, []string{key}, nil)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if !agReserveHeld(t, manager, id, key) {
		t.Fatalf("no hold")
	}

	check := func(sinceFetch time.Duration) bool {
		now := time.Now()
		manager.refreshAntigravityReserveRecords(now)
		manager.antigravityQuotaMu.Lock()
		record := manager.antigravityQuotaRecords[id]
		record.served = false
		record.lastFetchAt = now.Add(-sinceFetch)
		record.nextDueAt = now.Add(time.Hour) // far away: only the hold recheck may fire
		manager.antigravityQuotaMu.Unlock()
		return manager.antigravityReserveDue(id, now)
	}
	if check(30 * time.Minute) {
		t.Fatalf("confirmed hold re-checked before an hour")
	}
	if !check(antigravityReserveHoldRecheck + time.Second) {
		t.Fatalf("confirmed hold not re-checked after an hour")
	}

	// Google reset early: the recheck lifts the hold.
	server.body.Store(agSummary(agBucket("gemini-weekly", 1, time.Now().Add(7*24*time.Hour))))
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if agReserveHeld(t, manager, id, key) {
		t.Fatalf("hourly recheck did not lift the hold after an early reset")
	}
}

func TestLatestAntigravityQuotaReset(t *testing.T) {
	body := []byte(`{"meta":{},"data":[
		{"kind":"reset","scope":"all","product":"antigravity","announced_at":"2026-12-01T06:19:52Z"},
		{"kind":"policy","scope":"all","product":"antigravity","announced_at":"2026-12-02T06:00:00Z"},
		{"kind":"reset","scope":"all","product":"gemini-cli","announced_at":"2026-12-03T06:00:00Z"},
		{"kind":"reset","scope":"pro","product":"antigravity","announced_at":"2026-12-04T06:00:00Z"},
		{"kind":"reset","scope":"all","product":"antigravity","announced_at":"bad"},
		{"kind":"reset","product":"antigravity","announced_at":"2026-11-26T07:19:24Z"}
	]}`)
	latest, err := latestAntigravityQuotaReset(body)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 1, 6, 19, 52, 0, time.UTC); !latest.Equal(want) {
		t.Fatalf("latest = %s, want %s", latest, want)
	}
	if _, errBad := latestAntigravityQuotaReset([]byte(`<html>`)); errBad == nil {
		t.Fatalf("want a decode error")
	}
}

func TestAntigravityQuotaResetFeed_LiftsHoldsFromOlderSummaries(t *testing.T) {
	weekReset := time.Now().Add(72 * time.Hour)
	manager, _, server := newAGReserveManager(t, agSummary(agBucket("gemini-weekly", 0.0, weekReset)))
	const id, key = "ag-feed-lift", "gemini-4-neon-xhigh"
	registerAGReserveAuth(t, manager, id, []string{key}, nil)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if !agReserveHeld(t, manager, id, key) {
		t.Fatalf("no hold")
	}
	calls := server.calls.Load()
	// The hold's summary is a minute old; the reset was announced after it, half a minute ago.
	manager.antigravityQuotaMu.Lock()
	manager.antigravityQuotaRecords[id].summary.fetchedAt = time.Now().Add(-time.Minute)
	manager.antigravityQuotaMu.Unlock()
	announced := time.Now().Add(-30 * time.Second).Truncate(time.Second)
	feedHits := 0
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		feedHits++
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte(`{"data":[{"kind":"reset","scope":"all","product":"antigravity","announced_at":"` + announced.UTC().Format(time.RFC3339) + `"}]}`))
	}))
	t.Cleanup(feed.Close)
	cfg := &internalconfig.Config{}
	cfg.Antigravity.QuotaResetFeed = feed.URL

	hook := agCaptureLogs(t)
	pollAt := time.Now()
	manager.pollAntigravityQuotaResetFeed(context.Background(), cfg, pollAt)
	record := agReserveRecord(manager, id)
	if !record.summaryStale || !record.resetLift {
		t.Fatalf("announced reset did not mark the record: stale=%v lift=%v", record.summaryStale, record.resetLift)
	}
	// The pass lifts at once; with the budget spent it must not re-hold from the old data.
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if agReserveHeld(t, manager, id, key) {
		t.Fatalf("hold not lifted after the announced reset")
	}
	if server.calls.Load() != calls {
		t.Fatalf("lifting asked Google although the budget was spent")
	}
	sawLift := false
	for _, entry := range hook.AllEntries() {
		sawLift = sawLift || strings.Contains(entry.Message, "(quota reset announced)")
	}
	if !sawLift {
		t.Fatalf("no lift log line naming the announced reset")
	}

	// Polled again within 15 min: no request. After it: conditional request, 304, no change.
	manager.pollAntigravityQuotaResetFeed(context.Background(), cfg, pollAt.Add(time.Minute))
	if feedHits != 1 {
		t.Fatalf("feed polled %d times within the interval", feedHits)
	}
	manager.pollAntigravityQuotaResetFeed(context.Background(), cfg, pollAt.Add(antigravityQuotaResetFeedInterval+time.Second))
	if feedHits != 2 {
		t.Fatalf("feed not polled after the interval")
	}

	// A summary fetched after the reset is not affected by the same announcement again.
	agZeroBudget(t)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if agReserveRecord(manager, id).summaryStale {
		t.Fatalf("fresh fetch left the summary stale")
	}
	if n := manager.applyAntigravityQuotaReset(announced, time.Now()); n != 0 {
		t.Fatalf("a summary newer than the reset was marked stale (%d)", n)
	}
}

func TestAntigravityQuotaResetFeed_DisabledAndFailures(t *testing.T) {
	manager, _, _ := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.5, time.Now().Add(time.Hour))))
	manager.pollAntigravityQuotaResetFeed(context.Background(), &internalconfig.Config{}, time.Now())
	if !manager.antigravityQuotaFeed.polledAt.IsZero() {
		t.Fatalf("feed polled while unset")
	}
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(broken.Close)
	cfg := &internalconfig.Config{}
	cfg.Antigravity.QuotaResetFeed = broken.URL
	hook := agCaptureLogs(t)
	now := time.Now()
	manager.pollAntigravityQuotaResetFeed(context.Background(), cfg, now)
	manager.pollAntigravityQuotaResetFeed(context.Background(), cfg, now.Add(antigravityQuotaResetFeedInterval+time.Second))
	warns := 0
	for _, entry := range hook.AllEntries() {
		if strings.Contains(entry.Message, "quota reset feed") {
			warns++
		}
	}
	if warns != 1 {
		t.Fatalf("feed failure warnings = %d, want 1 (rate-limited)", warns)
	}
}

func TestAntigravityQuotaResetFeed_RechecksReal429CooldownsWithGoogle(t *testing.T) {
	for _, tc := range []struct {
		name     string
		left     float64
		released bool
	}{{"quota back", 0.5, true}, {"still exhausted", 0.01, false}} {
		t.Run(tc.name, func(t *testing.T) {
			manager, _, server := newAGReserveManager(t, agSummary(agBucket("gemini-5h", tc.left, time.Now().Add(time.Hour))))
			id := "ag-feed-429-" + strings.ReplaceAll(tc.name, " ", "-")
			const key = "gemini-4-neon-xhigh"
			registerAGReserveAuth(t, manager, id, []string{key}, nil)
			retry := 72 * time.Hour
			manager.MarkResult(context.Background(), Result{AuthID: id, Provider: "antigravity", Model: key, Error: &Error{HTTPStatus: 429, Message: "quota"}, RetryAfter: &retry})
			time.Sleep(5 * time.Millisecond)
			resetAt := time.Now()

			cfg := &internalconfig.Config{}
			if n := manager.recheckAntigravityCooldownsAfterReset(context.Background(), cfg, resetAt, time.Now()); n != 1 {
				t.Fatalf("checked %d accounts, want 1", n)
			}
			if server.calls.Load() != 1 {
				t.Fatalf("Google asked %d times, want 1", server.calls.Load())
			}
			state := agQuotaState(t, manager, id, key)
			held := state.Quota.Exceeded && state.NextRetryAfter.After(time.Now())
			if held == tc.released {
				t.Fatalf("released=%v, want %v", !held, tc.released)
			}
			// A cooldown recorded after the reset is not the feed's business.
			if n := manager.recheckAntigravityCooldownsAfterReset(context.Background(), cfg, resetAt.Add(-time.Hour), time.Now()); n != 0 {
				t.Fatalf("rechecked a cooldown newer than the reset")
			}
		})
	}
}

func TestAntigravityQuotaReserve_TakeoverAndFreshFetchInOnePass(t *testing.T) {
	reset := time.Now().Add(48 * time.Hour)
	manager, _, server := newAGReserveManager(t, agSummary(agBucket("gemini-weekly", 0.01, reset), agBucket("3p-weekly", 0.01, reset)))
	const id, key = "ag-stale-same-pass", "gemini-4-neon-xhigh"
	registerAGReserveAuth(t, manager, id, []string{key, "claude-opus-5-5-high"}, nil)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if !agReserveHeld(t, manager, id, key) {
		t.Fatalf("no hold")
	}
	if _, _, errReset := manager.ResetQuota(context.Background(), id); errReset != nil {
		t.Fatal(errReset)
	}
	// Due with a free budget: the pass sweeps the takeover, fetches, and the fresh summary
	// (still 1%) decides — it must not be thrown away as stale.
	agZeroBudget(t)
	agReserveMakeDue(manager, id)
	calls := server.calls.Load()
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if server.calls.Load() != calls+1 {
		t.Fatalf("no fresh fetch in the pass")
	}
	if agReserveRecord(manager, id).summaryStale {
		t.Fatalf("fresh summary marked stale in the same pass")
	}
	if !agReserveHeld(t, manager, id, key) || !agReserveHeld(t, manager, id, "claude-opus-5-5-high") {
		t.Fatalf("fresh summary at 1%% did not hold both families")
	}
}

func TestAntigravityQuotaResetFeed_FreshSummaryInSamePassKeepsHold(t *testing.T) {
	weekReset := time.Now().Add(72 * time.Hour)
	manager, _, _ := newAGReserveManager(t, agSummary(agBucket("gemini-weekly", 0.0, weekReset)))
	const id, key = "ag-feed-no-flap", "gemini-4-neon-xhigh"
	registerAGReserveAuth(t, manager, id, []string{key}, nil)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	manager.antigravityQuotaMu.Lock()
	manager.antigravityQuotaRecords[id].summary.fetchedAt = time.Now().Add(-time.Minute)
	manager.antigravityQuotaMu.Unlock()
	if n := manager.applyAntigravityQuotaReset(time.Now().Add(-30*time.Second), time.Now()); n != 1 {
		t.Fatalf("affected %d", n)
	}
	agZeroBudget(t) // the budget allows the check the reset asked for
	hook := agCaptureLogs(t)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	for _, entry := range hook.AllEntries() {
		if strings.Contains(entry.Message, "lifted") {
			t.Fatalf("hold flapped although the fresh summary still says 0%%: %s", entry.Message)
		}
	}
	if !agReserveHeld(t, manager, id, key) {
		t.Fatalf("hold lost")
	}
}

func TestAntigravityQuotaResetFeed_ReserveOffWithPendingLift(t *testing.T) {
	weekReset := time.Now().Add(72 * time.Hour)
	manager, _, _ := newAGReserveManager(t, agSummary(agBucket("gemini-weekly", 0.0, weekReset)))
	const id, key = "ag-feed-off", "gemini-4-neon-xhigh"
	registerAGReserveAuth(t, manager, id, []string{key}, nil)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	manager.antigravityQuotaMu.Lock()
	manager.antigravityQuotaRecords[id].summary.fetchedAt = time.Now().Add(-time.Minute)
	manager.antigravityQuotaMu.Unlock()
	manager.applyAntigravityQuotaReset(time.Now().Add(-30*time.Second), time.Now())
	manager.runAntigravityQuotaReservePass(context.Background(), antigravityQuotaReserveSettings{interval: 30 * time.Minute})
	if agReserveHeld(t, manager, id, key) {
		t.Fatalf("hold kept with the reserve off")
	}
	if agReserveRecord(manager, id).resetLift {
		t.Fatalf("pending lift flag left behind")
	}
}

// Since 2026-12-01 Google returns the Gemini groups only to the Hub identity.
func TestAntigravityQuotaFetchSendsHubUserAgent(t *testing.T) {
	manager, exec, _ := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.5, time.Now().Add(time.Hour))))
	const id = "ag-hub-ua"
	registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, nil)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	exec.mu.Lock()
	defer exec.mu.Unlock()
	if len(exec.userAgents) != 1 || !strings.HasPrefix(exec.userAgents[0], "antigravity/hub/") {
		t.Fatalf("quota fetch User-Agent = %q, want the antigravity/hub/ identity", exec.userAgents)
	}
}

// 2026-12-05: Google reset the Gemini quota without an announcement in the feed. One held
// account saw it at its hourly recheck (1% → 100%), the other kept its hold until its own.
func TestAntigravityQuotaReserve_EarlyRefillRechecksOtherHolds(t *testing.T) {
	reset := time.Now().Add(72 * time.Hour)
	manager, _, server := newAGReserveManager(t, agSummary(agBucket("gemini-weekly", 0.01, reset), agBucket("3p-weekly", 0.01, reset)))
	const first, second, key, claude = "ag-refill-a", "ag-refill-b", "gemini-4-neon-xhigh", "claude-opus-5-5-high"
	registerAGReserveAuth(t, manager, first, []string{key, claude}, nil)
	registerAGReserveAuth(t, manager, second, []string{key, claude}, nil)
	for _, id := range []string{first, second} {
		agReserveMakeDue(manager, id)
	}
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	for _, id := range []string{first, second} {
		if !agReserveHeld(t, manager, id, key) || !agReserveHeld(t, manager, id, claude) {
			t.Fatalf("%s: no holds at 1%%", id)
		}
	}

	// Gemini refills at Google; 3p does not. Only the first account is due (its hourly
	// recheck); the second checked 20 minutes ago.
	server.body.Store(agSummary(agBucket("gemini-weekly", 1, time.Now().Add(7*24*time.Hour)), agBucket("3p-weekly", 0.01, reset)))
	now := time.Now()
	manager.antigravityQuotaMu.Lock()
	manager.antigravityQuotaRecords[first].lastFetchAt = now.Add(-antigravityReserveHoldRecheck - time.Second)
	manager.antigravityQuotaRecords[second].lastFetchAt = now.Add(-20 * time.Minute)
	for _, id := range []string{first, second} {
		manager.antigravityQuotaRecords[id].nextDueAt = now.Add(time.Hour)
		manager.antigravityQuotaRecords[id].served = false
	}
	manager.antigravityQuotaMu.Unlock()
	calls := server.calls.Load()
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)

	if got := server.calls.Load() - calls; got != 2 {
		t.Fatalf("Google asked %d times, want 2 (the due account, then the held one)", got)
	}
	for _, id := range []string{first, second} {
		if agReserveHeld(t, manager, id, key) {
			t.Fatalf("%s: gemini hold not lifted after the early refill", id)
		}
		if !agReserveHeld(t, manager, id, claude) {
			t.Fatalf("%s: 3p hold lifted although 3p did not refill", id)
		}
	}
}

func TestAntigravityQuotaEarlyRefills(t *testing.T) {
	now := time.Now()
	later := now.Add(48 * time.Hour)
	previous := &antigravityQuotaSnapshot{fetchedAt: now.Add(-time.Hour), buckets: []antigravityQuotaBucketState{
		{bucketID: "gemini-weekly", family: "gemini", fraction: 0.01, resetTime: later},
		{bucketID: "gemini-5h", family: "gemini", fraction: 0.0, resetTime: now.Add(-time.Minute)}, // window ran out: a normal reset
		{bucketID: "3p-weekly", family: "3p", fraction: 0.6, resetTime: later},
	}}
	current := &antigravityQuotaSnapshot{fetchedAt: now, buckets: []antigravityQuotaBucketState{
		{bucketID: "gemini-weekly", family: "gemini", fraction: 1, resetTime: now.Add(7 * 24 * time.Hour)},
		{bucketID: "gemini-5h", family: "gemini", fraction: 1, resetTime: now.Add(5 * time.Hour)},
		{bucketID: "3p-weekly", family: "3p", fraction: 0.9, resetTime: later}, // rise below the threshold
	}}
	refills := antigravityQuotaEarlyRefills(previous, current)
	if len(refills) != 1 || refills[0].bucketID != "gemini-weekly" {
		t.Fatalf("refills = %+v, want only gemini-weekly", refills)
	}
}
