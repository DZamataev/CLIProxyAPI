package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

var agReserveSettings = antigravityQuotaReserveSettings{reserve: 0.02, interval: 30 * time.Minute}

func agBucket(id string, fraction float64, reset time.Time) string {
	resetField := ""
	if !reset.IsZero() {
		resetField = `,"resetTime":"` + reset.UTC().Format(time.RFC3339) + `"`
	}
	return fmt.Sprintf(`{"bucketId":%q,"remainingFraction":%v%s}`, id, fraction, resetField)
}

func agSummary(buckets ...string) string {
	return `{"groups":[{"buckets":[` + strings.Join(buckets, ",") + `]}]}`
}

// agReserveServer serves a summary body that tests can swap, counting calls.
type agReserveServer struct {
	body  atomic.Value
	calls atomic.Int64
}

func (s *agReserveServer) handler(w http.ResponseWriter, _ *http.Request) {
	s.calls.Add(1)
	body, _ := s.body.Load().(string)
	_, _ = io.WriteString(w, body)
}

func newAGReserveManager(t *testing.T, body string) (*Manager, *agQuotaTestExecutor, *agReserveServer) {
	t.Helper()
	server := &agReserveServer{}
	server.body.Store(body)
	manager, exec := newAGQuotaTestManager(t, server.handler)
	return manager, exec, server
}

// registerAGReserveAuth registers an Antigravity auth serving routeModels (registry IDs).
func registerAGReserveAuth(t *testing.T, manager *Manager, id string, routeModels []string, states map[string]*ModelState) {
	t.Helper()
	reg := registry.GetGlobalRegistry()
	models := make([]*registry.ModelInfo, 0, len(routeModels))
	for _, model := range routeModels {
		models = append(models, &registry.ModelInfo{ID: model})
	}
	reg.RegisterClient(id, "antigravity", models)
	t.Cleanup(func() { reg.UnregisterClient(id) })
	if _, errRegister := manager.Register(context.Background(), agQuotaAuth(id, states)); errRegister != nil {
		t.Fatalf("register %s: %v", id, errRegister)
	}
}

// agReserveMakeDue marks the auth as having served traffic with its next check due now.
func agReserveMakeDue(manager *Manager, id string) {
	manager.refreshAntigravityReserveRecords(time.Now())
	manager.antigravityQuotaMu.Lock()
	defer manager.antigravityQuotaMu.Unlock()
	record := manager.antigravityQuotaRecords[id]
	record.served = true
	record.nextDueAt = time.Time{}
	record.lastFetchAt = time.Time{}
}

func agReserveRecord(manager *Manager, id string) antigravityQuotaRecord {
	manager.antigravityQuotaMu.Lock()
	defer manager.antigravityQuotaMu.Unlock()
	if record := manager.antigravityQuotaRecords[id]; record != nil {
		return *record
	}
	return antigravityQuotaRecord{}
}

func agReserveHeld(t *testing.T, manager *Manager, id, key string) bool {
	t.Helper()
	auth, _ := manager.GetByID(id)
	state := auth.ModelStates[key]
	return state != nil && state.Quota.Exceeded && state.NextRetryAfter.After(time.Now()) && strings.HasPrefix(state.StatusMessage, "quota reserve:")
}

func agPick(t *testing.T, manager *Manager, model string) (*Auth, error) {
	t.Helper()
	picked, _, errPick := manager.pickNext(context.Background(), "antigravity", model, cliproxyexecutor.Options{}, nil)
	return picked, errPick
}

func TestAntigravityQuotaReserveSettingsFromConfig(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	cases := []struct {
		name     string
		cfg      internalconfig.AntigravityConfig
		reserve  float64
		interval time.Duration
		warn     bool
	}{
		{name: "defaults", interval: 30 * time.Minute},
		{name: "on", cfg: internalconfig.AntigravityConfig{QuotaReserve: f(0.02), QuotaReserveInterval: "45m"}, reserve: 0.02, interval: 45 * time.Minute},
		{name: "zero is off", cfg: internalconfig.AntigravityConfig{QuotaReserve: f(0)}, interval: 30 * time.Minute},
		{name: "one is invalid", cfg: internalconfig.AntigravityConfig{QuotaReserve: f(1)}, interval: 30 * time.Minute, warn: true},
		{name: "negative", cfg: internalconfig.AntigravityConfig{QuotaReserve: f(-0.1)}, interval: 30 * time.Minute, warn: true},
		{name: "NaN", cfg: internalconfig.AntigravityConfig{QuotaReserve: f(math.NaN())}, interval: 30 * time.Minute, warn: true},
		{name: "short interval floored", cfg: internalconfig.AntigravityConfig{QuotaReserveInterval: "5m"}, interval: 15 * time.Minute, warn: true},
		{name: "bad interval", cfg: internalconfig.AntigravityConfig{QuotaReserveInterval: "soon"}, interval: 30 * time.Minute, warn: true},
		{name: "negative interval", cfg: internalconfig.AntigravityConfig{QuotaReserveInterval: "-1m"}, interval: 30 * time.Minute, warn: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			settings, warning := antigravityQuotaReserveSettingsFromConfig(&internalconfig.Config{Antigravity: tc.cfg})
			if settings.reserve != tc.reserve || settings.interval != tc.interval || (warning != "") != tc.warn {
				t.Fatalf("settings %+v warning %q, want reserve %v interval %s warn %v", settings, warning, tc.reserve, tc.interval, tc.warn)
			}
		})
	}
	cfg, errParse := internalconfig.ParseConfigBytes([]byte("antigravity:\n  quota-reserve: 0.02\n  quota-reserve-interval: 20m\n"))
	if errParse != nil {
		t.Fatalf("parse: %v", errParse)
	}
	if settings, warning := antigravityQuotaReserveSettingsFromConfig(cfg.CloneForRuntime()); settings.reserve != 0.02 || settings.interval != 20*time.Minute || warning != "" {
		t.Fatalf("yaml settings %+v warning %q", settings, warning)
	}
}

func TestParseAntigravityQuotaBuckets_Detail(t *testing.T) {
	reset := time.Date(2026, 11, 28, 12, 24, 0, 0, time.UTC)
	buckets, err := parseAntigravityQuotaBuckets([]byte(`{"groups":[{"buckets":[
		{"bucketId":"gemini-5h","window":"5h","remainingFraction":0.073,"resetTime":"2026-11-28T12:24:00Z"},
		{"bucketId":"gemini-weekly","window":"weekly","remainingFraction":0.585,"resetTime":"bad"},
		{"bucketId":"3p-5h","window":"5h","disabled":true}
	]}]}`))
	if err != nil || len(buckets) != 3 {
		t.Fatalf("buckets %+v err %v", buckets, err)
	}
	if b := buckets[0]; b.family != "gemini" || b.window != "5h" || b.fraction != 0.073 || !b.resetTime.Equal(reset) || b.disabled {
		t.Errorf("bucket 0 = %+v", b)
	}
	if b := buckets[1]; !b.resetTime.IsZero() {
		t.Errorf("unparseable resetTime kept: %+v", b)
	}
	if b := buckets[2]; !b.disabled || b.family != "3p" || b.fraction != 0 {
		t.Errorf("bucket 2 = %+v", b)
	}
	if minimums := antigravityQuotaFamilyMinimums(buckets); len(minimums) != 1 || minimums["gemini"] != 0.073 {
		t.Errorf("family minimums = %v", minimums)
	}
}

func TestAntigravityQuotaBurnRates(t *testing.T) {
	t0 := time.Now()
	reset := t0.Add(3 * time.Hour)
	previous := &antigravityQuotaSnapshot{fetchedAt: t0, buckets: []antigravityQuotaBucketState{
		{bucketID: "gemini-5h", fraction: 0.50, resetTime: reset},
		{bucketID: "gemini-weekly", fraction: 0.80, resetTime: reset},
		{bucketID: "3p-5h", fraction: 0.40, resetTime: reset},
		{bucketID: "3p-weekly", fraction: 0.30},
	}}
	current := &antigravityQuotaSnapshot{fetchedAt: t0.Add(100 * time.Second), buckets: []antigravityQuotaBucketState{
		{bucketID: "gemini-5h", fraction: 0.40, resetTime: reset},                // burned 0.10 in 100 s
		{bucketID: "gemini-weekly", fraction: 0.90, resetTime: reset},            // rose: reset
		{bucketID: "3p-5h", fraction: 0.30, resetTime: reset.Add(5 * time.Hour)}, // new window
		{bucketID: "3p-weekly", fraction: 0.20},                                  // no resetTime
	}}
	rates := antigravityQuotaBurnRates(previous, current)
	if len(rates) != 1 || math.Abs(rates["gemini-5h"]-0.001) > 1e-12 {
		t.Fatalf("rates = %v, want only gemini-5h at 0.001/s", rates)
	}
	if got := antigravityQuotaBurnRates(nil, current); len(got) != 0 {
		t.Fatalf("rates without a previous summary = %v", got)
	}
}

func TestAntigravityQuotaNextCheckDelay(t *testing.T) {
	snapshot := &antigravityQuotaSnapshot{buckets: []antigravityQuotaBucketState{
		{bucketID: "gemini-5h", fraction: 0.22},
		{bucketID: "3p-5h", fraction: 0.50},
		{bucketID: "dead", fraction: 0.01},
		{bucketID: "off", fraction: 0.30, disabled: true},
	}}
	perMinute := func(fraction float64) float64 { return fraction / 60 }
	cases := []struct {
		name  string
		rates map[string]float64
		want  time.Duration
	}{
		{name: "no rate uses interval", want: 30 * time.Minute},
		{name: "predicted crossing inside clamp", rates: map[string]float64{"gemini-5h": perMinute(0.01)}, want: 20 * time.Minute},
		{name: "fast burn floored at budget", rates: map[string]float64{"gemini-5h": perMinute(0.1)}, want: 15 * time.Minute},
		{name: "slow burn capped at interval", rates: map[string]float64{"gemini-5h": perMinute(0.001)}, want: 30 * time.Minute},
		{name: "fastest bucket wins", rates: map[string]float64{"gemini-5h": perMinute(0.001), "3p-5h": perMinute(0.024)}, want: 20 * time.Minute},
		{name: "bucket at reserve and disabled ignored", rates: map[string]float64{"dead": 1, "off": 1}, want: 30 * time.Minute},
	}
	for _, tc := range cases {
		if got := antigravityQuotaNextCheckDelay(snapshot, tc.rates, agReserveSettings); got.Round(time.Second) != tc.want {
			t.Errorf("%s: delay = %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestAntigravityReserveFamilies(t *testing.T) {
	now := time.Now()
	early, late := now.Add(time.Hour), now.Add(5*time.Hour)
	snapshot := &antigravityQuotaSnapshot{fetchedAt: now.Add(-time.Minute), buckets: []antigravityQuotaBucketState{
		{bucketID: "gemini-5h", family: "gemini", fraction: 0.01, resetTime: early},
		{bucketID: "gemini-weekly", family: "gemini", fraction: 0.02, resetTime: late},
		{bucketID: "3p-5h", family: "3p", fraction: 0.00, disabled: true},
		{bucketID: "3p-weekly", family: "3p", fraction: 0.50, resetTime: late},
		{bucketID: "gemini-argon-5h", family: "argon", fraction: 0.01},
		{bucketID: "gemini-carbon-5h", family: "carbon", fraction: 0.0, disabled: true},
	}}
	families := antigravityReserveFamilies(snapshot, nil, 0.02, true, now)
	if d := families["gemini"]; !d.present || !d.inReserve || !d.deadline.Equal(late) || d.left != 0.01 || d.predicted {
		t.Errorf("gemini = %+v, want in reserve until the latest low bucket reset", d)
	}
	if d := families["3p"]; !d.present || d.inReserve {
		t.Errorf("3p = %+v, want present and above (disabled bucket ignored)", d)
	}
	if d := families["argon"]; !d.inReserve || !d.deadline.Equal(snapshot.fetchedAt.Add(10*time.Minute)) {
		t.Errorf("argon = %+v, want missing resetTime → fetch + 10m", d)
	}
	if _, ok := families["carbon"]; ok {
		t.Errorf("carbon present although all its buckets are disabled")
	}

	t.Run("reset bucket and expired grace say nothing", func(t *testing.T) {
		old := &antigravityQuotaSnapshot{fetchedAt: now.Add(-20 * time.Minute), buckets: []antigravityQuotaBucketState{
			{bucketID: "gemini-5h", family: "gemini", fraction: 0.01, resetTime: now.Add(-time.Minute)},
			{bucketID: "gemini-argon-5h", family: "argon", fraction: 0.01},
		}}
		if got := antigravityReserveFamilies(old, nil, 0.02, true, now); len(got) != 0 {
			t.Fatalf("families = %+v, want none", got)
		}
	})
	t.Run("predicted crossing", func(t *testing.T) {
		burning := &antigravityQuotaSnapshot{fetchedAt: now.Add(-5 * time.Minute), buckets: []antigravityQuotaBucketState{
			{bucketID: "gemini-5h", family: "gemini", fraction: 0.10, resetTime: late},
		}}
		rates := map[string]float64{"gemini-5h": 0.02 / 60} // reaches 0.02 after 4 minutes
		if d := antigravityReserveFamilies(burning, rates, 0.02, true, now)["gemini"]; !d.inReserve || !d.predicted || !d.deadline.Equal(late) {
			t.Fatalf("served gemini = %+v, want predicted hold until reset", d)
		}
		if d := antigravityReserveFamilies(burning, rates, 0.02, false, now)["gemini"]; d.inReserve {
			t.Fatalf("idle gemini = %+v, want no prediction without traffic", d)
		}
		if d := antigravityReserveFamilies(burning, rates, 0.02, true, now.Add(-2*time.Minute))["gemini"]; d.inReserve {
			t.Fatalf("before the crossing = %+v, want not yet", d)
		}
	})
}

func TestAntigravityQuotaBudget_ConcurrentReserveAndRevalidatorShareOneCall(t *testing.T) {
	release := make(chan struct{})
	server := &agReserveServer{}
	server.body.Store(agSummary(agBucket("gemini-5h", 0.5, time.Now().Add(time.Hour))))
	manager, _ := newAGQuotaTestManager(t, func(w http.ResponseWriter, r *http.Request) {
		<-release
		server.handler(w, r)
	})
	const id = "ag-reserve-budget"
	registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, nil)

	results := make(chan *antigravityQuotaSnapshot, 2)
	var wg sync.WaitGroup
	for _, call := range []struct {
		maxAge time.Duration
		caller string
	}{{0, "reserve"}, {antigravityQuotaFetchBudget, "revalidate"}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- manager.antigravityQuotaSnapshotFor(context.Background(), id, call.maxAge, agReserveSettings, call.caller)
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for agReserveRecord(manager, id).inFlight == nil {
		if time.Now().After(deadline) {
			t.Fatalf("no fetch started")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // let the second caller find the flight
	close(release)
	wg.Wait()
	close(results)
	var got []*antigravityQuotaSnapshot
	for snapshot := range results {
		got = append(got, snapshot)
	}
	if server.calls.Load() != 1 {
		t.Fatalf("summary calls = %d, want 1 (single-flight)", server.calls.Load())
	}
	if got[0] == nil || got[0] != got[1] {
		t.Fatalf("callers got %v and %v, want the same snapshot", got[0], got[1])
	}
	// Within the budget: the revalidator reuses the cache, the reserve gets nothing, no call.
	if cached := manager.antigravityQuotaSnapshotFor(context.Background(), id, antigravityQuotaFetchBudget, agReserveSettings, "revalidate"); cached != got[0] {
		t.Fatalf("revalidator did not reuse the cached summary")
	}
	if fresh := manager.antigravityQuotaSnapshotFor(context.Background(), id, 0, agReserveSettings, "reserve"); fresh != nil {
		t.Fatalf("reserve got a summary inside the budget")
	}
	if server.calls.Load() != 1 {
		t.Fatalf("summary calls = %d, want still 1 inside the budget", server.calls.Load())
	}
}

// A caller that waited for a flight which then failed must not get the previous summary
// when it is older than that caller's maxAge (clean read R1-1).
func TestAntigravityQuotaBudget_WaiterOfFailedFetchGetsNoStaleSummary(t *testing.T) {
	release := make(chan struct{})
	manager, _ := newAGQuotaTestManager(t, func(w http.ResponseWriter, _ *http.Request) {
		<-release
		http.Error(w, "nope", http.StatusInternalServerError)
	})
	const id = "ag-reserve-stale-waiter"
	registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, nil)

	auth, _ := manager.GetByID(id)
	manager.mu.RLock()
	manager.antigravityQuotaMu.Lock()
	record := manager.antigravityQuotaRecordLocked(manager.auths[id])
	record.summary = &antigravityQuotaSnapshot{
		identity:  antigravityQuotaIdentityOf(auth),
		fetchedAt: time.Now().Add(-time.Hour),
		buckets:   []antigravityQuotaBucketState{{bucketID: "gemini-5h", family: "gemini", fraction: 0.8}},
	}
	manager.antigravityQuotaMu.Unlock()
	manager.mu.RUnlock()

	results := make(chan *antigravityQuotaSnapshot, 2)
	var wg sync.WaitGroup
	for _, call := range []struct {
		maxAge time.Duration
		caller string
	}{{0, "reserve"}, {antigravityQuotaFetchBudget, "revalidate"}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- manager.antigravityQuotaSnapshotFor(context.Background(), id, call.maxAge, agReserveSettings, call.caller)
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for agReserveRecord(manager, id).inFlight == nil {
		if time.Now().After(deadline) {
			t.Fatalf("no fetch started")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // let the second caller find the flight
	close(release)
	wg.Wait()
	close(results)
	for snapshot := range results {
		if snapshot != nil {
			t.Fatalf("a caller got the hour-old summary after the fetch failed")
		}
	}
}

func TestAntigravityQuotaBudget_FailedFetchSpendsSlot(t *testing.T) {
	manager, _ := newAGQuotaTestManager(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	})
	const id = "ag-reserve-failed"
	registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, nil)
	exec := manager.executorFor("antigravity").(*agQuotaTestExecutor)
	for i := 0; i < 3; i++ {
		manager.antigravityQuotaSnapshotFor(context.Background(), id, antigravityQuotaFetchBudget, agReserveSettings, "revalidate")
	}
	if exec.callCount() != 1 {
		t.Fatalf("summary calls = %d, want 1: a failed fetch spends the slot", exec.callCount())
	}
}

func TestAntigravityQuotaReserve_IdleAuthNotPolledAndStartSpread(t *testing.T) {
	manager, exec, _ := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.5, time.Now().Add(time.Hour))))
	ids := []string{"ag-reserve-spread-a", "ag-reserve-spread-b", "ag-reserve-spread-c"}
	for _, id := range ids {
		registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, nil)
	}
	start := time.Now()
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	for i, id := range ids {
		want := start.Add(time.Duration(i) * 5 * time.Minute)
		if got := agReserveRecord(manager, id).nextDueAt; got.Sub(want) > time.Second || want.Sub(got) > time.Second {
			t.Errorf("%s first check at %s, want %s (spread over 15m)", id, got.Sub(start).Round(time.Second), want.Sub(start))
		}
	}
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if exec.callCount() != 0 {
		t.Fatalf("idle auths polled: %d calls", exec.callCount())
	}
	// Traffic on the first auth (due now) makes exactly it due.
	manager.MarkResult(context.Background(), Result{AuthID: ids[0], Provider: "antigravity", Model: "served-probe", Success: true})
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if exec.callCount() != 1 {
		t.Fatalf("summary calls after traffic = %d, want 1", exec.callCount())
	}
	if record := agReserveRecord(manager, ids[0]); record.summary == nil || record.served {
		t.Fatalf("after the check: summary %v served %v, want a summary and served reset", record.summary, record.served)
	}
}

// agRotateToken commits a new access token, as the hourly refresh does (CredentialVersion+1).
func agRotateToken(t *testing.T, manager *Manager, id, token string) {
	t.Helper()
	before, _ := manager.GetByID(id)
	current, _ := manager.GetByID(id)
	current.Metadata["access_token"] = token
	if _, errUpdate := manager.Update(context.Background(), current); errUpdate != nil {
		t.Fatalf("update: %v", errUpdate)
	}
	if after, _ := manager.GetByID(id); after.CredentialVersion == before.CredentialVersion {
		t.Fatalf("token rotation did not bump CredentialVersion")
	}
}

func TestAntigravityQuotaRecord_TokenRefreshKeepsDataProjectChangeDrops(t *testing.T) {
	reset := time.Now().Add(time.Hour)
	manager, _, _ := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.5, reset)))
	const id = "ag-reserve-identity"
	registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, nil)
	if manager.antigravityQuotaSnapshotFor(context.Background(), id, 0, agReserveSettings, "reserve") == nil {
		t.Fatalf("no summary")
	}
	manager.antigravityQuotaMu.Lock()
	manager.antigravityQuotaRecords[id].rates = map[string]float64{"gemini-5h": 0.001}
	manager.antigravityQuotaRecords[id].served = true
	manager.antigravityQuotaMu.Unlock()
	before := agReserveRecord(manager, id)

	agRotateToken(t, manager, id, "tok-rotated")
	manager.refreshAntigravityReserveRecords(time.Now())
	kept := agReserveRecord(manager, id)
	if kept.summary != before.summary || kept.rates["gemini-5h"] != 0.001 || !kept.served {
		t.Fatalf("token refresh erased the record: summary %v rates %v served %v", kept.summary, kept.rates, kept.served)
	}

	current, _ := manager.GetByID(id)
	current.Metadata["project_id"] = "p2"
	if _, errUpdate := manager.Update(context.Background(), current); errUpdate != nil {
		t.Fatalf("update: %v", errUpdate)
	}
	manager.refreshAntigravityReserveRecords(time.Now())
	dropped := agReserveRecord(manager, id)
	if dropped.summary != nil || dropped.rates != nil || dropped.served {
		t.Fatalf("project change kept the old project's data: summary %v rates %v served %v", dropped.summary, dropped.rates, dropped.served)
	}
	if !dropped.lastFetchAt.Equal(before.lastFetchAt) {
		t.Fatalf("call budget reset by the identity change")
	}
}

func TestAntigravityQuotaReserve_RatesSurviveTokenRefreshSoPredictiveHoldFires(t *testing.T) {
	reset := time.Now().Add(3 * time.Hour)
	previousBudget := antigravityQuotaFetchBudget
	antigravityQuotaFetchBudget = 0
	t.Cleanup(func() { antigravityQuotaFetchBudget = previousBudget })
	manager, exec, server := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.30, reset)))
	const id, key = "ag-reserve-rate-refresh", "gemini-4-neon-xhigh"
	registerAGReserveAuth(t, manager, id, []string{key}, nil)
	if manager.antigravityQuotaSnapshotFor(context.Background(), id, 0, agReserveSettings, "reserve") == nil {
		t.Fatalf("first summary missing")
	}
	manager.antigravityQuotaMu.Lock()
	manager.antigravityQuotaRecords[id].summary.fetchedAt = time.Now().Add(-10 * time.Minute)
	manager.antigravityQuotaMu.Unlock()

	agRotateToken(t, manager, id, "tok-rotated") // the hourly refresh between two checks
	server.body.Store(agSummary(agBucket("gemini-5h", 0.10, reset)))
	if manager.antigravityQuotaSnapshotFor(context.Background(), id, 0, agReserveSettings, "reserve") == nil {
		t.Fatalf("second summary missing")
	}
	if got := exec.authHeaders[len(exec.authHeaders)-1]; got != "Bearer tok-rotated" {
		t.Fatalf("second check used %q, want the rotated token", got)
	}
	record := agReserveRecord(manager, id)
	if rate := record.rates["gemini-5h"]; rate <= 0 {
		t.Fatalf("burn rate lost across the token refresh: %v", record.rates)
	}
	// 0.10 left burning 0.20 per 10 min: the reserve (0.02) is reached after 4 minutes.
	manager.antigravityQuotaMu.Lock()
	manager.antigravityQuotaRecords[id].summary.fetchedAt = time.Now().Add(-5 * time.Minute)
	manager.antigravityQuotaRecords[id].served = true
	manager.antigravityQuotaMu.Unlock()
	manager.applyAntigravityReserve(context.Background(), id, agReserveSettings.reserve, false)
	if !agReserveHeld(t, manager, id, key) {
		t.Fatalf("no predictive hold although the rate survived the refresh")
	}
}

func TestAntigravityQuotaReserve_HeldAccountCheckedAfterTokenRefreshAndLifted(t *testing.T) {
	reset := time.Now().Add(48 * time.Hour) // a weekly bucket: waiting for the deadline would block for days
	previousBudget := antigravityQuotaFetchBudget
	antigravityQuotaFetchBudget = 0
	t.Cleanup(func() { antigravityQuotaFetchBudget = previousBudget })
	manager, exec, server := newAGReserveManager(t, agSummary(agBucket("gemini-weekly", 0.01, reset), agBucket("3p-weekly", 0.8, reset)))
	const id, key = "ag-reserve-held-refresh", "gemini-4-neon-xhigh"
	registerAGReserveAuth(t, manager, id, []string{key, "claude-sonnet-4-6"}, nil)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if !agReserveHeld(t, manager, id, key) {
		t.Fatalf("no hold")
	}
	// The account keeps serving its other family, then its token is refreshed.
	manager.MarkResult(context.Background(), Result{AuthID: id, Provider: "antigravity", Model: "claude-sonnet-4-6", Success: true})
	agRotateToken(t, manager, id, "tok-rotated")
	server.body.Store(agSummary(agBucket("gemini-weekly", 0.6, reset), agBucket("3p-weekly", 0.8, reset)))
	manager.antigravityQuotaMu.Lock()
	manager.antigravityQuotaRecords[id].nextDueAt = time.Time{}
	manager.antigravityQuotaMu.Unlock()
	calls := exec.callCount()
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if exec.callCount() != calls+1 {
		t.Fatalf("held account not checked after the token refresh")
	}
	if agReserveHeld(t, manager, id, key) {
		t.Fatalf("hold not lifted after the summary recovered")
	}
}

func TestAntigravityQuotaReserve_PredictiveHoldOnIdleAccountIsRechecked(t *testing.T) {
	reset := time.Now().Add(3 * time.Hour)
	previousBudget := antigravityQuotaFetchBudget
	antigravityQuotaFetchBudget = 0
	t.Cleanup(func() { antigravityQuotaFetchBudget = previousBudget })

	place := func(t *testing.T, fraction float64, predicted bool) (*Manager, *agQuotaTestExecutor, *agReserveServer) {
		manager, exec, server := newAGReserveManager(t, agSummary(agBucket("gemini-5h", fraction, reset)))
		const id = "ag-reserve-idle-predict"
		registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, nil)
		if manager.antigravityQuotaSnapshotFor(context.Background(), id, 0, agReserveSettings, "reserve") == nil {
			t.Fatalf("no summary")
		}
		manager.antigravityQuotaMu.Lock()
		record := manager.antigravityQuotaRecords[id]
		if predicted {
			record.summary.fetchedAt = time.Now().Add(-5 * time.Minute)
			record.rates = map[string]float64{"gemini-5h": 0.02 / 60}
			record.served = true
		}
		manager.antigravityQuotaMu.Unlock()
		manager.applyAntigravityReserve(context.Background(), id, agReserveSettings.reserve, false)
		if !agReserveHeld(t, manager, id, "gemini-4-neon-xhigh") {
			t.Fatalf("no hold")
		}
		// From here on the account is idle (the hold keeps it from serving) and its check is due.
		manager.antigravityQuotaMu.Lock()
		record.served = false
		record.servedMark = authServedCount(manager.auths[id])
		record.nextDueAt = time.Time{}
		manager.antigravityQuotaMu.Unlock()
		return manager, exec, server
	}

	t.Run("predictive hold is checked and lifted", func(t *testing.T) {
		manager, exec, server := place(t, 0.10, true)
		server.body.Store(agSummary(agBucket("gemini-5h", 0.08, reset)))
		calls := exec.callCount()
		manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
		if exec.callCount() != calls+1 {
			t.Fatalf("idle account with a predictive hold not checked at its due time")
		}
		if agReserveHeld(t, manager, "ag-reserve-idle-predict", "gemini-4-neon-xhigh") {
			t.Fatalf("predictive hold not lifted by a summary above the reserve")
		}
	})
	t.Run("predictive hold confirmed by a summary stops traffic-less checks", func(t *testing.T) {
		manager, exec, server := place(t, 0.10, true)
		server.body.Store(agSummary(agBucket("gemini-5h", 0.01, reset)))
		manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
		if !agReserveHeld(t, manager, "ag-reserve-idle-predict", "gemini-4-neon-xhigh") {
			t.Fatalf("confirmed hold lifted")
		}
		manager.antigravityQuotaMu.Lock()
		manager.antigravityQuotaRecords["ag-reserve-idle-predict"].nextDueAt = time.Time{}
		manager.antigravityQuotaMu.Unlock()
		calls := exec.callCount()
		manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
		if exec.callCount() != calls {
			t.Fatalf("confirmed hold on an idle account checked again before its deadline")
		}
	})
	t.Run("confirmed hold on an idle account is not checked", func(t *testing.T) {
		manager, exec, _ := place(t, 0.01, false)
		calls := exec.callCount()
		manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
		if exec.callCount() != calls {
			t.Fatalf("confirmed hold on an idle account checked before its deadline")
		}
	})
}

func TestAntigravityQuotaBudget_FailedFetchWaitsFullInterval(t *testing.T) {
	manager, _ := newAGQuotaTestManager(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	})
	const id = "ag-reserve-failed-interval"
	registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, nil)
	settings := antigravityQuotaReserveSettings{reserve: 0.02, interval: 45 * time.Minute}
	manager.antigravityQuotaSnapshotFor(context.Background(), id, 0, settings, "reserve")
	record := agReserveRecord(manager, id)
	if want := record.lastFetchAt.Add(45 * time.Minute); !record.nextDueAt.Equal(want) {
		t.Fatalf("next check after a failed fetch at +%s, want +45m", record.nextDueAt.Sub(record.lastFetchAt))
	}
}

func TestAntigravityQuotaRecord_ProjectChangeDuringFetchDropsResult(t *testing.T) {
	manager, exec, _ := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.01, time.Now().Add(time.Hour))))
	const id = "ag-reserve-fence"
	registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, nil)
	exec.duringFetch = func() {
		current, _ := manager.GetByID(id)
		current.Metadata["project_id"] = "p2"
		_, _ = manager.Update(context.Background(), current)
	}
	if got := manager.antigravityQuotaSnapshotFor(context.Background(), id, 0, agReserveSettings, "reserve"); got != nil {
		t.Fatalf("summary for the old project returned")
	}
	if record := agReserveRecord(manager, id); record.summary != nil {
		t.Fatalf("summary for the old project stored")
	}
	manager.applyAntigravityReserve(context.Background(), id, 0.02, false)
	if agReserveHeld(t, manager, id, "gemini-4-neon-xhigh") {
		t.Fatalf("held from a summary of the old project")
	}
}

func TestAntigravityQuotaReserve_MissingProjectWarnsOnce(t *testing.T) {
	manager, exec, _ := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.01, time.Now().Add(time.Hour))))
	const id = "ag-reserve-noproject"
	reg := registry.GetGlobalRegistry()
	reg.RegisterClient(id, "antigravity", []*registry.ModelInfo{{ID: "gemini-4-neon-xhigh"}})
	t.Cleanup(func() { reg.UnregisterClient(id) })
	auth := agQuotaAuth(id, nil)
	delete(auth.Metadata, "project_id")
	if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
		t.Fatal(errRegister)
	}
	hook := agCaptureLogs(t)
	for i := 0; i < 3; i++ {
		manager.antigravityQuotaSnapshotFor(context.Background(), id, 0, agReserveSettings, "reserve")
	}
	warnings := 0
	for _, entry := range hook.AllEntries() {
		if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "no project_id") {
			warnings++
		}
	}
	if warnings != 1 || exec.callCount() != 0 {
		t.Fatalf("missing-project warnings = %d calls = %d, want 1 and 0", warnings, exec.callCount())
	}
}

func agCaptureLogs(t *testing.T) *logtest.Hook {
	t.Helper()
	logger := log.StandardLogger()
	previousLevel := logger.GetLevel()
	previousHooks := logger.ReplaceHooks(make(log.LevelHooks))
	hook := logtest.NewLocal(logger)
	logger.SetLevel(log.DebugLevel)
	t.Cleanup(func() {
		logger.ReplaceHooks(previousHooks)
		logger.SetLevel(previousLevel)
	})
	return hook
}

// SW1 shape: client alias gemini-4-neon → state key gemini-4-neon-xhigh (gemini family), and
// an alias whose target is in another family (3p).
func agReserveAliases(manager *Manager) {
	manager.SetOAuthModelAlias(map[string][]internalconfig.OAuthModelAlias{
		"antigravity": {
			{Name: "gemini-4-neon-xhigh", Alias: "gemini-4-neon", Fork: true},
			{Name: "claude-sonnet-4-6", Alias: "team-sonnet", Fork: true},
		},
	})
}

func TestAntigravityQuotaReserve_HoldSwitchesAliasToOtherAccountAndKeepsOtherFamily(t *testing.T) {
	reset := time.Now().Add(2 * time.Hour)
	manager, _, _ := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.01, reset), agBucket("gemini-weekly", 0.4, reset.Add(48*time.Hour)), agBucket("3p-5h", 0.6, reset)))
	agReserveAliases(manager)
	routes := []string{"gemini-4-neon", "team-sonnet"}
	registerAGReserveAuth(t, manager, "ag-reserve-a", routes, nil)
	registerAGReserveAuth(t, manager, "ag-reserve-b", routes, nil)
	reg := registry.GetGlobalRegistry()
	countBefore := reg.GetModelCount("gemini-4-neon")

	hook := agCaptureLogs(t)
	agReserveMakeDue(manager, "ag-reserve-a")
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)

	if !agReserveHeld(t, manager, "ag-reserve-a", "gemini-4-neon-xhigh") {
		t.Fatalf("no hold under the alias target key gemini-4-neon-xhigh")
	}
	auth, _ := manager.GetByID("ag-reserve-a")
	if state := auth.ModelStates["gemini-4-neon"]; state != nil && state.Quota.Exceeded {
		t.Fatalf("hold written under the client alias key")
	}
	if state := auth.ModelStates["gemini-4-neon-xhigh"]; !state.NextRetryAfter.Equal(reset.Truncate(time.Second)) || state.Quota.Reason != "quota" || state.LastError == nil || state.LastError.HTTPStatus != 429 {
		t.Fatalf("hold shape = %+v", state)
	}
	if agReserveHeld(t, manager, "ag-reserve-a", "claude-sonnet-4-6") {
		t.Fatalf("3p family held although it has 60%% left")
	}
	for i := 0; i < 4; i++ {
		picked, errPick := agPick(t, manager, "gemini-4-neon")
		if errPick != nil || picked == nil || picked.ID != "ag-reserve-b" {
			t.Fatalf("pick gemini-4-neon = %v %v, want the other account", picked, errPick)
		}
	}
	if picked, errPick := agPick(t, manager, "team-sonnet"); errPick != nil || picked == nil {
		t.Fatalf("other family not selectable on the held account: %v", errPick)
	}
	if count := reg.GetModelCount("gemini-4-neon"); count != countBefore-1 {
		t.Errorf("registry count for the alias = %d, want %d (held account suspended)", count, countBefore-1)
	}
	// A second pass keeps the hold without logging it again.
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	holds := 0
	for _, entry := range hook.AllEntries() {
		if entry.Level == log.InfoLevel && strings.Contains(entry.Message, "antigravity quota reserve: hold") && strings.Contains(entry.Message, "family=gemini left=1%") {
			holds++
		}
	}
	if holds != 1 {
		t.Fatalf("hold log lines = %d, want 1", holds)
	}
}

func TestAntigravityQuotaReserve_AllHeldGives429WithRetryAfter(t *testing.T) {
	reset := time.Now().Add(90 * time.Minute)
	manager, _, _ := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.0, reset)))
	for _, id := range []string{"ag-reserve-all-a", "ag-reserve-all-b"} {
		registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, nil)
		agReserveMakeDue(manager, id)
	}
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)

	_, errPick := agPick(t, manager, "gemini-4-neon-xhigh")
	var cooldown *modelCooldownError
	if !errors.As(errPick, &cooldown) || cooldown.StatusCode() != http.StatusTooManyRequests {
		t.Fatalf("pick error = %v, want the all-candidates cooldown 429", errPick)
	}
	retryAfter, _ := strconv.Atoi(cooldown.SafeResponseHeaders().Get("Retry-After"))
	if want := int(time.Until(reset).Seconds()); retryAfter < want-5 || retryAfter > want+5 {
		t.Fatalf("Retry-After = %d, want about %d", retryAfter, want)
	}
}

func TestAntigravityQuotaReserve_NeverOverStrongerBlock(t *testing.T) {
	reset := time.Now().Add(3 * time.Hour)
	body := agSummary(agBucket("gemini-5h", 0.01, reset))
	t.Run("model cooldown", func(t *testing.T) {
		manager, _, _ := newAGReserveManager(t, body)
		const id = "ag-reserve-stronger"
		cooled := agQuotaCooldown(20 * time.Minute)
		registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, map[string]*ModelState{"gemini-4-neon-xhigh": cooled})
		before := modelQuotaFenceOf(agQuotaState(t, manager, id, "gemini-4-neon-xhigh"))
		agReserveMakeDue(manager, id)
		manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
		after := agQuotaState(t, manager, id, "gemini-4-neon-xhigh")
		if !modelQuotaFenceOf(after).equal(before) || strings.HasPrefix(after.StatusMessage, "quota reserve") {
			t.Fatalf("reserve wrote over an active cooldown: %+v", after)
		}
	})
	for _, tc := range []struct {
		name   string
		mutate func(*Auth, *ModelState)
	}{
		{"model non-quota layer", func(_ *Auth, s *ModelState) { s.nonQuotaCooldownUntil = reset }},
		{"model shadow", func(_ *Auth, s *ModelState) { s.credentialQuotaShadow = &ModelState{} }},
		{"auth credential retry", func(a *Auth, _ *ModelState) { a.credentialRetryAfter = reset }},
		{"auth disabled", func(a *Auth, _ *ModelState) { a.Disabled = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager, _, _ := newAGReserveManager(t, body)
			const id = "ag-reserve-layer"
			registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, map[string]*ModelState{"gemini-4-neon-xhigh": {Status: StatusActive}})
			if manager.antigravityQuotaSnapshotFor(context.Background(), id, 0, agReserveSettings, "reserve") == nil {
				t.Fatalf("no summary")
			}
			manager.mu.Lock()
			auth := manager.auths[id]
			tc.mutate(auth, auth.ModelStates["gemini-4-neon-xhigh"])
			manager.mu.Unlock()
			manager.applyAntigravityReserve(context.Background(), id, 0.02, false)
			if agReserveHeld(t, manager, id, "gemini-4-neon-xhigh") {
				t.Fatalf("hold placed over %s", tc.name)
			}
		})
	}
}

func TestAntigravityQuotaReserve_Real429OverHoldWinsAndIsLeftAlone(t *testing.T) {
	reset := time.Now().Add(2 * time.Hour)
	manager, _, server := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.01, reset)))
	const id, key = "ag-reserve-429", "gemini-4-neon-xhigh"
	registerAGReserveAuth(t, manager, id, []string{key}, nil)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if !agReserveHeld(t, manager, id, key) {
		t.Fatalf("no hold")
	}
	retry := 5 * time.Hour
	manager.MarkResult(context.Background(), Result{AuthID: id, Provider: "antigravity", Model: key, Error: &Error{HTTPStatus: 429, Message: "quota"}, RetryAfter: &retry})
	real := modelQuotaFenceOf(agQuotaState(t, manager, id, key))
	if !real.nextRetryAfter.After(reset) {
		t.Fatalf("real 429 did not extend the cooldown")
	}
	// Family recovered: the reserve must not lift the 429 cooldown, which is no longer its own.
	previousBudget := antigravityQuotaFetchBudget
	antigravityQuotaFetchBudget = 0
	t.Cleanup(func() { antigravityQuotaFetchBudget = previousBudget })
	server.body.Store(agSummary(agBucket("gemini-5h", 0.8, reset)))
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if after := modelQuotaFenceOf(agQuotaState(t, manager, id, key)); !after.equal(real) {
		t.Fatalf("reserve touched the real 429 cooldown")
	}
	if len(agReserveRecord(manager, id).holds) != 0 {
		t.Fatalf("hold record kept after a real 429 took the state over")
	}
}

func TestAntigravityQuotaReserve_InFlightSuccessDoesNotClearHold(t *testing.T) {
	reset := time.Now().Add(2 * time.Hour)
	manager, _, _ := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.01, reset)))
	const id, key = "ag-reserve-inflight", "gemini-4-neon-xhigh"
	registerAGReserveAuth(t, manager, id, []string{key}, nil)
	dispatchedBefore := manager.nextExecutionSeq() // an execution in flight across the hold commit
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if !agReserveHeld(t, manager, id, key) {
		t.Fatalf("no hold")
	}
	manager.MarkResult(context.Background(), Result{AuthID: id, Provider: "antigravity", Model: key, Success: true, ExecutionSeq: dispatchedBefore})
	if !agReserveHeld(t, manager, id, key) {
		t.Fatalf("a success dispatched before the hold cleared it")
	}
	manager.MarkResult(context.Background(), Result{AuthID: id, Provider: "antigravity", Model: key, Success: true, ExecutionSeq: manager.nextExecutionSeq()})
	if agReserveHeld(t, manager, id, key) {
		t.Fatalf("a success dispatched after the hold did not clear it")
	}
}

func TestAntigravityQuotaReserve_LiftOnRecoveryAndWhenTurnedOff(t *testing.T) {
	reset := time.Now().Add(2 * time.Hour)
	previousBudget := antigravityQuotaFetchBudget
	antigravityQuotaFetchBudget = 0
	t.Cleanup(func() { antigravityQuotaFetchBudget = previousBudget })
	for _, tc := range []struct {
		name string
		lift func(manager *Manager, server *agReserveServer, id string)
	}{
		{"recovery", func(manager *Manager, server *agReserveServer, id string) {
			server.body.Store(agSummary(agBucket("gemini-5h", 0.5, reset)))
			agReserveMakeDue(manager, id)
			manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
		}},
		{"reserve off", func(manager *Manager, _ *agReserveServer, _ string) {
			manager.runAntigravityQuotaReservePass(context.Background(), antigravityQuotaReserveSettings{interval: 30 * time.Minute})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager, _, server := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.01, reset)))
			id := "ag-reserve-lift-" + strings.ReplaceAll(tc.name, " ", "-")
			const key = "gemini-4-neon-xhigh"
			registerAGReserveAuth(t, manager, id, []string{key}, nil)
			agReserveMakeDue(manager, id)
			manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
			if !agReserveHeld(t, manager, id, key) {
				t.Fatalf("no hold")
			}
			hook := agCaptureLogs(t)
			tc.lift(manager, server, id)
			if agReserveHeld(t, manager, id, key) {
				t.Fatalf("hold not lifted")
			}
			if picked, errPick := agPick(t, manager, key); errPick != nil || picked == nil || picked.ID != id {
				t.Fatalf("lifted account not selectable: %v", errPick)
			}
			lifted := false
			for _, entry := range hook.AllEntries() {
				lifted = lifted || strings.Contains(entry.Message, "antigravity quota reserve: lifted")
			}
			if !lifted {
				t.Fatalf("no lift log line")
			}
		})
	}
}

func TestAntigravityQuotaReserve_AbsentFamilyNeitherHoldsNorLifts(t *testing.T) {
	reset := time.Now().Add(2 * time.Hour)
	previousBudget := antigravityQuotaFetchBudget
	antigravityQuotaFetchBudget = 0
	t.Cleanup(func() { antigravityQuotaFetchBudget = previousBudget })
	manager, _, server := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.01, reset)))
	const id, key = "ag-reserve-absent", "gemini-4-neon-xhigh"
	registerAGReserveAuth(t, manager, id, []string{key, "claude-sonnet-4-6"}, nil)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if !agReserveHeld(t, manager, id, key) {
		t.Fatalf("no hold")
	}
	// The next summary has gemini only as a disabled bucket, and no 3p bucket at all.
	server.body.Store(`{"buckets":[{"bucketId":"gemini-5h","remainingFraction":0.9,"disabled":true},{"bucketId":"gemini-argon-5h","remainingFraction":0.9}]}`)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if !agReserveHeld(t, manager, id, key) {
		t.Fatalf("hold lifted although the family is absent from the summary")
	}
	if agReserveHeld(t, manager, id, "claude-sonnet-4-6") {
		t.Fatalf("absent 3p family held")
	}
}

func TestAntigravityQuotaReserve_PredictiveHoldThenNextCheckLifts(t *testing.T) {
	reset := time.Now().Add(3 * time.Hour)
	manager, exec, server := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.10, reset)))
	const id, key = "ag-reserve-predict", "gemini-4-neon-xhigh"
	registerAGReserveAuth(t, manager, id, []string{key}, nil)
	if manager.antigravityQuotaSnapshotFor(context.Background(), id, 0, agReserveSettings, "reserve") == nil {
		t.Fatalf("no summary")
	}
	// Pretend the summary is 5 minutes old with a burn rate that reached the reserve
	// after 4 minutes, and the account kept serving: the next allowed check is still
	// 10 minutes away, so the reserve holds now without a call.
	manager.antigravityQuotaMu.Lock()
	record := manager.antigravityQuotaRecords[id]
	record.summary.fetchedAt = time.Now().Add(-5 * time.Minute)
	record.lastFetchAt = record.summary.fetchedAt
	record.rates = map[string]float64{"gemini-5h": 0.02 / 60}
	record.served = true
	manager.antigravityQuotaMu.Unlock()
	callsBefore := exec.callCount()
	hook := agCaptureLogs(t)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if exec.callCount() != callsBefore {
		t.Fatalf("predictive hold made a summary call")
	}
	if !agReserveHeld(t, manager, id, key) {
		t.Fatalf("no predictive hold at the predicted crossing")
	}
	predictedLog := false
	for _, entry := range hook.AllEntries() {
		predictedLog = predictedLog || strings.Contains(entry.Message, "predicted from burn rate")
	}
	if !predictedLog {
		t.Fatalf("hold log does not say it was predicted")
	}

	// The next check finds the family still above the reserve: the prediction was early, lift.
	server.body.Store(agSummary(agBucket("gemini-5h", 0.06, reset)))
	manager.antigravityQuotaMu.Lock()
	record.lastFetchAt = time.Now().Add(-antigravityQuotaFetchBudget)
	record.nextDueAt = time.Time{}
	manager.antigravityQuotaMu.Unlock()
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	if exec.callCount() != callsBefore+1 {
		t.Fatalf("summary calls = %d, want one confirming check", exec.callCount()-callsBefore)
	}
	if agReserveHeld(t, manager, id, key) {
		t.Fatalf("predictive hold not lifted by a check showing the family above the reserve")
	}
}

func TestAntigravityQuotaRevalidate_RespectsReserveHoldsAndThreshold(t *testing.T) {
	reset := time.Now().Add(2 * time.Hour)
	previousBudget := antigravityQuotaFetchBudget
	antigravityQuotaFetchBudget = 0
	t.Cleanup(func() { antigravityQuotaFetchBudget = previousBudget })

	t.Run("hold is not released", func(t *testing.T) {
		manager, _, server := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.01, reset)))
		const id, key = "ag-reserve-reval", "gemini-4-neon-xhigh"
		registerAGReserveAuth(t, manager, id, []string{key}, nil)
		agReserveMakeDue(manager, id)
		manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
		if !agReserveHeld(t, manager, id, key) {
			t.Fatalf("no hold")
		}
		server.body.Store(agSummary(agBucket("gemini-5h", 0.9, reset)))
		settings := agQuotaTestSettings
		settings.reserve = agReserveSettings
		settings.minCooldown = 0
		manager.revalidateAntigravityQuotaCooldowns(context.Background(), settings)
		if !agReserveHeld(t, manager, id, key) {
			t.Fatalf("revalidator released a reserve hold")
		}
	})
	t.Run("threshold is max(min-left, reserve)", func(t *testing.T) {
		for _, tc := range []struct {
			left    float64
			release bool
		}{{0.04, false}, {0.06, true}} {
			manager, _, _ := newAGReserveManager(t, agSummary(agBucket("gemini-5h", tc.left, reset)))
			id := fmt.Sprintf("ag-reserve-threshold-%v", tc.left)
			registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, map[string]*ModelState{"gemini-4-neon-xhigh": agQuotaCooldown(time.Hour)})
			settings := agQuotaTestSettings
			settings.reserve = antigravityQuotaReserveSettings{reserve: 0.05, interval: 30 * time.Minute}
			manager.revalidateAntigravityQuotaCooldowns(context.Background(), settings)
			state := agQuotaState(t, manager, id, "gemini-4-neon-xhigh")
			if released := !state.Quota.Exceeded; released != tc.release {
				t.Fatalf("left %v: released %v, want %v", tc.left, released, tc.release)
			}
		}
	})
	t.Run("cached summary older than the cooldown releases nothing", func(t *testing.T) {
		antigravityQuotaFetchBudget = previousBudget
		manager, exec, _ := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.9, reset)))
		const id = "ag-reserve-stale-cache"
		registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, nil)
		if manager.antigravityQuotaSnapshotFor(context.Background(), id, 0, agReserveSettings, "reserve") == nil {
			t.Fatalf("no summary")
		}
		retry := time.Hour
		manager.MarkResult(context.Background(), Result{AuthID: id, Provider: "antigravity", Model: "gemini-4-neon-xhigh", Error: &Error{HTTPStatus: 429, Message: "quota"}, RetryAfter: &retry})
		manager.revalidateAntigravityQuotaCooldowns(context.Background(), agQuotaTestSettings)
		if exec.callCount() != 1 {
			t.Fatalf("summary calls = %d, want the cached one only", exec.callCount())
		}
		assertAGQuotaCooled(t, manager, id, "gemini-4-neon-xhigh")
		antigravityQuotaFetchBudget = 0
	})
}

func TestAntigravityQuotaReserve_HotReloadThroughWorker(t *testing.T) {
	reset := time.Now().Add(2 * time.Hour)
	manager, _, _ := newAGReserveManager(t, agSummary(agBucket("gemini-5h", 0.01, reset)))
	const id, key = "ag-reserve-worker", "gemini-4-neon-xhigh"
	registerAGReserveAuth(t, manager, id, []string{key}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go manager.runAntigravityQuotaRevalidateEvery(ctx, 5*time.Millisecond)
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	reserve := 0.02
	manager.SetConfig(&internalconfig.Config{Antigravity: internalconfig.AntigravityConfig{QuotaReserve: &reserve}})
	waitFor("record created", func() bool { return agReserveRecord(manager, id).identity.projectID != "" })
	manager.MarkResult(context.Background(), Result{AuthID: id, Provider: "antigravity", Model: "served-probe", Success: true})
	waitFor("hold after enabling", func() bool { return agReserveHeld(t, manager, id, key) })
	manager.SetConfig(&internalconfig.Config{})
	waitFor("lift after turning off", func() bool { return !agReserveHeld(t, manager, id, key) })
}

func TestAntigravityQuotaReserve_LogsCarryNoUpstreamText(t *testing.T) {
	const marker = "MARKER-r3s"
	manager, exec, _ := newAGReserveManager(t, agSummary())
	exec.fetchErr = agQuotaBodyError{status: http.StatusBadRequest, body: `{"error":"x","secret":"` + marker + `"}`}
	const id = "ag-reserve-logs"
	registerAGReserveAuth(t, manager, id, []string{"gemini-4-neon-xhigh"}, nil)
	hook := agCaptureLogs(t)
	agReserveMakeDue(manager, id)
	manager.runAntigravityQuotaReservePass(context.Background(), agReserveSettings)
	sawStatus := false
	for _, entry := range hook.AllEntries() {
		line, _ := entry.String()
		if strings.Contains(entry.Message, "antigravity quota reserve") && strings.Contains(line, marker) {
			t.Fatalf("upstream text logged: %s", line)
		}
		sawStatus = sawStatus || (entry.Level == log.WarnLevel && strings.Contains(entry.Message, "antigravity quota reserve") && strings.Contains(entry.Message, "HTTP 400"))
	}
	if !sawStatus {
		t.Fatalf("no reserve warning with the HTTP status")
	}
}
