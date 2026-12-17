package proxy_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type syncLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type recordingNotifier struct {
	mu     sync.Mutex
	events []notify.Event
}

func (n *recordingNotifier) Notify(_ context.Context, ev notify.Event) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.events = append(n.events, ev)
	return nil
}

func (n *recordingNotifier) Count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.events)
}

func newTestMihomoService(t *testing.T, app core.App) *mihomo.Service {
	t.Helper()
	svc, err := mihomo.NewService(mihomo.ServiceConfig{App: app})
	if err != nil {
		t.Fatalf("new test mihomo service: %v", err)
	}
	t.Cleanup(svc.Stop)
	return svc
}

// stubConfigBridge 轻量模拟 MihomoConfigBridge（用于隔离单元测试，不导入 internal/mihomo/managed）。
type stubConfigBridge struct {
	mu             sync.Mutex
	app            core.App
	proxySvc       *proxy.Service
	configPath     string
	providerDir    string
	snapshots      []proxy.ConfigSnapshotSummary
	snapshotBodies map[string]proxy.ConfigSnapshotBundle
	directRules    []proxy.ManagedDirectRule
	applyCount     int
	readFullCalls  int
	readSHACalls   int
	failApplyErr   error
	stepWarnings   []reconcile.StepWarning
}

func (b *stubConfigBridge) shaHex(raw []byte) string {
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}

func (b *stubConfigBridge) ReadConfigAndProviders(_ context.Context, _ string) ([]byte, string, map[string][]byte, map[string]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.readFullCalls++
	cfg, err := os.ReadFile(b.configPath)
	if err != nil {
		return nil, "", nil, nil, err
	}
	provs := map[string][]byte{}
	shas := map[string]string{}
	if ents, err := os.ReadDir(b.providerDir); err == nil {
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
				continue
			}
			raw, rErr := os.ReadFile(filepath.Join(b.providerDir, e.Name()))
			if rErr == nil {
				provs[e.Name()] = raw
				shas[e.Name()] = b.shaHex(raw)
			}
		}
	}
	return cfg, b.shaHex(cfg), provs, shas, nil
}

func (b *stubConfigBridge) ReadConfigAndProviderSHAs(_ context.Context, _ string) (string, map[string]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.readSHACalls++
	cfg, err := os.ReadFile(b.configPath)
	if err != nil {
		return "", nil, err
	}
	shas := map[string]string{}
	if ents, err := os.ReadDir(b.providerDir); err == nil {
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
				continue
			}
			raw, rErr := os.ReadFile(filepath.Join(b.providerDir, e.Name()))
			if rErr == nil {
				shas[e.Name()] = b.shaHex(raw)
			}
		}
	}
	return b.shaHex(cfg), shas, nil
}

func (b *stubConfigBridge) resetReadCounts() {
	b.mu.Lock()
	b.readFullCalls = 0
	b.readSHACalls = 0
	b.mu.Unlock()
}

func (b *stubConfigBridge) readCounts() (full, shaOnly int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.readFullCalls, b.readSHACalls
}

func (b *stubConfigBridge) ReplaceTopLevelSections(raw []byte, desiredSections map[string]string, sectionPresent map[string]bool) ([]byte, string, error) {
	// 轻量测试实现：保留非接管行（以 mixed-port / dns 开头等），用 desiredSections 重写 5 个接管键。
	lines := strings.Split(string(raw), "\n")
	managedSet := map[string]bool{
		"proxies": true, "proxy-providers": true, "proxy-groups": true, "rule-providers": true, "rules": true,
	}
	var kept []string
	skipping := false
	for _, ln := range lines {
		if len(ln) > 0 && ln[0] != ' ' && ln[0] != '\t' && ln[0] != '#' {
			if idx := strings.IndexByte(ln, ':'); idx > 0 {
				k := strings.TrimSpace(ln[:idx])
				skipping = managedSet[k]
			}
		}
		if !skipping {
			kept = append(kept, ln)
		}
	}
	out := strings.TrimRight(strings.Join(kept, "\n"), "\n") + "\n"
	for _, k := range proxy.ManagedTopLevelKeys {
		if sectionPresent[k] && strings.TrimSpace(desiredSections[k]) != "" {
			out += strings.TrimRight(desiredSections[k], "\n") + "\n"
		}
	}
	res := []byte(out)
	return res, b.shaHex(res), nil
}

func (b *stubConfigBridge) ExtractTopLevelSections(_ []byte, _ []string) (map[string]string, map[string]bool, error) {
	return map[string]string{}, map[string]bool{}, nil
}

func (b *stubConfigBridge) ExecuteProxyFull(_ context.Context, _ string, _ string, spec proxy.ConfigApplySpec) (*reconcile.Result, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.failApplyErr != nil {
		return &reconcile.Result{PlanID: spec.PlanID, Success: false}, b.failApplyErr
	}
	cur, err := os.ReadFile(b.configPath)
	if err != nil {
		return nil, err
	}
	if b.shaHex(cur) != spec.ExpectedConfigSHA256 {
		return nil, proxy.ErrExternalModification
	}
	snapID := fmt.Sprintf("snap_%d", len(b.snapshots)+1)
	provCopies := map[string]string{}
	if ents, err := os.ReadDir(b.providerDir); err == nil {
		for _, e := range ents {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".yaml") {
				raw, _ := os.ReadFile(filepath.Join(b.providerDir, e.Name()))
				provCopies[e.Name()] = string(raw)
			}
		}
	}
	if b.snapshotBodies == nil {
		b.snapshotBodies = map[string]proxy.ConfigSnapshotBundle{}
	}
	b.snapshotBodies[snapID] = proxy.ConfigSnapshotBundle{
		Version:       1,
		ConfigYAML:    string(cur),
		ProviderFiles: provCopies,
	}
	b.snapshots = append([]proxy.ConfigSnapshotSummary{{
		ID:          snapID,
		Target:      "mihomo_config:" + spec.InstanceID,
		ContentHash: b.shaHex(cur),
		Encrypted:   true,
		Note:        spec.SnapshotNote,
	}}, b.snapshots...)

	if err := os.MkdirAll(b.providerDir, 0o750); err != nil {
		return nil, err
	}
	for fn, data := range spec.DesiredProviderFiles {
		if err := os.WriteFile(filepath.Join(b.providerDir, fn), data, 0o640); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(b.configPath, spec.NewConfigBytes, 0o640); err != nil {
		return nil, err
	}
	if b.proxySvc != nil {
		managedFiles := make([]string, 0, len(spec.DesiredProviderFiles))
		nodeCounts := make(map[string]int, len(spec.DesiredProviderFiles))
		for fn, data := range spec.DesiredProviderFiles {
			managedFiles = append(managedFiles, fn)
			if parsed, pErr := proxy.ParseSubscription(data); pErr == nil {
				nodeCounts[fn] = len(parsed.Nodes)
			}
		}
		_ = b.proxySvc.SaveProxyFullApplyState(context.Background(), spec.InstanceID, b.shaHex(spec.NewConfigBytes), &proxy.ProxyApplyState{
			ManagedProviderFiles: managedFiles,
			ProviderNodeCounts:   nodeCounts,
		})
	}
	b.applyCount++
	res := &reconcile.Result{PlanID: spec.PlanID, Success: true}
	if len(b.stepWarnings) > 0 {
		res.Steps = []reconcile.StepResult{{
			Status:       reconcile.StatusApplied,
			WarningCodes: append([]reconcile.StepWarning(nil), b.stepWarnings...),
		}}
	}
	return res, nil
}

func (b *stubConfigBridge) ListUnknownProviderFiles(_ context.Context, _ string, _ map[string]bool) ([]string, error) {
	return nil, nil
}

func (b *stubConfigBridge) ListSnapshots(_ context.Context, _ string) ([]proxy.ConfigSnapshotSummary, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]proxy.ConfigSnapshotSummary(nil), b.snapshots...), nil
}

func (b *stubConfigBridge) ReadSnapshotBundle(_ context.Context, _ string, snapshotID string) (*proxy.ConfigSnapshotBundle, *proxy.ConfigSnapshotSummary, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	body, ok := b.snapshotBodies[snapshotID]
	if !ok {
		return nil, nil, proxy.ErrNotFound
	}
	return &body, &proxy.ConfigSnapshotSummary{ID: snapshotID}, nil
}

func (b *stubConfigBridge) ListEnabledDirectRules(_ context.Context, _ string) ([]proxy.ManagedDirectRule, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]proxy.ManagedDirectRule(nil), b.directRules...), nil
}

type testProxyHarness struct {
	app        *core.BaseApp
	auditSvc   *audit.Service
	secretSvc  *secret.Service
	bridge     *stubConfigBridge
	notifier   *recordingNotifier
	svc        *proxy.Service
	logBuf     *syncLogBuf
	instanceID string
	configPath string
	nowMu      sync.Mutex
	curTime    time.Time
}

func newTestProxyHarness(t *testing.T, initialConfigYAML string) *testProxyHarness {
	t.Helper()
	tmpDir := t.TempDir()
	pbDir := filepath.Join(tmpDir, "pb_data")
	app := pbtest.NewAppAt(t, pbDir)

	logBuf := &syncLogBuf{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    tmpDir,
		UseExplicitEnv: true,
		Logger:         logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	auditSvc := audit.NewService(app, logger)
	secretSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	netMgr := newFakeProxyTestNetMgr()

	cfgDir := filepath.Join(tmpDir, "mihomo")
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(initialConfigYAML), 0o640); err != nil {
		t.Fatal(err)
	}

	col, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatal(err)
	}
	inst := core.NewRecord(col)
	inst.Set("name", "test-mihomo")
	inst.Set("controller_url", "http://127.0.0.1:9090")
	inst.Set("config_path", cfgPath)
	inst.Set("manage_config", true)
	inst.Set("enabled", true)
	if err := app.Save(inst); err != nil {
		t.Fatal(err)
	}

	mihomoSvc := newTestMihomoService(t, app)
	bridge := &stubConfigBridge{
		app:         app,
		configPath:  cfgPath,
		providerDir: filepath.Join(cfgDir, proxy.ManagedProvidersDirName),
	}
	notifier := &recordingNotifier{}
	h := &testProxyHarness{
		app:        app,
		auditSvc:   auditSvc,
		secretSvc:  secretSvc,
		bridge:     bridge,
		notifier:   notifier,
		logBuf:     logBuf,
		instanceID: inst.Id,
		configPath: cfgPath,
		curTime:    time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC),
	}
	svc, err := proxy.NewService(proxy.ServiceConfig{
		App:             app,
		MasterKey:       mk,
		NetMgr:          netMgr,
		Secrets:         secretSvc,
		Audit:           auditSvc,
		MihomoInstances: mihomoSvc,
		MihomoConfig:    bridge,
		UserLookup:      func(string) (string, bool, error) { return "", true, nil },
		Notifier:        notifier,
		Logger:          logger,
		Now: func() time.Time {
			h.nowMu.Lock()
			defer h.nowMu.Unlock()
			return h.curTime
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	bridge.proxySvc = svc
	mihomoSvc.RegisterHooks(mihomo.InstanceHooks{
		OnInstanceUpdatedInTx: svc.OnMihomoInstanceUpdatedInTx,
		OnInstanceUpdated:     svc.OnMihomoInstanceUpdated,
		OnInstanceChanged:     svc.OnMihomoInstanceChanged,
	})
	secretSvc.RegisterRefCheckerForTest(svc.FindSecretReferences)
	h.svc = svc
	return h
}

func (h *testProxyHarness) advanceTime(d time.Duration) {
	h.nowMu.Lock()
	h.curTime = h.curTime.Add(d)
	h.nowMu.Unlock()
}

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }

// TestProxyImportGatingAndModeSwitch 验证 D3：未通过往返等价导入禁止切换 full 模式，通过后允许切换，关闭时重置自动应用。
func TestProxyImportGatingAndModeSwitch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := `mixed-port: 7890
proxies:
  - name: Manual-1
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: demo-password-1
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - Manual-1
      - DIRECT
rules:
  - MATCH,Proxy
`
	h := newTestProxyHarness(t, cfg)

	// 1. 尚未导入 -> 禁止开启 full 模式（ErrImportRequired）
	if _, err := h.svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ProxyModeFull); !errors.Is(err, proxy.ErrImportRequired) {
		t.Fatalf("expected ErrImportRequired before import, got: %v", err)
	}
	// off 模式下禁止开启 auto_apply_subscriptions
	autoTrue := true
	if _, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{AutoApplySubscriptions: &autoTrue}); !errors.Is(err, proxy.ErrReadOnlyMode) {
		t.Fatalf("expected ErrReadOnlyMode for auto_apply_subscriptions in off mode, got: %v", err)
	}

	// 2. 执行导入 -> 往返等价通过
	imp, err := h.svc.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
	if err != nil {
		t.Fatalf("ImportInstanceConfig failed: %v", err)
	}
	if !imp.RoundTripOK {
		t.Fatalf("expected RoundTripOK=true, diffs=%+v", imp.Report.RoundTrip.DisallowedDiffs)
	}

	// 3. 切换到 full 模式成功，可以开启 auto_apply_subscriptions
	st, err := h.svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ProxyModeFull)
	if err != nil {
		t.Fatalf("SwitchProxyMode(full) failed: %v", err)
	}
	if st.ProxyMode != proxy.ProxyModeFull || !st.CanEnableFull {
		t.Fatalf("unexpected status after switch to full: %+v", st)
	}
	if st.AutoApplySubscriptions {
		t.Fatalf("auto_apply_subscriptions must default to false (D6)")
	}
	st, err = h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{AutoApplySubscriptions: &autoTrue})
	if err != nil || !st.AutoApplySubscriptions {
		t.Fatalf("expected auto_apply_subscriptions=true, got err=%v st=%+v", err, st)
	}

	// 4. 切回 off 时自动关闭 auto_apply_subscriptions（D3）
	st, err = h.svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ProxyModeOff)
	if err != nil {
		t.Fatalf("SwitchProxyMode(off) failed: %v", err)
	}
	if st.ProxyMode != proxy.ProxyModeOff || st.AutoApplySubscriptions {
		t.Fatalf("expected off mode with auto_apply_subscriptions=false, got: %+v", st)
	}
}

// TestProxyRefreshFailureRetentionNotifyAndRecovery 验证 §3 #7 与 A1：
//   - 失败保留上一份快照不变；
//   - 仅在第 3 次连续失败时触发一次 Notifier，第 4 次不重复通知；
//   - 恢复成功清零连续失败数、写 proxy.source.recovered 审计、不发恢复通知；
//   - 快照清理保留最近 10 份 ok 快照并删除超过 7 天的 failed 快照。
func TestProxyRefreshFailureRetentionNotifyAndRecovery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := `mixed-port: 7890
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - DIRECT
rules:
  - MATCH,Proxy
`
	h := newTestProxyHarness(t, cfg)

	var mode atomic.Int32 // 0=ok, 1=500
	var seq atomic.Int32
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if mode.Load() == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("upstream error"))
			return
		}
		n := seq.Add(1)
		w.Header().Set("subscription-userinfo", "upload=100; download=200; total=10000; expire=1893456000")
		_, _ = fmt.Fprintf(w, "proxies:\n  - {name: 'HK-Node-%d', type: ss, server: 198.51.100.11, port: 443, cipher: aes-128-gcm, password: pass-a}\n  - {name: 'JP-Node-%d', type: ss, server: 198.51.100.12, port: 443, cipher: aes-128-gcm, password: pass-b}\n", n, n)
	}))
	defer subSrv.Close()

	src, err := h.svc.CreateSource(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.SourceInput{
		Name:         "airport-a",
		Kind:         proxy.SourceKindSubscription,
		URL:          strPtr(subSrv.URL + "/sub"),
		AllowPrivate: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("CreateSource failed: %v", err)
	}

	// 1. 首次成功抓取
	r0, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
	if err != nil || r0.Status != proxy.SnapshotStatusOK || r0.NodeCount != 2 {
		t.Fatalf("initial refresh failed: err=%v res=%+v", err, r0)
	}
	firstSnapID := r0.SnapshotID

	// 2. 连续失败 4 次：仅第 3 次触发 Notifier，且全程保留 firstSnapID
	mode.Store(1)
	for i := 1; i <= 4; i++ {
		h.advanceTime(time.Hour)
		rf, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
		if err != nil {
			t.Fatalf("failure #%d returned unexpected error: %v", i, err)
		}
		if rf.Status != proxy.SnapshotStatusFailed || rf.ConsecutiveFailures != i {
			t.Fatalf("failure #%d unexpected result: %+v", i, rf)
		}
		wantNotified := (i == 3)
		if rf.Notified != wantNotified {
			t.Fatalf("failure #%d: Notified=%v, want %v", i, rf.Notified, wantNotified)
		}
		srcs, _ := h.svc.ListSources(ctx, h.instanceID)
		if srcs[0].LastSuccessSnapshot != firstSnapID {
			t.Fatalf("failure #%d overwrote last_success_snapshot: got %s want %s", i, srcs[0].LastSuccessSnapshot, firstSnapID)
		}
	}
	if h.notifier.Count() != 1 {
		t.Fatalf("expected Notifier called exactly once across 4 consecutive failures, got %d", h.notifier.Count())
	}

	// 3. 恢复成功（且时间推进 8 天，顺带验证 7 天前的 failed 快照被清理）
	mode.Store(0)
	h.advanceTime(8 * 24 * time.Hour)
	recRes, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
	if err != nil || recRes.Status != proxy.SnapshotStatusOK || recRes.ConsecutiveFailures != 0 {
		t.Fatalf("recovery refresh failed: err=%v res=%+v", err, recRes)
	}
	if h.notifier.Count() != 1 {
		t.Fatalf("A1 violation: recovery must NOT send notification, count=%d", h.notifier.Count())
	}
	// 验证写入了 proxy.source.fetch_recovered 审计日志（A1 / M11 #2）
	auditPage, err := h.auditSvc.Query(ctx, audit.QueryFilter{Action: "proxy.source.fetch_recovered"})
	if err != nil || auditPage.TotalItems != 1 {
		t.Fatalf("expected 1 proxy.source.fetch_recovered audit log, got total=%d err=%v", auditPage.TotalItems, err)
	}

	// 验证超过 7 天的 failed 快照已被清理，且连续成功 12 次后仅保留最近 10 份 ok 快照
	for i := 0; i < 12; i++ {
		h.advanceTime(time.Minute)
		if _, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID); err != nil {
			t.Fatalf("ok refresh %d failed: %v", i, err)
		}
	}
	snaps, err := h.svc.ListSourceSnapshots(ctx, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	okCnt, failedCnt := 0, 0
	for _, sn := range snaps {
		if sn.Status == proxy.SnapshotStatusOK {
			okCnt++
		} else {
			failedCnt++
		}
	}
	if okCnt != proxy.MaxSuccessSnapshotsPerSrc {
		t.Fatalf("expected %d retained ok snapshots, got %d", proxy.MaxSuccessSnapshotsPerSrc, okCnt)
	}
	if failedCnt != 0 {
		t.Fatalf("expected 0 failed snapshots older than 7 days, got %d", failedCnt)
	}
}

// TestProxyD6AutoApplySubscriptionsAllConditions 验证 D6 订阅自动应用的默认关闭与全部 3 个条件 + 空节点边界。
func TestProxyD6AutoApplySubscriptionsAllConditions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var subBody atomic.Value
	buildNodesYAML := func(n int) string {
		var sb strings.Builder
		sb.WriteString("proxies:\n")
		if n == 0 {
			return "proxies: []\n"
		}
		for i := 1; i <= n; i++ {
			fmt.Fprintf(&sb, "  - {name: 'US-Node-%d', type: ss, server: 198.51.100.%d, port: 443, cipher: aes-128-gcm, password: p-%d}\n", i, 10+i, i)
		}
		return sb.String()
	}
	subBody.Store(buildNodesYAML(10))

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(subBody.Load().(string)))
	}))
	defer subSrv.Close()

	cfg := `mixed-port: 7890
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - DIRECT
rules:
  - MATCH,Proxy
`
	h := newTestProxyHarness(t, cfg)
	// 导入并开启 full 模式
	if _, err := h.svc.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ProxyModeFull); err != nil {
		t.Fatal(err)
	}

	// 新建 subscription 来源并挂到 Proxy 组，首次抓取 10 个节点并手动 Apply 建立基线
	src, err := h.svc.CreateSource(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.SourceInput{
		Name:         "sub-main",
		Kind:         proxy.SourceKindSubscription,
		URL:          strPtr(subSrv.URL + "/sub"),
		AllowPrivate: boolPtr(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	groups, _ := h.svc.ListGroups(ctx, h.instanceID)
	if _, err := h.svc.UpdateGroup(ctx, "admin1", "192.0.2.1", groups[0].ID, proxy.GroupInput{
		Name:    "Proxy",
		Type:    proxy.GroupTypeSelect,
		Members: []string{"DIRECT"},
		Use:     []string{"sub-main"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID); err != nil {
		t.Fatal(err)
	}
	prev, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, prev.PlanID); err != nil {
		t.Fatal(err)
	}
	baseApplies := h.bridge.applyCount

	// 条件 0：auto_apply_subscriptions 默认关闭 -> 变化 10 -> 11 不自动应用
	subBody.Store(buildNodesYAML(11))
	resDisabled, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resDisabled.AutoApply == nil || resDisabled.AutoApply.Applied || !resDisabled.AutoApply.Eligible || resDisabled.AutoApply.Enabled {
		t.Fatalf("expected eligible=true applied=false when disabled, got: %+v", resDisabled.AutoApply)
	}
	if h.bridge.applyCount != baseApplies {
		t.Fatalf("must not apply while auto_apply_subscriptions=false")
	}

	// 应用 11 节点建立基线并开启 auto_apply_subscriptions
	p11, _ := h.svc.PreviewApply(ctx, h.instanceID)
	if _, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, p11.PlanID); err != nil {
		t.Fatal(err)
	}
	autoOn := true
	if _, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{AutoApplySubscriptions: &autoOn}); err != nil {
		t.Fatal(err)
	}
	baseApplies = h.bridge.applyCount

	// 正向：3 个条件全满足（11 -> 12，仅 provider 文件变化，config 未被外部修改）-> 自动 Apply！
	subBody.Store(buildNodesYAML(12))
	resOK, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resOK.AutoApply == nil || !resOK.AutoApply.Applied || !resOK.AutoApply.Eligible {
		t.Fatalf("expected D6 auto-apply to succeed, got: %+v", resOK.AutoApply)
	}
	if h.bridge.applyCount != baseApplies+1 {
		t.Fatalf("expected applyCount=%d, got %d", baseApplies+1, h.bridge.applyCount)
	}
	baseApplies = h.bridge.applyCount

	// 反向 1：节点变化 > 50%（12 -> 4，delta=8 > 6）-> 不自动应用
	subBody.Store(buildNodesYAML(4))
	resBigDelta, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resBigDelta.AutoApply == nil || resBigDelta.AutoApply.Applied || resBigDelta.AutoApply.Eligible || !strings.Contains(resBigDelta.AutoApply.Reason, "50%") {
		t.Fatalf("expected >50%% rejection, got: %+v", resBigDelta.AutoApply)
	}
	if h.bridge.applyCount != baseApplies {
		t.Fatalf("must not auto-apply on >50%% delta")
	}

	// 反向 2：订阅返回 0 节点（proxies: []）-> 不自动应用并给出原因
	subBody.Store(buildNodesYAML(0))
	resZero, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resZero.AutoApply == nil || resZero.AutoApply.Applied || resZero.AutoApply.Eligible || !strings.Contains(resZero.AutoApply.Reason, "0") {
		t.Fatalf("expected 0-node rejection, got: %+v", resZero.AutoApply)
	}

	// 恢复 10 节点并手动 Apply 同步基线
	subBody.Store(buildNodesYAML(10))
	_, _ = h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
	p10, _ := h.svc.PreviewApply(ctx, h.instanceID)
	if _, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, p10.PlanID); err != nil {
		t.Fatal(err)
	}
	baseApplies = h.bridge.applyCount

	// 反向 3：存在未确认的 config.yaml 规则变更 -> 不自动应用（条件 1 失败）
	ruleAdded, err := h.svc.CreateRule(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.RuleInput{
		Raw:     "DOMAIN,added.example.com,DIRECT",
		Order:   func() *int { v := 1; return &v }(),
		Enabled: boolPtr(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	subBody.Store(buildNodesYAML(11))
	resCfgDiff, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resCfgDiff.AutoApply == nil || resCfgDiff.AutoApply.Applied || resCfgDiff.AutoApply.Eligible || !strings.Contains(resCfgDiff.AutoApply.Reason, "config.yaml") {
		t.Fatalf("expected config.yaml diff rejection, got: %+v", resCfgDiff.AutoApply)
	}
	if h.bridge.applyCount != baseApplies {
		t.Fatalf("must not auto-apply when config.yaml has pending changes")
	}
	_ = h.svc.DeleteRule(ctx, "admin1", "192.0.2.1", ruleAdded.ID)

	// 同步 11 节点后，测试反向 4：config.yaml 被外部修改（条件 2 失败）
	pSync, _ := h.svc.PreviewApply(ctx, h.instanceID)
	_, _ = h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, pSync.PlanID)
	baseApplies = h.bridge.applyCount

	origCfg, _ := os.ReadFile(h.configPath)
	if err := os.WriteFile(h.configPath, append(origCfg, []byte("# manual external edit\n")...), 0o640); err != nil {
		t.Fatal(err)
	}
	subBody.Store(buildNodesYAML(12))
	resExt, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resExt.AutoApply == nil || resExt.AutoApply.Applied || resExt.AutoApply.Eligible || !strings.Contains(resExt.AutoApply.Reason, "externally") {
		t.Fatalf("expected external modification rejection, got: %+v", resExt.AutoApply)
	}
	if h.bridge.applyCount != baseApplies {
		t.Fatalf("must not auto-apply when config.yaml modified externally")
	}

	// 反向 5：订阅返回空内容 "" -> 刷新失败并保留上一份快照，不自动应用
	subBody.Store("")
	resEmpty, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resEmpty.Status != proxy.SnapshotStatusFailed || resEmpty.AutoApply == nil || resEmpty.AutoApply.Applied {
		t.Fatalf("expected failed refresh with auto_apply.applied=false on empty body, got: %+v", resEmpty)
	}
}

// TestProxySecretsSentinelZeroLeakage 哨兵测试（§7 / C5）：
// 验证订阅 URL、Header、透传 URL/Header、手动节点密码、订阅节点 UUID 与 private-key
// 绝不出现在任何 API DTO、脱敏预览全文 diff、导入报告、审计日志或 slog 输出中。
func TestProxySecretsSentinelZeroLeakage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	sentinels := []string{
		"SENTINEL_SUB_URL_TOKEN_9f3a7b",
		"SENTINEL_SUB_HDR_AUTH_8c2e1d",
		"SENTINEL_PASSTHRU_URL_7d4f2a",
		"SENTINEL_PASSTHRU_HDR_6b5e3c",
		"SENTINEL_MANUAL_PASS_5a6d4b",
		"SENTINEL_SUB_UUID_4f7c5a",
		"SENTINEL_SUB_PRIVKEY_3e8b6f",
	}

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprintf(w, `proxies:
  - name: HK-VLESS
    type: vless
    server: 198.51.100.30
    port: 443
    uuid: %s
    reality-opts:
      public-key: %s
  - name: WG-Node
    type: wireguard
    server: 198.51.100.31
    port: 51820
    private-key: %s
`, sentinels[5], "SENTINEL_SUB_PUBKEY_notchecked", sentinels[6])
	}))
	defer subSrv.Close()

	initialCfg := fmt.Sprintf(`mixed-port: 7890
proxies:
  - name: Manual-SS
    type: ss
    server: 198.51.100.40
    port: 8388
    cipher: aes-128-gcm
    password: %s
proxy-providers:
  pt-airport:
    type: http
    url: %s/provider?token=%s
    header:
      Authorization:
        - Bearer %s
    health-check:
      enable: true
      url: https://example.com/generate_204
      interval: 300
proxy-groups:
  - name: Proxy
    type: select
    use:
      - pt-airport
    proxies:
      - Manual-SS
      - DIRECT
rules:
  - MATCH,Proxy
`, sentinels[4], subSrv.URL, sentinels[2], sentinels[3])

	h := newTestProxyHarness(t, initialCfg)

	// 1. 导入含敏感凭据的既有配置
	imp, err := h.svc.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
	if err != nil {
		t.Fatalf("import failed: %v", err)
	}
	if _, err := h.svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ProxyModeFull); err != nil {
		t.Fatal(err)
	}

	// 2. 新建带敏感 URL 与 Header 的订阅源，抓取成功后再触发一次带 URL 凭据的失败日志
	subSrc, err := h.svc.CreateSource(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.SourceInput{
		Name:         "managed-sub",
		Kind:         proxy.SourceKindSubscription,
		URL:          strPtr(subSrv.URL + "/sub?secret=" + sentinels[0]),
		Headers:      map[string]any{"Authorization": []string{"Bearer " + sentinels[1]}},
		AllowPrivate: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("CreateSource failed: %v", err)
	}
	refRes, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", subSrc.ID)
	if err != nil {
		t.Fatal(err)
	}

	// 3. 验证密钥引用检查阻止删除 proxy 密钥（409 / ErrInUse）
	if err := h.secretSvc.Delete(ctx, "admin1", "192.0.2.1", subSrc.URLSecret); err == nil {
		t.Fatalf("expected secret deletion to be blocked while referenced by proxy_source")
	}

	// 4. 验证更新手动节点保留未修改的脱敏密码（不把 «redacted:...» 写回密文）
	manualNodes, err := h.svc.ListManualNodes(ctx, h.instanceID)
	if err != nil || len(manualNodes) != 1 {
		t.Fatalf("expected 1 manual node, got %d err=%v", len(manualNodes), err)
	}
	editedDef := manualNodes[0].Definition.Clone()
	editedDef["port"] = 8443
	updatedManual, err := h.svc.UpdateManualNode(ctx, "admin1", "192.0.2.1", manualNodes[0].ID, proxy.ManualNodeInput{
		Name:       manualNodes[0].Name,
		Definition: editedDef,
	})
	if err != nil {
		t.Fatalf("UpdateManualNode failed: %v", err)
	}

	// 5. 生成预览与执行 Apply
	prev, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("PreviewApply failed: %v", err)
	}
	applyRes, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, prev.PlanID)
	if err != nil {
		t.Fatalf("ApplyPlan failed: %v", err)
	}
	// 验证实际写入的 config.yaml 保留了手动节点的真实密码（说明脱敏占位符回填生效）
	diskCfg, _ := os.ReadFile(h.configPath)
	if !strings.Contains(string(diskCfg), sentinels[4]) {
		t.Fatalf("expected real manual node password preserved on disk after editing port with redacted DTO")
	}

	// 6. 收集全部 API 响应 DTO、审计记录与 slog 输出，检查零泄漏！
	statusDTO, _ := h.svc.GetInstanceStatus(ctx, h.instanceID)
	sourcesDTO, _ := h.svc.ListSources(ctx, h.instanceID)
	snapsDTO, _ := h.svc.ListSourceSnapshots(ctx, subSrc.ID)
	nodesDTO, _ := h.svc.ListSourceNodes(ctx, subSrc.ID)
	groupsDTO, _ := h.svc.ListGroups(ctx, h.instanceID)
	rulesDTO, _ := h.svc.ListRules(ctx, h.instanceID)
	importsDTO, _ := h.svc.ListImports(ctx, h.instanceID)
	cfgSnapsDTO, _ := h.svc.ListConfigSnapshots(ctx, h.instanceID)
	auditPage, _ := h.auditSvc.Query(ctx, audit.QueryFilter{PerPage: 200})

	bundles := map[string]any{
		"import":        imp,
		"refresh":       refRes,
		"manual_update": updatedManual,
		"preview":       prev,
		"apply":         applyRes,
		"status":        statusDTO,
		"sources":       sourcesDTO,
		"snapshots":     snapsDTO,
		"source_nodes":  nodesDTO,
		"manual_nodes":  manualNodes,
		"groups":        groupsDTO,
		"rules":         rulesDTO,
		"imports":       importsDTO,
		"cfg_snapshots": cfgSnapsDTO,
		"audit_logs":    auditPage,
	}

	for label, payload := range bundles {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal %s: %v", label, err)
		}
		text := string(raw)
		for _, s := range sentinels {
			if strings.Contains(text, s) {
				t.Errorf("SENTINEL LEAK in %s: found %q", label, s)
			}
		}
	}

	logOutput := h.logBuf.String()
	for _, s := range sentinels {
		if strings.Contains(logOutput, s) {
			t.Errorf("SENTINEL LEAK in slog output: found %q", s)
		}
	}

	// 额外确认 raw_options 拒绝敏感键（A4 #1）
	_, err = h.svc.CreateSource(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.SourceInput{
		Name:       "bad-raw",
		Kind:       proxy.SourceKindPassthroughHTTP,
		URL:        strPtr("https://example.com/sub"),
		RawOptions: map[string]any{"url": "https://leak.example.com", "interval": 300},
	})
	if !errors.Is(err, proxy.ErrForbiddenField) {
		t.Fatalf("expected ErrForbiddenField for url in raw_options, got: %v", err)
	}
}

func TestDeviceSubCacheIntegrationLightweightStatusAndPlanstoreCaps(t *testing.T) {
	t.Parallel()
	baseCfg := `mixed-port: 7890
allow-lan: true
proxies:
  - name: Manual-01
    type: ss
    server: 192.0.2.10
    port: 8388
    cipher: aes-128-gcm
    password: dummy-password-1
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - Manual-01
      - DIRECT
rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - MATCH,DIRECT
`
	h := newTestProxyHarness(t, baseCfg)
	ctx := context.Background()

	// 1. 导入并切入 full 模式 + 首次 Apply（写入加密已部署记录）
	imp, err := h.svc.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
	if err != nil || !imp.RoundTripOK {
		t.Fatalf("ImportInstanceConfig failed: imp=%+v err=%v", imp, err)
	}
	if _, err := h.svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ProxyModeFull); err != nil {
		t.Fatalf("SwitchProxyMode(full): %v", err)
	}
	prev0, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("initial PreviewApply: %v", err)
	}
	if _, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, prev0.PlanID); err != nil {
		t.Fatalf("initial ApplyPlan: %v", err)
	}

	// 2. 轻量 GetInstanceStatus：刚 Apply 完应无待应用变更；编辑规则后变脏；Apply 后恢复干净；外部改盘文件后标脏。
	stClean, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("GetInstanceStatus clean: %v", err)
	}
	if stClean.HasPendingChanges || stClean.ExternallyModified {
		t.Fatalf("expected clean status right after apply, got %+v", stClean)
	}

	// 3. 创建按设备订阅，并发拉取 /sub/{token} 验证缓存命中与 singleflight 合并。
	sub, err := h.svc.CreateDeviceSubscription(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.DeviceSubscriptionInput{
		Name:   "Laptop",
		Format: proxy.DeviceSubFormatProfile,
	})
	if err != nil {
		t.Fatalf("CreateDeviceSubscription: %v", err)
	}

	fetchSub := func(tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+tok, nil)
		req.RemoteAddr = "192.168.1.50:43210"
		rec := httptest.NewRecorder()
		h.svc.ServeDeviceSubscription(rec, req, tok)
		return rec
	}

	const parallelReqs = 6
	var wg sync.WaitGroup
	wg.Add(parallelReqs)
	codes := make([]int, parallelReqs)
	for i := 0; i < parallelReqs; i++ {
		i := i
		go func() {
			defer wg.Done()
			codes[i] = fetchSub(sub.Token).Code
		}()
	}
	wg.Wait()
	for i, code := range codes {
		if code != http.StatusOK {
			t.Fatalf("concurrent /sub request %d returned %d", i, code)
		}
	}
	entries, _, _, compiles1 := h.svc.DeviceSubCacheStats()
	if entries != 1 || compiles1 != 1 {
		t.Fatalf("expected 1 cached entry and 1 compile across %d concurrent requests, got entries=%d compiles=%d", parallelReqs, entries, compiles1)
	}

	// 再次拉取应直接命中缓存（compiles 不增，hits 增加）。
	rec2 := fetchSub(sub.Token)
	if rec2.Code != http.StatusOK {
		t.Fatalf("cached /sub request failed: %d", rec2.Code)
	}
	_, _, hits2, compiles2 := h.svc.DeviceSubCacheStats()
	if hits2 < 1 || compiles2 != 1 {
		t.Fatalf("expected cache hit without recompile, got hits=%d compiles=%d", hits2, compiles2)
	}

	// 4. 规则编辑应同时标记轻量状态待应用，并立即失效 /sub 缓存。
	rule, err := h.svc.CreateRule(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.RuleInput{
		Raw: "DOMAIN,added.example.com,PROXY",
	})
	if err != nil {
		t.Fatalf("CreateRule: %v", err)
	}
	if ent, _, _, _ := h.svc.DeviceSubCacheStats(); ent != 0 {
		t.Fatalf("expected /sub cache invalidated after rule edit, got %d entries", ent)
	}
	stDirty, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil || !stDirty.HasPendingChanges {
		t.Fatalf("expected lightweight GetInstanceStatus HasPendingChanges=true after rule edit, got %+v err=%v", stDirty, err)
	}

	// 5. planstore 单实例上限（MaxPerScope=2）：同一实例在不同时间点连续预览 3 次后，最早的 p1 被驱逐，p2、p3 有效。
	advanceClock := func(d time.Duration) {
		h.nowMu.Lock()
		h.curTime = h.curTime.Add(d)
		h.nowMu.Unlock()
	}
	p1, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("PreviewApply #1: %v", err)
	}
	advanceClock(time.Second)
	p2, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("PreviewApply #2: %v", err)
	}
	advanceClock(time.Second)
	p3, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("PreviewApply #3: %v", err)
	}
	if _, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, p1.PlanID); !errors.Is(err, proxy.ErrPlanExpired) {
		t.Fatalf("expected oldest plan %s evicted by MaxPerScope=2, got %v", p1.PlanID, err)
	}
	_ = p2
	if _, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, p3.PlanID); err != nil {
		t.Fatalf("ApplyPlan p3 failed: %v", err)
	}
	stAfterApply, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil || stAfterApply.HasPendingChanges {
		t.Fatalf("expected HasPendingChanges=false after ApplyPlan, got %+v err=%v", stAfterApply, err)
	}

	// Apply 后拉取应包含新规则。
	recAfterApply := fetchSub(sub.Token)
	if recAfterApply.Code != http.StatusOK || !strings.Contains(recAfterApply.Body.String(), "added.example.com") {
		t.Fatalf("expected updated rule in /sub after apply, code=%d body=%s", recAfterApply.Code, recAfterApply.Body.String())
	}

	// 6. 更新 / 轮换 / 删除设备订阅均应失效缓存。
	if _, err := h.svc.UpdateDeviceSubscription(ctx, "admin1", "192.0.2.1", sub.ID, proxy.DeviceSubscriptionInput{
		Name:   "Laptop-Renamed",
		Format: proxy.DeviceSubFormatProfile,
	}); err != nil {
		t.Fatalf("UpdateDeviceSubscription: %v", err)
	}
	if ent, _, _, _ := h.svc.DeviceSubCacheStats(); ent != 0 {
		t.Fatalf("expected /sub cache invalidated after UpdateDeviceSubscription, got %d", ent)
	}
	if rec := fetchSub(sub.Token); rec.Code != http.StatusOK {
		t.Fatalf("fetch after update failed: %d", rec.Code)
	}

	rotated, err := h.svc.RotateDeviceSubscription(ctx, "admin1", "192.0.2.1", sub.ID)
	if err != nil {
		t.Fatalf("RotateDeviceSubscription: %v", err)
	}
	if ent, _, _, _ := h.svc.DeviceSubCacheStats(); ent != 0 {
		t.Fatalf("expected /sub cache invalidated after RotateDeviceSubscription, got %d", ent)
	}
	if rec := fetchSub(sub.Token); rec.Code != http.StatusNotFound {
		t.Fatalf("expected old token 404 after rotate, got %d", rec.Code)
	}
	if rec := fetchSub(rotated.Token); rec.Code != http.StatusOK {
		t.Fatalf("expected rotated token 200, got %d", rec.Code)
	}

	if err := h.svc.DeleteDeviceSubscription(ctx, "admin1", "192.0.2.1", sub.ID); err != nil {
		t.Fatalf("DeleteDeviceSubscription: %v", err)
	}
	if ent, _, _, _ := h.svc.DeviceSubCacheStats(); ent != 0 {
		t.Fatalf("expected /sub cache invalidated after DeleteDeviceSubscription, got %d", ent)
	}
	if rec := fetchSub(rotated.Token); rec.Code != http.StatusNotFound {
		t.Fatalf("expected deleted token 404, got %d", rec.Code)
	}

	// 7. 外部改盘文件 -> 轻量状态立即反映 ExternallyModified & HasPendingChanges。
	if err := os.WriteFile(h.configPath, []byte(baseCfg+"\n# external manual edit\n"), 0o600); err != nil {
		t.Fatalf("simulate external edit: %v", err)
	}
	stExt, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil || !stExt.ExternallyModified || !stExt.HasPendingChanges {
		t.Fatalf("expected ExternallyModified=true & HasPendingChanges=true after external edit, got %+v err=%v", stExt, err)
	}
	_ = rule
}
