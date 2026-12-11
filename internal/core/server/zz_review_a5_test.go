package server_test

// 审阅探针（M4a 后端预审）：full 模式下 A5 协同。

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type zzEnv struct {
	ctx     context.Context
	app     *core.BaseApp
	svcs    *server.Services
	instID  string
	cfgPath string
	fc      *fakeMihomoController
}

func zzSetupFull(t *testing.T) *zzEnv {
	t.Helper()
	ctx := context.Background()
	tmpDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: filepath.Join(tmpDir, "pb_data")})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })
	if _, err := core.NewMigrationsRunner(app, core.AppMigrations).Up(); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(&syncLogBuffer{}, nil))
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: tmpDir, UseExplicitEnv: true, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	svcs, err := server.NewServicesWithOptions(app, mk, logger, server.ServiceOptions{DataRootDir: tmpDir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svcs.Stop)
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("proxies: []\n"))
	}))
	t.Cleanup(subSrv.Close)
	cfgDir := filepath.Join(tmpDir, "mihomo")
	_ = os.MkdirAll(cfgDir, 0o750)
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(buildReferenceConfigForE2E(subSrv.URL)), 0o640); err != nil {
		t.Fatal(err)
	}
	fc, ctrlSrv := newFakeMihomoController(t, "zz-secret", cfgDir, map[string]string{"Proxy": "Auto-HK"})
	sec, err := svcs.Secret.Create(ctx, "admin1", "192.0.2.1", secret.CreateInput{Name: "zz", Kind: secret.KindMihomo, Value: "zz-secret"})
	if err != nil {
		t.Fatal(err)
	}
	col, _ := app.FindCollectionByNameOrId(migrations.CollectionMihomoInstances)
	inst := core.NewRecord(col)
	inst.Set("name", "zz")
	inst.Set("controller_url", ctrlSrv.URL)
	inst.Set("secret", sec.ID)
	inst.Set("config_path", cfgPath)
	inst.Set("reload_path", cfgPath)
	inst.Set("manage_config", true)
	inst.Set("proxy_mode", "off")
	inst.Set("enabled", true)
	if err := app.Save(inst); err != nil {
		t.Fatal(err)
	}
	if _, err := svcs.MihomoManaged.OwnerSync(ctx, "system:exposure", "exposure:exp1", []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "existing-exp1.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	imp, err := svcs.Proxy.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", inst.Id, proxy.ImportOptions{})
	if err != nil || !imp.RoundTripOK {
		t.Fatalf("import: %v %+v", err, imp)
	}
	if _, err := svcs.Proxy.SwitchProxyMode(ctx, "admin1", "192.0.2.1", inst.Id, proxy.ProxyModeFull); err != nil {
		t.Fatal(err)
	}
	p, err := svcs.Proxy.PreviewApply(ctx, inst.Id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svcs.Proxy.ApplyPlan(ctx, "admin1", "192.0.2.1", inst.Id, p.PlanID); err != nil {
		t.Fatalf("initial apply: %v", err)
	}
	return &zzEnv{ctx: ctx, app: app, svcs: svcs, instID: inst.Id, cfgPath: cfgPath, fc: fc}
}

func (e *zzEnv) set(t *testing.T, field string, v any) {
	r, _ := e.app.FindRecordById(migrations.CollectionMihomoInstances, e.instID)
	r.Set(field, v)
	if err := e.app.Save(r); err != nil {
		t.Fatal(err)
	}
}

// 探针 1：Exposure 实际同步的是 rule_direct + fake_ip_filter 两类条目（exposure/service.go:486-487）。
// full + auto_apply_owned 下，期望两者都被自动应用（A5 #2：与 off 模式行为一致）。
func TestZZReviewA5AutoApplyOwnedExposureShape(t *testing.T) {
	e := zzSetupFull(t)
	e.set(t, "auto_apply_owned", true)
	res, err := e.svcs.MihomoManaged.OwnerSync(e.ctx, "system:exposure", "exposure:zz", []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "zz.example.com"},
		{Kind: managed.KindFakeIPFilter, Value: "zz.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := res.Instances[0]
	t.Logf("OwnerSync result: autoApplied=%v skipped=%v reason=%q hasChanges=%v planErr=%q applyErr=%q",
		r.AutoApplied, r.AutoApplySkipped, r.AutoApplySkipReason, r.HasChanges, r.PlanError, r.ApplyError)
	cfg, _ := os.ReadFile(e.cfgPath)
	hasFake := strings.Contains(string(cfg), "'zz.example.com' # ohmynet:managed")
	hasRule := strings.Contains(string(cfg), "DOMAIN,zz.example.com,DIRECT")
	t.Logf("config has fake-ip-filter entry=%v rule_direct entry=%v", hasFake, hasRule)
	st, _ := e.svcs.MihomoManaged.OwnerManagedStatus(e.ctx, "exposure:zz", []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "zz.example.com"},
		{Kind: managed.KindFakeIPFilter, Value: "zz.example.com"},
	})
	t.Logf("OwnerManagedStatus: synced=%d pending=%d", st.SyncedInstances, st.PendingInstances)
	if !hasRule || !hasFake {
		t.Errorf("A5 #2 FAIL: exposure-shaped owner not fully auto-applied in full mode (rule=%v fake=%v)", hasRule, hasFake)
	}

	// 后续：再来一个只有 rule_direct 的 owner，看 auto-apply 是否被永久卡住。
	res2, _ := e.svcs.MihomoManaged.OwnerSync(e.ctx, "system:exposure", "exposure:zz2", []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "zz2.example.com"},
	})
	r2 := res2.Instances[0]
	t.Logf("follow-up rule_direct-only owner: autoApplied=%v skipped=%v reason=%q", r2.AutoApplied, r2.AutoApplySkipped, r2.AutoApplySkipReason)
	if !r2.AutoApplied {
		t.Errorf("follow-up auto-apply blocked: last_proxy_apply_sha256 not refreshed by M3a managed apply")
	}
}

// 探针 2：full 模式下 owner 删除 rule_direct（不自动应用），OwnerManagedStatus 是否仍报 synced。
func TestZZReviewA5StatusAfterRemovalFullMode(t *testing.T) {
	e := zzSetupFull(t)
	specs := []managed.OwnerEntrySpec{{Kind: managed.KindRuleDirect, Value: "gone.example.com"}}
	if _, err := e.svcs.MihomoManaged.OwnerSync(e.ctx, "system:exposure", "exposure:gone", specs); err != nil {
		t.Fatal(err)
	}
	p, _ := e.svcs.Proxy.PreviewApply(e.ctx, e.instID)
	if _, err := e.svcs.Proxy.ApplyPlan(e.ctx, "admin1", "192.0.2.1", e.instID, p.PlanID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svcs.MihomoManaged.OwnerSync(e.ctx, "system:exposure", "exposure:gone", nil); err != nil {
		t.Fatal(err)
	}
	cfg, _ := os.ReadFile(e.cfgPath)
	still := strings.Contains(string(cfg), "DOMAIN,gone.example.com,DIRECT")
	st, _ := e.svcs.MihomoManaged.OwnerManagedStatus(e.ctx, "exposure:gone", nil)
	t.Logf("line still in config=%v; status synced=%d pending=%d", still, st.SyncedInstances, st.PendingInstances)
	if still && st.PendingInstances == 0 {
		t.Errorf("full mode: stale rule_direct of owner remains in config but status reports no pending")
	}
}
