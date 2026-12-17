package server_test

// full 模式下的托管条目联动同步与实例配置变更安全回归测试。

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type fullModeTestEnv struct {
	ctx     context.Context
	app     *core.BaseApp
	svcs    *server.Services
	instID  string
	cfgPath string
	fc      *fakeMihomoController
}

func setupFullModeServerEnv(t *testing.T) *fullModeTestEnv {
	t.Helper()
	ctx := context.Background()
	tmpDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(tmpDir, "pb_data"))
	logger := slog.New(slog.NewTextHandler(&syncLogBuffer{}, nil))
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: tmpDir, UseExplicitEnv: true, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	svcs, err := server.NewServicesWithOptions(app, mk, logger, server.ServiceOptions{
		DataRootDir: tmpDir,
		SysNet:      staticMCPTestSysNet{},
	})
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
	fc, ctrlSrv := newFakeMihomoController(t, "full-mode-secret", cfgDir, map[string]string{"Proxy": "Auto-HK"})
	sec, err := svcs.Secret.Create(ctx, "admin1", "192.0.2.1", secret.CreateInput{Name: "full-mode-inst", Kind: secret.KindMihomo, Value: "full-mode-secret"})
	if err != nil {
		t.Fatal(err)
	}
	col, _ := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	inst := core.NewRecord(col)
	inst.Set("name", "full-mode-inst")
	inst.Set("controller_url", ctrlSrv.URL)
	inst.Set("secret", sec.ID)
	inst.Set("config_path", cfgPath)
	inst.Set("reload_path", cfgPath)
	inst.Set("manage_config", true)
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
	return &fullModeTestEnv{ctx: ctx, app: app, svcs: svcs, instID: inst.Id, cfgPath: cfgPath, fc: fc}
}

func (e *fullModeTestEnv) setInstanceField(t *testing.T, field string, v any) {
	t.Helper()
	r, err := e.app.FindRecordById(collections.CollectionMihomoInstances, e.instID)
	if err != nil {
		t.Fatal(err)
	}
	r.Set(field, v)
	if err := e.app.Save(r); err != nil {
		t.Fatal(err)
	}
}

// full + auto_apply_owned 下，Exposure 同时同步 rule_direct 与 fake_ip_filter 两类条目时，
// 两者均应自动应用且更新 last_proxy_apply_sha256，不阻塞后续仅 rule_direct 的自动应用。
func TestFullModeAutoApplyOwnedExposureEntries(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	e.setInstanceField(t, "auto_apply_owned", true)
	res, err := e.svcs.MihomoManaged.OwnerSync(e.ctx, "system:exposure", "exposure:sync1", []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "sync1.example.com"},
		{Kind: managed.KindFakeIPFilter, Value: "sync1.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := res.Instances[0]
	if !r.AutoApplied || r.AutoApplySkipped || r.PlanError != "" || r.ApplyError != "" {
		t.Fatalf("expected exposure owner sync auto-applied cleanly, got %+v", r)
	}
	cfg, err := os.ReadFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	hasFake := strings.Contains(string(cfg), "'sync1.example.com' # ohmynet:managed")
	hasRule := strings.Contains(string(cfg), "DOMAIN,sync1.example.com,DIRECT")
	if !hasRule || !hasFake {
		t.Errorf("exposure-shaped owner not fully auto-applied in full mode (rule=%v fake=%v)", hasRule, hasFake)
	}
	st, err := e.svcs.MihomoManaged.OwnerManagedStatus(e.ctx, "exposure:sync1", []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "sync1.example.com"},
		{Kind: managed.KindFakeIPFilter, Value: "sync1.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if st.SyncedInstances != 1 || st.PendingInstances != 0 {
		t.Errorf("expected synced=1 pending=0 after exposure auto-apply, got %+v", st)
	}

	// 后续仅包含 rule_direct 的 owner 也应正常自动应用。
	res2, err := e.svcs.MihomoManaged.OwnerSync(e.ctx, "system:exposure", "exposure:sync2", []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "sync2.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res2.Instances[0].AutoApplied {
		t.Errorf("follow-up auto-apply blocked: last_proxy_apply_sha256 not refreshed by managed apply (%+v)", res2.Instances[0])
	}
}

// full 模式下 owner 删除 rule_direct（未自动应用）后，若配置文件中仍残留旧规则，OwnerManagedStatus 必须上报待应用。
func TestFullModeOwnerManagedStatusPendingAfterRemoval(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	specs := []managed.OwnerEntrySpec{{Kind: managed.KindRuleDirect, Value: "gone.example.com"}}
	if _, err := e.svcs.MihomoManaged.OwnerSync(e.ctx, "system:exposure", "exposure:gone", specs); err != nil {
		t.Fatal(err)
	}
	p, err := e.svcs.Proxy.PreviewApply(e.ctx, e.instID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svcs.Proxy.ApplyPlan(e.ctx, "admin1", "192.0.2.1", e.instID, p.PlanID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svcs.MihomoManaged.OwnerSync(e.ctx, "system:exposure", "exposure:gone", nil); err != nil {
		t.Fatal(err)
	}
	cfg, err := os.ReadFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	still := strings.Contains(string(cfg), "DOMAIN,gone.example.com,DIRECT")
	st, err := e.svcs.MihomoManaged.OwnerManagedStatus(e.ctx, "exposure:gone", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !still || st.PendingInstances == 0 {
		t.Errorf("expected stale rule_direct still in config (%v) and status pending > 0 (got %+v)", still, st)
	}
}

// 关闭 manage_config 时必须同事务复位 proxy_mode 与 auto_apply_subscriptions。
func TestDisablingManageConfigResetsFullModeSettings(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	autoOn := true
	if _, err := e.svcs.Proxy.ApplyInstanceSettings(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.InstanceSettingsInput{
		AutoApplySubscriptions: &autoOn,
	}); err != nil {
		t.Fatalf("enable auto_apply_subscriptions: %v", err)
	}
	f := false
	_, err := e.svcs.Mihomo.UpdateInstance(e.ctx, "admin1", "192.0.2.1", e.instID, mihomo.InstanceInput{
		Name: "full-mode-inst", ManageConfig: &f,
	})
	if err != nil {
		t.Fatalf("UpdateInstance(manage_config=false): %v", err)
	}
	st, stErr := e.svcs.Proxy.GetInstanceStatus(e.ctx, e.instID)
	if stErr != nil {
		t.Fatalf("GetInstanceStatus: %v", stErr)
	}
	if st.ManageConfig || st.ProxyMode != proxy.ProxyModeOff || st.AutoApplySubscriptions {
		t.Errorf("expected manage_config=false, proxy_mode=off, auto_apply_subscriptions=false; got %+v", st)
	}
}

// 修改 config_path 时必须同事务复位 full 模式并使导入失效，未重新导入前禁止直接切回 full。
func TestConfigPathChangeResetsFullModeAndInvalidatesImport(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	newPath := filepath.Join(t.TempDir(), "other.yaml")
	if err := os.WriteFile(newPath, []byte("mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	_, err := e.svcs.Mihomo.UpdateInstance(e.ctx, "admin1", "192.0.2.1", e.instID, mihomo.InstanceInput{
		Name: "full-mode-inst", ConfigPath: mihomo.OptionalString{Set: true, Value: newPath},
	})
	if err != nil {
		t.Fatalf("unexpected UpdateInstance error: %v", err)
	}
	st, stErr := e.svcs.Proxy.GetInstanceStatus(e.ctx, e.instID)
	if stErr != nil {
		t.Fatalf("GetInstanceStatus: %v", stErr)
	}
	if st.ProxyMode != proxy.ProxyModeOff || st.AutoApplySubscriptions || st.LastProxyApplySHA256 != "" {
		t.Errorf("expected proxy_mode=off, auto_apply_subscriptions=false and cleared last_apply_sha256 after config_path change, got %+v", st)
	}
	if _, swErr := e.svcs.Proxy.SwitchProxyMode(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ProxyModeFull); !errors.Is(swErr, proxy.ErrImportRequired) {
		t.Errorf("expected ErrImportRequired after config_path change, got: %v", swErr)
	}
}

// full 模式下禁止走托管条目的整文件 PreviewRollback（应改用代理快照回滚接口）。
func TestFullModeRejectsManagedSectionRollback(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	if _, err := e.svcs.Proxy.CreateRule(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.RuleInput{
		Raw: "DOMAIN-SUFFIX,rollback-check.example.com,DIRECT",
	}); err != nil {
		t.Fatalf("CreateRule: %v", err)
	}
	prev, err := e.svcs.Proxy.PreviewApply(e.ctx, e.instID)
	if err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	if _, err := e.svcs.Proxy.ApplyPlan(e.ctx, "admin1", "192.0.2.1", e.instID, prev.PlanID); err != nil {
		t.Fatalf("ApplyPlan: %v", err)
	}
	snaps, err := e.svcs.MihomoManaged.ListSnapshots(e.ctx, e.instID)
	if err != nil || len(snaps) == 0 {
		t.Fatalf("expected at least 1 snapshot, got len=%d err=%v", len(snaps), err)
	}
	if _, err := e.svcs.MihomoManaged.PreviewRollback(e.ctx, e.instID, snaps[0].ID); !errors.Is(err, managed.ErrConflict) {
		t.Fatalf("expected managed.ErrConflict for managed PreviewRollback in full mode, got: %v", err)
	}
}

// 导入之后配置文件被外部修改，直接 SwitchProxyMode(full) 必须返回 ErrImportRequired。
func TestSwitchFullModeRejectsStaleImportHash(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)
	if _, err := e.svcs.Proxy.SwitchProxyMode(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ProxyModeOff); err != nil {
		t.Fatal(err)
	}
	cur, err := os.ReadFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.cfgPath, append(cur, []byte("# modified after import\n")...), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svcs.Proxy.SwitchProxyMode(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ProxyModeFull); !errors.Is(err, proxy.ErrImportRequired) {
		t.Fatalf("expected ErrImportRequired when config changed after import, got: %v", err)
	}
}
