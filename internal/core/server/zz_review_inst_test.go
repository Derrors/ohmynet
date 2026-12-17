package server_test

import (
	"errors"
	"os"
	"testing"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/proxy"
)

// 审阅探针：关闭 manage_config 时同事务复位 proxy_mode 与 auto_apply_subscriptions；改 config_path 后同事务复位并使导入失效。
func TestZZReviewInstanceUpdateBypass(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	autoOn := true
	if _, err := e.svcs.Proxy.ApplyInstanceSettings(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.InstanceSettingsInput{
		AutoApplySubscriptions: &autoOn,
	}); err != nil {
		t.Fatalf("enable auto_apply_subscriptions: %v", err)
	}
	f := false
	_, err := e.svcs.Mihomo.UpdateInstance(e.ctx, "admin1", "192.0.2.1", e.instID, mihomo.InstanceInput{
		Name: "zz", ManageConfig: &f,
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

func TestZZReviewConfigPathChangeKeepsFull(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	newPath := t.TempDir() + "/other.yaml"
	_ = writeFileZZ(newPath, "mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n")
	_, err := e.svcs.Mihomo.UpdateInstance(e.ctx, "admin1", "192.0.2.1", e.instID, mihomo.InstanceInput{
		Name: "zz", ConfigPath: mihomo.OptionalString{Set: true, Value: newPath},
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
	// 清除导入有效性后，不重新导入不得直接切回 full 模式。
	if _, swErr := e.svcs.Proxy.SwitchProxyMode(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ProxyModeFull); !errors.Is(swErr, proxy.ErrImportRequired) {
		t.Errorf("expected ErrImportRequired after config_path change, got: %v", swErr)
	}
}

// 回归测试（M3）：full 模式下禁止走 M3a 的整文件 PreviewRollback（应改用 proxy 快照回滚接口）。
func TestZZReviewFullModeRejectsM3aRollback(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	// M4b §4 #1 起导入后首次 Apply 为 noop（不写盘不产生多余快照）；此处新增一条规则并 Apply 以产生真实快照。
	if _, err := e.svcs.Proxy.CreateRule(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.RuleInput{
		Raw: "DOMAIN-SUFFIX,m3-rollback-check.example.com,DIRECT",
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
		t.Fatalf("M3: expected managed.ErrConflict for M3a PreviewRollback in full mode, got: %v", err)
	}
}

// 回归测试（M4 #3）：导入之后配置文件被修改过，直接 SwitchProxyMode(full) 必须返回 409/ErrImportRequired。
func TestZZReviewSwitchFullRejectsStaleImportHash(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	if _, err := e.svcs.Proxy.SwitchProxyMode(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ProxyModeOff); err != nil {
		t.Fatal(err)
	}
	cur, _ := os.ReadFile(e.cfgPath)
	if err := os.WriteFile(e.cfgPath, append(cur, []byte("# modified after import\n")...), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svcs.Proxy.SwitchProxyMode(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ProxyModeFull); !errors.Is(err, proxy.ErrImportRequired) {
		t.Fatalf("M4 #3: expected ErrImportRequired when config changed after import, got: %v", err)
	}
}

func writeFileZZ(p, s string) error { return osWriteFile(p, []byte(s)) }

var osWriteFile = func(p string, b []byte) error { return os.WriteFile(p, b, 0o640) }
