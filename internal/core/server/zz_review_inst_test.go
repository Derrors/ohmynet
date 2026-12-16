package server_test

import (
	"errors"
	"os"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/proxy"
)

// 审阅探针：经 mihomo 实例 API 绕过 auto_apply_subscriptions 需要 full 的约束；改 config_path 后仍保持 full。
func TestZZReviewInstanceUpdateBypass(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	f, tr := false, true
	_, err := e.svcs.Mihomo.UpdateInstance(e.ctx, "admin1", "192.0.2.1", e.instID, mihomo.InstanceInput{
		Name: "zz", ManageConfig: &f, AutoApplySubscriptions: &tr,
	})
	r, _ := e.app.FindRecordById(collections.CollectionMihomoInstances, e.instID)
	t.Logf("err=%v manage_config=%v proxy_mode=%q auto_apply_subscriptions=%v", err, r.GetBool("manage_config"), r.GetString("proxy_mode"), r.GetBool("auto_apply_subscriptions"))
	if err == nil && r.GetBool("auto_apply_subscriptions") && r.GetString("proxy_mode") != "full" {
		t.Errorf("invariant broken: auto_apply_subscriptions=true while proxy_mode=%q", r.GetString("proxy_mode"))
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
	r, _ := e.app.FindRecordById(collections.CollectionMihomoInstances, e.instID)
	t.Logf("err=%v proxy_mode after config_path change=%q", err, r.GetString("proxy_mode"))
	if err != nil {
		t.Fatalf("unexpected UpdateInstance error: %v", err)
	}
	if r.GetString("proxy_mode") != "off" || r.GetBool("auto_apply_subscriptions") {
		t.Errorf("M4 #2: expected proxy_mode=off and auto_apply_subscriptions=false after config_path change, got mode=%q auto=%v",
			r.GetString("proxy_mode"), r.GetBool("auto_apply_subscriptions"))
	}
	// 清除导入有效性后，不重新导入不得直接切回 full 模式。
	if _, swErr := e.svcs.Proxy.SwitchProxyMode(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ProxyModeFull); !errors.Is(swErr, proxy.ErrImportRequired) {
		t.Errorf("M4 #2: expected ErrImportRequired after config_path change, got: %v", swErr)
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
