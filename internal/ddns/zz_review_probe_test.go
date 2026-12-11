package ddns_test

// 审阅探针（M3d 后端预审，审阅者 A）。只读验证，不属于实现。

import (
	"context"
	"errors"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
)

func zzReviewProvider(t *testing.T, env *ddnsTestEnv) *ddns.ProviderDTO {
	t.Helper()
	zones := []string{"example.com"}
	prov, err := env.ddnsSvc.CreateProvider(context.Background(), env.adminID, "127.0.0.1", ddns.ProviderInput{
		Name: "zz-fake", Type: provider.TypeFake, Zones: &zones,
	})
	if err != nil {
		t.Fatalf("CreateProvider: %v", err)
	}
	return prov
}

func zzRemoteHas(env *ddnsTestEnv, provID, name string) bool {
	for _, r := range env.ddnsSvc.Registry().FakeStore().Snapshot(provID) {
		if r.Name == name {
			return true
		}
	}
	return false
}

// 探针 1：DeleteOwnedRecord 在本地没有该 owner 的记录时，仍按名称删除远端「非 ohmynet 管理」的记录。
func TestZZReviewDeleteOwnedRecordDeletesUnmanagedRemote(t *testing.T) {
	env := setupDDNSTestEnv(t, true, "")
	prov := zzReviewProvider(t, env)
	env.ddnsSvc.Registry().FakeStore().Seed(prov.ID, provider.Record{
		Zone: "example.com", Name: "ext.example.com", Type: "A", Value: "203.0.113.5", TTL: 300,
	})
	if err := env.ddnsSvc.DeleteOwnedRecord(context.Background(), "exposure:never-owned", ddns.OwnedRecordKey{
		ProviderID: prov.ID, Zone: "example.com", Name: "ext.example.com", Type: "A",
	}); err != nil {
		t.Logf("DeleteOwnedRecord err=%v", err)
	}
	if !zzRemoteHas(env, prov.ID, "ext.example.com") {
		t.Fatalf("BUG: unmanaged remote record ext.example.com was deleted by DeleteOwnedRecord of an owner that never owned it")
	}
}

// 探针 2：RevertChange(OpCreate) 不确认本步是否真的创建了远端记录，直接按名称删除。
func TestZZReviewRevertCreateDeletesUnmanagedRemote(t *testing.T) {
	env := setupDDNSTestEnv(t, true, "")
	prov := zzReviewProvider(t, env)
	env.ddnsSvc.Registry().FakeStore().Seed(prov.ID, provider.Record{
		Zone: "example.com", Name: "ext2.example.com", Type: "A", Value: "203.0.113.6", TTL: 300,
	})
	// 模拟：Plan 时远端不存在（OpCreate），Apply 前远端出现了外部记录；本步 Upsert 失败（故障注入）后 Executor 回滚失败步骤。
	_ = env.ddnsSvc.Registry().FakeStore().SetFault(prov.ID, provider.FakeFaultOpUpsert, "injected")
	ch := reconcile.Change{
		Module: ddns.ModuleName, Target: "dns:fake:ext2.example.com/A", Op: reconcile.OpCreate, Reversible: true,
		After: &ddns.ChangeState{
			ProviderID: prov.ID, ProviderType: provider.TypeFake, Zone: "example.com", Name: "ext2.example.com",
			Type: "A", Value: "203.0.113.50", TTL: 300, Owner: "exposure:x", SourceKind: ipsource.KindStatic, StaticIP: "203.0.113.50",
		},
	}
	if err := env.ddnsSvc.ApplyChange(context.Background(), ch); err == nil {
		t.Fatalf("expected injected upsert failure")
	}
	env.ddnsSvc.Registry().FakeStore().ClearFaults(prov.ID)
	if err := env.ddnsSvc.RevertChange(context.Background(), ch); err != nil {
		t.Logf("RevertChange err=%v", err)
	}
	if !zzRemoteHas(env, prov.ID, "ext2.example.com") {
		t.Fatalf("BUG: RevertChange(OpCreate) deleted an external remote record the failed step never wrote")
	}
}

// 探针 3：同一 owner 的两条同族记录共享一条 owned ip_source，后写的 static IP 覆盖先写的，调度器随后把旧记录改成新 IP。
func TestZZReviewOwnedIPSourceSharedAcrossRecordsOfSameOwner(t *testing.T) {
	ctx := context.Background()
	env := setupDDNSTestEnv(t, true, "")
	prov := zzReviewProvider(t, env)
	owner := "exposure:x"
	r1, err := env.ddnsSvc.UpsertOwnedRecord(ctx, owner, ddns.OwnedRecordSpec{
		ProviderID: prov.ID, Zone: "example.com", Name: "old.example.com", Type: "A",
		SourceKind: ipsource.KindStatic, StaticIP: "203.0.113.10", TTL: 300,
	})
	if err != nil {
		t.Fatalf("upsert r1: %v", err)
	}
	r2, err := env.ddnsSvc.UpsertOwnedRecord(ctx, owner, ddns.OwnedRecordSpec{
		ProviderID: prov.ID, Zone: "example.com", Name: "new.example.com", Type: "A",
		SourceKind: ipsource.KindStatic, StaticIP: "203.0.113.20", TTL: 300,
	})
	if err != nil {
		t.Fatalf("upsert r2: %v", err)
	}
	t.Logf("r1.source=%s r2.source=%s", r1.Source, r2.Source)
	if err := env.ddnsSvc.RunScheduledSync(ctx); err != nil {
		t.Fatalf("RunScheduledSync: %v", err)
	}
	for _, r := range env.ddnsSvc.Registry().FakeStore().Snapshot(prov.ID) {
		if r.Name == "old.example.com" && r.Value != "203.0.113.10" {
			t.Fatalf("BUG: old.example.com remote value changed to %s by scheduler (shared owned ip_source)", r.Value)
		}
	}
}

// 探针 4：hostname 大小写 / 尾点 / 前缀边界。
func TestZZReviewMatchLongestZoneBoundaries(t *testing.T) {
	zones := []string{"example.com", "sub.example.com"}
	cases := map[string]string{
		"badexample.com":       "",
		"a.badexample.com":     "",
		"APP.Example.COM.":     "example.com",
		"x.sub.example.com":    "sub.example.com",
		"example.com":          "example.com",
		"x.notsub.example.com": "example.com",
	}
	for h, want := range cases {
		got, _ := provider.MatchLongestZone(h, zones)
		if got != want {
			t.Errorf("MatchLongestZone(%q)=%q want %q", h, got, want)
		}
	}
}

// 探针 5：OpCreate 的 ApplyChange 遇到远端已存在的非托管同名记录时不报漂移，静默覆盖（Apply 前重检与 ddns 步骤之间可能隔着数分钟的 ACME 签发）。
func TestZZReviewApplyCreateSilentlyOverwritesUnmanagedRemote(t *testing.T) {
	env := setupDDNSTestEnv(t, true, "")
	prov := zzReviewProvider(t, env)
	env.ddnsSvc.Registry().FakeStore().Seed(prov.ID, provider.Record{
		Zone: "example.com", Name: "ext3.example.com", Type: "A", Value: "203.0.113.7", TTL: 300,
	})
	ch := reconcile.Change{
		Module: ddns.ModuleName, Target: "dns:fake:ext3.example.com/A", Op: reconcile.OpCreate, Reversible: true,
		After: &ddns.ChangeState{
			ProviderID: prov.ID, ProviderType: provider.TypeFake, Zone: "example.com", Name: "ext3.example.com",
			Type: "A", Value: "203.0.113.70", TTL: 300, Owner: "exposure:x", SourceKind: ipsource.KindStatic, StaticIP: "203.0.113.70",
		},
	}
	err := env.ddnsSvc.ApplyChange(context.Background(), ch)
	for _, r := range env.ddnsSvc.Registry().FakeStore().Snapshot(prov.ID) {
		if r.Name == "ext3.example.com" && r.Value != "203.0.113.7" {
			t.Fatalf("BUG: OpCreate overwrote unmanaged remote record (now %s, err=%v) without drift error/confirm", r.Value, err)
		}
	}
}

// 回归 B1 #1 & #2：带用户确认的 ExistingRemote 的 OpCreate 仅在远端 ID 一致时覆盖，回滚时恢复原值而不是删除；ID 不一致时报漂移。
func TestZZReviewOpCreateWithConfirmedExistingRemoteOverwriteAndRevert(t *testing.T) {
	ctx := context.Background()
	env := setupDDNSTestEnv(t, true, "")
	prov := zzReviewProvider(t, env)
	seeded := env.ddnsSvc.Registry().FakeStore().Seed(prov.ID, provider.Record{
		Zone: "example.com", Name: "confirm.example.com", Type: "A", Value: "203.0.113.11", TTL: 600,
	})

	// 1. ExistingRemote.ID 与远端不一致 -> 返回漂移错误，远端不变
	wrongID := seeded
	wrongID.ID = "wrong-id"
	chWrong := reconcile.Change{
		Module: ddns.ModuleName, Target: "dns:fake:confirm.example.com/A", Op: reconcile.OpCreate, Reversible: true,
		After: &ddns.ChangeState{
			ProviderID: prov.ID, ProviderType: provider.TypeFake, Zone: "example.com", Name: "confirm.example.com",
			Type: "A", Value: "203.0.113.99", TTL: 300, Owner: "exposure:c1", SourceKind: ipsource.KindStatic, StaticIP: "203.0.113.99",
			ExistingRemote: &wrongID,
		},
	}
	if err := env.ddnsSvc.ApplyChange(ctx, chWrong); !errors.Is(err, ddns.ErrPlanDrifted) {
		t.Fatalf("expected ErrPlanDrifted on mismatched ExistingRemote ID, got: %v", err)
	}

	// 2. ExistingRemote.ID 一致 -> 允许覆盖；随后 RevertChange(OpCreate) 必须恢复原值 203.0.113.11（而非删除）
	chOK := reconcile.Change{
		Module: ddns.ModuleName, Target: "dns:fake:confirm.example.com/A", Op: reconcile.OpCreate, Reversible: true,
		After: &ddns.ChangeState{
			ProviderID: prov.ID, ProviderType: provider.TypeFake, Zone: "example.com", Name: "confirm.example.com",
			Type: "A", Value: "203.0.113.99", TTL: 300, Owner: "exposure:c1", SourceKind: ipsource.KindStatic, StaticIP: "203.0.113.99",
			ExistingRemote: &seeded,
		},
	}
	if err := env.ddnsSvc.ApplyChange(ctx, chOK); err != nil {
		t.Fatalf("ApplyChange with confirmed ExistingRemote failed: %v", err)
	}
	if err := env.ddnsSvc.RevertChange(ctx, chOK); err != nil {
		t.Fatalf("RevertChange(OpCreate) on confirmed overwrite failed: %v", err)
	}
	snap := env.ddnsSvc.Registry().FakeStore().Snapshot(prov.ID)
	if len(snap) != 1 || snap[0].ID != seeded.ID || snap[0].Value != "203.0.113.11" || snap[0].TTL != 600 {
		t.Fatalf("expected original unmanaged record restored after revert, got %+v", snap)
	}
	if owned, _ := env.ddnsSvc.ListOwned("exposure:c1"); len(owned) != 0 {
		t.Fatalf("expected local owned record removed after revert, got %+v", owned)
	}
}

// 回归 M7 #3：被 exposure.ipv6_ip_source 引用的手动 IP 来源禁止通过 UpdateIPSource 改成 family=4 或非 interface/static 类型。
func TestZZReviewUpdateIPSourceRespectsExposureIPv6Constraint(t *testing.T) {
	ctx := context.Background()
	env := setupDDNSTestEnv(t, true, "")

	src, err := env.ddnsSvc.CreateIPSource(ctx, env.adminID, "127.0.0.1", ddns.IPSourceInput{
		Name:   "v6-static-ref",
		Kind:   ipsource.KindStatic,
		Family: 6,
		Params: []byte(`{"ip":"2001:db8:3d::11"}`),
	})
	if err != nil {
		t.Fatalf("CreateIPSource: %v", err)
	}
	env.ddnsSvc.RegisterIPSourceRefChecker(func(_ context.Context, sourceID string) ([]ddns.RefRecord, error) {
		if sourceID == src.ID {
			return []ddns.RefRecord{{ID: "exp-1", Name: "v6.example.com", Type: "exposure_ipv6_source"}}, nil
		}
		return nil, nil
	})

	// 改为 family=4 必须拒绝
	if _, err := env.ddnsSvc.UpdateIPSource(ctx, env.adminID, "127.0.0.1", src.ID, ddns.IPSourceInput{
		Name:   "v6-static-ref",
		Kind:   ipsource.KindStatic,
		Family: 4,
		Params: []byte(`{"ip":"203.0.113.11"}`),
	}); !errors.Is(err, ddns.ErrConflict) {
		t.Fatalf("expected ErrConflict changing family=4 on exposure-referenced ipv6 source, got: %v", err)
	}

	// 改为 kind=http_echo 必须拒绝
	if _, err := env.ddnsSvc.UpdateIPSource(ctx, env.adminID, "127.0.0.1", src.ID, ddns.IPSourceInput{
		Name:   "v6-static-ref",
		Kind:   ipsource.KindHTTPEcho,
		Family: 6,
		Params: []byte(`{}`),
	}); !errors.Is(err, ddns.ErrConflict) {
		t.Fatalf("expected ErrConflict changing kind=http_echo on exposure-referenced ipv6 source, got: %v", err)
	}

	// 合法更新：仍保持 family=6 且 kind=static（仅改 IP）或切为 kind=interface 应允许
	if _, err := env.ddnsSvc.UpdateIPSource(ctx, env.adminID, "127.0.0.1", src.ID, ddns.IPSourceInput{
		Name:   "v6-static-ref",
		Kind:   ipsource.KindInterface,
		Family: 6,
		Params: []byte(`{}`),
	}); err != nil {
		t.Fatalf("expected valid update to IPv6 interface allowed, got: %v", err)
	}
}
