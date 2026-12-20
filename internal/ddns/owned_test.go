package ddns_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"
)

func TestOwnedRecordProtectionConflictAndScheduledIPv6PrefixRefresh(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupDDNSTestEnv(t, true, "")

	zones := []string{"example.com", "sub.example.com"}
	prov, err := env.ddnsSvc.CreateProvider(ctx, env.adminID, "127.0.0.1", ddns.ProviderInput{
		Name:  "fake-p",
		Type:  provider.TypeFake,
		Zones: &zones,
	})
	if err != nil {
		t.Fatalf("CreateProvider: %v", err)
	}

	// 1. UpsertOwnedRecord 创建 owned AAAA（interface 来源）与 owned A（static 来源）
	owner1 := "exposure:exp1"
	recV6, err := env.ddnsSvc.UpsertOwnedRecord(ctx, owner1, ddns.OwnedRecordSpec{
		ProviderID: prov.ID,
		Zone:       "example.com",
		Name:       "nas.example.com",
		Type:       "AAAA",
		SourceKind: ipsource.KindInterface,
		TTL:        300,
	})
	if err != nil {
		t.Fatalf("UpsertOwnedRecord AAAA: %v", err)
	}
	if recV6.OwnedBy != owner1 || recV6.LastIP != "2001:db8:1::10" {
		t.Fatalf("unexpected owned AAAA record: %+v", recV6)
	}

	// 幂等重复 Upsert
	recV6Again, err := env.ddnsSvc.UpsertOwnedRecord(ctx, owner1, ddns.OwnedRecordSpec{
		ProviderID: prov.ID,
		Zone:       "example.com",
		Name:       "nas.example.com",
		Type:       "AAAA",
		SourceKind: ipsource.KindInterface,
		TTL:        300,
	})
	if err != nil || recV6Again.ID != recV6.ID {
		t.Fatalf("expected idempotent upsert, got %+v err=%v", recV6Again, err)
	}

	// 2. 所有者保护：手动启停、预览更新、预览删除、预览同步、手动立即同步全部拒绝
	if _, err := env.ddnsSvc.SetRecordEnabled(ctx, env.adminID, "127.0.0.1", recV6.ID, false); !errors.Is(err, ddns.ErrOwnedByReadOnly) {
		t.Fatalf("expected ErrOwnedByReadOnly on SetRecordEnabled, got %v", err)
	}
	for _, action := range []string{ddns.PlanActionSync, ddns.PlanActionUpdate, ddns.PlanActionDelete} {
		if _, err := env.ddnsSvc.PreviewRecordPlan(ctx, env.adminID, recV6.ID, ddns.RecordPlanRequest{Action: action}); !errors.Is(err, ddns.ErrOwnedByReadOnly) {
			t.Fatalf("expected ErrOwnedByReadOnly on PreviewRecordPlan(%s), got %v", action, err)
		}
	}
	if _, err := env.ddnsSvc.SyncRecord(ctx, env.adminID, "127.0.0.1", recV6.ID); !errors.Is(err, ddns.ErrOwnedByReadOnly) {
		t.Fatalf("expected ErrOwnedByReadOnly on manual SyncRecord, got %v", err)
	}

	// 3. owned ip_source 禁止手动修改/删除，且手动 DDNS 记录不得引用 owned ip_source
	if _, err := env.ddnsSvc.UpdateIPSource(ctx, env.adminID, "127.0.0.1", recV6.Source, ddns.IPSourceInput{
		Name:   "hijack",
		Kind:   ipsource.KindInterface,
		Family: 6,
	}); !errors.Is(err, ddns.ErrOwnedByReadOnly) {
		t.Fatalf("expected ErrOwnedByReadOnly on UpdateIPSource(owned), got %v", err)
	}
	if err := env.ddnsSvc.DeleteIPSource(ctx, env.adminID, "127.0.0.1", recV6.Source); !errors.Is(err, ddns.ErrOwnedByReadOnly) {
		t.Fatalf("expected ErrOwnedByReadOnly on DeleteIPSource(owned), got %v", err)
	}
	if _, err := env.ddnsSvc.PreviewCreatePlan(ctx, env.adminID, ddns.RecordDraft{
		Provider: prov.ID,
		Zone:     "example.com",
		Name:     "manual-ref.example.com",
		Type:     "AAAA",
		Source:   recV6.Source,
	}); !errors.Is(err, ddns.ErrOwnedByReadOnly) {
		t.Fatalf("expected ErrOwnedByReadOnly when manual DDNS references owned ip_source, got %v", err)
	}

	// 4. 定时续刷例外：IPv6 前缀变化后，DDNS 定时调度器仍能自动刷新 owned AAAA 记录
	env.sys.SetAddrs([]netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:2::10"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 7200},
	})
	if err := env.ddnsSvc.RunScheduledSync(ctx); err != nil {
		t.Fatalf("RunScheduledSync: %v", err)
	}
	refreshed, err := env.ddnsSvc.GetRecord(recV6.ID)
	if err != nil {
		t.Fatalf("GetRecord: %v", err)
	}
	if refreshed.LastIP != "2001:db8:2::10" {
		t.Fatalf("expected scheduled sync to refresh owned AAAA to 2001:db8:2::10, got %s", refreshed.LastIP)
	}

	// 5. 跨所有者冲突检测（不覆盖）
	if _, err := env.ddnsSvc.UpsertOwnedRecord(ctx, "exposure:exp2", ddns.OwnedRecordSpec{
		ProviderID: prov.ID,
		Zone:       "example.com",
		Name:       "nas.example.com",
		Type:       "AAAA",
		SourceKind: ipsource.KindStatic,
		StaticIP:   "2001:db8:9::9",
	}); !errors.Is(err, ddns.ErrOwnerConflict) {
		t.Fatalf("expected ErrOwnerConflict from another owner, got %v", err)
	}

	// 6. 删除 owned 记录后清理远端、本地及不再被引用的 owned ip_source
	ownedSrcID := recV6.Source
	if err := env.ddnsSvc.DeleteOwnedRecord(ctx, owner1, ddns.OwnedRecordKey{
		ProviderID: prov.ID,
		Zone:       "example.com",
		Name:       "nas.example.com",
		Type:       "AAAA",
	}); err != nil {
		t.Fatalf("DeleteOwnedRecord: %v", err)
	}
	// 幂等再删
	if err := env.ddnsSvc.DeleteOwnedRecord(ctx, owner1, ddns.OwnedRecordKey{
		ProviderID: prov.ID,
		Zone:       "example.com",
		Name:       "nas.example.com",
		Type:       "AAAA",
	}); err != nil {
		t.Fatalf("idempotent DeleteOwnedRecord: %v", err)
	}
	if _, err := env.ddnsSvc.GetIPSource(ownedSrcID); !errors.Is(err, ddns.ErrNotFound) {
		t.Fatalf("expected unreferenced owned ip_source to be cleaned up, got err=%v", err)
	}
	if snap := env.ddnsSvc.Registry().FakeStore().Snapshot(prov.ID); len(snap) != 0 {
		t.Fatalf("expected fake store to be empty after delete, got %+v", snap)
	}

	// 7. Reconciler ApplyChange / RevertChange 幂等回滚测试（含覆盖外部未纳管远端记录时的恢复）
	seeded := env.ddnsSvc.Registry().FakeStore().Seed(prov.ID, provider.Record{
		Zone:  "example.com",
		Name:  "ext.example.com",
		Type:  "A",
		Value: "198.51.100.1",
		TTL:   600,
	})
	ch := reconcile.Change{
		Module: ddns.ModuleName,
		Target: "dns:fake:ext.example.com/A",
		Op:     reconcile.OpUpdate,
		Before: &ddns.ChangeState{
			ProviderID:   prov.ID,
			ProviderType: provider.TypeFake,
			Zone:         "example.com",
			Name:         "ext.example.com",
			Type:         "A",
			Value:        "198.51.100.1",
			TTL:          600,
			RemoteID:     seeded.ID,
		},
		After: &ddns.ChangeState{
			ProviderID:   prov.ID,
			ProviderType: provider.TypeFake,
			Zone:         "example.com",
			Name:         "ext.example.com",
			Type:         "A",
			Value:        "203.0.113.20",
			TTL:          300,
			RemoteID:     seeded.ID,
			Owner:        "exposure:exp3",
			SourceKind:   ipsource.KindStatic,
			StaticIP:     "203.0.113.20",
		},
		Reversible: true,
	}
	if err := env.ddnsSvc.ApplyChange(ctx, ch); err != nil {
		t.Fatalf("ApplyChange owned update: %v", err)
	}
	if err := env.ddnsSvc.RevertChange(ctx, ch); err != nil {
		t.Fatalf("RevertChange owned update: %v", err)
	}
	// 幂等再次回滚
	if err := env.ddnsSvc.RevertChange(ctx, ch); err != nil {
		t.Fatalf("idempotent RevertChange: %v", err)
	}
	if ownedList, _ := env.ddnsSvc.ListOwned("exposure:exp3"); len(ownedList) != 0 {
		t.Fatalf("expected local owned record removed on revert, got %+v", ownedList)
	}
	snap := env.ddnsSvc.Registry().FakeStore().Snapshot(prov.ID)
	if len(snap) != 1 || snap[0].Value != "198.51.100.1" {
		t.Fatalf("expected remote record restored to 198.51.100.1, got %+v", snap)
	}
}

func TestProviderZonesLongestMatchAndFakeDebugRoutes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. 默认配置（EnableFakeDNS=false）：/api/ddns/fake/* 必须不存在（返回 404）
	prodEnv := setupDDNSTestEnv(t, false, "")
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/ddns/fake/records"},
		{http.MethodPut, "/api/ddns/fake/fault"},
		{http.MethodDelete, "/api/ddns/fake/fault"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+prodEnv.adminTok)
		rec := httptest.NewRecorder()
		prodEnv.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 when EnableFakeDNS=false for %s %s, got %d body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 2. EnableFakeDNS=true：测试 zones 最长后缀匹配、fake 未配置 zones 拒绝、以及 fake 故障注入只影响写操作
	devEnv := setupDDNSTestEnv(t, true, "")
	noZoneProv, err := devEnv.ddnsSvc.CreateProvider(ctx, devEnv.adminID, "127.0.0.1", ddns.ProviderInput{
		Name: "fake-no-zones",
		Type: provider.TypeFake,
	})
	if err != nil {
		t.Fatalf("CreateProvider no-zones: %v", err)
	}
	if _, _, err := devEnv.ddnsSvc.ResolveZoneForHostname(ctx, noZoneProv.ID, "app.example.com"); err == nil {
		t.Fatalf("expected error when fake provider has no explicit zones configured")
	}

	zones := []string{"example.com", "corp.example.com"}
	zProv, err := devEnv.ddnsSvc.CreateProvider(ctx, devEnv.adminID, "127.0.0.1", ddns.ProviderInput{
		Name:  "fake-zoned",
		Type:  provider.TypeFake,
		Zones: &zones,
	})
	if err != nil {
		t.Fatalf("CreateProvider zoned: %v", err)
	}
	gotZone, _, err := devEnv.ddnsSvc.ResolveZoneForHostname(ctx, zProv.ID, "api.corp.example.com")
	if err != nil || gotZone != "corp.example.com" {
		t.Fatalf("expected longest suffix corp.example.com, got %q err=%v", gotZone, err)
	}
	gotZone2, _, err := devEnv.ddnsSvc.ResolveZoneForHostname(ctx, zProv.ID, "www.example.com")
	if err != nil || gotZone2 != "example.com" {
		t.Fatalf("expected example.com, got %q err=%v", gotZone2, err)
	}
	if _, _, err := devEnv.ddnsSvc.ResolveZoneForHostname(ctx, zProv.ID, "other.test"); err == nil {
		t.Fatalf("expected out-of-zone hostname to be rejected")
	}

	// 故障注入接口需要管理员权限（viewer 返回 403）
	bodyFault, _ := json.Marshal(map[string]any{
		"provider_id": zProv.ID,
		"op":          "upsert",
		"error":       "simulated write failure",
	})
	reqViewer := httptest.NewRequest(http.MethodPut, "/api/ddns/fake/fault", bytes.NewReader(bodyFault))
	reqViewer.Header.Set("Authorization", "Bearer "+devEnv.viewerTok)
	reqViewer.Header.Set("Content-Type", "application/json")
	recViewer := httptest.NewRecorder()
	devEnv.mux.ServeHTTP(recViewer, reqViewer)
	if recViewer.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer on fake fault endpoint, got %d", recViewer.Code)
	}

	// 管理员注入 upsert 写故障 -> 写入失败，但读接口仍正常
	reqAdmin := httptest.NewRequest(http.MethodPut, "/api/ddns/fake/fault", bytes.NewReader(bodyFault))
	reqAdmin.Header.Set("Authorization", "Bearer "+devEnv.adminTok)
	reqAdmin.Header.Set("Content-Type", "application/json")
	recAdmin := httptest.NewRecorder()
	devEnv.mux.ServeHTTP(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusOK {
		t.Fatalf("set fake fault failed: %d %s", recAdmin.Code, recAdmin.Body.String())
	}
	if _, err := devEnv.ddnsSvc.UpsertOwnedRecord(ctx, "exposure:f1", ddns.OwnedRecordSpec{
		ProviderID: zProv.ID,
		Zone:       "example.com",
		Name:       "fail.example.com",
		Type:       "A",
		SourceKind: ipsource.KindStatic,
		StaticIP:   "203.0.113.10",
	}); err == nil || !strings.Contains(err.Error(), "simulated write failure") {
		t.Fatalf("expected injected upsert fault error, got %v", err)
	}
	if _, err := devEnv.ddnsSvc.InspectRemoteRecord(ctx, zProv.ID, "example.com", "fail.example.com", "A", ""); err != nil {
		t.Fatalf("expected read (List) to stay unaffected by write fault, got %v", err)
	}

	// 清除故障后写入成功并可通过 /api/ddns/fake/records 读取
	reqClear := httptest.NewRequest(http.MethodDelete, "/api/ddns/fake/fault?provider_id="+zProv.ID, nil)
	reqClear.Header.Set("Authorization", "Bearer "+devEnv.adminTok)
	recClear := httptest.NewRecorder()
	devEnv.mux.ServeHTTP(recClear, reqClear)
	if recClear.Code != http.StatusOK {
		t.Fatalf("clear fake fault failed: %d %s", recClear.Code, recClear.Body.String())
	}
	if _, err := devEnv.ddnsSvc.UpsertOwnedRecord(ctx, "exposure:f1", ddns.OwnedRecordSpec{
		ProviderID: zProv.ID,
		Zone:       "example.com",
		Name:       "ok.example.com",
		Type:       "A",
		SourceKind: ipsource.KindStatic,
		StaticIP:   "203.0.113.10",
	}); err != nil {
		t.Fatalf("UpsertOwnedRecord after clear fault: %v", err)
	}
	reqList := httptest.NewRequest(http.MethodGet, "/api/ddns/fake/records?provider_id="+zProv.ID, nil)
	reqList.Header.Set("Authorization", "Bearer "+devEnv.adminTok)
	recList := httptest.NewRecorder()
	devEnv.mux.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK || !strings.Contains(recList.Body.String(), "203.0.113.10") {
		t.Fatalf("expected fake records to contain 203.0.113.10, got %d %s", recList.Code, recList.Body.String())
	}
}
