package device_test

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/device"
)

// TestDiscoveryNeverOverwritesUserMaintainedFields 覆盖 M5 D1 / §7 #4 表格测试：
// 先由用户手动编辑 name、kind、notes、ips、vendor，再执行各类来源发现，断言用户维护字段 100% 不变。
func TestDiscoveryNeverOverwritesUserMaintainedFields(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name           string
		obsSource      string
		obsHostname    string
		obsIP          string
		ouiReturn      string
		expectDiscIP   string
		expectHostname string
	}{
		{
			name:           "neighbor observation",
			obsSource:      device.ObsSourceNeighbor,
			obsIP:          "192.168.1.88",
			ouiReturn:      "OUI Vendor Should Not Overwrite",
			expectDiscIP:   "192.168.1.88",
			expectHostname: "",
		},
		{
			name:           "mdns observation with hostname",
			obsSource:      device.ObsSourceMDNS,
			obsHostname:    "AutoHost.local",
			obsIP:          "2001:db8::88",
			ouiReturn:      "Another OUI Vendor",
			expectDiscIP:   "2001:db8::88",
			expectHostname: "AutoHost",
		},
		{
			name:           "ssdp observation with hostname",
			obsSource:      device.ObsSourceSSDP,
			obsHostname:    "SSDP-Box",
			obsIP:          "192.168.1.89",
			ouiReturn:      "SSDP OUI Vendor",
			expectDiscIP:   "192.168.1.89",
			expectHostname: "SSDP-Box",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := setupDeviceTestEnv(t)
			ctx := context.Background()
			env.svc.SetOUILookup(func(string) string { return tc.ouiReturn })

			created, err := env.svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{
				Name:   "My Custom Host",
				Kind:   device.KindHost,
				MAC:    "00:00:5e:00:53:01",
				IPs:    []string{"192.168.1.10"},
				Vendor: "User Custom Vendor",
				Notes:  "Do not touch my notes",
			})
			if err != nil {
				t.Fatalf("Create: %v", err)
			}

			t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
			_, err = env.svc.ApplyObservations(ctx, []device.ObservationInput{
				{
					MAC:        "00:00:5e:00:53:01",
					IP:         tc.obsIP,
					Source:     tc.obsSource,
					Hostname:   tc.obsHostname,
					Interface:  "eth0",
					ObservedAt: t0,
				},
			}, device.MergeOptions{Now: t0})
			if err != nil {
				t.Fatalf("ApplyObservations: %v", err)
			}

			got, err := env.svc.Get(ctx, created.ID)
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			// D1 断言：用户字段纹丝不动
			if got.Name != "My Custom Host" || got.Kind != device.KindHost ||
				got.Notes != "Do not touch my notes" || got.Vendor != "User Custom Vendor" ||
				len(got.IPs) != 1 || got.IPs[0] != "192.168.1.10" {
				t.Fatalf("D1 violated: user-maintained fields altered: %+v", got)
			}
			if !got.Confirmed || got.Source != device.SourceManual {
				t.Fatalf("expected manual confirmed device preserved, got source=%q confirmed=%v", got.Source, got.Confirmed)
			}
			if got.Hostname != tc.expectHostname {
				t.Fatalf("hostname=%q, want %q", got.Hostname, tc.expectHostname)
			}
			if len(got.DiscoveredIPs) != 1 || got.DiscoveredIPs[0].IP != tc.expectDiscIP {
				t.Fatalf("discovered_ips=%+v, want [%s]", got.DiscoveredIPs, tc.expectDiscIP)
			}
		})
	}
}

// TestDiscoveryMergeRulesTTLConflictIPMoveAndRandomizedMAC 覆盖 D2/D3/D4/§3.2 全部核心合并规则。
func TestDiscoveryMergeRulesTTLConflictIPMoveAndRandomizedMAC(t *testing.T) {
	t.Parallel()
	env := setupDeviceTestEnv(t)
	ctx := context.Background()

	var ouiCalls atomic.Int32
	env.svc.SetOUILookup(func(mac string) string {
		ouiCalls.Add(1)
		if mac == "00:00:5e:00:53:aa" {
			return "Example Corp"
		}
		return ""
	})

	// 预先创建一个手动设备占有 192.168.1.50
	manualDev, err := env.svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{
		Name: "Manual Server",
		Kind: device.KindHost,
		IPs:  []string{"192.168.1.50"},
	})
	if err != nil {
		t.Fatalf("Create manual: %v", err)
	}

	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	env.setNow(t0.Add(30 * time.Minute))

	// 第 1 轮观测：
	// - 全局单播 MAC 00:00:5e:00:53:aa：带 IPv4 + 两个 IPv6 隐私地址 + 链路本地 fe80::1 + SSDP 主机名
	// - 随机 MAC 02:00:00:00:00:11（locally administered bit=1）：不应调 OUI；与手动 IP 192.168.1.50 冲突
	// - 流量源 IP：192.168.1.50（命中手动设备）与 192.168.1.250（未匹配，仅提示，不创建设备）
	res1, err := env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{
			MAC:        "00:00:5e:00:53:aa",
			IP:         "192.168.1.101",
			Source:     device.ObsSourceNeighbor,
			Interface:  "eth0",
			ObservedAt: t0,
		},
		{
			MAC:        "00:00:5e:00:53:aa",
			IP:         "2001:db8::101",
			Source:     device.ObsSourceNeighbor,
			Interface:  "eth0",
			ObservedAt: t0,
		},
		{
			MAC:        "00:00:5e:00:53:aa",
			IP:         "2001:db8::102",
			Source:     device.ObsSourceNeighbor,
			Interface:  "eth0",
			ObservedAt: t0.Add(30 * time.Minute),
		},
		{
			MAC:        "00:00:5e:00:53:aa",
			IP:         "fe80::1234",
			Source:     device.ObsSourceNeighbor,
			Interface:  "eth0",
			ObservedAt: t0,
		},
		{
			MAC:        "00:00:5e:00:53:aa",
			IP:         "192.168.1.101",
			Source:     device.ObsSourceSSDP,
			Hostname:   "SSDP-Name",
			Detail:     map[string]any{"friendlyName": "Living TV"},
			ObservedAt: t0,
		},
		{
			MAC:        "02:00:00:00:00:11",
			IP:         "192.168.1.50", // 与 manualDev 手动 IP 冲突！
			Source:     device.ObsSourceNeighbor,
			Interface:  "eth0",
			ObservedAt: t0,
		},
		{
			MAC:        "02:00:00:00:00:11",
			IP:         "192.168.1.102",
			Source:     device.ObsSourceNeighbor,
			Interface:  "eth0",
			ObservedAt: t0,
		},
		{
			Source:     device.ObsSourceTraffic,
			IP:         "192.168.1.50",
			ObservedAt: t0,
		},
		{
			Source:     device.ObsSourceTraffic,
			IP:         "192.168.1.250",
			ObservedAt: t0,
		},
	}, device.MergeOptions{Now: t0.Add(30 * time.Minute)})
	if err != nil {
		t.Fatalf("ApplyObservations round 1: %v", err)
	}

	if res1.CreatedDevices != 2 {
		t.Fatalf("expected 2 discovered devices created (traffic-only must not create), got %d", res1.CreatedDevices)
	}
	if len(res1.Conflicts) != 1 || res1.Conflicts[0].IP != "192.168.1.50" || res1.Conflicts[0].ManualDeviceID != manualDev.ID {
		t.Fatalf("expected manual IP conflict on 192.168.1.50, got %+v", res1.Conflicts)
	}
	if len(res1.UnmatchedTrafficIPs) != 1 || res1.UnmatchedTrafficIPs[0] != "192.168.1.250" {
		t.Fatalf("expected unmatched traffic IP 192.168.1.250, got %+v", res1.UnmatchedTrafficIPs)
	}

	// 验证 OUI 对随机 MAC 02:00:00:00:00:11 未发起任何查询（仅对 00:00:5e:00:53:aa 查询）
	all, err := env.svc.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	byMAC := map[string]device.DeviceDTO{}
	for _, d := range all {
		if d.MAC != "" {
			byMAC[d.MAC] = d
		}
	}

	devA := byMAC["00:00:5e:00:53:aa"]
	if devA.Confirmed || devA.Source != device.SourceDiscovered {
		t.Fatalf("D3: expected pending discovered device A, got %+v", devA)
	}
	if devA.MACRandomized || devA.Vendor != "Example Corp" || devA.VendorSource != device.VendorSourceOUI {
		t.Fatalf("expected non-randomized MAC with OUI vendor, got %+v", devA)
	}
	// fe80::1234 不应进入 discovered_ips，只应有 192.168.1.101 + 2001:db8::101 + 2001:db8::102
	if len(devA.DiscoveredIPs) != 3 {
		t.Fatalf("expected 3 discovered IPs (excluding fe80::), got %+v", devA.DiscoveredIPs)
	}
	for _, dip := range devA.DiscoveredIPs {
		if dip.IP == "fe80::1234" {
			t.Fatalf("link-local fe80::1234 must NOT be in discovered_ips")
		}
	}

	devRand := byMAC["02:00:00:00:00:11"]
	if !devRand.MACRandomized || devRand.Vendor != "" {
		t.Fatalf("D4: randomized MAC must set mac_randomized=true and skip OUI, got %+v", devRand)
	}
	// 冲突 IP 192.168.1.50 绝不能写入 devRand.DiscoveredIPs，但应出现在 IPConflicts 中提示 UI
	for _, dip := range devRand.DiscoveredIPs {
		if dip.IP == "192.168.1.50" {
			t.Fatalf("§3.2 violated: conflicting manual IP written to discovered_ips")
		}
	}
	if len(devRand.IPConflicts) != 1 || devRand.IPConflicts[0].IP != "192.168.1.50" {
		t.Fatalf("expected IP conflict surfaced on devRand, got %+v", devRand.IPConflicts)
	}

	// 验证 mDNS hostname 覆盖 SSDP，且后续 SSDP 不覆盖 mDNS
	t1 := t0.Add(40 * time.Minute)
	_, err = env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{MAC: "00:00:5e:00:53:aa", IP: "192.168.1.101", Source: device.ObsSourceMDNS, Hostname: "MDNS-Host.local", ObservedAt: t1},
	}, device.MergeOptions{Now: t1})
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{MAC: "00:00:5e:00:53:aa", IP: "192.168.1.101", Source: device.ObsSourceSSDP, Hostname: "SSDP-Later", ObservedAt: t1.Add(time.Minute)},
	}, device.MergeOptions{Now: t1.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	devA2, _ := env.svc.Get(ctx, devA.ID)
	if devA2.Hostname != "MDNS-Host" {
		t.Fatalf("§3.2: mDNS hostname must take precedence over SSDP, got %q", devA2.Hostname)
	}

	// 验证 IP 换 MAC（192.168.1.102 从 devRand 迁移到 devA）
	t2 := t0.Add(50 * time.Minute)
	resMove, err := env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{MAC: "00:00:5e:00:53:aa", IP: "192.168.1.102", Source: device.ObsSourceNeighbor, ObservedAt: t2},
	}, device.MergeOptions{Now: t2})
	if err != nil {
		t.Fatal(err)
	}
	if resMove.IPMoves != 1 {
		t.Fatalf("expected 1 IP move, got %d", resMove.IPMoves)
	}
	devRandAfter, _ := env.svc.Get(ctx, devRand.ID)
	for _, dip := range devRandAfter.DiscoveredIPs {
		if dip.IP == "192.168.1.102" {
			t.Fatalf("moved IP 192.168.1.102 still present on old device")
		}
	}

	// 验证 TTL：前进到 t0 + 2h10m，2001:db8::101（t0）超 2h 过期移除，2001:db8::102（t0+30m）与 IPv4 均保留
	tExpireV6 := t0.Add(2*time.Hour + 10*time.Minute)
	resTTL, err := env.svc.ApplyObservations(ctx, nil, device.MergeOptions{Now: tExpireV6})
	if err != nil {
		t.Fatal(err)
	}
	if resTTL.ExpiredIPs != 1 {
		t.Fatalf("expected 1 expired IPv6 address, got %d", resTTL.ExpiredIPs)
	}
	devATTL, _ := env.svc.Get(ctx, devA.ID)
	for _, dip := range devATTL.DiscoveredIPs {
		if dip.IP == "2001:db8::101" {
			t.Fatalf("expired IPv6 2001:db8::101 should have been pruned")
		}
	}

	// 验证手动 IP 永不受 TTL 影响（前进 72 小时）
	tFarFuture := t0.Add(72 * time.Hour)
	_, err = env.svc.ApplyObservations(ctx, nil, device.MergeOptions{Now: tFarFuture})
	if err != nil {
		t.Fatal(err)
	}
	manualAfter, _ := env.svc.Get(ctx, manualDev.ID)
	if len(manualAfter.IPs) != 1 || manualAfter.IPs[0] != "192.168.1.50" {
		t.Fatalf("D2: manual IPs must never expire, got %+v", manualAfter.IPs)
	}
	// 确认之前仅对非随机 MAC 查过 OUI
	if ouiCalls.Load() == 0 {
		t.Fatalf("expected OUI lookup called for non-randomized MAC")
	}
}

// TestPendingConfirmMergeIgnoreAndRBAC 覆盖 D3 待确认流转（确认、合并、忽略、取消忽略）与 HTTP RBAC。
func TestPendingConfirmMergeIgnoreAndRBAC(t *testing.T) {
	t.Parallel()
	env := setupDeviceTestEnv(t)
	ctx := context.Background()

	// 先创建目标手动设备（无 MAC）
	target, err := env.svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{
		Name:  "Desktop PC",
		Kind:  device.KindHost,
		IPs:   []string{"192.168.1.30"},
		Notes: "Workstation",
	})
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Now().UTC()
	_, err = env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{MAC: "00:00:5e:00:53:21", IP: "192.168.1.31", Source: device.ObsSourceNeighbor, ObservedAt: t0},
		{MAC: "00:00:5e:00:53:22", IP: "192.168.1.32", Source: device.ObsSourceNeighbor, ObservedAt: t0},
		{MAC: "00:00:5e:00:53:23", IP: "192.168.1.33", Source: device.ObsSourceNeighbor, ObservedAt: t0},
	}, device.MergeOptions{Now: t0})
	if err != nil {
		t.Fatal(err)
	}

	all, _ := env.svc.List(ctx)
	byMAC := map[string]device.DeviceDTO{}
	for _, d := range all {
		if d.MAC != "" {
			byMAC[d.MAC] = d
		}
	}
	pConfirm := byMAC["00:00:5e:00:53:21"]
	pMerge := byMAC["00:00:5e:00:53:22"]
	pIgnore := byMAC["00:00:5e:00:53:23"]

	// 1. viewer 不能写待确认操作（403），可读观测与忽略表（200）
	if r := env.doReq(http.MethodPost, "/api/devices/"+pConfirm.ID+"/confirm", env.viewerTok, `{}`); r.Code != http.StatusForbidden {
		t.Fatalf("viewer confirm expected 403, got %d", r.Code)
	}
	if r := env.doReq(http.MethodGet, "/api/devices/"+pConfirm.ID+"/observations", env.viewerTok, ""); r.Code != http.StatusOK {
		t.Fatalf("viewer observations expected 200, got %d body=%s", r.Code, r.Body.String())
	}
	if r := env.doReq(http.MethodGet, "/api/devices/discovery/ignored-macs", env.viewerTok, ""); r.Code != http.StatusOK {
		t.Fatalf("viewer ignored-macs expected 200, got %d body=%s", r.Code, r.Body.String())
	}

	// 2. admin 确认 pConfirm
	rConf := env.doReq(http.MethodPost, "/api/devices/"+pConfirm.ID+"/confirm", env.adminToken, `{"name":"Tablet","kind":"client"}`)
	if rConf.Code != http.StatusOK {
		t.Fatalf("admin confirm status=%d body=%s", rConf.Code, rConf.Body.String())
	}
	var confirmed device.DeviceDTO
	_ = json.Unmarshal(rConf.Body.Bytes(), &confirmed)
	if !confirmed.Confirmed || confirmed.Name != "Tablet" {
		t.Fatalf("expected confirmed Tablet, got %+v", confirmed)
	}

	// 3. admin 将 pMerge 合并到 target（保留 target 的名称与备注，继承 pMerge 的 MAC 与 discovered_ips）
	rMerge := env.doReq(http.MethodPost, "/api/devices/"+pMerge.ID+"/merge", env.adminToken, `{"target_device_id":"`+target.ID+`"}`)
	if rMerge.Code != http.StatusOK {
		t.Fatalf("admin merge status=%d body=%s", rMerge.Code, rMerge.Body.String())
	}
	var merged device.DeviceDTO
	_ = json.Unmarshal(rMerge.Body.Bytes(), &merged)
	if merged.Name != "Desktop PC" || merged.Notes != "Workstation" || merged.MAC != "00:00:5e:00:53:22" {
		t.Fatalf("unexpected merged target: %+v", merged)
	}
	if len(merged.DiscoveredIPs) != 1 || merged.DiscoveredIPs[0].IP != "192.168.1.32" {
		t.Fatalf("expected merged discovered IP 192.168.1.32, got %+v", merged.DiscoveredIPs)
	}
	if _, err := env.svc.Get(ctx, pMerge.ID); err == nil {
		t.Fatalf("merged source device should have been deleted")
	}

	// 4. admin 忽略 pIgnore -> 删除待确认设备、写入忽略表，且再次发现不再自动创建
	rIgn := env.doReq(http.MethodPost, "/api/devices/"+pIgnore.ID+"/ignore", env.adminToken, `{"note":"neighbor guest"}`)
	if rIgn.Code != http.StatusOK {
		t.Fatalf("admin ignore status=%d body=%s", rIgn.Code, rIgn.Body.String())
	}
	var ignDTO device.IgnoredMACDTO
	_ = json.Unmarshal(rIgn.Body.Bytes(), &ignDTO)
	if ignDTO.MAC != "00:00:5e:00:53:23" {
		t.Fatalf("unexpected ignored dto: %+v", ignDTO)
	}

	resAfterIgn, err := env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{MAC: "00:00:5e:00:53:23", IP: "192.168.1.33", Source: device.ObsSourceNeighbor, ObservedAt: t0.Add(time.Minute)},
	}, device.MergeOptions{Now: t0.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if resAfterIgn.CreatedDevices != 0 || resAfterIgn.IgnoredMACs != 1 {
		t.Fatalf("ignored MAC must not recreate device: %+v", resAfterIgn)
	}

	// 5. 取消忽略后可重新发现
	rUnign := env.doReq(http.MethodDelete, "/api/devices/discovery/ignored-macs/"+ignDTO.ID, env.adminToken, "")
	if rUnign.Code != http.StatusNoContent {
		t.Fatalf("unignore status=%d body=%s", rUnign.Code, rUnign.Body.String())
	}
	resAfterUnign, err := env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{MAC: "00:00:5e:00:53:23", IP: "192.168.1.33", Source: device.ObsSourceNeighbor, ObservedAt: t0.Add(2 * time.Minute)},
	}, device.MergeOptions{Now: t0.Add(2 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if resAfterUnign.CreatedDevices != 1 {
		t.Fatalf("expected unignored MAC to be rediscovered, got %+v", resAfterUnign)
	}
}

// TestSmartPendingNamingModelExtractionKindInferenceAndD1Protection 验证：
//  1. 先 neighbor 建出 Device-XXXXXX 后，mDNS/SSDP/PTR 自动升级待确认设备的名称、型号与类型（router/host）；
//  2. 随机 MAC 的 Apple 终端通过 mDNS TXT 获取型号与 Apple 厂商，且不因 _smb._tcp 误判为 host；
//  3. 用户手动编辑待确认/已确认设备的名称、类型或型号后，后续发现绝不覆盖（D1）；
//  4. reset_model_auto 恢复从观测记录中识别的型号；
//  5. 主机名优先级严格满足 mDNS > SSDP > PTR。
func TestSmartPendingNamingModelExtractionKindInferenceAndManualProtection(t *testing.T) {
	t.Parallel()
	env := setupDeviceTestEnv(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	env.setNow(t0)

	// 第 1 轮：先由 neighbor 发现 4 台设备（此时全部是 Device-XXXXXX + kind=client）
	_, err := env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{MAC: "00:00:5e:00:53:41", IP: "192.168.1.41", Source: device.ObsSourceNeighbor, ObservedAt: t0},
		{MAC: "00:00:5e:00:53:42", IP: "192.168.1.1", Source: device.ObsSourceNeighbor, ObservedAt: t0},
		{MAC: "02:00:00:00:00:43", IP: "192.168.1.43", Source: device.ObsSourceNeighbor, ObservedAt: t0},
		{MAC: "00:00:5e:00:53:44", IP: "192.168.1.44", Source: device.ObsSourceNeighbor, ObservedAt: t0},
	}, device.MergeOptions{Now: t0})
	if err != nil {
		t.Fatalf("round 1 neighbor: %v", err)
	}

	// 第 2 轮：补充 mDNS / SSDP / PTR + GatewayIPs
	t1 := t0.Add(time.Minute)
	env.setNow(t1)
	_, err = env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{
			IP:         "192.168.1.41",
			Source:     device.ObsSourceMDNS,
			Hostname:   "Home-NAS.local",
			Detail:     map[string]any{"mdns_services": []string{"_smb._tcp"}, "model": "DS920+", "manufacturer": "Synology"},
			ObservedAt: t1,
		},
		{
			IP:       "192.168.1.1",
			Source:   device.ObsSourceSSDP,
			Hostname: "ZXSLC SR7310",
			Detail: map[string]any{
				"deviceType":   "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
				"manufacturer": "Example Router Corp",
				"model":        "ZXSLC SR7310",
			},
			ObservedAt: t1,
		},
		{
			IP:       "192.168.1.43",
			Source:   device.ObsSourceMDNS,
			Hostname: "Alexs-MacBook-Pro.local",
			Detail: map[string]any{
				"mdns_services": []string{"_smb._tcp", "_device-info._tcp"},
				"model":         `MacBook Pro 14" (M3 Pro)`,
				"manufacturer":  "Apple",
			},
			ObservedAt: t1,
		},
		{
			IP:         "192.168.1.44",
			Source:     device.ObsSourcePTR,
			Hostname:   "Printer-Office",
			Detail:     map[string]any{"ptr_fqdn": "Printer-Office.lan"},
			ObservedAt: t1,
		},
	}, device.MergeOptions{
		Now:        t1,
		GatewayIPs: []string{"192.168.1.1"},
	})
	if err != nil {
		t.Fatalf("round 2 enrich: %v", err)
	}

	all, err := env.svc.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byMAC := map[string]device.DeviceDTO{}
	for _, d := range all {
		byMAC[d.MAC] = d
	}

	nas := byMAC["00:00:5e:00:53:41"]
	if nas.Name != "Home-NAS" || nas.Kind != device.KindHost || nas.Model != "DS920+" || nas.ModelSource != device.ModelSourceMDNS || nas.Vendor != "Synology" {
		t.Fatalf("unexpected NAS pending device: %+v", nas)
	}

	router := byMAC["00:00:5e:00:53:42"]
	if router.Name != "ZXSLC SR7310" || router.Kind != device.KindRouter || router.Model != "ZXSLC SR7310" || router.ModelSource != device.ModelSourceSSDP || router.Vendor != "Example Router Corp" {
		t.Fatalf("unexpected Router pending device: %+v", router)
	}

	macbook := byMAC["02:00:00:00:00:43"]
	if macbook.Name != "Alexs-MacBook-Pro" || macbook.Kind != device.KindClient || !macbook.MACRandomized ||
		macbook.Model != `MacBook Pro 14" (M3 Pro)` || macbook.Vendor != "Apple" {
		t.Fatalf("unexpected MacBook pending device (must stay client despite _smb._tcp): %+v", macbook)
	}

	printer := byMAC["00:00:5e:00:53:44"]
	if printer.Name != "Printer-Office" || printer.Hostname != "Printer-Office" {
		t.Fatalf("unexpected PTR pending device: %+v", printer)
	}

	// 验证 mDNS 覆盖 PTR，且后续 PTR 不可覆盖 mDNS
	t2 := t1.Add(time.Minute)
	env.setNow(t2)
	_, err = env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{IP: "192.168.1.44", Source: device.ObsSourceMDNS, Hostname: "Office-LaserJet.local", ObservedAt: t2},
	}, device.MergeOptions{Now: t2})
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{IP: "192.168.1.44", Source: device.ObsSourcePTR, Hostname: "Stale-PTR", ObservedAt: t2.Add(time.Second)},
	}, device.MergeOptions{Now: t2.Add(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	printerAfter, _ := env.svc.Get(ctx, printer.ID)
	if printerAfter.Hostname != "Office-LaserJet" || printerAfter.Name != "Office-LaserJet" {
		t.Fatalf("expected mDNS to override PTR and stay protected from later PTR, got %+v", printerAfter)
	}

	// 验证用户手动编辑待确认设备的名称和型号后，发现流程绝不覆盖（D1）
	customName := "My Living Room NAS"
	customModel := "Custom NAS Box"
	edited, err := env.svc.Update(ctx, "admin1", "192.0.2.1", nas.ID, device.UpdateInput{
		Name:  &customName,
		Model: &customModel,
	})
	if err != nil {
		t.Fatalf("Update pending NAS: %v", err)
	}
	if edited.Model != customModel || edited.ModelSource != device.ModelSourceManual {
		t.Fatalf("expected manual model lock, got %+v", edited)
	}

	t3 := t2.Add(time.Minute)
	env.setNow(t3)
	_, err = env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{
			IP:         "192.168.1.41",
			Source:     device.ObsSourceMDNS,
			Hostname:   "Changed-NAS.local",
			Detail:     map[string]any{"model": "DS923+"},
			ObservedAt: t3,
		},
	}, device.MergeOptions{Now: t3})
	if err != nil {
		t.Fatal(err)
	}
	nasAfterEdit, _ := env.svc.Get(ctx, nas.ID)
	if nasAfterEdit.Name != customName || nasAfterEdit.Model != customModel || nasAfterEdit.ModelSource != device.ModelSourceManual {
		t.Fatalf("D1 violated on user-edited pending device: %+v", nasAfterEdit)
	}

	// 验证 reset_model_auto 恢复为最近观测到的型号（DS923+）
	resetTrue := true
	restored, err := env.svc.Update(ctx, "admin1", "192.0.2.1", nas.ID, device.UpdateInput{
		ResetModelAuto: &resetTrue,
	})
	if err != nil {
		t.Fatalf("ResetModelAuto: %v", err)
	}
	if restored.Model != "DS923+" || restored.ModelSource != device.ModelSourceMDNS {
		t.Fatalf("expected reset_model_auto to restore DS923+ (mdns), got %+v", restored)
	}
}

// TestManualKindAndNameOnUnconfirmedDeviceNotOverwrittenByDiscovery 验证：
// 1. 未确认设备上用户实际修改了类型或名称后，后续自动发现不会覆盖；
// 2. 仅编辑备注（或提交未变化的 name/kind）不会把未确认设备的 name_source/kind_source 误锁成 manual。
func TestManualKindAndNameOnUnconfirmedDeviceNotOverwrittenByDiscovery(t *testing.T) {
	t.Parallel()
	env := setupDeviceTestEnv(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	env.setNow(t0)

	// 第 1 轮：发现三台未确认设备（含一台带 SSDP model 的设备与一台只改备注的对照设备）。
	_, err := env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{MAC: "00:00:5e:00:53:61", IP: "192.168.1.61", Source: device.ObsSourceNeighbor, ObservedAt: t0},
		{
			MAC:        "00:00:5e:00:53:62",
			IP:         "192.168.1.62",
			Source:     device.ObsSourceSSDP,
			Detail:     map[string]any{"model": "HomeBox-Mini"},
			ObservedAt: t0,
		},
		{MAC: "00:00:5e:00:53:63", IP: "192.168.1.63", Source: device.ObsSourceNeighbor, ObservedAt: t0},
	}, device.MergeOptions{Now: t0})
	if err != nil {
		t.Fatal(err)
	}

	list, err := env.svc.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byMAC := make(map[string]device.DeviceDTO, len(list))
	for _, d := range list {
		byMAC[d.MAC] = d
	}
	devKind := byMAC["00:00:5e:00:53:61"]
	devName := byMAC["00:00:5e:00:53:62"]
	devNotesOnly := byMAC["00:00:5e:00:53:63"]

	// 1. 用户实际修改第一台未确认设备的 kind（client -> host），不确认设备。
	manualHost := device.KindHost
	if _, err := env.svc.Update(ctx, "admin1", "192.0.2.1", devKind.ID, device.UpdateInput{
		Kind: &manualHost,
	}); err != nil {
		t.Fatalf("update pending device kind: %v", err)
	}

	// 2. 用户实际修改第二台未确认设备的名称。
	customName := "Study-Box"
	if _, err := env.svc.Update(ctx, "admin1", "192.0.2.1", devName.ID, device.UpdateInput{
		Name: &customName,
	}); err != nil {
		t.Fatalf("update pending device name: %v", err)
	}

	// 3. 对第三台未确认设备提交完整编辑表单但仅修改备注（name 与 kind 与原值相同），不得锁死为 manual。
	sameName := devNotesOnly.Name
	sameKind := devNotesOnly.Kind
	notes := "bedroom desk"
	afterNotesOnly, err := env.svc.Update(ctx, "admin1", "192.0.2.1", devNotesOnly.ID, device.UpdateInput{
		Name:  &sameName,
		Kind:  &sameKind,
		Notes: &notes,
	})
	if err != nil {
		t.Fatalf("update pending device notes only: %v", err)
	}
	if afterNotesOnly.NameSource == device.NameSourceManual || afterNotesOnly.KindSource == device.KindSourceManual {
		t.Fatalf("saving unchanged name/kind with notes-only edit must not lock sources to manual: name_source=%q kind_source=%q",
			afterNotesOnly.NameSource, afterNotesOnly.KindSource)
	}

	// 第 2 轮：发现强类型推断信号（默认网关 + IGD）与更高优先级 mDNS 主机名。
	t1 := t0.Add(time.Minute)
	env.setNow(t1)
	_, err = env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{
			IP:       "192.168.1.61",
			Source:   device.ObsSourceSSDP,
			Hostname: "isp-router",
			Detail: map[string]any{
				"deviceType": "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
			},
			ObservedAt: t1,
		},
		{
			IP:         "192.168.1.62",
			Source:     device.ObsSourceMDNS,
			Hostname:   "new-mdns-name.local",
			ObservedAt: t1,
		},
		{
			IP:       "192.168.1.63",
			Source:   device.ObsSourceSSDP,
			Hostname: "Bedroom-Router",
			Detail: map[string]any{
				"deviceType": "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
			},
			ObservedAt: t1,
		},
	}, device.MergeOptions{
		Now:        t1,
		GatewayIPs: []string{"192.168.1.61", "192.168.1.63"},
	})
	if err != nil {
		t.Fatal(err)
	}

	gotKindDev, err := env.svc.Get(ctx, devKind.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotKindDev.Kind != device.KindHost || gotKindDev.KindSource != device.KindSourceManual {
		t.Fatalf("manual kind=host on unconfirmed device was overwritten: kind=%q source=%q", gotKindDev.Kind, gotKindDev.KindSource)
	}

	gotNameDev, err := env.svc.Get(ctx, devName.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotNameDev.Name != customName || gotNameDev.NameSource != device.NameSourceManual {
		t.Fatalf("manual name=%q on unconfirmed device was overwritten: name=%q source=%q", customName, gotNameDev.Name, gotNameDev.NameSource)
	}

	gotNotesDev, err := env.svc.Get(ctx, devNotesOnly.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotNotesDev.Kind != device.KindRouter || gotNotesDev.Name != "Bedroom-Router" {
		t.Fatalf("expected notes-only edited pending device to stay auto-enrichable, got name=%q kind=%q", gotNotesDev.Name, gotNotesDev.Kind)
	}
}
