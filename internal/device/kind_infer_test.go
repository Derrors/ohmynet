package device

import (
	"context"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestInferDiscoveredKindRulesAndFalsePositiveFixes(t *testing.T) {
	gwSet := map[string]bool{"192.168.1.1": true}

	cases := []struct {
		name       string
		ip         string
		hostname   string
		model      string
		detail     map[string]any
		isONTBound bool
		want       string
	}{
		{
			name:       "ont_bound_gateway_never_reclassified_as_router",
			ip:         "192.168.1.1",
			hostname:   "zte-ont",
			detail:     map[string]any{"deviceType": "urn:schemas-upnp-org:device:InternetGatewayDevice:1"},
			isONTBound: true,
			want:       "",
		},
		{
			name:     "smb_only_desktop_not_host",
			ip:       "192.168.1.20",
			hostname: "Office-Workstation",
			detail:   map[string]any{"mdns_services": []string{"_smb._tcp"}},
			want:     "",
		},
		{
			name:     "afp_only_desktop_not_host",
			ip:       "192.168.1.21",
			hostname: "Studio-Desktop",
			detail:   map[string]any{"mdns_services": []string{"_afpovertcp._tcp"}},
			want:     "",
		},
		{
			name:     "nfs_only_desktop_not_host",
			ip:       "192.168.1.22",
			hostname: "Dev-Box",
			detail:   map[string]any{"mdns_services": []string{"_nfs._tcp"}},
			want:     "",
		},
		{
			name:     "watchtower_server_not_client_is_host",
			ip:       "192.168.1.30",
			hostname: "watchtower-server",
			want:     KindHost,
		},
		{
			name:     "netwatch_server_not_client_is_host",
			ip:       "192.168.1.31",
			hostname: "netwatch-server",
			want:     KindHost,
		},
		{
			name:     "watchtower_nas_not_client_is_host",
			ip:       "192.168.1.32",
			hostname: "watchtower-nas",
			want:     KindHost,
		},
		{
			name:     "apple_watch_stays_client",
			ip:       "192.168.1.40",
			hostname: "Apple-Watch",
			want:     "",
		},
		{
			name:     "watch_model_id_stays_client_even_with_server_token",
			ip:       "192.168.1.41",
			hostname: "nas-test",
			model:    "Watch6,1",
			want:     "",
		},
		{
			name:     "iphone_model_id_stays_client",
			ip:       "192.168.1.42",
			hostname: "server-sync",
			model:    "iPhone15,2",
			want:     "",
		},
		{
			name:     "macbook_with_smb_stays_client",
			ip:       "192.168.1.43",
			hostname: "Alexs-MacBook-Pro",
			model:    "MacBookPro18,1",
			detail:   map[string]any{"mdns_services": []string{"_smb._tcp"}},
			want:     "",
		},
		{
			name:     "true_positive_nas_is_host",
			ip:       "192.168.1.50",
			hostname: "Home-NAS",
			model:    "DS920+",
			want:     KindHost,
		},
		{
			name:     "true_positive_pve_is_host",
			ip:       "192.168.1.51",
			hostname: "pve-node1",
			want:     KindHost,
		},
		{
			name:     "true_positive_nas01_numeric_suffix_is_host",
			ip:       "192.168.1.52",
			hostname: "nas01",
			want:     KindHost,
		},
		{
			name:     "true_positive_pve1_numeric_suffix_is_host",
			ip:       "192.168.1.53",
			hostname: "pve1",
			want:     KindHost,
		},
		{
			name:     "true_positive_server2_numeric_suffix_is_host",
			ip:       "192.168.1.54",
			hostname: "server2",
			want:     KindHost,
		},
		{
			name:     "true_positive_omv01_numeric_suffix_is_host",
			ip:       "192.168.1.55",
			hostname: "omv01",
			want:     KindHost,
		},
		{
			name:     "non_numeric_suffix_nasty_not_host",
			ip:       "192.168.1.56",
			hostname: "nasty-box",
			want:     "",
		},
		{
			name:     "non_numeric_suffix_serverside_not_host",
			ip:       "192.168.1.57",
			hostname: "serverside-app",
			want:     "",
		},
		{
			name:     "client_keyword_with_numeric_suffix_overrides_host_keyword",
			ip:       "192.168.1.58",
			hostname: "watch1-nas01",
			want:     "",
		},
		{
			name:     "true_positive_gateway_is_router",
			ip:       "192.168.1.1",
			hostname: "openwrt",
			want:     KindRouter,
		},
		{
			name:   "true_positive_igd_ssdp_is_router",
			ip:     "192.168.1.2",
			detail: map[string]any{"deviceType": "urn:schemas-upnp-org:device:InternetGatewayDevice:1"},
			want:   KindRouter,
		},
		{
			name:     "local_host_marker_is_host",
			ip:       "192.168.1.100",
			hostname: "my-box",
			detail:   map[string]any{"local_host": true},
			want:     KindHost,
		},
		{
			name:     "managed_switch_model_is_switch",
			ip:       "192.168.1.20",
			hostname: "SE106-Pro",
			want:     KindSwitch,
		},
		{
			name:     "nintendo_switch_must_not_be_network_switch",
			ip:       "192.168.1.21",
			hostname: "Nintendo-Switch",
			model:    "Nintendo Switch",
			want:     "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := inferDiscoveredKind(tc.ip, tc.hostname, tc.model, tc.detail, gwSet, tc.isONTBound)
			if got != tc.want {
				t.Fatalf("inferDiscoveredKind(%q, %q, %q, ont=%v) = %q, want %q", tc.ip, tc.hostname, tc.model, tc.isONTBound, got, tc.want)
			}
		})
	}
}

func TestApplyObservationsNeverReclassifiesONTBoundDeviceAsRouter(t *testing.T) {
	app := pbtest.NewApp(t)
	svc, err := NewService(ServiceConfig{App: app})
	if err != nil {
		t.Fatal(err)
	}
	devCol, err := app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		t.Fatal(err)
	}

	// 场景 1：已绑定光猫适配器（adapter="zte-ont-web"），但 kind 仍为 client（且 kind_source=auto、confirmed=false），
	// 向其 MAC 投递另一网关 IP 与 SSDP IGD 观测（使 ontIPSet 不重合，专门验证 isONTBoundRecord 读取 adapter 字段的保护），
	// 断言绝不被自动改判为 router。
	ontClientRec := core.NewRecord(devCol)
	ontClientRec.Set("name", "Bound ONT Client")
	ontClientRec.Set("kind", KindClient)
	ontClientRec.Set("kind_source", KindSourceAuto)
	ontClientRec.Set("source", SourceDiscovered)
	ontClientRec.Set("confirmed", false)
	ontClientRec.Set("adapter", "zte-ont-web")
	ontClientRec.Set("mac", "00:00:5e:00:53:99")
	ontClientRec.Set("ips", []string{"192.168.1.1"})
	if err := app.Save(ontClientRec); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	_, err = svc.ApplyObservations(context.Background(), []ObservationInput{
		{
			MAC:        "00:00:5e:00:53:99",
			IP:         "192.168.1.254",
			Source:     ObsSourceSSDP,
			Hostname:   "Gateway-IGD",
			Detail:     map[string]any{"deviceType": "urn:schemas-upnp-org:device:InternetGatewayDevice:1"},
			ObservedAt: now,
		},
		// 场景 2：全新 MAC 出现在已绑定光猫的 IP（192.168.1.1）上，并同时触发默认网关 + SSDP IGD 信号，
		// 断言新建设备不会因 ontIPSet 保护缺失而被自动判为 router。
		{
			MAC:        "00:00:5e:00:53:9a",
			IP:         "192.168.1.1",
			Source:     ObsSourceSSDP,
			Hostname:   "ONT-Gateway-IGD",
			Detail:     map[string]any{"deviceType": "urn:schemas-upnp-org:device:InternetGatewayDevice:1"},
			ObservedAt: now,
		},
	}, MergeOptions{
		Now:        now,
		GatewayIPs: []string{"192.168.1.1", "192.168.1.254"},
	})
	if err != nil {
		t.Fatalf("ApplyObservations: %v", err)
	}

	reloaded, err := app.FindRecordById(collections.CollectionDevices, ontClientRec.Id)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.GetString("kind") != KindClient {
		t.Fatalf("ONT-bound record (adapter=zte-ont-web, kind=client) must not be reclassified as router, got %q", reloaded.GetString("kind"))
	}

	newMACRec, err := app.FindFirstRecordByData(collections.CollectionDevices, "mac", "00:00:5e:00:53:9a")
	if err != nil {
		t.Fatalf("expected newly observed MAC on ONT IP to be saved: %v", err)
	}
	if newMACRec.GetString("kind") != KindClient {
		t.Fatalf("new MAC observed on ONT-bound IP must stay kind=%q, got %q", KindClient, newMACRec.GetString("kind"))
	}
}

func TestLooksLikeClientDeviceWordBoundaries(t *testing.T) {
	if looksLikeClientDevice("watchtower", "") {
		t.Fatal("watchtower must not match client keyword watch")
	}
	if looksLikeClientDevice("netwatch-server", "") {
		t.Fatal("netwatch-server must not match client keyword watch")
	}
	if !looksLikeClientDevice("Apple-Watch", "") {
		t.Fatal("Apple-Watch must match client keyword watch")
	}
	if !looksLikeClientDevice("my-watch", "") {
		t.Fatal("my-watch must match client keyword watch")
	}
}
