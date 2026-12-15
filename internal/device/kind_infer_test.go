package device

import (
	"context"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/migrations"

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
	devCol, err := app.FindCollectionByNameOrId(migrations.CollectionDevices)
	if err != nil {
		t.Fatal(err)
	}

	// 创建一个已绑定为光猫（kind=ont 且 kind_source=auto、confirmed=false）的设备，
	// 随后向其 MAC/IP 投递默认网关与 SSDP IGD 观测，断言绝不被改判为 router。
	ontRec := core.NewRecord(devCol)
	ontRec.Set("name", "Home ONT")
	ontRec.Set("kind", KindONT)
	ontRec.Set("kind_source", KindSourceAuto)
	ontRec.Set("source", SourceDiscovered)
	ontRec.Set("confirmed", false)
	ontRec.Set("mac", "00:00:5e:00:53:99")
	ontRec.Set("ips", []string{"192.168.1.1"})
	if err := app.Save(ontRec); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	_, err = svc.ApplyObservations(context.Background(), []ObservationInput{
		{
			MAC:        "00:00:5e:00:53:99",
			IP:         "192.168.1.1",
			Source:     ObsSourceSSDP,
			Hostname:   "Gateway-IGD",
			Detail:     map[string]any{"deviceType": "urn:schemas-upnp-org:device:InternetGatewayDevice:1"},
			ObservedAt: now,
		},
	}, MergeOptions{
		Now:        now,
		GatewayIPs: []string{"192.168.1.1"},
	})
	if err != nil {
		t.Fatalf("ApplyObservations: %v", err)
	}
	reloaded, err := app.FindRecordById(migrations.CollectionDevices, ontRec.Id)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.GetString("kind") != KindONT {
		t.Fatalf("ONT-bound device must stay kind=%q, got %q", KindONT, reloaded.GetString("kind"))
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
