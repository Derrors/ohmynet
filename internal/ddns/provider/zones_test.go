package provider_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"

	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"
)

func TestProviderListZonesAndLongestMatch(t *testing.T) {
	ctx := context.Background()
	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("127.0.0.1")})

	// 1. Cloudflare ListZones 分页
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/zones" {
			http.NotFound(w, r)
			return
		}
		page := r.URL.Query().Get("page")
		w.Header().Set("Content-Type", "application/json")
		if page == "1" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "z1", "name": "example.com"}},
				"result_info": map[string]any{
					"page": 1, "per_page": 50, "total_pages": 2,
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result":  []map[string]any{{"id": "z2", "name": "corp.example.com"}},
			"result_info": map[string]any{
				"page": 2, "per_page": 50, "total_pages": 2,
			},
		})
	}))
	defer cfSrv.Close()

	cfReg := provider.NewRegistry(provider.RegistryConfig{NetMgr: netMgr, CloudflareBase: cfSrv.URL})
	cfProv, err := cfReg.Build(provider.TypeCloudflare, "p1", `{"api_token":"cf-test-tok"}`)
	if err != nil {
		t.Fatalf("build cf: %v", err)
	}
	cfZones, err := cfProv.(provider.ZoneLister).ListZones(ctx)
	if err != nil {
		t.Fatalf("cf ListZones: %v", err)
	}
	if !slices.Contains(cfZones, "example.com") || !slices.Contains(cfZones, "corp.example.com") {
		t.Fatalf("unexpected cf zones: %v", cfZones)
	}

	// 2. Aliyun ListZones (DescribeDomains)
	aliSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-acs-action") != "DescribeDomains" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"RequestId":  "req-1",
			"TotalCount": 2,
			"PageNumber": 1,
			"PageSize":   100,
			"Domains": map[string]any{
				"Domain": []map[string]any{
					{"DomainName": "example.org"},
					{"DomainName": "lab.example.org"},
				},
			},
		})
	}))
	defer aliSrv.Close()

	aliReg := provider.NewRegistry(provider.RegistryConfig{NetMgr: netMgr, AliyunBase: aliSrv.URL})
	aliProv, err := aliReg.Build(provider.TypeAliyun, "p2", `{"access_key_id":"ak","access_key_secret":"sk"}`)
	if err != nil {
		t.Fatalf("build aliyun: %v", err)
	}
	aliZones, err := aliProv.(provider.ZoneLister).ListZones(ctx)
	if err != nil {
		t.Fatalf("aliyun ListZones: %v", err)
	}
	if !slices.Contains(aliZones, "example.org") || !slices.Contains(aliZones, "lab.example.org") {
		t.Fatalf("unexpected aliyun zones: %v", aliZones)
	}

	// 3. MatchLongestZone
	if z, ok := provider.MatchLongestZone("nas.lab.example.org", aliZones); !ok || z != "lab.example.org" {
		t.Fatalf("expected lab.example.org, got %q ok=%v", z, ok)
	}
	if z, ok := provider.MatchLongestZone("other.example.org", aliZones); !ok || z != "example.org" {
		t.Fatalf("expected example.org, got %q ok=%v", z, ok)
	}
	if _, ok := provider.MatchLongestZone("notexample.org", aliZones); ok {
		t.Fatalf("expected notexample.org not to match example.org")
	}

	// 4. B1 #4: 所有服务商（fake / cloudflare / aliyun）对空 Record ID 的 Delete 均统一拒绝，禁止按名称盲删。
	emptyRec := provider.Record{Zone: "example.com", Name: "app.example.com", Type: "A"}
	fakeStore := provider.NewFakeStore()
	seeded := fakeStore.Seed("p-fake", provider.Record{Zone: "example.com", Name: "app.example.com", Type: "A", Value: "203.0.113.9"})
	fakeProv := provider.NewFakeProviderWithOptions(provider.FakeProviderOptions{
		ProviderID: "p-fake",
		Store:      fakeStore,
	})
	if err := fakeProv.Delete(ctx, emptyRec); err != provider.ErrRecordIDRequired {
		t.Fatalf("fake Delete(empty ID) expected ErrRecordIDRequired, got: %v", err)
	}
	if snap := fakeStore.Snapshot("p-fake"); len(snap) != 1 || snap[0].ID != seeded.ID {
		t.Fatalf("fake Delete(empty ID) mutated remote store: %+v", snap)
	}
	if err := cfProv.Delete(ctx, emptyRec); err != provider.ErrRecordIDRequired {
		t.Fatalf("cloudflare Delete(empty ID) expected ErrRecordIDRequired, got: %v", err)
	}
	if err := aliProv.Delete(ctx, emptyRec); err != provider.ErrRecordIDRequired {
		t.Fatalf("aliyun Delete(empty ID) expected ErrRecordIDRequired, got: %v", err)
	}
}
