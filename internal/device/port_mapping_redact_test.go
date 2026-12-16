package device

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestPortMappingErrorRedactsCredentials(t *testing.T) {
	const (
		probePass   = "UPNP_ERR_PW_12121"
		probeToken  = "UPNP_ERR_TOK_34343"
		probeSmuggl = "UPNP_CTRL_BEARER_56565"
	)
	fault := &upnpigd.SOAPFaultError{
		Action:     "PortMapOp",
		Code:       718,
		ReasonCode: ReasonPortMappingConflict,
		ShortDesc:  "conflict https://router:" + probePass + "@192.168.1.1:5000/ctl?token=" + probeToken + " Bearer\x01 " + probeSmuggl,
	}
	wrapped := wrapUPnPError(fault)
	for _, s := range []string{probePass, probeToken, probeSmuggl, "\x01"} {
		if strings.Contains(wrapped.Error(), s) {
			t.Fatalf("wrapUPnPError leaked %q: %s", s, wrapped.Error())
		}
	}

	app := pbtest.NewApp(t)
	svc := &Service{app: app}
	ep := &upnpigd.GatewayEndpoint{
		ControlURL: "http://192.168.1.1:5000/ctl/IPConn",
	}
	entry := adapter.PortMappingEntry{
		ExternalPort:   8443,
		Protocol:       upnpigd.ProtocolTCP,
		InternalClient: "192.168.1.10",
		InternalPort:   8443,
		Description:    "ohmynet:test",
	}
	rawErr := "router failed https://admin:" + probePass + "@192.168.1.1/upnp?token=" + probeToken + " Bearer\x01 " + probeSmuggl
	if err := svc.upsertPortMappingRecord("exposure:test", ep, &entry, 3600, PortMappingStatusDegraded, time.Now().UTC(), rawErr); err != nil {
		t.Fatalf("upsertPortMappingRecord: %v", err)
	}
	recs, err := app.FindAllRecords(collections.CollectionPortMappings)
	if err != nil || len(recs) != 1 {
		t.Fatalf("expected 1 port mapping record, got %d (err=%v)", len(recs), err)
	}
	lastErr := recs[0].GetString("last_error")
	if !strings.Contains(lastErr, "«redacted:") {
		t.Fatalf("expected redacted marker in port_mappings.last_error, got: %s", lastErr)
	}
	for _, s := range []string{probePass, probeToken, probeSmuggl, "\x01"} {
		if strings.Contains(lastErr, s) {
			t.Fatalf("port_mappings.last_error leaked %q: %s", s, lastErr)
		}
	}
}

type leaseTestNotifier struct {
	mu     sync.Mutex
	events []notify.Event
}

func (n *leaseTestNotifier) Notify(_ context.Context, ev notify.Event) error {
	n.mu.Lock()
	n.events = append(n.events, ev)
	n.mu.Unlock()
	return nil
}

type leaseTestNetdiagProvider struct {
	snap NetdiagTopologySnapshot
}

func (p *leaseTestNetdiagProvider) LatestTopologySnapshot(context.Context) (*NetdiagTopologySnapshot, error) {
	cp := p.snap
	return &cp, nil
}

type funcIGDLocator struct {
	fn func(ctx context.Context) (*upnpigd.GatewayEndpoint, error)
}

func (l funcIGDLocator) Locate(ctx context.Context) (*upnpigd.GatewayEndpoint, error) {
	return l.fn(ctx)
}

func TestPortMappingLeasePathsRedactLastErrorAuditAndNotify(t *testing.T) {
	const (
		probePass   = "LEASE_PW_70707"
		probeToken  = "LEASE_TOK_80808"
		probeBearer = "LEASE_SMUGGLED_BEARER_90909"
	)
	secrets := []string{probePass, probeToken, probeBearer, "\x01"}
	credURLSuffix := func(baseURL string) string {
		// 将凭据嵌入测试回环 ControlURL（user:pass 与 ?token=），当 SOAP HTTP 请求失败时 *url.Error 会携带原始凭据。
		return strings.Replace(baseURL, "http://", "http://router:"+probePass+"@", 1) + "/ctl?token=" + probeToken
	}

	newEnv := func(t *testing.T, locFn func(context.Context) (*upnpigd.GatewayEndpoint, error)) (*Service, *core.BaseApp, *leaseTestNotifier, *core.Record) {
		t.Helper()
		app := pbtest.NewApp(t)
		aud := audit.NewService(app, nil)
		ntf := &leaseTestNotifier{}
		now := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)

		if err := settings.Set(app, PortMappingSettingsKey, PortMappingSettings{
			Enabled:      true,
			LeaseSeconds: 3600,
		}); err != nil {
			t.Fatal(err)
		}

		netMgr := netx.NewManager(netx.Config{
			OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
			DNSUpstreams:     []string{"127.0.0.1:1"},
		})
		svc := &Service{
			app:           app,
			netMgr:        netMgr,
			audit:         aud,
			notifier:      ntf,
			now:           func() time.Time { return now },
			pmLastNotify:  make(map[string]time.Time),
			pmLastObserve: make(map[string]time.Time),
			netdiag: &leaseTestNetdiagProvider{snap: NetdiagTopologySnapshot{
				Available:            true,
				GeneratedAt:          now.Add(-5 * time.Minute),
				HasPublicIPv4:        true,
				PublicIPv4:           "1.1.1.1",
				PublicIPv4Consistent: true,
				PortForwardAvailable: true,
			}},
		}
		pm := upnpigd.NewClient(upnpigd.ClientConfig{
			NetMgr:             netMgr,
			Locator:            funcIGDLocator{fn: locFn},
			EnabledCheck:       svc.IsPortMappingEnabled,
			MinRequestInterval: -1,
			Timeout:            2 * time.Second,
		})
		svc.SetPortMapper(pm)

		col, err := app.FindCollectionByNameOrId(collections.CollectionPortMappings)
		if err != nil {
			t.Fatal(err)
		}
		rec := core.NewRecord(col)
		rec.Set("owner", "exposure:lease-redact")
		rec.Set("igd_location_host", "192.168.1.1")
		rec.Set("service_type", "urn:schemas-upnp-org:service:WANIPConnection:1")
		rec.Set("external_port", 18443)
		rec.Set("protocol", upnpigd.ProtocolTCP)
		rec.Set("internal_client", "192.168.1.10")
		rec.Set("internal_port", 8443)
		rec.Set("lease_seconds", 3600)
		rec.Set("description", "ohmynet:lease-redact")
		rec.Set("status", PortMappingStatusActive)
		rec.Set("last_renewed_at", now.Add(-time.Hour).Format(time.RFC3339))
		rec.Set("expires_at", now.Add(5*time.Minute).Format(time.RFC3339))
		if err := app.Save(rec); err != nil {
			t.Fatal(err)
		}
		return svc, app, ntf, rec
	}

	assertClean := func(t *testing.T, app *core.BaseApp, recID string, ntf *leaseTestNotifier, expectAudit, expectNotify bool) {
		t.Helper()
		saved, err := app.FindRecordById(collections.CollectionPortMappings, recID)
		if err != nil {
			t.Fatal(err)
		}
		lastErr := saved.GetString("last_error")
		if !strings.Contains(lastErr, "«redacted:") {
			t.Fatalf("expected redacted marker in last_error, got: %q", lastErr)
		}
		for _, s := range secrets {
			if strings.Contains(lastErr, s) {
				t.Fatalf("last_error leaked %q: %q", s, lastErr)
			}
		}

		audRecs, err := app.FindAllRecords(collections.CollectionAuditLogs)
		if err != nil {
			t.Fatal(err)
		}
		if expectAudit && len(audRecs) == 0 {
			t.Fatal("expected at least 1 audit log record")
		}
		for _, ar := range audRecs {
			detail := ar.GetString("detail")
			for _, s := range secrets {
				if strings.Contains(detail, s) {
					t.Fatalf("audit detail leaked %q: %s", s, detail)
				}
			}
		}

		ntf.mu.Lock()
		ntfEvents := append([]notify.Event(nil), ntf.events...)
		ntf.mu.Unlock()
		if expectNotify && len(ntfEvents) == 0 {
			t.Fatal("expected at least 1 notification event")
		}
		for _, ev := range ntfEvents {
			if expectNotify && !strings.Contains(ev.Message, "«redacted:") {
				t.Fatalf("expected redacted marker in notify message, got: %q", ev.Message)
			}
			raw, _ := json.Marshal(ev)
			for _, s := range secrets {
				if strings.Contains(string(raw), s) {
					t.Fatalf("notify event leaked %q: %s", s, string(raw))
				}
			}
		}
	}

	const wanOKResp = `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewExternalIPAddress>1.1.1.1</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`
	const fault714Resp = `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>714</errorCode><errorDescription>NoSuchEntryInArray</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`

	// 1. renewSinglePortMappingRecord -> checkGateG 失败（port_mapping_lease.go:65）
	t.Run("renew_gate_failed", func(t *testing.T) {
		svc, app, ntf, rec := newEnv(t, func(context.Context) (*upnpigd.GatewayEndpoint, error) {
			return nil, errors.New("locate failed https://u:" + probePass + "@192.168.1.1/igd?token=" + probeToken + " Bearer\x01 " + probeBearer)
		})
		svc.renewSinglePortMappingRecord(context.Background(), rec, svc.now())
		assertClean(t, app, rec.Id, ntf, true, true)
	})

	// 2. renewSinglePortMappingRecord -> GetMappingOnEndpoint 非 714 失败（port_mapping_lease.go:91）
	t.Run("renew_get_mapping_failed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.Header.Get("SOAPAction"), "GetExternalIPAddress") {
				_, _ = fmt.Fprint(w, wanOKResp)
				return
			}
			// 劫持并立即断连，使 HTTP 客户端返回携带凭据 ControlURL 的错误。
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		defer srv.Close()

		ep := &upnpigd.GatewayEndpoint{
			LocationHost: "192.168.1.1",
			ControlURL:   credURLSuffix(srv.URL),
			ServiceType:  "urn:schemas-upnp-org:service:WANIPConnection:1",
			EgressIPv4:   netip.MustParseAddr("127.0.0.1"),
		}
		svc, app, ntf, rec := newEnv(t, func(context.Context) (*upnpigd.GatewayEndpoint, error) { return ep, nil })
		svc.renewSinglePortMappingRecord(context.Background(), rec, svc.now())
		assertClean(t, app, rec.Id, ntf, true, true)
	})

	// 3. renewSinglePortMappingRecord -> 续租写映射失败（port_mapping_lease.go:123）
	t.Run("renew_add_mapping_failed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			act := r.Header.Get("SOAPAction")
			switch {
			case strings.Contains(act, "GetExternalIPAddress"):
				_, _ = fmt.Fprint(w, wanOKResp)
			case strings.Contains(act, "GetSpecificPortMappingEntry"):
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = fmt.Fprint(w, fault714Resp)
			default:
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
				http.Error(w, "boom", http.StatusInternalServerError)
			}
		}))
		defer srv.Close()

		ep := &upnpigd.GatewayEndpoint{
			LocationHost: "192.168.1.1",
			ControlURL:   credURLSuffix(srv.URL),
			ServiceType:  "urn:schemas-upnp-org:service:WANIPConnection:1",
			EgressIPv4:   netip.MustParseAddr("127.0.0.1"),
		}
		svc, app, ntf, rec := newEnv(t, func(context.Context) (*upnpigd.GatewayEndpoint, error) { return ep, nil })
		svc.renewSinglePortMappingRecord(context.Background(), rec, svc.now())
		assertClean(t, app, rec.Id, ntf, true, true)
	})

	// 4. ObservePortMapping -> LocateGateway 失败（port_mapping_lease.go:200）
	t.Run("observe_locate_failed", func(t *testing.T) {
		svc, app, ntf, rec := newEnv(t, func(context.Context) (*upnpigd.GatewayEndpoint, error) {
			return nil, errors.New("observe locate failed https://u:" + probePass + "@192.168.1.1/desc?token=" + probeToken + " Bearer\x01 " + probeBearer)
		})
		if _, err := svc.ObservePortMapping(context.Background(), "exposure:lease-redact"); err != nil {
			t.Fatalf("ObservePortMapping: %v", err)
		}
		assertClean(t, app, rec.Id, ntf, false, false)
	})

	// 5. ObservePortMapping -> 714 后重建门槛 G 失败（port_mapping_lease.go:241）
	t.Run("observe_rebuild_gate_failed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprint(w, fault714Resp)
		}))
		defer srv.Close()

		var locateCalls atomic.Int32
		ep := &upnpigd.GatewayEndpoint{
			LocationHost: "192.168.1.1",
			ControlURL:   srv.URL + "/ctl",
			ServiceType:  "urn:schemas-upnp-org:service:WANIPConnection:1",
			EgressIPv4:   netip.MustParseAddr("127.0.0.1"),
		}
		svc, app, ntf, rec := newEnv(t, func(context.Context) (*upnpigd.GatewayEndpoint, error) {
			if locateCalls.Add(1) == 1 {
				return ep, nil
			}
			return nil, errors.New("rebuild gate locate failed https://u:" + probePass + "@192.168.1.1/igd?token=" + probeToken + " Bearer\x01 " + probeBearer)
		})
		if _, err := svc.ObservePortMapping(context.Background(), "exposure:lease-redact"); err != nil {
			t.Fatalf("ObservePortMapping: %v", err)
		}
		assertClean(t, app, rec.Id, ntf, true, true)
	})

	// 6. ObservePortMapping -> 714 后自动重建写映射失败（port_mapping_lease.go:264）
	t.Run("observe_rebuild_add_failed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			act := r.Header.Get("SOAPAction")
			switch {
			case strings.Contains(act, "GetExternalIPAddress"):
				_, _ = fmt.Fprint(w, wanOKResp)
			case strings.Contains(act, "GetSpecificPortMappingEntry"):
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = fmt.Fprint(w, fault714Resp)
			default:
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
				http.Error(w, "boom", http.StatusInternalServerError)
			}
		}))
		defer srv.Close()

		ep := &upnpigd.GatewayEndpoint{
			LocationHost: "192.168.1.1",
			ControlURL:   credURLSuffix(srv.URL),
			ServiceType:  "urn:schemas-upnp-org:service:WANIPConnection:1",
			EgressIPv4:   netip.MustParseAddr("127.0.0.1"),
		}
		svc, app, ntf, rec := newEnv(t, func(context.Context) (*upnpigd.GatewayEndpoint, error) { return ep, nil })
		if _, err := svc.ObservePortMapping(context.Background(), "exposure:lease-redact"); err != nil {
			t.Fatalf("ObservePortMapping: %v", err)
		}
		assertClean(t, app, rec.Id, ntf, true, true)
	})

	// 7. ObservePortMapping -> GetMappingOnEndpoint 非 714 失败（port_mapping_lease.go:287）
	t.Run("observe_get_mapping_failed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		defer srv.Close()

		ep := &upnpigd.GatewayEndpoint{
			LocationHost: "192.168.1.1",
			ControlURL:   credURLSuffix(srv.URL),
			ServiceType:  "urn:schemas-upnp-org:service:WANIPConnection:1",
			EgressIPv4:   netip.MustParseAddr("127.0.0.1"),
		}
		svc, app, ntf, rec := newEnv(t, func(context.Context) (*upnpigd.GatewayEndpoint, error) { return ep, nil })
		if _, err := svc.ObservePortMapping(context.Background(), "exposure:lease-redact"); err != nil {
			t.Fatalf("ObservePortMapping: %v", err)
		}
		assertClean(t, app, rec.Id, ntf, false, false)
	})
}
