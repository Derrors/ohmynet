package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/mcp"
	"github.com/Derrors/ohmynet/internal/mcp/stdio"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

type routeEntry struct {
	Method string
	Path   string
}

func collectAllRegisteredRoutes(r any) []routeEntry {
	var out []routeEntry
	var walk func(prefix string, groupVal reflect.Value)
	walk = func(prefix string, groupVal reflect.Value) {
		if groupVal.Kind() == reflect.Ptr {
			if groupVal.IsNil() {
				return
			}
			groupVal = groupVal.Elem()
		}
		// Router embeds RouterGroup; descend into RouterGroup if present.
		if rg := groupVal.FieldByName("RouterGroup"); rg.IsValid() {
			walk(prefix, rg)
			return
		}
		if p := groupVal.FieldByName("Prefix"); p.IsValid() && p.Kind() == reflect.String {
			prefix += p.String()
		}
		ch := groupVal.FieldByName("children")
		if !ch.IsValid() || ch.Kind() != reflect.Slice {
			return
		}
		// 读取未导出切片 children 以便动态遍历全部已注册路由（仅用于安全隔离测试）。
		unexported := reflect.NewAt(ch.Type(), unsafe.Pointer(ch.UnsafeAddr())).Elem()
		for i := 0; i < unexported.Len(); i++ {
			elem := unexported.Index(i).Elem()
			if !elem.IsValid() {
				continue
			}
			ev := elem
			if ev.Kind() == reflect.Ptr {
				ev = ev.Elem()
			}
			if mField := ev.FieldByName("Method"); mField.IsValid() && mField.Kind() == reflect.String {
				pathField := ev.FieldByName("Path")
				out = append(out, routeEntry{
					Method: mField.String(),
					Path:   prefix + pathField.String(),
				})
				continue
			}
			walk(prefix, elem)
		}
	}
	walk("", reflect.ValueOf(r))
	return out
}

func instantiateRoutePath(pattern string) string {
	parts := strings.Split(pattern, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, "{") && strings.HasSuffix(p, "}") {
			if strings.HasSuffix(p, "...}") {
				parts[i] = "sample"
			} else {
				parts[i] = "nonexistent001"
			}
		}
	}
	return strings.Join(parts, "/")
}

type staticMCPTestSysNet struct{}

func (staticMCPTestSysNet) Links() ([]netx.LinkInfo, error) {
	return []netx.LinkInfo{
		{Index: 2, Name: "eth0", Type: "device", HardwareAddr: "00:00:5e:00:53:01", IsUp: true},
	}, nil
}
func (staticMCPTestSysNet) Addrs(string) ([]netx.IPAddrInfo, error) {
	return []netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8::10"), PrefixLen: 64, Scope: netx.ScopeGlobal, Permanent: true},
	}, nil
}
func (staticMCPTestSysNet) Routes(table int, family int) ([]netx.RouteInfo, error) {
	if table != 0 && table != netx.RouteTableMain {
		return nil, nil
	}
	if family == netx.FamilyV6 {
		return nil, nil
	}
	return []netx.RouteInfo{
		{Table: netx.RouteTableMain, Family: netx.FamilyV4, Dst: netip.MustParsePrefix("0.0.0.0/0"), IsDefault: true, Gw: netip.MustParseAddr("192.168.1.1"), Src: netip.MustParseAddr("192.168.1.10"), LinkIndex: 2, LinkName: "eth0", Metric: 100},
	}, nil
}
func (staticMCPTestSysNet) Rules(int) ([]netx.RuleInfo, error) { return nil, nil }
func (staticMCPTestSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1"), Src: netip.MustParseAddr("192.168.1.10"), Table: netx.RouteTableMain}, nil
}
func (staticMCPTestSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) { return nil, nil }

func setupFullMCPServerEnv(t *testing.T, onOutbound func(netx.TraceEvent)) (core.App, *server.Services, *core.ServeEvent, http.Handler, string, string) {
	t.Helper()
	dataRoot := t.TempDir()
	app := pbtest.NewAppAt(t, dataRoot+"/pb_data")

	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{DataRootDir: dataRoot})
	if err != nil {
		t.Fatalf("load master key: %v", err)
	}
	tracer := netx.NewTracer(false, nil, onOutbound)
	svcs, err := server.NewServicesWithOptions(app, mk, nil, server.ServiceOptions{
		DataRootDir:   dataRoot,
		AdminHTTPAddr: "127.0.0.1:8787",
		EnableFakeDNS: true,
		SysNet:        staticMCPTestSysNet{},
		NetTracer:     tracer,
	})
	if err != nil {
		t.Fatalf("init services: %v", err)
	}
	t.Cleanup(svcs.Stop)
	server.RegisterHooks(svcs)

	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("create router: %v", err)
	}
	se := &core.ServeEvent{App: app, Router: router}
	server.RegisterRoutesWithOptions(se, svcs, nil, server.RouteOptions{})
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatalf("build mux: %v", err)
	}

	usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatalf("find users collection: %v", err)
	}
	mkUser := func(email, role string) string {
		rec := core.NewRecord(usersCol)
		rec.Set("email", email)
		rec.Set("name", role)
		rec.Set("role", role)
		rec.SetPassword("StrongPass!12345")
		if err := app.Save(rec); err != nil {
			t.Fatalf("save %s user: %v", role, err)
		}
		tok, err := rec.NewAuthToken()
		if err != nil {
			t.Fatalf("issue auth token for %s: %v", role, err)
		}
		return tok
	}
	return app, svcs, se, mux, mkUser("admin@example.com", auth.RoleAdmin), mkUser("viewer@example.com", auth.RoleViewer)
}

// TestMCPAuthIsolationAcrossAllRegisteredRoutes 覆盖 M6c §7 #2 / D2 / D13：
// 遍历服务端全部已注册路由（含 GET/POST/PUT/PATCH/DELETE），证明：
// 1. 使用有效 MCP token 访问 /api/mcp/v1/* 以外的全部受保护业务路由一律返回 401；
// 2. 使用管理员/查看者会话 JWT 访问 /api/mcp/v1/* 一律返回 401。
func TestMCPAuthIsolationAcrossAllRegisteredRoutes(t *testing.T) {
	t.Parallel()
	_, svcs, se, mux, adminTok, viewerTok := setupFullMCPServerEnv(t, nil)

	created, err := svcs.MCP.CreateToken(context.Background(), "admin", "127.0.0.1", mcp.CreateTokenInput{
		Name:                   "route-isolation-test",
		Categories:             mcp.AllCategories,
		AcknowledgeDataSharing: true,
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	mcpTok := created.PlaintextToken

	routes := collectAllRegisteredRoutes(se.Router)
	if len(routes) < 100 {
		t.Fatalf("expected >=100 registered routes on full server router, got %d", len(routes))
	}

	// 明确列举系统中本就公开无需登录的路由（不依赖会话 JWT，也不受 MCP token 放行）。
	publicRoutes := map[string]bool{
		"GET /api/health":      true,
		"GET /api/auth/status": true,
		"POST /api/auth/setup": true,
		"POST /api/auth/login": true,
		"GET /sub/{token}":     true,
	}

	checkedProtected := 0
	for _, rt := range routes {
		if !strings.HasPrefix(rt.Path, "/api/") && !strings.HasPrefix(rt.Path, "/sub/") {
			continue
		}
		// 跳过 PocketBase 内置路由（/api/collections/*、/api/admins/*、/api/realtime 等）
		if strings.HasPrefix(rt.Path, "/api/collections") ||
			strings.HasPrefix(rt.Path, "/api/admins") ||
			strings.HasPrefix(rt.Path, "/api/files") ||
			strings.HasPrefix(rt.Path, "/api/realtime") ||
			strings.HasPrefix(rt.Path, "/api/batch") ||
			strings.HasPrefix(rt.Path, "/api/crons") ||
			strings.HasPrefix(rt.Path, "/api/logs") ||
			strings.HasPrefix(rt.Path, "/api/backups") ||
			strings.HasPrefix(rt.Path, "/api/settings") ||
			rt.Path == "/api/oauth2-redirect" {
			continue
		}
		// MCP 专用路由验证：管理员和查看者会话必须 401，MCP token 不得 401
		if strings.HasPrefix(rt.Path, "/api/mcp/v1/") {
			method := rt.Method
			if method == "" {
				method = http.MethodGet
			}
			targetPath := instantiateRoutePath(rt.Path)
			for _, roleTok := range []struct {
				role string
				tok  string
			}{{"admin", adminTok}, {"viewer", viewerTok}} {
				req := httptest.NewRequest(method, targetPath, strings.NewReader("{}"))
				req.Header.Set("Authorization", "Bearer "+roleTok.tok)
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("D2 violation: %s JWT on %s %s returned %d, want 401", roleTok.role, method, targetPath, rec.Code)
				}
			}
			continue
		}

		// 检查全部方法（若 Route.Method 为空表示 Any，展开为 5 种常用方法）
		methods := []string{rt.Method}
		if rt.Method == "" {
			methods = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
		}
		for _, m := range methods {
			key := m + " " + rt.Path
			if publicRoutes[key] {
				continue
			}
			// WebSocket 路由不带 upgrade 头也须被 RequireUser/RequireRole 拦截为 401
			targetPath := instantiateRoutePath(rt.Path)
			req := httptest.NewRequest(m, targetPath, strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer "+mcpTok)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("D2/D13 violation: MCP token on %s %s (%s) returned HTTP %d (body=%s), want 401",
					m, targetPath, rt.Path, rec.Code, rec.Body.String())
			}
			checkedProtected++
		}
	}
	if checkedProtected < 80 {
		t.Fatalf("expected >=80 protected ohmynet API routes checked against MCP token, got %d", checkedProtected)
	}
	t.Logf("verified MCP token rejected with 401 on %d protected ohmynet API routes", checkedProtected)
}

func snapshotBusinessCollections(t *testing.T, app core.App) map[string]string {
	t.Helper()
	cols, err := app.FindAllCollections()
	if err != nil {
		t.Fatalf("FindAllCollections: %v", err)
	}
	snap := make(map[string]string, len(cols))
	for _, col := range cols {
		// D3/§7 #3：排除系统表、audit_logs（每次调用写审计）与 mcp_tokens（last_used_at 按分钟更新）。
		if strings.HasPrefix(col.Name, "_") ||
			col.Name == collections.CollectionAuditLogs ||
			col.Name == collections.CollectionMCPTokens {
			continue
		}
		recs, err := app.FindAllRecords(col.Name)
		if err != nil {
			t.Fatalf("FindAllRecords(%s): %v", col.Name, err)
		}
		sort.Slice(recs, func(i, j int) bool { return recs[i].Id < recs[j].Id })
		rows := make([]map[string]any, 0, len(recs))
		for _, r := range recs {
			rows = append(rows, r.PublicExport())
		}
		raw, _ := json.Marshal(rows)
		snap[col.Name] = string(raw)
	}
	return snap
}

// TestMCPAll14ToolsZeroOutboundDBImmutableRedactedAndOfficialSDKClientE2E 覆盖 M6c §7 #3/#4/#8：
// - 预置 6 类完整样本数据及各类 Secret（FRP token / DNS 凭据 / mihomo secret / ONT 密码 / Basic Auth / 订阅 URL / 设备订阅 token）；
// - 使用官方 Go SDK MCP 客户端经 stdio 桥接连接完整 httptest 服务端，列出并调用全部 14 个工具；
// - 断言：调用期间零出站（netx tracer 0 事件）、所有业务集合快照前后字节级一致、所有工具返回不含任何预置密文明文。
func TestMCPAll14ToolsZeroOutboundDBImmutableRedactedAndOfficialSDKClientE2E(t *testing.T) {
	t.Parallel()
	var (
		traceMu     sync.Mutex
		traceActive bool
		outbound    []netx.TraceEvent
	)
	app, svcs, _, mux, adminTok, _ := setupFullMCPServerEnv(t, func(ev netx.TraceEvent) {
		traceMu.Lock()
		if traceActive {
			outbound = append(outbound, ev)
		}
		traceMu.Unlock()
	})

	ctx := context.Background()

	// 1. 预置各类 Secret 诱饵（D9：后续所有 14 个工具输出都不得含任何明文）
	secretCanaries := []string{
		"CANARY_FRP_TOKEN_9911",
		"CANARY_DNS_CRED_8822",
		"CANARY_MIHOMO_SECRET_7733",
		"CANARY_ONT_PASSWORD_6644",
		"CANARY_BASIC_AUTH_PASS_5555",
		"CANARY_PROXY_SUB_URL_SECRET_4466",
		"omn_sub_CANARY_DEVICE_SUB_TOKEN_3377",
	}
	createSec := func(name, kind, val string) string {
		dto, err := svcs.Secret.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
			Name:  name,
			Kind:  kind,
			Value: val,
		})
		if err != nil {
			t.Fatalf("create secret %s: %v", name, err)
		}
		return dto.ID
	}
	frpSecID := createSec("frp-tok", secret.KindFRP, secretCanaries[0])
	dnsSecID := createSec("dns-tok", secret.KindGeneric, secretCanaries[1])
	mihomoSecID := createSec("mihomo-tok", secret.KindMihomo, secretCanaries[2])
	ontSecID := createSec("ont-pwd", secret.KindGeneric, secretCanaries[3])
	basicSecID := createSec("basic-auth", secret.KindBasicAuth, "admin:"+secretCanaries[4])

	// 2. 预置 6 类样本数据（仅用保留地址与 example.com）
	// 2a. diagnostics: netdiag_reports
	ndCol, _ := app.FindCollectionByNameOrId(collections.CollectionNetdiagReports)
	ndRec := core.NewRecord(ndCol)
	ndRec.Set("nat_type", "double_nat")
	ndRec.Set("has_public_ipv4", false)
	ndRec.Set("has_ipv6", true)
	ndRec.Set("trigger", "manual")
	ndRec.Set("duration_ms", 420)
	profileJSON, _ := json.Marshal(netdiag.Profile{
		GeneratedAt: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
		Trigger:     "manual",
		DurationMS:  420,
		Egress: netdiag.EgressReport{
			Interface: "eth0",
			IPv4:      "192.168.1.10",
			IPv6:      "2001:db8::10",
			GatewayV4: "192.168.1.1",
		},
		NAT: netdiag.NATReport{
			Type:          "double_nat",
			HasPublicIPv4: false,
			Basis:         "upnp_wan_private",
			Detail:        "router WAN is private behind ONT",
		},
		IPv6: netdiag.IPv6Report{
			Available: true,
		},
		ExposurePaths: []netdiag.ExposurePath{
			{Path: "ipv6_direct", Available: true, ReasonCode: "ipv6_available", Reason: "global IPv6 available"},
			{Path: "port_forward", Available: false, ReasonCode: "double_nat", Reason: "double_nat"},
		},
		Recommendations: []netdiag.Recommendation{
			{Code: "ont_bridge", Severity: "info"},
		},
	})
	ndRec.Set("report_json", string(profileJSON))
	if err := app.Save(ndRec); err != nil {
		t.Fatalf("seed netdiag_report: %v", err)
	}

	// 2b. link: link_probe_targets + link_probe_samples
	ltCol, _ := app.FindCollectionByNameOrId(collections.CollectionLinkProbeTargets)
	ltRec := core.NewRecord(ltCol)
	ltRec.Set("name", "AliDNS")
	ltRec.Set("kind", "dns")
	ltRec.Set("address", "223.5.5.5")
	ltRec.Set("paths", `["direct"]`)
	ltRec.Set("region", "cn")
	ltRec.Set("enabled", true)
	ltRec.Set("interval_sec", 300)
	if err := app.Save(ltRec); err != nil {
		t.Fatalf("seed link_probe_target: %v", err)
	}
	lsCol, _ := app.FindCollectionByNameOrId(collections.CollectionLinkProbeSamples)
	lsRec := core.NewRecord(lsCol)
	lsRec.Set("target", ltRec.Id)
	lsRec.Set("path", "direct")
	lsRec.Set("at", time.Now().UTC().Add(-5*time.Minute))
	lsRec.Set("ok", true)
	lsRec.Set("dns_ms", 5.2)
	lsRec.Set("total_ms", 5.2)
	lsRec.Set("remote_ip_family", 4)
	if err := app.Save(lsRec); err != nil {
		t.Fatalf("seed link_probe_sample: %v", err)
	}

	// 2c. mihomo_instances (collect_traffic=false, zero connection!) + traffic SQLite sample rows + proxy source & device sub canaries
	miCol, _ := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	miRec := core.NewRecord(miCol)
	miRec.Set("name", "sample-mihomo")
	miRec.Set("controller_url", "http://127.0.0.1:9090")
	miRec.Set("secret", mihomoSecID)
	miRec.Set("enabled", false)
	miRec.Set("collect_traffic", false)
	if err := app.Save(miRec); err != nil {
		t.Fatalf("seed mihomo_instance: %v", err)
	}
	nowUTC := time.Now().UTC()
	hourKey := nowUTC.Format("2006-01-02T15:00:00")
	minKey := nowUTC.Format("2006-01-02T15:04:00")
	lastSeen := nowUTC.Format(time.RFC3339)
	tdb := svcs.Traffic.DB().WriteDB()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{
			`INSERT INTO hourly_stats (instance_id, hour, upload, download, connections) VALUES (?, ?, ?, ?, ?)`,
			[]any{miRec.Id, hourKey, 10240, 81920, 12},
		},
		{
			`INSERT INTO minute_stats (instance_id, minute, upload, download, connections) VALUES (?, ?, ?, ?, ?)`,
			[]any{miRec.Id, minKey, 10240, 81920, 12},
		},
		{
			`INSERT INTO domain_stats (instance_id, domain, ips, total_upload, total_download, total_connections, last_seen, rules, chains) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			[]any{miRec.Id, "app.example.com", "203.0.113.20", 10240, 81920, 12, lastSeen, "MATCH", "DIRECT"},
		},
		{
			`INSERT INTO device_stats (instance_id, source_ip, total_upload, total_download, total_connections, last_seen) VALUES (?, ?, ?, ?, ?, ?)`,
			[]any{miRec.Id, "192.168.1.42", 10240, 81920, 12, lastSeen},
		},
		{
			`INSERT INTO proxy_stats (instance_id, chain, total_upload, total_download, total_connections, last_seen) VALUES (?, ?, ?, ?, ?, ?)`,
			[]any{miRec.Id, "DIRECT", 10240, 81920, 12, lastSeen},
		},
	} {
		if _, err := tdb.Exec(q.sql, q.args...); err != nil {
			t.Fatalf("seed traffic sql %s: %v", q.sql, err)
		}
	}

	// 2d. proxy subscription URL & device subscription token canaries in DB
	subURLSecID := createSec("proxy-sub-url", secret.KindGeneric, "https://sub.example.com/feed?token="+secretCanaries[5])
	psCol, _ := app.FindCollectionByNameOrId(collections.CollectionProxySources)
	psRec := core.NewRecord(psCol)
	psRec.Set("instance", miRec.Id)
	psRec.Set("name", "sub-canary")
	psRec.Set("kind", "subscription")
	psRec.Set("url_secret", subURLSecID)
	psRec.Set("enabled", false)
	if err := app.Save(psRec); err != nil {
		t.Fatalf("seed proxy_source canary: %v", err)
	}
	dsubCol, _ := app.FindCollectionByNameOrId(collections.CollectionProxyDeviceSubscriptions)
	dsubRec := core.NewRecord(dsubCol)
	dsubRec.Set("instance", miRec.Id)
	dsubRec.Set("name", "phone-sub")
	dsubRec.Set("token_hash", strings.Repeat("c", 64))
	dsubRec.Set("token_prefix", secretCanaries[6][:12])
	dsubRec.Set("format", "mihomo_profile")
	dsubRec.Set("enabled", true)
	if err := app.Save(dsubRec); err != nil {
		t.Fatalf("seed device_subscription canary: %v", err)
	}

	// 2e. devices + observations + ONT stored status (with adapter_config holding ontSecID + password canary in URL test)
	devCol, _ := app.FindCollectionByNameOrId(collections.CollectionDevices)
	laptopRec := core.NewRecord(devCol)
	laptopRec.Set("name", "Workstation-42")
	laptopRec.Set("kind", "host")
	laptopRec.Set("mac", "00:00:5e:00:53:42")
	laptopRec.Set("ips", `["192.168.1.42"]`)
	laptopRec.Set("source", "manual")
	laptopRec.Set("confirmed", true)
	if err := app.Save(laptopRec); err != nil {
		t.Fatalf("seed laptop device: %v", err)
	}
	ontRec := core.NewRecord(devCol)
	ontRec.Set("name", "Home-ONT")
	ontRec.Set("kind", "ont")
	ontRec.Set("ips", `["192.168.1.254"]`)
	ontRec.Set("source", "manual")
	ontRec.Set("confirmed", true)
	ontRec.Set("adapter", "zte-ont-web")
	ontRec.Set("adapter_config", `{"base_url":"http://192.168.1.254","username":"telecomadmin","password_secret":"`+ontSecID+`"}`)
	ontRec.Set("adapter_status", `{"ok":true,"last_info":{"pon_state":"O5","rx_power_dbm":-19.2,"wan_ipv4":"198.51.100.2","uptime_sec":86400}}`)
	if err := app.Save(ontRec); err != nil {
		t.Fatalf("seed ont device: %v", err)
	}
	obsCol, _ := app.FindCollectionByNameOrId(collections.CollectionDeviceObservations)
	obsRec := core.NewRecord(obsCol)
	obsRec.Set("mac", "00:00:5e:00:53:42")
	obsRec.Set("ip", "192.168.1.42")
	obsRec.Set("source", "neighbor")
	obsRec.Set("hostname", "workstation.local")
	obsRec.Set("last_seen", nowUTC)
	if err := app.Save(obsRec); err != nil {
		t.Fatalf("seed device_observation: %v", err)
	}

	// 2f. exposure + service + dns_provider + frp_server + frp_proxy (including credential canary in server last_error!)
	dpCol, _ := app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	dpRec := core.NewRecord(dpCol)
	dpRec.Set("name", "fake-dns")
	dpRec.Set("type", "fake")
	dpRec.Set("credential", dnsSecID)
	dpRec.Set("zones", `["example.com"]`)
	dpRec.Set("enabled", true)
	if err := app.Save(dpRec); err != nil {
		t.Fatalf("seed dns_provider: %v", err)
	}
	fsCol, _ := app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	fsRec := core.NewRecord(fsCol)
	fsRec.Set("name", "vps-hk")
	fsRec.Set("server_addr", "198.51.100.20")
	fsRec.Set("server_port", 7000)
	fsRec.Set("auth_method", "token")
	fsRec.Set("auth_secret", frpSecID)
	fsRec.Set("transport", `{"protocol":"tcp"}`)
	fsRec.Set("enabled", false)
	fsRec.Set("status", "error")
	fsRec.Set("last_error", "dial https://admin:"+secretCanaries[0]+"@198.51.100.20:7000/auth?token="+secretCanaries[0]+" failed")
	fsRec.Set("applied", fmt.Sprintf(`{"name":"vps-hk","server_addr":"198.51.100.20","server_port":7000,"auth_method":"token","auth_secret":%q,"auth_config":{},"transport":{"protocol":"tcp"},"log_config":{"level":"info","max_days":3},"metadatas":{},"enabled":false,"auto_start":false}`, frpSecID))
	fsRec.Set("pending_delete", false)
	if err := app.Save(fsRec); err != nil {
		t.Fatalf("seed frp_server: %v", err)
	}
	fpCol, _ := app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	fpRec := core.NewRecord(fpCol)
	fpRec.Set("server", fsRec.Id)
	fpRec.Set("name", "nas-https")
	fpRec.Set("proxy_type", "https")
	fpRec.Set("local_ip", "127.0.0.1")
	fpRec.Set("local_port", 18443)
	fpRec.Set("custom_domains", `["nas.example.com"]`)
	fpRec.Set("enabled", true)
	fpRec.Set("boot_status", "online")
	fpRec.Set("applied", `{"name":"nas-https","proxy_type":"https","local_ip":"127.0.0.1","local_port":18443,"remote_port":0,"custom_domains":["nas.example.com"],"transport":{},"plugin":{},"allow_users":[],"health_check":{},"options":{},"enabled":true}`)
	fpRec.Set("pending_delete", false)
	if err := app.Save(fpRec); err != nil {
		t.Fatalf("seed frp_proxy: %v", err)
	}
	svcCol, _ := app.FindCollectionByNameOrId(collections.CollectionServices)
	svcRec := core.NewRecord(svcCol)
	svcRec.Set("name", "nas-ui")
	svcRec.Set("scheme", "http")
	svcRec.Set("host", "192.168.1.20")
	svcRec.Set("port", 8080)
	if err := app.Save(svcRec); err != nil {
		t.Fatalf("seed service: %v", err)
	}
	expCol, _ := app.FindCollectionByNameOrId(collections.CollectionExposures)
	expRec := core.NewRecord(expCol)
	expRec.Set("service", svcRec.Id)
	expRec.Set("hostname", "nas.example.com")
	expRec.Set("strategy", "frp")
	expRec.Set("resolved_strategy", "frp")
	expRec.Set("tls_mode", "acme")
	expRec.Set("access", "basic_auth")
	expRec.Set("basic_auth", basicSecID)
	expRec.Set("frp_server", fsRec.Id)
	expRec.Set("dns_provider", dpRec.Id)
	expRec.Set("dns_zone", "example.com")
	expRec.Set("enabled", true)
	expRec.Set("status", "active")
	expRec.Set("status_detail", `{"checked_at":"2026-12-12T10:00:00Z","certificate":{"status":"ok"},"ingress":{"status":"ok"},"tunnel":{"status":"ok"},"dns":{"status":"ok"}}`)
	if err := app.Save(expRec); err != nil {
		t.Fatalf("seed exposure: %v", err)
	}

	// 3. 启动真实 httptest 服务端并通过管理员接口创建 MCP token
	httpSrv := httptest.NewServer(mux)
	defer httpSrv.Close()

	createBody, _ := json.Marshal(map[string]any{
		"name":                     "sdk-e2e-client",
		"categories":               mcp.AllCategories,
		"acknowledge_data_sharing": true,
	})
	req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/mcp/tokens", bytes.NewReader(createBody))
	req.Header.Set("Authorization", "Bearer "+adminTok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpSrv.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/mcp/tokens failed: err=%v status=%v", err, resp)
	}
	var createdTok mcp.CreateTokenResult
	_ = json.NewDecoder(resp.Body).Decode(&createdTok)
	_ = resp.Body.Close()

	// 4. 记录业务表调用前快照，并激活服务端零出站哨兵
	beforeSnap := snapshotBusinessCollections(t, app)
	traceMu.Lock()
	traceActive = true
	traceMu.Unlock()

	// 5. 启动 stdio.Bridge + 官方 Go SDK MCP Client 经内存管道端到端通信（§7 #8）
	bridge, err := stdio.NewBridge(stdio.BridgeConfig{
		ServerURL: httpSrv.URL,
		Token:     createdTok.PlaintextToken,
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	runCtx, cancelRun := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelRun()

	srvErrCh := make(chan error, 1)
	go func() {
		err := bridge.Run(runCtx, &sdkmcp.IOTransport{Reader: c2sR, Writer: s2cW})
		_ = c2sR.Close()
		_ = s2cW.Close()
		srvErrCh <- err
	}()

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "e2e-test-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(runCtx, &sdkmcp.IOTransport{Reader: s2cR, Writer: c2sW}, nil)
	if err != nil {
		t.Fatalf("official SDK client Connect: %v", err)
	}
	defer session.Close()

	// 5a. ListTools 必须返回 15 个只读工具（含 M7 get_inbound_traffic）
	toolsList, err := session.ListTools(runCtx, nil)
	if err != nil {
		t.Fatalf("client ListTools: %v", err)
	}
	if len(toolsList.Tools) != 15 {
		t.Fatalf("expected 15 tools from official SDK client, got %d", len(toolsList.Tools))
	}
	for _, tl := range toolsList.Tools {
		if tl.Annotations == nil || !tl.Annotations.ReadOnlyHint || tl.Annotations.DestructiveHint == nil || *tl.Annotations.DestructiveHint {
			t.Fatalf("tool %q missing readOnlyHint=true / destructiveHint=false: %+v", tl.Name, tl.Annotations)
		}
	}

	// 5b. 逐个调用全部 14 个工具，校验结果结构与零密钥明文泄露
	toolCalls := []struct {
		name  string
		args  map[string]any
		check func(t *testing.T, body string, parsed map[string]any)
	}{
		{
			name: "get_network_profile",
			args: map[string]any{},
			check: func(t *testing.T, _ string, m map[string]any) {
				if m["nat_type"] != "double_nat" {
					t.Fatalf("get_network_profile nat_type=%v", m["nat_type"])
				}
			},
		},
		{
			name: "list_network_reports",
			args: map[string]any{"limit": 10},
			check: func(t *testing.T, _ string, m map[string]any) {
				items, _ := m["items"].([]any)
				if len(items) != 1 {
					t.Fatalf("list_network_reports len=%d", len(items))
				}
			},
		},
		{
			name: "get_link_status",
			args: map[string]any{},
			check: func(t *testing.T, _ string, m map[string]any) {
				targets, _ := m["targets"].([]any)
				if len(targets) != 1 {
					t.Fatalf("get_link_status targets len=%d", len(targets))
				}
			},
		},
		{
			name: "get_link_samples",
			args: map[string]any{"target_id": ltRec.Id, "path": "direct"},
			check: func(t *testing.T, _ string, m map[string]any) {
				if m["target"] != ltRec.Id {
					t.Fatalf("get_link_samples target=%v, want %s", m["target"], ltRec.Id)
				}
			},
		},
		{
			name: "get_traffic_summary",
			args: map[string]any{},
			check: func(t *testing.T, _ string, m map[string]any) {
				if m["instance_name"] != "sample-mihomo" {
					t.Fatalf("get_traffic_summary instance_name=%v", m["instance_name"])
				}
			},
		},
		{
			name: "get_traffic_top",
			args: map[string]any{"dimension": "device", "limit": 10},
			check: func(t *testing.T, body string, m map[string]any) {
				if !strings.Contains(body, "Workstation-42") {
					t.Fatalf("get_traffic_top(device) should enrich device name from inventory, got: %s", body)
				}
			},
		},
		{
			name: "get_traffic_trend",
			args: map[string]any{},
			check: func(t *testing.T, _ string, m map[string]any) {
				if _, ok := m["bucket_minutes"]; !ok {
					t.Fatalf("get_traffic_trend missing bucket_minutes: %+v", m)
				}
			},
		},
		{
			name: "get_inbound_traffic",
			args: map[string]any{"scope": "exposure", "limit": 20},
			check: func(t *testing.T, _ string, m map[string]any) {
				if m["scope"] != "exposure" {
					t.Fatalf("get_inbound_traffic scope=%v, want exposure", m["scope"])
				}
				if _, ok := m["items"]; !ok {
					t.Fatalf("get_inbound_traffic missing items: %+v", m)
				}
			},
		},
		{
			name: "get_inbound_traffic",
			args: map[string]any{"scope": "route", "limit": 20},
			check: func(t *testing.T, _ string, m map[string]any) {
				if m["scope"] != "route" {
					t.Fatalf("get_inbound_traffic scope=%v, want route", m["scope"])
				}
			},
		},
		{
			name: "get_inbound_traffic",
			args: map[string]any{"scope": "tunnel", "limit": 20},
			check: func(t *testing.T, _ string, m map[string]any) {
				if m["scope"] != "tunnel" {
					t.Fatalf("get_inbound_traffic scope=%v, want tunnel", m["scope"])
				}
			},
		},
		{
			name: "list_devices",
			args: map[string]any{"limit": 20},
			check: func(t *testing.T, body string, m map[string]any) {
				items, _ := m["items"].([]any)
				if len(items) != 2 || strings.Contains(body, "adapter_config") {
					t.Fatalf("list_devices len=%d body=%s", len(items), body)
				}
			},
		},
		{
			name: "get_device",
			args: map[string]any{"device_id": laptopRec.Id, "observations_limit": 10},
			check: func(t *testing.T, _ string, m map[string]any) {
				obs, _ := m["observations"].([]any)
				if len(obs) != 1 {
					t.Fatalf("get_device observations len=%d", len(obs))
				}
			},
		},
		{
			name: "get_topology",
			args: map[string]any{},
			check: func(t *testing.T, body string, _ map[string]any) {
				if !strings.Contains(body, "Home-ONT") {
					t.Fatalf("get_topology missing stored ONT node: %s", body)
				}
			},
		},
		{
			name: "list_exposures",
			args: map[string]any{"limit": 10},
			check: func(t *testing.T, body string, m map[string]any) {
				items, _ := m["items"].([]any)
				if len(items) != 1 || strings.Contains(body, basicSecID) {
					t.Fatalf("list_exposures len=%d body=%s", len(items), body)
				}
			},
		},
		{
			name: "get_exposure",
			args: map[string]any{"exposure_id": expRec.Id},
			check: func(t *testing.T, _ string, m map[string]any) {
				if m["hostname"] != "nas.example.com" || m["status_detail"] == nil {
					t.Fatalf("get_exposure unexpected payload: %+v", m)
				}
			},
		},
		{
			name: "get_tunnel_status",
			args: map[string]any{},
			check: func(t *testing.T, body string, m map[string]any) {
				srvs, _ := m["servers"].([]any)
				pxs, _ := m["proxies"].([]any)
				if len(srvs) != 1 || len(pxs) != 1 {
					t.Fatalf("get_tunnel_status servers=%d proxies=%d", len(srvs), len(pxs))
				}
				px0, _ := pxs[0].(map[string]any)
				if px0["status"] != "online" {
					t.Fatalf("get_tunnel_status proxy status=%v, want online", px0["status"])
				}
				srv0, _ := srvs[0].(map[string]any)
				if srv0["online_proxy_count"] != float64(1) {
					t.Fatalf("get_tunnel_status server online_proxy_count=%v, want 1", srv0["online_proxy_count"])
				}
				if strings.Contains(body, frpSecID) {
					t.Fatalf("get_tunnel_status must not expose auth_secret ID: %s", body)
				}
			},
		},
		{
			name: "list_audit_logs",
			args: map[string]any{"module": "mcp", "limit": 50},
			check: func(t *testing.T, _ string, m map[string]any) {
				items, _ := m["items"].([]any)
				if len(items) == 0 {
					t.Fatalf("list_audit_logs expected recorded mcp audit entries")
				}
			},
		},
	}

	for _, tc := range toolCalls {
		res, callErr := session.CallTool(runCtx, &sdkmcp.CallToolParams{
			Name:      tc.name,
			Arguments: tc.args,
		})
		if callErr != nil {
			t.Fatalf("CallTool(%s) protocol error: %v", tc.name, callErr)
		}
		if res.IsError {
			t.Fatalf("CallTool(%s) returned IsError=true: %+v", tc.name, res.Content)
		}
		if len(res.Content) == 0 {
			t.Fatalf("CallTool(%s) returned empty content", tc.name)
		}
		txt, ok := res.Content[0].(*sdkmcp.TextContent)
		if !ok {
			t.Fatalf("CallTool(%s) content[0] is not TextContent: %T", tc.name, res.Content[0])
		}
		// D9：断言全部预置 Secret 与明文 token 均未泄露
		for _, canary := range append(secretCanaries, createdTok.PlaintextToken, adminTok) {
			if strings.Contains(txt.Text, canary) {
				t.Fatalf("D9 violation: tool %q leaked secret canary %q in output: %s", tc.name, canary, txt.Text)
			}
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(txt.Text), &parsed); err != nil {
			t.Fatalf("CallTool(%s) output is not JSON object: %v (raw=%s)", tc.name, err, txt.Text)
		}
		tc.check(t, txt.Text, parsed)
	}

	// 6. 关闭客户端并验证服务端零出站（D3c）与业务数据库字节级不变（§7 #3）
	_ = session.Close()
	_ = c2sW.Close()
	<-srvErrCh

	traceMu.Lock()
	traceActive = false
	gotOutbound := append([]netx.TraceEvent(nil), outbound...)
	traceMu.Unlock()
	if len(gotOutbound) != 0 {
		t.Fatalf("D3(c) violation: expected 0 outbound network events during all 14 MCP tool calls, got %d: %+v", len(gotOutbound), gotOutbound)
	}

	afterSnap := snapshotBusinessCollections(t, app)
	if !reflect.DeepEqual(beforeSnap, afterSnap) {
		for col, beforeJSON := range beforeSnap {
			if afterSnap[col] != beforeJSON {
				t.Fatalf("§7 #3 violation: business collection %q changed during read-only MCP tool calls!\nbefore=%s\nafter=%s", col, beforeJSON, afterSnap[col])
			}
		}
		t.Fatalf("§7 #3 violation: business collection set changed during read-only MCP tool calls")
	}
}

// TestMCPListNetworkReportsSanitizesTypedProfileSlices 验证 mcpDiagnosticsAdapter.ListNetworkReports 返回的
// 带类型切片（[]netdiag.ExposurePath 与 []netdiag.Recommendation）同样经过统一 JSON 归一与递归脱敏。
func TestMCPListNetworkReportsSanitizesTypedProfileSlices(t *testing.T) {
	t.Parallel()
	app, svcs, _, mux, _, _ := setupFullMCPServerEnv(t, nil)

	syntheticPEM := "-----BEGIN " + "PRIVATE KEY-----\nADAPTER_PEM_SECRET_771\n-----END " + "PRIVATE KEY-----"
	ndCol, err := app.FindCollectionByNameOrId(collections.CollectionNetdiagReports)
	if err != nil {
		t.Fatalf("find netdiag_reports: %v", err)
	}
	ndRec := core.NewRecord(ndCol)
	ndRec.Set("nat_type", "double_nat")
	ndRec.Set("has_public_ipv4", false)
	ndRec.Set("has_ipv6", true)
	ndRec.Set("trigger", "manual")
	ndRec.Set("duration_ms", 120)
	profileJSON, _ := json.Marshal(netdiag.Profile{
		GeneratedAt: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
		Trigger:     "manual",
		DurationMS:  120,
		ExposurePaths: []netdiag.ExposurePath{
			{
				Path:       "frp",
				Available:  false,
				ReasonCode: "auth_failed",
				Reason:     "upstream https://admin:ADAPTER_PATH_PASS_772@example.com/hook?token=ADAPTER_PATH_Q_773 " + syntheticPEM,
			},
		},
		Recommendations: []netdiag.Recommendation{
			{
				Code:     "custom_check",
				Severity: "warn",
				Params: map[string]string{
					"password": "ADAPTER_REC_PASS_774",
					"detail":   "check omn_sub_ADAPTER_REC_TOK_775566 and Bearer ADAPTER_REC_BEARER_776677",
				},
			},
		},
	})
	ndRec.Set("report_json", string(profileJSON))
	if err := app.Save(ndRec); err != nil {
		t.Fatalf("save netdiag_report: %v", err)
	}

	created, err := svcs.MCP.CreateToken(context.Background(), "admin", "127.0.0.1", mcp.CreateTokenInput{
		Name:                   "adapter-typed-redact",
		Categories:             []string{mcp.CategoryDiagnostics},
		AcknowledgeDataSharing: true,
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/mcp/v1/tools/list_network_reports/call", strings.NewReader(`{"limit":5}`))
	req.Header.Set("Authorization", "Bearer "+created.PlaintextToken)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list_network_reports = %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, sentinel := range []string{
		"ADAPTER_PEM_SECRET_771",
		"ADAPTER_PATH_PASS_772",
		"ADAPTER_PATH_Q_773",
		"ADAPTER_REC_PASS_774",
		"ADAPTER_REC_TOK_775566",
		"ADAPTER_REC_BEARER_776677",
	} {
		if strings.Contains(body, sentinel) {
			t.Fatalf("list_network_reports leaked sentinel %q from typed profile slices: %s", sentinel, body)
		}
	}
}
