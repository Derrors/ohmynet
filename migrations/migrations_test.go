package migrations_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/collections"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

func newTestApp(t *testing.T) core.App {
	t.Helper()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap app: %v", err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })
	return app
}

// downCountThroughPrefix 计算从最新迁移回退至指定前缀（含该迁移）所需的步数，避免新增迁移时硬编码步数失效。
func downCountThroughPrefix(t *testing.T, prefix string) int {
	t.Helper()
	items := core.AppMigrations.Items()
	for i, item := range items {
		if strings.HasPrefix(item.File, prefix) {
			return len(items) - i
		}
	}
	t.Fatalf("migration with prefix %q not found", prefix)
	return 0
}

func TestInitialCollectionsMigration(t *testing.T) {
	t.Parallel()
	app := newTestApp(t)

	// 验证 users 集合已收紧规则且包含 role 字段。
	users, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatalf("find users collection: %v", err)
	}
	if users.CreateRule != nil || users.ListRule != nil || users.ViewRule != nil || users.UpdateRule != nil || users.DeleteRule != nil {
		t.Fatalf("expected users API rules to be nil (superuser only)")
	}
	if users.Fields.GetByName("role") == nil {
		t.Fatalf("expected role field on users collection")
	}
	if users.PasswordAuth.Enabled {
		t.Fatalf("expected native PasswordAuth on users collection to be disabled")
	}
	if users.AuthToken.Duration != 86400 {
		t.Fatalf("expected users AuthToken.Duration = 86400, got %d", users.AuthToken.Duration)
	}

	// 验证 secrets 集合与规则。
	secrets, err := app.FindCollectionByNameOrId(collections.CollectionSecrets)
	if err != nil {
		t.Fatalf("find secrets collection: %v", err)
	}
	if secrets.ListRule != nil || secrets.ViewRule != nil || secrets.CreateRule != nil || secrets.UpdateRule != nil || secrets.DeleteRule != nil {
		t.Fatalf("expected secrets API rules to be nil (superuser only)")
	}
	for _, field := range []string{"name", "kind", "description", "ciphertext", "nonce", "key_version", "created", "updated"} {
		if secrets.Fields.GetByName(field) == nil {
			t.Fatalf("missing secrets field %q", field)
		}
	}

	// 验证 audit_logs 集合与规则。
	auditCol, err := app.FindCollectionByNameOrId(collections.CollectionAuditLogs)
	if err != nil {
		t.Fatalf("find audit_logs collection: %v", err)
	}
	if auditCol.UpdateRule != nil || auditCol.DeleteRule != nil {
		t.Fatalf("expected audit_logs update/delete rules to be nil")
	}
	for _, field := range []string{"time", "actor", "action", "target", "result", "detail", "ip"} {
		if auditCol.Fields.GetByName(field) == nil {
			t.Fatalf("missing audit_logs field %q", field)
		}
	}

	// 验证 snapshots 集合与字段。
	snapCol, err := app.FindCollectionByNameOrId(collections.CollectionSnapshots)
	if err != nil {
		t.Fatalf("find snapshots collection: %v", err)
	}
	for _, field := range []string{"module", "target", "content", "content_hash", "parent", "created_by", "applied_at", "note"} {
		if snapCol.Fields.GetByName(field) == nil {
			t.Fatalf("missing snapshots field %q", field)
		}
	}

	// 验证初始集合（网络诊断、DDNS、mihomo 实例）及其 API 规则均为 nil。
	customCollections := map[string][]string{
		collections.CollectionNetdiagReports:  {"report_json", "nat_type", "has_public_ipv4", "has_ipv6", "trigger", "duration_ms", "error", "created", "updated"},
		collections.CollectionDNSProviders:    {"name", "type", "credential", "enabled", "created", "updated"},
		collections.CollectionIPSources:       {"name", "kind", "family", "params", "created", "updated"},
		collections.CollectionDNSRecords:      {"provider", "zone", "name", "type", "source", "ttl", "proxied", "owned_by", "enabled", "verify_ns", "last_ip", "last_sync", "last_error", "remote_id", "next_retry_at", "fail_count", "created", "updated"},
		collections.CollectionMihomoInstances: {"name", "controller_url", "secret", "config_path", "enabled", "collect_traffic", "created", "updated"},
	}
	for colName, fields := range customCollections {
		col, err := app.FindCollectionByNameOrId(colName)
		if err != nil {
			t.Fatalf("find %s collection: %v", colName, err)
		}
		if col.ListRule != nil || col.ViewRule != nil || col.CreateRule != nil || col.UpdateRule != nil || col.DeleteRule != nil {
			t.Fatalf("expected %s API rules to be nil (custom API only)", colName)
		}
		for _, field := range fields {
			if col.Fields.GetByName(field) == nil {
				t.Fatalf("missing %s field %q", colName, field)
			}
		}
	}

	// 验证 dns_records (provider, zone, name, type) 唯一约束。
	recCol, _ := app.FindCollectionByNameOrId(collections.CollectionDNSRecords)
	r1 := core.NewRecord(recCol)
	r1.Set("provider", "p1")
	r1.Set("zone", "example.com")
	r1.Set("name", "nas.example.com")
	r1.Set("type", "AAAA")
	r1.Set("source", "s1")
	r1.Set("ttl", 300)
	if err := app.Save(r1); err != nil {
		t.Fatalf("save first dns_record: %v", err)
	}
	r2 := core.NewRecord(recCol)
	r2.Set("provider", "p1")
	r2.Set("zone", "example.com")
	r2.Set("name", "nas.example.com")
	r2.Set("type", "AAAA")
	r2.Set("source", "s2")
	r2.Set("ttl", 300)
	if err := app.Save(r2); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate (provider, zone, name, type)")
	}

	// 验证 mihomo_instances name 唯一约束。
	mihomoCol, _ := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	m1 := core.NewRecord(mihomoCol)
	m1.Set("name", "home-mihomo")
	m1.Set("controller_url", "http://127.0.0.1:9090")
	m1.Set("enabled", true)
	m1.Set("collect_traffic", true)
	if err := app.Save(m1); err != nil {
		t.Fatalf("save first mihomo_instance: %v", err)
	}
	m2 := core.NewRecord(mihomoCol)
	m2.Set("name", "home-mihomo")
	m2.Set("controller_url", "http://192.168.1.2:9090")
	if err := app.Save(m2); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate mihomo_instances name")
	}

	// 验证 devices 集合结构、全封闭 API 规则及非空 MAC 唯一索引。
	devCol, err := app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		t.Fatalf("devices collection missing: %v", err)
	}
	if devCol.ListRule != nil || devCol.ViewRule != nil || devCol.CreateRule != nil || devCol.UpdateRule != nil || devCol.DeleteRule != nil {
		t.Fatalf("expected devices API rules to be locked (nil)")
	}
	for _, fieldName := range []string{"name", "kind", "mac", "ips", "vendor", "adapter", "capabilities", "last_seen", "notes", "site"} {
		if devCol.Fields.GetByName(fieldName) == nil {
			t.Fatalf("devices collection missing expected field %q", fieldName)
		}
	}
	// 允许多个空 MAC 记录，拒绝重复非空 MAC
	d1 := core.NewRecord(devCol)
	d1.Set("name", "NoMAC-1")
	d1.Set("kind", "client")
	d1.Set("mac", "")
	if err := app.Save(d1); err != nil {
		t.Fatalf("save first empty-mac device: %v", err)
	}
	d2 := core.NewRecord(devCol)
	d2.Set("name", "NoMAC-2")
	d2.Set("kind", "client")
	d2.Set("mac", "")
	if err := app.Save(d2); err != nil {
		t.Fatalf("save second empty-mac device: %v", err)
	}
	d3 := core.NewRecord(devCol)
	d3.Set("name", "WithMAC-1")
	d3.Set("kind", "host")
	d3.Set("mac", "aa:bb:cc:dd:ee:01")
	if err := app.Save(d3); err != nil {
		t.Fatalf("save first non-empty mac device: %v", err)
	}
	d4 := core.NewRecord(devCol)
	d4.Set("name", "WithMAC-Dup")
	d4.Set("kind", "host")
	d4.Set("mac", "aa:bb:cc:dd:ee:01")
	if err := app.Save(d4); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate non-empty device mac")
	}

	// 验证 frp_servers / frp_proxies / frp_visitors 集合、字段清单、唯一索引及 mihomo_instances.auto_apply_owned。
	if mihomoCol.Fields.GetByName("auto_apply_owned") == nil {
		t.Fatalf("mihomo_instances collection missing expected field auto_apply_owned")
	}
	frpSrvCol, err := app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		t.Fatalf("frp_servers collection missing: %v", err)
	}
	if frpSrvCol.ListRule != nil || frpSrvCol.ViewRule != nil || frpSrvCol.CreateRule != nil || frpSrvCol.UpdateRule != nil || frpSrvCol.DeleteRule != nil {
		t.Fatalf("expected frp_servers API rules to be locked (nil)")
	}
	for _, fieldName := range []string{
		"name", "server_addr", "server_port", "user", "auth_method", "auth_secret", "auth_config",
		"transport", "log_config", "metadatas", "tls_client_key", "tls_client_cert", "tls_trusted_ca",
		"description", "enabled", "auto_start", "status", "last_error", "resolved_ips", "resolved_at", "bound_local_ip",
	} {
		if frpSrvCol.Fields.GetByName(fieldName) == nil {
			t.Fatalf("frp_servers collection missing expected field %q", fieldName)
		}
	}
	fs1 := core.NewRecord(frpSrvCol)
	fs1.Set("name", "vps-alpha")
	fs1.Set("server_addr", "198.51.100.10")
	fs1.Set("server_port", 7000)
	fs1.Set("auth_method", "token")
	if err := app.Save(fs1); err != nil {
		t.Fatalf("save first frp_server: %v", err)
	}
	fs2 := core.NewRecord(frpSrvCol)
	fs2.Set("name", "vps-alpha")
	fs2.Set("server_addr", "198.51.100.11")
	fs2.Set("server_port", 7000)
	fs2.Set("auth_method", "token")
	if err := app.Save(fs2); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate frp_servers name")
	}

	frpProxyCol, err := app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		t.Fatalf("frp_proxies collection missing: %v", err)
	}
	for _, fieldName := range []string{
		"server", "name", "proxy_type", "local_ip", "local_port", "remote_port", "subdomain",
		"custom_domains", "transport", "plugin", "secret_key", "http_password", "plugin_password", "plugin_tls_key",
		"allow_users", "health_check", "options", "description", "enabled", "boot_status", "last_error", "owned_by",
	} {
		if frpProxyCol.Fields.GetByName(fieldName) == nil {
			t.Fatalf("frp_proxies collection missing expected field %q", fieldName)
		}
	}
	fp1 := core.NewRecord(frpProxyCol)
	fp1.Set("server", fs1.Id)
	fp1.Set("name", "ssh")
	fp1.Set("proxy_type", "tcp")
	if err := app.Save(fp1); err != nil {
		t.Fatalf("save first frp_proxy: %v", err)
	}
	fp2 := core.NewRecord(frpProxyCol)
	fp2.Set("server", fs1.Id)
	fp2.Set("name", "ssh")
	fp2.Set("proxy_type", "tcp")
	if err := app.Save(fp2); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate frp_proxies (server, name)")
	}

	frpVisitorCol, err := app.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
	if err != nil {
		t.Fatalf("frp_visitors collection missing: %v", err)
	}
	for _, fieldName := range []string{
		"server", "name", "visitor_type", "server_name", "server_user", "secret_key", "bind_addr",
		"bind_port", "keep_tunnel_open", "fallback_to", "fallback_timeout_ms", "transport", "description", "enabled",
	} {
		if frpVisitorCol.Fields.GetByName(fieldName) == nil {
			t.Fatalf("frp_visitors collection missing expected field %q", fieldName)
		}
	}
	fv1 := core.NewRecord(frpVisitorCol)
	fv1.Set("server", fs1.Id)
	fv1.Set("name", "nas-stcp")
	fv1.Set("visitor_type", "stcp")
	fv1.Set("server_name", "nas-priv")
	if err := app.Save(fv1); err != nil {
		t.Fatalf("save first frp_visitor: %v", err)
	}
	fv2 := core.NewRecord(frpVisitorCol)
	fv2.Set("server", fs1.Id)
	fv2.Set("name", "nas-stcp")
	fv2.Set("visitor_type", "stcp")
	fv2.Set("server_name", "nas-priv")
	if err := app.Save(fv2); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate frp_visitors (server, name)")
	}

	// 验证 agents、agent_frps_configs 与 frp_servers.agent 关联字段及唯一索引。
	agentsCol, err := app.FindCollectionByNameOrId(collections.CollectionAgents)
	if err != nil {
		t.Fatalf("agents collection missing: %v", err)
	}
	for _, fieldName := range []string{
		"name", "url", "spki_sha256", "token", "pending_token", "enabled",
		"status", "last_error", "last_seen", "version", "frp_version",
		"capabilities", "public_ips", "resolved_ips", "resolved_at",
		"allow_private_probe_targets", "frps_ca_cert_pem", "frps_ca_changed_at", "last_frps_status",
	} {
		if agentsCol.Fields.GetByName(fieldName) == nil {
			t.Fatalf("agents collection missing expected field %q", fieldName)
		}
	}
	ag1 := core.NewRecord(agentsCol)
	ag1.Set("name", "vps-test-1")
	ag1.Set("url", "https://198.51.100.10:9443")
	ag1.Set("spki_sha256", "sha256:0000000000000000000000000000000000000000000000000000000000000000")
	if err := app.Save(ag1); err != nil {
		t.Fatalf("save first agent: %v", err)
	}
	ag2 := core.NewRecord(agentsCol)
	ag2.Set("name", "vps-test-1")
	ag2.Set("url", "https://198.51.100.11:9443")
	ag2.Set("spki_sha256", "sha256:1111111111111111111111111111111111111111111111111111111111111111")
	if err := app.Save(ag2); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate agents name")
	}

	agCfgCol, err := app.FindCollectionByNameOrId(collections.CollectionAgentFRPSConfigs)
	if err != nil {
		t.Fatalf("agent_frps_configs collection missing: %v", err)
	}
	for _, fieldName := range []string{"agent", "config", "auth_token", "applied_version", "last_applied_at"} {
		if agCfgCol.Fields.GetByName(fieldName) == nil {
			t.Fatalf("agent_frps_configs collection missing expected field %q", fieldName)
		}
	}
	ac1 := core.NewRecord(agCfgCol)
	ac1.Set("agent", ag1.Id)
	ac1.Set("config", `{"bind_port":7000}`)
	if err := app.Save(ac1); err != nil {
		t.Fatalf("save first agent_frps_config: %v", err)
	}
	ac2 := core.NewRecord(agCfgCol)
	ac2.Set("agent", ag1.Id)
	ac2.Set("config", `{"bind_port":7001}`)
	if err := app.Save(ac2); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate agent_frps_configs agent")
	}

	if frpSrvCol.Fields.GetByName("agent") == nil {
		t.Fatalf("frp_servers collection missing expected agent-link field %q", "agent")
	}

	// 验证 dns_providers.zones、ip_sources.owned_by、services、exposures、exposure_jobs 及唯一索引。
	dnsProvCol, err := app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	if err != nil {
		t.Fatalf("dns_providers collection missing: %v", err)
	}
	if dnsProvCol.Fields.GetByName("zones") == nil {
		t.Fatalf("dns_providers collection missing expected owned-exposure field %q", "zones")
	}
	ipSrcCol, err := app.FindCollectionByNameOrId(collections.CollectionIPSources)
	if err != nil {
		t.Fatalf("ip_sources collection missing: %v", err)
	}
	if ipSrcCol.Fields.GetByName("owned_by") == nil {
		t.Fatalf("ip_sources collection missing expected owned-exposure field %q", "owned_by")
	}

	svcCol, err := app.FindCollectionByNameOrId(collections.CollectionServices)
	if err != nil {
		t.Fatalf("services collection missing: %v", err)
	}
	for _, fieldName := range []string{"name", "device", "scheme", "host", "port", "upstream_tls_skip_verify", "note"} {
		if svcCol.Fields.GetByName(fieldName) == nil {
			t.Fatalf("services collection missing expected field %q", fieldName)
		}
	}
	sv1 := core.NewRecord(svcCol)
	sv1.Set("name", "nas-web")
	sv1.Set("scheme", "http")
	sv1.Set("host", "192.0.2.10")
	sv1.Set("port", 5000)
	if err := app.Save(sv1); err != nil {
		t.Fatalf("save first service: %v", err)
	}
	sv2 := core.NewRecord(svcCol)
	sv2.Set("name", "nas-web")
	sv2.Set("scheme", "http")
	sv2.Set("host", "192.0.2.11")
	sv2.Set("port", 5001)
	if err := app.Save(sv2); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate services name")
	}

	expCol, err := app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		t.Fatalf("exposures collection missing: %v", err)
	}
	for _, fieldName := range []string{
		"service", "hostname", "strategy", "resolved_strategy", "resolve_reason",
		"tls_mode", "access", "basic_auth", "allow_admin_ui",
		"frp_server", "frp_public_ipv4", "frp_public_ipv6", "frp_enable_ipv6",
		"frp_vhost_https_port", "frp_vhost_http_port", "ipv6_port", "ipv6_ip_source",
		"dns_provider", "dns_zone", "dns_ttl", "dns_proxied", "acme_account",
		"mihomo_link", "enabled", "status", "status_detail",
		"last_applied_at", "last_error", "plan_fingerprint",
	} {
		if expCol.Fields.GetByName(fieldName) == nil {
			t.Fatalf("exposures collection missing expected field %q", fieldName)
		}
	}
	ex1 := core.NewRecord(expCol)
	ex1.Set("service", sv1.Id)
	ex1.Set("hostname", "nas.example.com")
	ex1.Set("strategy", "frp")
	ex1.Set("tls_mode", "acme")
	ex1.Set("access", "public")
	ex1.Set("dns_provider", "prov1")
	ex1.Set("status", "draft")
	if err := app.Save(ex1); err != nil {
		t.Fatalf("save first exposure: %v", err)
	}
	ex2 := core.NewRecord(expCol)
	ex2.Set("service", sv1.Id)
	ex2.Set("hostname", "nas.example.com")
	ex2.Set("strategy", "frp")
	ex2.Set("tls_mode", "acme")
	ex2.Set("access", "public")
	ex2.Set("dns_provider", "prov1")
	ex2.Set("status", "draft")
	if err := app.Save(ex2); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate exposures hostname")
	}

	jobCol, err := app.FindCollectionByNameOrId(collections.CollectionExposureJobs)
	if err != nil {
		t.Fatalf("exposure_jobs collection missing: %v", err)
	}
	for _, fieldName := range []string{"exposure", "plan_id", "action", "status", "result_json", "error", "actor", "started_at", "finished_at"} {
		if jobCol.Fields.GetByName(fieldName) == nil {
			t.Fatalf("exposure_jobs collection missing expected field %q", fieldName)
		}
	}

	// 验证代理与设备发现集合及 proxy_instance_settings 拆分结果
	if col, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances); err != nil {
		t.Fatalf("mihomo_instances collection missing: %v", err)
	} else {
		for _, f := range []string{"proxy_mode", "auto_apply_subscriptions", "last_proxy_apply_sha256", "last_proxy_apply_state", "speedtest_url", "proxy_import_layout"} {
			if col.Fields.GetByName(f) != nil {
				t.Fatalf("mihomo_instances should no longer contain migrated proxy field %q", f)
			}
		}
	}
	if col, err := app.FindCollectionByNameOrId(collections.CollectionProxyInstanceSettings); err != nil {
		t.Fatalf("proxy_instance_settings collection missing: %v", err)
	} else {
		for _, f := range []string{"instance", "proxy_mode", "auto_apply_subscriptions", "speedtest_url", "import_layout", "last_apply_state", "last_apply_sha256", "created", "updated"} {
			if col.Fields.GetByName(f) == nil {
				t.Fatalf("proxy_instance_settings missing field %q", f)
			}
		}
		if col.ListRule != nil || col.ViewRule != nil || col.CreateRule != nil || col.UpdateRule != nil || col.DeleteRule != nil {
			t.Fatalf("proxy_instance_settings must keep all API rules closed (nil)")
		}
	}
	for _, colName := range []string{
		collections.CollectionProxySources,
		collections.CollectionProxySnapshots,
		collections.CollectionProxyNodesManual,
		collections.CollectionProxyGroups,
		collections.CollectionProxyRuleProviders,
		collections.CollectionProxyRules,
		collections.CollectionProxyImports,
		collections.CollectionProxyDeviceSubscriptions,
		collections.CollectionProxyInstanceSettings,
		collections.CollectionDeviceObservations,
		collections.CollectionDeviceIgnoredMACs,
	} {
		if _, err := app.FindCollectionByNameOrId(colName); err != nil {
			t.Fatalf("expected proxy/device collection %s: %v", colName, err)
		}
	}

	// 验证设备发现与适配器迁移（1700000012）为 devices 新增的字段
	if col, err := app.FindCollectionByNameOrId(collections.CollectionDevices); err != nil {
		t.Fatalf("devices collection missing: %v", err)
	} else {
		for _, f := range []string{"source", "confirmed", "alias_macs", "discovered_ips", "hostname", "hostname_source", "mac_randomized", "first_seen", "vendor_source", "adapter_config", "adapter_status"} {
			if col.Fields.GetByName(f) == nil {
				t.Fatalf("devices missing discovery/adapter field %q", f)
			}
		}
	}

	// 验证链路诊断集合（1700000013）：字段、nil API 规则、零值写入与 hourly 唯一约束。
	linkCollections := map[string][]string{
		collections.CollectionLinkProbeTargets: {"name", "kind", "address", "query_name", "paths", "region", "frp_server", "allow_ssh_port", "enabled", "interval_sec", "sort", "created", "updated"},
		collections.CollectionLinkProbeSamples: {"target", "path", "at", "ok", "error_category", "dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "total_ms", "http_status", "remote_ip_family", "created"},
		collections.CollectionLinkProbeHourly:  {"target", "path", "hour", "count", "ok_count", "p50_ms", "p95_ms", "jitter_ms", "created", "updated"},
	}
	for colName, fields := range linkCollections {
		col, err := app.FindCollectionByNameOrId(colName)
		if err != nil {
			t.Fatalf("expected link diagnostics collection %s: %v", colName, err)
		}
		if col.ListRule != nil || col.ViewRule != nil || col.CreateRule != nil || col.UpdateRule != nil || col.DeleteRule != nil {
			t.Fatalf("expected %s API rules to be nil", colName)
		}
		for _, f := range fields {
			if col.Fields.GetByName(f) == nil {
				t.Fatalf("%s missing expected field %q", colName, f)
			}
		}
	}
	ltCol, _ := app.FindCollectionByNameOrId(collections.CollectionLinkProbeTargets)
	lt1 := core.NewRecord(ltCol)
	lt1.Set("name", "AliDNS")
	lt1.Set("kind", "dns")
	lt1.Set("address", "223.5.5.5")
	lt1.Set("paths", `["direct"]`)
	lt1.Set("region", "cn")
	lt1.Set("enabled", true)
	lt1.Set("interval_sec", 300)
	lt1.Set("sort", 0)
	if err := app.Save(lt1); err != nil {
		t.Fatalf("save link_probe_target: %v", err)
	}
	lsCol, _ := app.FindCollectionByNameOrId(collections.CollectionLinkProbeSamples)
	ls1 := core.NewRecord(lsCol)
	ls1.Set("target", lt1.Id)
	ls1.Set("path", "direct")
	ls1.Set("at", "2026-12-12 07:00:00.000Z")
	ls1.Set("ok", false)
	ls1.Set("error_category", "timeout")
	ls1.Set("dns_ms", 0)
	ls1.Set("connect_ms", 0)
	ls1.Set("tls_ms", 0)
	ls1.Set("ttfb_ms", 0)
	ls1.Set("total_ms", 3000)
	ls1.Set("http_status", 0)
	ls1.Set("remote_ip_family", 4)
	if err := app.Save(ls1); err != nil {
		t.Fatalf("save link_probe_sample with zero timings: %v", err)
	}
	lhCol, _ := app.FindCollectionByNameOrId(collections.CollectionLinkProbeHourly)
	lh1 := core.NewRecord(lhCol)
	lh1.Set("target", lt1.Id)
	lh1.Set("path", "direct")
	lh1.Set("hour", "2026-12-12 07:00:00.000Z")
	lh1.Set("count", 12)
	lh1.Set("ok_count", 11)
	lh1.Set("p50_ms", 18.5)
	lh1.Set("p95_ms", 42.0)
	lh1.Set("jitter_ms", 3.2)
	if err := app.Save(lh1); err != nil {
		t.Fatalf("save first link_probe_hourly: %v", err)
	}
	lh2 := core.NewRecord(lhCol)
	lh2.Set("target", lt1.Id)
	lh2.Set("path", "direct")
	lh2.Set("hour", "2026-12-12 07:00:00.000Z")
	lh2.Set("count", 1)
	lh2.Set("ok_count", 1)
	if err := app.Save(lh2); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate link_probe_hourly (target, path, hour)")
	}

	// 验证端口映射集合（1700000014）：字段、nil API 规则、唯一约束、lease=0 及 exposures 扩展字段。
	pmCol, err := app.FindCollectionByNameOrId(collections.CollectionPortMappings)
	if err != nil {
		t.Fatalf("expected port mapping collection %s: %v", collections.CollectionPortMappings, err)
	}
	if pmCol.ListRule != nil || pmCol.ViewRule != nil || pmCol.CreateRule != nil || pmCol.UpdateRule != nil || pmCol.DeleteRule != nil {
		t.Fatalf("expected port_mappings API rules to be nil")
	}
	for _, f := range []string{
		"owner", "igd_location_host", "service_type", "external_port", "protocol",
		"internal_client", "internal_port", "lease_seconds", "description", "status",
		"last_renewed_at", "expires_at", "last_error", "created", "updated",
	} {
		if pmCol.Fields.GetByName(f) == nil {
			t.Fatalf("port_mappings missing expected field %q", f)
		}
	}
	pm1 := core.NewRecord(pmCol)
	pm1.Set("owner", "exposure:exp1")
	pm1.Set("igd_location_host", "192.168.1.1")
	pm1.Set("service_type", "urn:schemas-upnp-org:service:WANIPConnection:1")
	pm1.Set("external_port", 18443)
	pm1.Set("protocol", "TCP")
	pm1.Set("internal_client", "192.168.1.10")
	pm1.Set("internal_port", 8443)
	pm1.Set("lease_seconds", 0) // 永久租期零值必须允许
	pm1.Set("description", "ohmynet:exp1")
	pm1.Set("status", "active")
	if err := app.Save(pm1); err != nil {
		t.Fatalf("save port_mapping with lease_seconds=0: %v", err)
	}
	pmDup := core.NewRecord(pmCol)
	pmDup.Set("owner", "exposure:exp2")
	pmDup.Set("igd_location_host", "192.168.1.1")
	pmDup.Set("external_port", 18443)
	pmDup.Set("protocol", "TCP")
	pmDup.Set("internal_client", "192.168.1.10")
	pmDup.Set("internal_port", 8443)
	pmDup.Set("status", "active")
	if err := app.Save(pmDup); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate port_mappings (igd_location_host, external_port, protocol)")
	}
	if expCol, err := app.FindCollectionByNameOrId(collections.CollectionExposures); err != nil ||
		expCol.Fields.GetByName("pf_external_port") == nil ||
		expCol.Fields.GetByName("pf_internal_port") == nil {
		t.Fatalf("expected exposures port-forward fields pf_external_port/pf_internal_port: %v", err)
	}

	// 验证 MCP token 集合（1700000015）：字段、nil API 规则、name 与 token_hash 唯一约束。
	mcpCol, err := app.FindCollectionByNameOrId(collections.CollectionMCPTokens)
	if err != nil {
		t.Fatalf("expected MCP token collection %s: %v", collections.CollectionMCPTokens, err)
	}
	if mcpCol.ListRule != nil || mcpCol.ViewRule != nil || mcpCol.CreateRule != nil || mcpCol.UpdateRule != nil || mcpCol.DeleteRule != nil {
		t.Fatalf("expected mcp_tokens API rules to be nil")
	}
	for _, f := range []string{
		"name", "token_hash", "token_prefix", "categories",
		"enabled", "expires_at", "last_used_at", "created_by", "created", "updated",
	} {
		if mcpCol.Fields.GetByName(f) == nil {
			t.Fatalf("mcp_tokens missing expected field %q", f)
		}
	}
	mt1 := core.NewRecord(mcpCol)
	mt1.Set("name", "claude-local")
	mt1.Set("token_hash", strings.Repeat("a", 64))
	mt1.Set("token_prefix", "omn_mcp_aaaa")
	mt1.Set("categories", []string{"diagnostics", "link", "audit"})
	mt1.Set("enabled", true)
	mt1.Set("created_by", "admin1")
	if err := app.Save(mt1); err != nil {
		t.Fatalf("save first mcp_token: %v", err)
	}
	mtDupName := core.NewRecord(mcpCol)
	mtDupName.Set("name", "claude-local")
	mtDupName.Set("token_hash", strings.Repeat("b", 64))
	mtDupName.Set("categories", []string{"audit"})
	if err := app.Save(mtDupName); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate mcp_tokens name")
	}
	mtDupHash := core.NewRecord(mcpCol)
	mtDupHash.Set("name", "other-client")
	mtDupHash.Set("token_hash", strings.Repeat("a", 64))
	mtDupHash.Set("categories", []string{"audit"})
	if err := app.Save(mtDupHash); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate mcp_tokens token_hash")
	}

	// 验证 1700000017：devices.model / model_source 与 device_observations.source=ptr。
	if devCol, err := app.FindCollectionByNameOrId(collections.CollectionDevices); err != nil {
		t.Fatalf("devices collection missing: %v", err)
	} else {
		for _, f := range []string{"model", "model_source", "kind_source", "name_source"} {
			if devCol.Fields.GetByName(f) == nil {
				t.Fatalf("devices missing expected field %q", f)
			}
		}
	}
	if obsCol, err := app.FindCollectionByNameOrId(collections.CollectionDeviceObservations); err != nil {
		t.Fatalf("device_observations collection missing: %v", err)
	} else {
		ptrObs := core.NewRecord(obsCol)
		ptrObs.Set("mac", "00:00:5e:00:53:77")
		ptrObs.Set("ip", "192.168.1.77")
		ptrObs.Set("source", "ptr")
		ptrObs.Set("hostname", "printer-lan")
		if err := app.Save(ptrObs); err != nil {
			t.Fatalf("save device_observation with source=ptr: %v", err)
		}
	}

	// 验证全部迁移回滚后再迁移可正常执行。
	runner := core.NewMigrationsRunner(app, core.AppMigrations)
	if _, err := runner.Down(len(core.AppMigrations.Items())); err != nil {
		t.Fatalf("migration down: %v", err)
	}
	for _, colName := range []string{
		collections.CollectionProxyInstanceSettings,
		collections.CollectionMCPTokens,
		collections.CollectionPortMappings,
		collections.CollectionLinkProbeHourly,
		collections.CollectionLinkProbeSamples,
		collections.CollectionLinkProbeTargets,
		collections.CollectionDeviceIgnoredMACs,
		collections.CollectionDeviceObservations,
		collections.CollectionProxyDeviceSubscriptions,
		collections.CollectionProxyImports,
		collections.CollectionProxyRules,
		collections.CollectionProxyRuleProviders,
		collections.CollectionProxyGroups,
		collections.CollectionProxyNodesManual,
		collections.CollectionProxySnapshots,
		collections.CollectionProxySources,
	} {
		if _, err := app.FindCollectionByNameOrId(colName); err == nil {
			t.Fatalf("expected %s collection to be deleted on down migration", colName)
		}
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionExposureJobs); err == nil {
		t.Fatalf("expected exposure_jobs collection to be deleted on down migration")
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionExposures); err == nil {
		t.Fatalf("expected exposures collection to be deleted on down migration")
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionServices); err == nil {
		t.Fatalf("expected services collection to be deleted on down migration")
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionAgents); err == nil {
		t.Fatalf("expected agents collection to be deleted on down migration")
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionAgentFRPSConfigs); err == nil {
		t.Fatalf("expected agent_frps_configs collection to be deleted on down migration")
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionFRPServers); err == nil {
		t.Fatalf("expected frp_servers collection to be deleted on down migration")
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionFRPProxies); err == nil {
		t.Fatalf("expected frp_proxies collection to be deleted on down migration")
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionFRPVisitors); err == nil {
		t.Fatalf("expected frp_visitors collection to be deleted on down migration")
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionIngressRoutes); err == nil {
		t.Fatalf("expected ingress_routes collection to be deleted on down migration")
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionDevices); err == nil {
		t.Fatalf("expected devices collection to be deleted on down migration")
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances); err == nil {
		t.Fatalf("expected mihomo_instances collection to be deleted on down migration")
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionDNSRecords); err == nil {
		t.Fatalf("expected dns_records collection to be deleted on down migration")
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionSecrets); err == nil {
		t.Fatalf("expected secrets collection to be deleted on down migration")
	}
	if _, err := runner.Up(); err != nil {
		t.Fatalf("migration up again: %v", err)
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionSecrets); err != nil {
		t.Fatalf("expected secrets collection after re-up: %v", err)
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionDNSRecords); err != nil {
		t.Fatalf("expected dns_records collection after re-up: %v", err)
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances); err != nil {
		t.Fatalf("expected mihomo_instances collection after re-up: %v", err)
	}
	if col, err := app.FindCollectionByNameOrId(collections.CollectionDevices); err != nil {
		t.Fatalf("expected devices collection after re-up: %v", err)
	} else {
		for _, f := range []string{"model", "model_source"} {
			if col.Fields.GetByName(f) == nil {
				t.Fatalf("expected devices.%s field after re-up", f)
			}
		}
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionIngressRoutes); err != nil {
		t.Fatalf("expected ingress_routes collection after re-up: %v", err)
	}
	if col, err := app.FindCollectionByNameOrId(collections.CollectionFRPServers); err != nil {
		t.Fatalf("expected frp_servers collection after re-up: %v", err)
	} else {
		if col.Fields.GetByName("tls_insecure_skip_verify") == nil {
			t.Fatalf("expected frp_servers.tls_insecure_skip_verify field after re-up")
		}
		if col.Fields.GetByName("agent") == nil {
			t.Fatalf("expected frp_servers.agent field after re-up")
		}
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionAgents); err != nil {
		t.Fatalf("expected agents collection after re-up: %v", err)
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionAgentFRPSConfigs); err != nil {
		t.Fatalf("expected agent_frps_configs collection after re-up: %v", err)
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionFRPProxies); err != nil {
		t.Fatalf("expected frp_proxies collection after re-up: %v", err)
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionFRPVisitors); err != nil {
		t.Fatalf("expected frp_visitors collection after re-up: %v", err)
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionServices); err != nil {
		t.Fatalf("expected services collection after re-up: %v", err)
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionExposures); err != nil {
		t.Fatalf("expected exposures collection after re-up: %v", err)
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionExposureJobs); err != nil {
		t.Fatalf("expected exposure_jobs collection after re-up: %v", err)
	}
	if col, err := app.FindCollectionByNameOrId(collections.CollectionDNSProviders); err != nil || col.Fields.GetByName("zones") == nil {
		t.Fatalf("expected dns_providers.zones after re-up: %v", err)
	}
	if col, err := app.FindCollectionByNameOrId(collections.CollectionIPSources); err != nil || col.Fields.GetByName("owned_by") == nil {
		t.Fatalf("expected ip_sources.owned_by after re-up: %v", err)
	}
	for _, colName := range []string{
		collections.CollectionProxySources,
		collections.CollectionProxySnapshots,
		collections.CollectionProxyNodesManual,
		collections.CollectionProxyGroups,
		collections.CollectionProxyRuleProviders,
		collections.CollectionProxyRules,
		collections.CollectionProxyImports,
		collections.CollectionProxyInstanceSettings,
		collections.CollectionLinkProbeTargets,
		collections.CollectionLinkProbeSamples,
		collections.CollectionLinkProbeHourly,
		collections.CollectionPortMappings,
		collections.CollectionMCPTokens,
	} {
		if _, err := app.FindCollectionByNameOrId(colName); err != nil {
			t.Fatalf("expected %s collection after re-up: %v", colName, err)
		}
	}
	if col, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances); err != nil ||
		col.Fields.GetByName("proxy_mode") != nil ||
		col.Fields.GetByName("auto_apply_subscriptions") != nil ||
		col.Fields.GetByName("last_proxy_apply_sha256") != nil ||
		col.Fields.GetByName("last_proxy_apply_state") != nil ||
		col.Fields.GetByName("speedtest_url") != nil ||
		col.Fields.GetByName("proxy_import_layout") != nil {
		t.Fatalf("expected legacy proxy fields removed from mihomo_instances after re-up: %v", err)
	}
}

// TestMigrationBackfillSecretKindsAndMultiModuleConflict 验证密钥 kind 回填迁移 1700000004：
// 1. mihomo_instances.secret 引用的空/旧 kind 密钥补写为 mihomo；
// 2. _params[ohmynet.traffic.settings].geoip_maxmind_license_secret 引用的补写为 maxmind；
// 3. dns_providers.credential 引用的保留原非空值，空值补写为 provider.type（fake 写 generic）；
// 4. 同时被两个模块引用的密钥不改 kind 并输出警告日志；
// 5. 未被引用的密钥保持原值不变。
func TestMigrationBackfillSecretKindsAndMultiModuleConflict(t *testing.T) {
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	// 先运行全部迁移，再清除 1700000004 的迁移执行记录以精确模拟升级前数据库状态。
	runner := core.NewMigrationsRunner(app, core.AppMigrations)
	if _, err := runner.Up(); err != nil {
		t.Fatal(err)
	}
	if _, err := app.DB().NewQuery(`DELETE FROM {{_migrations}} WHERE [[file]] LIKE '1700000004_%'`).Execute(); err != nil {
		t.Fatal(err)
	}

	secCol, err := app.FindCollectionByNameOrId(collections.CollectionSecrets)
	if err != nil {
		t.Fatal(err)
	}
	insertSecret := func(name, kind string) string {
		rec := core.NewRecord(secCol)
		rec.Set("name", name)
		rec.Set("kind", kind)
		rec.Set("ciphertext", "dummy-cipher")
		rec.Set("nonce", "dummy-nonce")
		rec.Set("key_version", 1)
		if err := app.Save(rec); err != nil {
			t.Fatalf("save secret %s: %v", name, err)
		}
		return rec.Id
	}

	idMihomoEmpty := insertSecret("mihomo-empty", "")
	idMihomoCustom := insertSecret("mihomo-custom", "legacy-freeform")
	idGeoEmpty := insertSecret("geo-empty", "")
	idDNSEmptyCF := insertSecret("dns-empty-cf", "")
	idDNSEmptyFake := insertSecret("dns-empty-fake", "")
	idDNSKeepLegacy := insertSecret("dns-keep-legacy", "my-custom-dns")
	idConflict := insertSecret("shared-conflict", "")
	idUnreferenced := insertSecret("unreferenced", "")

	// 插入 mihomo_instances 引用
	mihomoCol, _ := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	for _, pair := range []struct{ name, sec string }{
		{"inst-empty", idMihomoEmpty},
		{"inst-custom", idMihomoCustom},
		{"inst-conflict", idConflict},
	} {
		r := core.NewRecord(mihomoCol)
		r.Set("name", pair.name)
		r.Set("controller_url", "http://127.0.0.1:9090")
		r.Set("secret", pair.sec)
		r.Set("enabled", true)
		r.Set("collect_traffic", true)
		if err := app.Save(r); err != nil {
			t.Fatal(err)
		}
	}

	// 插入 GeoIP _params 引用
	geoSettings, _ := json.Marshal(map[string]any{
		"geoip_mode":                   "local_first",
		"geoip_maxmind_license_secret": idGeoEmpty,
	})
	if _, err := app.DB().NewQuery(`
		INSERT INTO {{_params}} ([[id]], [[value]], [[created]], [[updated]])
		VALUES ({:id}, {:val}, '2026-12-10 00:00:00.000Z', '2026-12-10 00:00:00.000Z')
	`).Bind(dbx.Params{"id": "ohmynet.traffic.settings", "val": string(geoSettings)}).Execute(); err != nil {
		t.Fatal(err)
	}

	// 插入 dns_providers 引用
	dnsCol, _ := app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	for _, pair := range []struct{ name, pType, cred string }{
		{"cf-prov", "cloudflare", idDNSEmptyCF},
		{"fake-prov", "fake", idDNSEmptyFake},
		{"legacy-prov", "aliyun", idDNSKeepLegacy},
		{"conflict-prov", "cloudflare", idConflict},
	} {
		r := core.NewRecord(dnsCol)
		r.Set("name", pair.name)
		r.Set("type", pair.pType)
		r.Set("credential", pair.cred)
		r.Set("enabled", true)
		if err := app.Save(r); err != nil {
			t.Fatal(err)
		}
	}

	// 捕获迁移日志，断言多模块冲突密钥产生警告。
	var logBuf bytes.Buffer
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	defer slog.SetDefault(prevLogger)

	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("run migration 1700000004: %v", err)
	}

	expectKind := func(id, want string) {
		t.Helper()
		rec, err := app.FindRecordById(collections.CollectionSecrets, id)
		if err != nil {
			t.Fatal(err)
		}
		if got := rec.GetString("kind"); got != want {
			t.Fatalf("secret %s (%s): expected kind=%q, got %q", id, rec.GetString("name"), want, got)
		}
	}

	expectKind(idMihomoEmpty, "mihomo")
	expectKind(idMihomoCustom, "mihomo")
	expectKind(idGeoEmpty, "maxmind")
	expectKind(idDNSEmptyCF, "cloudflare")
	expectKind(idDNSEmptyFake, "generic")
	expectKind(idDNSKeepLegacy, "my-custom-dns")
	expectKind(idConflict, "")     // 多模块共用不得自动改写
	expectKind(idUnreferenced, "") // 未被引用保持原样

	if !strings.Contains(logBuf.String(), idConflict) || !strings.Contains(logBuf.String(), "multiple modules") {
		t.Fatalf("expected warning log for multi-module conflict secret %s, got: %s", idConflict, logBuf.String())
	}
}

func TestACMEAndIngressCollectionsMigrationAndUniqueConstraints(t *testing.T) {
	t.Parallel()
	app := newTestApp(t)

	// 1. 验证 snapshots 与 mihomo_instances 新增字段。
	snapCol, err := app.FindCollectionByNameOrId(collections.CollectionSnapshots)
	if err != nil {
		t.Fatalf("find snapshots: %v", err)
	}
	for _, field := range []string{"encrypted", "nonce", "key_version"} {
		if snapCol.Fields.GetByName(field) == nil {
			t.Fatalf("missing snapshots field %q", field)
		}
	}
	if f := snapCol.Fields.GetByName("nonce"); f == nil || !f.GetHidden() {
		t.Fatalf("expected snapshots.nonce to be hidden")
	}

	mihomoCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatalf("find mihomo_instances: %v", err)
	}
	for _, field := range []string{"manage_config", "reload_path"} {
		if mihomoCol.Fields.GetByName(field) == nil {
			t.Fatalf("missing mihomo_instances managed-config field %q", field)
		}
	}

	// 2. 验证受管配置、ACME 与 Ingress 相关的 5 个集合字段清单与 API 规则全为 nil（仅自定义 API 访问）。
	m3aCollections := map[string][]string{
		collections.CollectionMihomoManagedEntries: {
			"instance", "kind", "value", "owned_by", "note", "enabled", "created", "updated",
		},
		collections.CollectionACMEAccounts: {
			"ca", "directory_url", "email", "key", "registration_uri", "ca_bundle", "created", "updated",
		},
		collections.CollectionCertificates: {
			"domains", "account", "dns_provider", "key_type", "status", "cert_pem", "key",
			"not_before", "not_after", "last_error", "fail_count", "next_attempt_at",
			"daily_attempts", "daily_attempts_date", "deploy_ingress", "export_dir", "owned_by",
			"created", "updated",
		},
		collections.CollectionACMEPendingTXT: {
			"provider", "zone", "fqdn", "value", "cert_id", "created",
		},
		collections.CollectionIngressRoutes: {
			"hostname", "upstream", "upstream_tls_skip_verify", "access", "basic_auth",
			"allow_admin_ui", "enabled", "owned_by", "created", "updated",
		},
	}
	for colName, fields := range m3aCollections {
		col, err := app.FindCollectionByNameOrId(colName)
		if err != nil {
			t.Fatalf("find %s collection: %v", colName, err)
		}
		if col.ListRule != nil || col.ViewRule != nil || col.CreateRule != nil || col.UpdateRule != nil || col.DeleteRule != nil {
			t.Fatalf("expected %s API rules to be nil (custom API only)", colName)
		}
		for _, field := range fields {
			if col.Fields.GetByName(field) == nil {
				t.Fatalf("missing %s field %q", colName, field)
			}
		}
	}

	// 3. 验证唯一约束：mihomo_managed_entries (instance, kind, value)
	meCol, _ := app.FindCollectionByNameOrId(collections.CollectionMihomoManagedEntries)
	me1 := core.NewRecord(meCol)
	me1.Set("instance", "inst1")
	me1.Set("kind", "rule_direct")
	me1.Set("value", "app.example.com")
	me1.Set("enabled", true)
	if err := app.Save(me1); err != nil {
		t.Fatalf("save managed entry 1: %v", err)
	}
	meDup := core.NewRecord(meCol)
	meDup.Set("instance", "inst1")
	meDup.Set("kind", "rule_direct")
	meDup.Set("value", "app.example.com")
	if err := app.Save(meDup); err == nil {
		t.Fatalf("expected unique violation on duplicate (instance, kind, value)")
	}

	// 4. 验证唯一约束：acme_accounts (directory_url, email)
	accCol, _ := app.FindCollectionByNameOrId(collections.CollectionACMEAccounts)
	a1 := core.NewRecord(accCol)
	a1.Set("ca", "custom")
	a1.Set("directory_url", "https://127.0.0.1:14000/dir")
	a1.Set("email", "ops@example.com")
	a1.Set("key", "sec1")
	if err := app.Save(a1); err != nil {
		t.Fatalf("save acme account 1: %v", err)
	}
	aDup := core.NewRecord(accCol)
	aDup.Set("ca", "custom")
	aDup.Set("directory_url", "https://127.0.0.1:14000/dir")
	aDup.Set("email", "ops@example.com")
	aDup.Set("key", "sec2")
	if err := app.Save(aDup); err == nil {
		t.Fatalf("expected unique violation on duplicate (directory_url, email)")
	}

	// 5. 验证唯一约束：ingress_routes (hostname)
	irCol, _ := app.FindCollectionByNameOrId(collections.CollectionIngressRoutes)
	r1 := core.NewRecord(irCol)
	r1.Set("hostname", "app.example.com")
	r1.Set("upstream", "http://127.0.0.1:8080")
	r1.Set("access", "public")
	r1.Set("enabled", true)
	if err := app.Save(r1); err != nil {
		t.Fatalf("save ingress route 1: %v", err)
	}
	rDup := core.NewRecord(irCol)
	rDup.Set("hostname", "app.example.com")
	rDup.Set("upstream", "http://127.0.0.1:8081")
	rDup.Set("access", "public")
	if err := app.Save(rDup); err == nil {
		t.Fatalf("expected unique violation on duplicate ingress hostname")
	}

	// 6. 验证唯一约束：acme_pending_txt (provider, fqdn, value)
	ptCol, _ := app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
	p1 := core.NewRecord(ptCol)
	p1.Set("provider", "prov1")
	p1.Set("zone", "example.com")
	p1.Set("fqdn", "_acme-challenge.example.com")
	p1.Set("value", "token-a")
	if err := app.Save(p1); err != nil {
		t.Fatalf("save pending txt 1: %v", err)
	}
	// 同 fqdn 不同 value 允许共存
	p2 := core.NewRecord(ptCol)
	p2.Set("provider", "prov1")
	p2.Set("zone", "example.com")
	p2.Set("fqdn", "_acme-challenge.example.com")
	p2.Set("value", "token-b")
	if err := app.Save(p2); err != nil {
		t.Fatalf("save pending txt 2 (distinct value): %v", err)
	}
	// 同 provider/fqdn/value 拒绝重复
	pDup := core.NewRecord(ptCol)
	pDup.Set("provider", "prov1")
	pDup.Set("zone", "example.com")
	pDup.Set("fqdn", "_acme-challenge.example.com")
	pDup.Set("value", "token-a")
	if err := app.Save(pDup); err == nil {
		t.Fatalf("expected unique violation on duplicate pending txt")
	}
}

func TestMigrationExposureDownCleansUnreferencedOwnedIPSources(t *testing.T) {
	t.Parallel()
	app := newTestApp(t)

	ipCol, err := app.FindCollectionByNameOrId(collections.CollectionIPSources)
	if err != nil {
		t.Fatal(err)
	}
	manual := core.NewRecord(ipCol)
	manual.Set("name", "manual-v6")
	manual.Set("kind", "static")
	manual.Set("family", 6)
	manual.Set("config", `{"address":"2001:db8::1"}`)
	if err := app.Save(manual); err != nil {
		t.Fatal(err)
	}
	ownedUnref := core.NewRecord(ipCol)
	ownedUnref.Set("name", "owned-unref")
	ownedUnref.Set("kind", "static")
	ownedUnref.Set("family", 4)
	ownedUnref.Set("config", `{"address":"198.51.100.10"}`)
	ownedUnref.Set("owned_by", "exposure:exp1")
	if err := app.Save(ownedUnref); err != nil {
		t.Fatal(err)
	}

	runner := core.NewMigrationsRunner(app, core.AppMigrations)
	// 先回滚至 exposure 迁移（1700000009_m3d_exposure）。
	if _, err := runner.Down(downCountThroughPrefix(t, "1700000009_")); err != nil {
		t.Fatalf("down migrations through 1700000009: %v", err)
	}

	if _, err := app.FindRecordById(collections.CollectionIPSources, manual.Id); err != nil {
		t.Fatalf("manual ip_source must survive exposure down migration, got: %v", err)
	}
	if _, err := app.FindRecordById(collections.CollectionIPSources, ownedUnref.Id); err == nil {
		t.Fatalf("unreferenced owned ip_source should be deleted on exposure down migration")
	}
}

// TestMigrationDeviceDiscoveryBackfillsExistingDevicesAndConstraints 验证：
// 现有设备在 1700000012 迁移后自动回填 source=manual、confirmed=true（且已有 vendor 标为 manual）；
// 同时验证 device_observations (mac, ip, source) 与 device_ignored_macs (mac) 唯一约束。
func TestMigrationDeviceDiscoveryBackfillsExistingDevicesAndConstraints(t *testing.T) {
	t.Parallel()
	app := newTestApp(t)
	runner := core.NewMigrationsRunner(app, core.AppMigrations)

	// 先回退至设备发现迁移（1700000012）模拟升级前状态，写入两条存量设备（一条带 vendor，一条不带 vendor）。
	if _, err := runner.Down(downCountThroughPrefix(t, "1700000012_")); err != nil {
		t.Fatalf("down migrations through 1700000012: %v", err)
	}
	devCol, err := app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		t.Fatalf("find devices before device-discovery migration: %v", err)
	}
	legacy1 := core.NewRecord(devCol)
	legacy1.Set("name", "Legacy NAS")
	legacy1.Set("kind", "host")
	legacy1.Set("mac", "00:00:5e:00:53:10")
	legacy1.Set("ips", `["192.168.1.10"]`)
	legacy1.Set("vendor", "Custom Vendor")
	if err := app.Save(legacy1); err != nil {
		t.Fatalf("save legacy1: %v", err)
	}
	legacy2 := core.NewRecord(devCol)
	legacy2.Set("name", "Legacy Phone")
	legacy2.Set("kind", "client")
	legacy2.Set("ips", `["192.168.1.20"]`)
	if err := app.Save(legacy2); err != nil {
		t.Fatalf("save legacy2: %v", err)
	}

	// 重新执行设备发现迁移，验证存量设备全部回填 source=manual、confirmed=true。
	if _, err := runner.Up(); err != nil {
		t.Fatalf("re-run device-discovery migration: %v", err)
	}
	for _, tc := range []struct {
		id               string
		wantVendorSource string
	}{
		{legacy1.Id, "manual"},
		{legacy2.Id, ""},
	} {
		rec, err := app.FindRecordById(collections.CollectionDevices, tc.id)
		if err != nil {
			t.Fatalf("find migrated device %s: %v", tc.id, err)
		}
		if rec.GetString("source") != "manual" || !rec.GetBool("confirmed") {
			t.Fatalf("expected migrated device %s source=manual confirmed=true, got source=%q confirmed=%v",
				tc.id, rec.GetString("source"), rec.GetBool("confirmed"))
		}
		if rec.GetString("vendor_source") != tc.wantVendorSource {
			t.Fatalf("device %s vendor_source=%q, want %q", tc.id, rec.GetString("vendor_source"), tc.wantVendorSource)
		}
	}

	// 验证 device_observations 唯一约束 (mac, ip, source)
	obsCol, err := app.FindCollectionByNameOrId(collections.CollectionDeviceObservations)
	if err != nil {
		t.Fatalf("find device_observations: %v", err)
	}
	o1 := core.NewRecord(obsCol)
	o1.Set("mac", "00:00:5e:00:53:10")
	o1.Set("ip", "192.168.1.10")
	o1.Set("source", "neighbor")
	if err := app.Save(o1); err != nil {
		t.Fatalf("save obs1: %v", err)
	}
	oDup := core.NewRecord(obsCol)
	oDup.Set("mac", "00:00:5e:00:53:10")
	oDup.Set("ip", "192.168.1.10")
	oDup.Set("source", "neighbor")
	if err := app.Save(oDup); err == nil {
		t.Fatalf("expected unique constraint error on duplicate (mac, ip, source)")
	}
	// 同 mac/ip 不同 source 允许并存
	oDiffSrc := core.NewRecord(obsCol)
	oDiffSrc.Set("mac", "00:00:5e:00:53:10")
	oDiffSrc.Set("ip", "192.168.1.10")
	oDiffSrc.Set("source", "mdns")
	if err := app.Save(oDiffSrc); err != nil {
		t.Fatalf("expected distinct source allowed, got: %v", err)
	}

	// 验证 device_ignored_macs 唯一约束 (mac)
	ignCol, err := app.FindCollectionByNameOrId(collections.CollectionDeviceIgnoredMACs)
	if err != nil {
		t.Fatalf("find device_ignored_macs: %v", err)
	}
	ig1 := core.NewRecord(ignCol)
	ig1.Set("mac", "02:00:00:00:00:99")
	ig1.Set("note", "guest phone")
	if err := app.Save(ig1); err != nil {
		t.Fatalf("save ignored mac: %v", err)
	}
	igDup := core.NewRecord(ignCol)
	igDup.Set("mac", "02:00:00:00:00:99")
	if err := app.Save(igDup); err == nil {
		t.Fatalf("expected unique constraint error on duplicate ignored mac")
	}
}

// TestMigrationMihomoSampleInterval 验证迁移为 mihomo_instances 新增 sample_interval_ms 字段，
// 存量记录升级后可读且默认 0（由上层按 1000 处理），支持双向迁移。
func TestMigrationMihomoSampleInterval(t *testing.T) {
	t.Parallel()
	app := newTestApp(t)
	runner := core.NewMigrationsRunner(app, core.AppMigrations)

	// 回退至 sample_interval_ms 迁移（1700000016）模拟存量实例
	if _, err := runner.Down(downCountThroughPrefix(t, "1700000016_")); err != nil {
		t.Fatalf("down migrations through 1700000016: %v", err)
	}
	col, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatalf("find mihomo_instances before sample_interval migration: %v", err)
	}
	if col.Fields.GetByName("sample_interval_ms") != nil {
		t.Fatalf("sample_interval_ms should not exist after sample_interval down migration")
	}
	legacy := core.NewRecord(col)
	legacy.Set("name", "legacy-mihomo")
	legacy.Set("controller_url", "http://127.0.0.1:9090")
	legacy.Set("enabled", true)
	legacy.Set("collect_traffic", true)
	if err := app.Save(legacy); err != nil {
		t.Fatalf("save legacy mihomo instance: %v", err)
	}

	// 升级采样周期迁移
	if _, err := runner.Up(); err != nil {
		t.Fatalf("up sample_interval migration: %v", err)
	}
	colAfter, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatalf("find mihomo_instances after sample_interval migration: %v", err)
	}
	if colAfter.Fields.GetByName("sample_interval_ms") == nil {
		t.Fatalf("sample_interval_ms missing after sample_interval up migration")
	}
	rec, err := app.FindRecordById(collections.CollectionMihomoInstances, legacy.Id)
	if err != nil {
		t.Fatalf("reload legacy mihomo instance: %v", err)
	}
	if got := rec.GetInt("sample_interval_ms"); got != 0 {
		t.Fatalf("legacy record sample_interval_ms = %d, want 0 (normalized to 1000 by service)", got)
	}
	rec.Set("sample_interval_ms", 500)
	if err := app.Save(rec); err != nil {
		t.Fatalf("save sample_interval_ms=500: %v", err)
	}
}

// TestMigration17DeviceModelAndPTR 验证 1700000017 为 devices 新增 model/model_source、
// 为 device_observations.source 扩展 ptr 枚举值，且双向回滚/重升幂等安全。
func TestMigration17DeviceModelAndPTR(t *testing.T) {
	t.Parallel()
	app := newTestApp(t)
	runner := core.NewMigrationsRunner(app, core.AppMigrations)

	if _, err := runner.Down(downCountThroughPrefix(t, "1700000017_")); err != nil {
		t.Fatalf("down 1700000017: %v", err)
	}
	devCol, err := app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		t.Fatalf("find devices after down: %v", err)
	}
	if devCol.Fields.GetByName("model") != nil || devCol.Fields.GetByName("model_source") != nil {
		t.Fatalf("expected model/model_source removed on down migration")
	}

	if _, err := runner.Up(); err != nil {
		t.Fatalf("re-up 1700000017: %v", err)
	}
	devColAfter, err := app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		t.Fatalf("find devices after up: %v", err)
	}
	if devColAfter.Fields.GetByName("model") == nil || devColAfter.Fields.GetByName("model_source") == nil {
		t.Fatalf("expected model/model_source present after re-up")
	}
	dev := core.NewRecord(devColAfter)
	dev.Set("name", "Router")
	dev.Set("kind", "router")
	dev.Set("source", "discovered")
	dev.Set("model", "SR7310")
	dev.Set("model_source", "ssdp")
	if err := app.Save(dev); err != nil {
		t.Fatalf("save device with model fields: %v", err)
	}
	obsCol, err := app.FindCollectionByNameOrId(collections.CollectionDeviceObservations)
	if err != nil {
		t.Fatalf("find device_observations: %v", err)
	}
	obs := core.NewRecord(obsCol)
	obs.Set("mac", "00:00:5e:00:53:88")
	obs.Set("ip", "192.168.1.88")
	obs.Set("source", "ptr")
	obs.Set("hostname", "printer-lan")
	if err := app.Save(obs); err != nil {
		t.Fatalf("save ptr observation after re-up: %v", err)
	}
}

// TestMigration18DeviceKindAndNameSource 验证 1700000018 为 devices 新增 kind_source/name_source、
// 正确回填存量已确认/未确认设备，并支持双向回滚与重升。
func TestMigration18DeviceKindAndNameSource(t *testing.T) {
	t.Parallel()
	app := newTestApp(t)
	runner := core.NewMigrationsRunner(app, core.AppMigrations)

	if _, err := runner.Down(downCountThroughPrefix(t, "1700000018_")); err != nil {
		t.Fatalf("down 1700000018: %v", err)
	}
	devCol, err := app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		t.Fatalf("find devices after down: %v", err)
	}
	if devCol.Fields.GetByName("kind_source") != nil || devCol.Fields.GetByName("name_source") != nil {
		t.Fatalf("expected kind_source/name_source removed on down migration")
	}

	// 写入升级前存量设备：已确认设备、未确认自动命名设备、未确认自定义命名设备。
	confirmedDev := core.NewRecord(devCol)
	confirmedDev.Set("name", "Confirmed Router")
	confirmedDev.Set("kind", "router")
	confirmedDev.Set("source", "discovered")
	confirmedDev.Set("confirmed", true)
	if err := app.Save(confirmedDev); err != nil {
		t.Fatalf("save confirmed device: %v", err)
	}

	pendingAuto := core.NewRecord(devCol)
	pendingAuto.Set("name", "Device-005311")
	pendingAuto.Set("kind", "client")
	pendingAuto.Set("mac", "00:00:5e:00:53:11")
	pendingAuto.Set("source", "discovered")
	pendingAuto.Set("confirmed", false)
	if err := app.Save(pendingAuto); err != nil {
		t.Fatalf("save pending auto device: %v", err)
	}

	pendingCustomName := core.NewRecord(devCol)
	pendingCustomName.Set("name", "Bedroom TV")
	pendingCustomName.Set("kind", "client")
	pendingCustomName.Set("mac", "00:00:5e:00:53:12")
	pendingCustomName.Set("source", "discovered")
	pendingCustomName.Set("confirmed", false)
	if err := app.Save(pendingCustomName); err != nil {
		t.Fatalf("save pending custom-name device: %v", err)
	}

	if _, err := runner.Up(); err != nil {
		t.Fatalf("re-up 1700000018: %v", err)
	}

	checks := []struct {
		id             string
		wantKindSource string
		wantNameSource string
	}{
		{confirmedDev.Id, "manual", "manual"},
		{pendingAuto.Id, "auto", "auto"},
		{pendingCustomName.Id, "auto", "manual"},
	}
	for _, tc := range checks {
		rec, err := app.FindRecordById(collections.CollectionDevices, tc.id)
		if err != nil {
			t.Fatalf("reload device %s: %v", tc.id, err)
		}
		if got := rec.GetString("kind_source"); got != tc.wantKindSource {
			t.Fatalf("device %s kind_source = %q, want %q", tc.id, got, tc.wantKindSource)
		}
		if got := rec.GetString("name_source"); got != tc.wantNameSource {
			t.Fatalf("device %s name_source = %q, want %q", tc.id, got, tc.wantNameSource)
		}
	}
}

// TestMigration19SecretSystemOwnerAndTunnelOwnedBy 验证 1700000019：
// 1. 为 secrets 新增 system_owner 并严格按三条件回填存量 agent frps 恢复密钥（命中与不命中）；
// 2. 删除 frp_servers 与 frp_visitors 的 owned_by 字段（保留 frp_proxies.owned_by）。
func TestMigration19SecretSystemOwnerAndTunnelOwnedBy(t *testing.T) {
	t.Parallel()
	app := newTestApp(t)
	runner := core.NewMigrationsRunner(app, core.AppMigrations)

	// 先降级 1700000019 构造升级前存量数据。
	if _, err := runner.Down(downCountThroughPrefix(t, "1700000019_")); err != nil {
		t.Fatalf("down 1700000019: %v", err)
	}
	secCol, err := app.FindCollectionByNameOrId(collections.CollectionSecrets)
	if err != nil {
		t.Fatal(err)
	}
	if secCol.Fields.GetByName("system_owner") != nil {
		t.Fatalf("expected secrets.system_owner removed after down")
	}
	for _, colName := range []string{collections.CollectionFRPServers, collections.CollectionFRPVisitors} {
		col, err := app.FindCollectionByNameOrId(colName)
		if err != nil {
			t.Fatal(err)
		}
		if col.Fields.GetByName("owned_by") == nil {
			t.Fatalf("expected %s.owned_by restored after down", colName)
		}
	}

	agentCol, err := app.FindCollectionByNameOrId(collections.CollectionAgents)
	if err != nil {
		t.Fatal(err)
	}
	cfgCol, err := app.FindCollectionByNameOrId(collections.CollectionAgentFRPSConfigs)
	if err != nil {
		t.Fatal(err)
	}

	makeSecret := func(name, kind, desc string) *core.Record {
		r := core.NewRecord(secCol)
		r.Set("name", name)
		r.Set("kind", kind)
		r.Set("description", desc)
		r.Set("ciphertext", "ct")
		r.Set("nonce", "nc")
		r.Set("key_version", 1)
		if err := app.Save(r); err != nil {
			t.Fatalf("save secret %s: %v", name, err)
		}
		return r
	}
	makeAgent := func(name, tokID string) *core.Record {
		r := core.NewRecord(agentCol)
		r.Set("name", name)
		r.Set("url", "https://198.51.100.10:9443")
		r.Set("spki_sha256", "sha256:0000000000000000000000000000000000000000000000000000000000000000")
		r.Set("token", tokID)
		r.Set("enabled", true)
		if err := app.Save(r); err != nil {
			t.Fatalf("save agent %s: %v", name, err)
		}
		return r
	}

	tok1 := makeSecret("agent-tok-1", "agent", "")
	tok2 := makeSecret("agent-tok-2", "agent", "")
	tok3 := makeSecret("agent-tok-3", "agent", "")
	tok4 := makeSecret("agent-tok-4", "agent", "")
	ag1 := makeAgent("vps-one", tok1.Id)
	ag2 := makeAgent("vps-two", tok2.Id)
	ag3 := makeAgent("vps-three", tok3.Id)
	ag4 := makeAgent("香港节点", tok4.Id)

	// 命中用例 1：revert 描述 + 匹配命名 + 仅被 ag1 的 auth_token 引用
	hitRevert := makeSecret("agent-vps-one-frps-token-a1b2c3d4", "frp", "Restored by agent frps snapshot revert")
	// 命中用例 2：rollback 描述 + 匹配命名 + 仅被 ag1 的 applied_auth_token 引用
	hitRollback := makeSecret("agent-vps-one-frps-token-deadbeef", "frp", "Restored by agent frps rollback")
	// 命中用例 3：旧版本非 ASCII 节点名生成的 agent--frps-token-<hex> + 精确描述 + 单 agent 引用
	hitLegacyEmptyPart := makeSecret("agent--frps-token-cafe1234", "frp", "Restored by agent frps rollback")
	// 不命中 1：名称不符
	missName := makeSecret("user-custom-frp-token", "frp", "Restored by agent frps rollback")
	// 不命中 2：description 不精确匹配
	missDesc := makeSecret("agent-vps-two-frps-token-11223344", "frp", "User manual note")
	// 不命中 3：未被任何 agent 引用
	missUnref := makeSecret("agent-orphan-frps-token-55667788", "frp", "Restored by agent frps rollback")
	// 不命中 4：同时被 ag2 和 ag3 引用（多 agent 共享不得回填）
	missShared := makeSecret("agent-shared-frps-token-99aabbcc", "frp", "Restored by agent frps snapshot revert")

	saveCfg := func(agentID, authTok, appliedTok string) {
		c := core.NewRecord(cfgCol)
		c.Set("agent", agentID)
		c.Set("auth_token", authTok)
		c.Set("applied_auth_token", appliedTok)
		if err := app.Save(c); err != nil {
			t.Fatalf("save agent_frps_config for %s: %v", agentID, err)
		}
	}
	saveCfg(ag1.Id, hitRevert.Id, hitRollback.Id)
	saveCfg(ag2.Id, missShared.Id, missName.Id)
	saveCfg(ag3.Id, missDesc.Id, missShared.Id)
	saveCfg(ag4.Id, hitLegacyEmptyPart.Id, "")

	// 重新执行迁移 1700000019。
	if _, err := runner.Up(); err != nil {
		t.Fatalf("re-up 1700000019: %v", err)
	}

	// 验证 system_owner 存量回填的命中与不命中场景。
	backfillCases := []struct {
		name      string
		id        string
		wantOwner string
	}{
		{"hit_revert_auth_token", hitRevert.Id, "agent:" + ag1.Id},
		{"hit_rollback_applied_auth_token", hitRollback.Id, "agent:" + ag1.Id},
		{"hit_legacy_non_ascii_empty_part", hitLegacyEmptyPart.Id, "agent:" + ag4.Id},
		{"miss_wrong_name", missName.Id, ""},
		{"miss_wrong_desc", missDesc.Id, ""},
		{"miss_unreferenced", missUnref.Id, ""},
		{"miss_shared_by_two_agents", missShared.Id, ""},
	}
	for _, tc := range backfillCases {
		rec, err := app.FindRecordById(collections.CollectionSecrets, tc.id)
		if err != nil {
			t.Fatalf("reload secret %s: %v", tc.name, err)
		}
		if got := rec.GetString("system_owner"); got != tc.wantOwner {
			t.Errorf("%s: system_owner = %q, want %q", tc.name, got, tc.wantOwner)
		}
	}

	// 验证 frp_servers 与 frp_visitors 的 owned_by 已删除，frp_proxies 的 owned_by 保留。
	for _, colName := range []string{collections.CollectionFRPServers, collections.CollectionFRPVisitors} {
		col, err := app.FindCollectionByNameOrId(colName)
		if err != nil {
			t.Fatal(err)
		}
		if col.Fields.GetByName("owned_by") != nil {
			t.Fatalf("expected %s.owned_by removed after up", colName)
		}
	}
	proxyCol, err := app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		t.Fatal(err)
	}
	if proxyCol.Fields.GetByName("owned_by") == nil {
		t.Fatalf("expected %s.owned_by preserved", collections.CollectionFRPProxies)
	}
}

// TestMigrationProxyInstanceSettingsUpAndDown 验证 proxy_instance_settings 拆分迁移的正向与反向回滚：
// 1. 从旧库（字段仍在 mihomo_instances 上）升级时，所有 6 个字段（含 JSON 字段）完整迁移到 proxy_instance_settings；
// 2. 升级后 mihomo_instances 已不包含这 6 个字段，proxy_instance_settings 强制实例唯一约束且不开放 API 规则；
// 3. 反向回滚后 6 个字段及其数据完整还原至 mihomo_instances，proxy_instance_settings 集合被删除。
func TestMigrationProxyInstanceSettingsUpAndDown(t *testing.T) {
	t.Parallel()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	runner := core.NewMigrationsRunner(app, core.AppMigrations)
	if _, err := runner.Up(); err != nil {
		t.Fatalf("initial up failed: %v", err)
	}
	// 回退至 1700000020 迁移之前，以精确还原升级前表结构。
	if _, err := runner.Down(downCountThroughPrefix(t, "1700000020_")); err != nil {
		t.Fatalf("down to pre-split schema failed: %v", err)
	}

	instCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"proxy_mode", "auto_apply_subscriptions", "speedtest_url", "proxy_import_layout", "last_proxy_apply_state", "last_proxy_apply_sha256"} {
		if instCol.Fields.GetByName(f) == nil {
			t.Fatalf("pre-split mihomo_instances missing expected field %q", f)
		}
	}

	wantApplyState := map[string]any{
		"managed_provider_files": []any{"src1.yaml", "src2.yaml"},
		"provider_node_counts":   map[string]any{"src1.yaml": float64(12), "src2.yaml": float64(5)},
		"deployed_ref":           "sec_deployed_001",
		"deployed_at":            "2026-12-15T10:00:00Z",
	}
	wantLayout := map[string]any{
		"top_level_order": []any{"proxies", "proxy-providers", "proxy-groups", "rule-providers", "rules"},
		"empty_sections":  map[string]any{"proxies": true},
	}

	instFull := core.NewRecord(instCol)
	instFull.Set("name", "mihomo-full")
	instFull.Set("controller_url", "http://192.0.2.10:9090")
	instFull.Set("enabled", true)
	instFull.Set("manage_config", true)
	instFull.Set("proxy_mode", "full")
	instFull.Set("auto_apply_subscriptions", true)
	instFull.Set("speedtest_url", "http://example.com/generate_204")
	instFull.Set("proxy_import_layout", wantLayout)
	instFull.Set("last_proxy_apply_state", wantApplyState)
	instFull.Set("last_proxy_apply_sha256", "deadbeef1234567890")
	if err := app.Save(instFull); err != nil {
		t.Fatalf("save pre-split instFull: %v", err)
	}

	instOff := core.NewRecord(instCol)
	instOff.Set("name", "mihomo-off")
	instOff.Set("controller_url", "http://192.0.2.11:9090")
	instOff.Set("enabled", true)
	instOff.Set("proxy_mode", "off")
	instOff.Set("auto_apply_subscriptions", false)
	if err := app.Save(instOff); err != nil {
		t.Fatalf("save pre-split instOff: %v", err)
	}

	// 正向升级迁移。
	if _, err := runner.Up(); err != nil {
		t.Fatalf("upgrade proxy_instance_settings failed: %v", err)
	}

	// 1. mihomo_instances 不再包含旧的 6 个字段。
	instColAfter, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"proxy_mode", "auto_apply_subscriptions", "speedtest_url", "proxy_import_layout", "last_proxy_apply_state", "last_proxy_apply_sha256"} {
		if instColAfter.Fields.GetByName(f) != nil {
			t.Fatalf("mihomo_instances still has legacy field %q after upgrade", f)
		}
	}

	// 2. proxy_instance_settings 存在且数据逐字段一致（含 JSON 字段）。
	settingsCol, err := app.FindCollectionByNameOrId(collections.CollectionProxyInstanceSettings)
	if err != nil {
		t.Fatalf("proxy_instance_settings missing after upgrade: %v", err)
	}
	if settingsCol.ListRule != nil || settingsCol.ViewRule != nil || settingsCol.CreateRule != nil || settingsCol.UpdateRule != nil || settingsCol.DeleteRule != nil {
		t.Fatalf("proxy_instance_settings must not expose any API rules")
	}

	recFull, err := app.FindFirstRecordByData(collections.CollectionProxyInstanceSettings, "instance", instFull.Id)
	if err != nil {
		t.Fatalf("find migrated settings for instFull: %v", err)
	}
	if got := recFull.GetString("proxy_mode"); got != "full" {
		t.Errorf("instFull proxy_mode = %q, want full", got)
	}
	if got := recFull.GetBool("auto_apply_subscriptions"); !got {
		t.Errorf("instFull auto_apply_subscriptions = false, want true")
	}
	if got := recFull.GetString("speedtest_url"); got != "http://example.com/generate_204" {
		t.Errorf("instFull speedtest_url = %q, want http://example.com/generate_204", got)
	}
	if got := recFull.GetString("last_apply_sha256"); got != "deadbeef1234567890" {
		t.Errorf("instFull last_apply_sha256 = %q, want deadbeef1234567890", got)
	}
	var gotState map[string]any
	if err := json.Unmarshal([]byte(recFull.GetString("last_apply_state")), &gotState); err != nil {
		t.Fatalf("unmarshal migrated last_apply_state: %v (raw=%q)", err, recFull.GetString("last_apply_state"))
	}
	if !reflect.DeepEqual(gotState, wantApplyState) {
		t.Errorf("migrated last_apply_state mismatch:\ngot:  %#v\nwant: %#v", gotState, wantApplyState)
	}
	var gotLayout map[string]any
	if err := json.Unmarshal([]byte(recFull.GetString("import_layout")), &gotLayout); err != nil {
		t.Fatalf("unmarshal migrated import_layout: %v (raw=%q)", err, recFull.GetString("import_layout"))
	}
	if !reflect.DeepEqual(gotLayout, wantLayout) {
		t.Errorf("migrated import_layout mismatch:\ngot:  %#v\nwant: %#v", gotLayout, wantLayout)
	}

	recOff, err := app.FindFirstRecordByData(collections.CollectionProxyInstanceSettings, "instance", instOff.Id)
	if err != nil {
		t.Fatalf("find migrated settings for instOff: %v", err)
	}
	if got := recOff.GetString("proxy_mode"); got != "off" {
		t.Errorf("instOff proxy_mode = %q, want off", got)
	}
	if recOff.GetBool("auto_apply_subscriptions") {
		t.Errorf("instOff auto_apply_subscriptions = true, want false")
	}

	// 验证 instance 唯一约束生效。
	dup := core.NewRecord(settingsCol)
	dup.Set("instance", instFull.Id)
	dup.Set("proxy_mode", "off")
	if err := app.Save(dup); err == nil {
		t.Fatalf("expected unique constraint failure on duplicate proxy_instance_settings.instance")
	}

	// 验证 cascadeDelete 生效：删除 mihomo_instances 时关联的 proxy_instance_settings 自动级联删除。
	instCascade := core.NewRecord(instColAfter)
	instCascade.Set("name", "mihomo-cascade")
	instCascade.Set("controller_url", "http://192.0.2.12:9090")
	instCascade.Set("enabled", true)
	if err := app.Save(instCascade); err != nil {
		t.Fatalf("save instCascade: %v", err)
	}
	cascadeSettings := core.NewRecord(settingsCol)
	cascadeSettings.Set("instance", instCascade.Id)
	cascadeSettings.Set("proxy_mode", "off")
	if err := app.Save(cascadeSettings); err != nil {
		t.Fatalf("save cascadeSettings: %v", err)
	}
	if err := app.Delete(instCascade); err != nil {
		t.Fatalf("delete instCascade: %v", err)
	}
	if _, err := app.FindRecordById(collections.CollectionProxyInstanceSettings, cascadeSettings.Id); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected cascadeDelete to remove proxy_instance_settings row, got err=%v", err)
	}

	// 3. 反向回滚后，6 个字段及全部实例数据（含 instFull 与 instOff）完整还原回 mihomo_instances，集合已删除。
	if _, err := runner.Down(downCountThroughPrefix(t, "1700000020_")); err != nil {
		t.Fatalf("downgrade proxy_instance_settings failed: %v", err)
	}
	if _, err := app.FindCollectionByNameOrId(collections.CollectionProxyInstanceSettings); err == nil {
		t.Fatalf("expected proxy_instance_settings deleted after down migration")
	}
	restoredFull, err := app.FindRecordById(collections.CollectionMihomoInstances, instFull.Id)
	if err != nil {
		t.Fatalf("find restored instFull: %v", err)
	}
	if got := restoredFull.GetString("proxy_mode"); got != "full" {
		t.Errorf("restored proxy_mode = %q, want full", got)
	}
	if !restoredFull.GetBool("auto_apply_subscriptions") {
		t.Errorf("restored auto_apply_subscriptions = false, want true")
	}
	if got := restoredFull.GetString("speedtest_url"); got != "http://example.com/generate_204" {
		t.Errorf("restored speedtest_url = %q, want http://example.com/generate_204", got)
	}
	if got := restoredFull.GetString("last_proxy_apply_sha256"); got != "deadbeef1234567890" {
		t.Errorf("restored last_proxy_apply_sha256 = %q, want deadbeef1234567890", got)
	}
	var restoredState map[string]any
	if err := json.Unmarshal([]byte(restoredFull.GetString("last_proxy_apply_state")), &restoredState); err != nil {
		t.Fatalf("unmarshal restored last_proxy_apply_state: %v", err)
	}
	if !reflect.DeepEqual(restoredState, wantApplyState) {
		t.Errorf("restored last_proxy_apply_state mismatch:\ngot:  %#v\nwant: %#v", restoredState, wantApplyState)
	}
	var restoredLayout map[string]any
	if err := json.Unmarshal([]byte(restoredFull.GetString("proxy_import_layout")), &restoredLayout); err != nil {
		t.Fatalf("unmarshal restored proxy_import_layout: %v", err)
	}
	if !reflect.DeepEqual(restoredLayout, wantLayout) {
		t.Errorf("restored proxy_import_layout mismatch:\ngot:  %#v\nwant: %#v", restoredLayout, wantLayout)
	}

	restoredOff, err := app.FindRecordById(collections.CollectionMihomoInstances, instOff.Id)
	if err != nil {
		t.Fatalf("find restored instOff: %v", err)
	}
	if got := restoredOff.GetString("proxy_mode"); got != "off" {
		t.Errorf("restored instOff proxy_mode = %q, want off", got)
	}
	if restoredOff.GetBool("auto_apply_subscriptions") {
		t.Errorf("restored instOff auto_apply_subscriptions = true, want false")
	}
	if got := restoredOff.GetString("speedtest_url"); got != "" {
		t.Errorf("restored instOff speedtest_url = %q, want empty", got)
	}
	if got := restoredOff.GetString("last_proxy_apply_sha256"); got != "" {
		t.Errorf("restored instOff last_proxy_apply_sha256 = %q, want empty", got)
	}
}

func TestMigrationFRPPendingChangesUpAndDown(t *testing.T) {
	t.Parallel()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	runner := core.NewMigrationsRunner(app, core.AppMigrations)
	if _, err := runner.Up(); err != nil {
		t.Fatalf("initial up failed: %v", err)
	}

	// 回滚 1700000021 以模拟升级前的旧库。
	if _, err := runner.Down(downCountThroughPrefix(t, "1700000021_")); err != nil {
		t.Fatalf("downgrade before frp_pending_changes failed: %v", err)
	}

	srvCol, err := app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		t.Fatal(err)
	}
	if srvCol.Fields.GetByName("applied") != nil || srvCol.Fields.GetByName("pending_delete") != nil {
		t.Fatalf("expected applied/pending_delete absent before upgrade")
	}

	srv := core.NewRecord(srvCol)
	srv.Set("name", "legacy-vps")
	srv.Set("server_addr", "198.51.100.10")
	srv.Set("server_port", 7000)
	srv.Set("auth_method", "token")
	srv.Set("auth_secret", "sec_frp_01")
	srv.Set("transport", `{"protocol":"tcp"}`)
	srv.Set("log_config", `{"level":"info","max_days":3}`)
	srv.Set("enabled", true)
	srv.Set("auto_start", true)
	if err := app.Save(srv); err != nil {
		t.Fatalf("save legacy server: %v", err)
	}

	pxyCol, err := app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		t.Fatal(err)
	}
	pxy := core.NewRecord(pxyCol)
	pxy.Set("server", srv.Id)
	pxy.Set("name", "ssh-home")
	pxy.Set("proxy_type", "tcp")
	pxy.Set("local_ip", "192.168.1.10")
	pxy.Set("local_port", 22)
	pxy.Set("remote_port", 2222)
	pxy.Set("custom_domains", `[]`)
	pxy.Set("enabled", true)
	if err := app.Save(pxy); err != nil {
		t.Fatalf("save legacy proxy: %v", err)
	}

	visCol, err := app.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
	if err != nil {
		t.Fatal(err)
	}
	vis := core.NewRecord(visCol)
	vis.Set("server", srv.Id)
	vis.Set("name", "stcp-vis")
	vis.Set("visitor_type", "stcp")
	vis.Set("server_name", "remote-ssh")
	vis.Set("bind_addr", "127.0.0.1")
	vis.Set("bind_port", 6000)
	vis.Set("enabled", true)
	if err := app.Save(vis); err != nil {
		t.Fatalf("save legacy visitor: %v", err)
	}

	// 执行升级迁移。
	if _, err := runner.Up(); err != nil {
		t.Fatalf("upgrade to frp_pending_changes failed: %v", err)
	}

	// 验证三张集合均新增 applied 与 pending_delete，并已正确回填存量数据。
	for _, colName := range []string{
		collections.CollectionFRPServers,
		collections.CollectionFRPProxies,
		collections.CollectionFRPVisitors,
	} {
		col, err := app.FindCollectionByNameOrId(colName)
		if err != nil {
			t.Fatal(err)
		}
		if col.Fields.GetByName("applied") == nil || col.Fields.GetByName("pending_delete") == nil {
			t.Fatalf("%s missing applied or pending_delete after upgrade", colName)
		}
	}

	reSrv, err := app.FindRecordById(collections.CollectionFRPServers, srv.Id)
	if err != nil {
		t.Fatal(err)
	}
	if reSrv.GetBool("pending_delete") {
		t.Errorf("upgraded server pending_delete = true, want false")
	}
	var appliedSrv map[string]any
	if err := json.Unmarshal([]byte(reSrv.GetString("applied")), &appliedSrv); err != nil {
		t.Fatalf("unmarshal server applied: %v (raw=%q)", err, reSrv.GetString("applied"))
	}
	if appliedSrv["name"] != "legacy-vps" || appliedSrv["server_addr"] != "198.51.100.10" || appliedSrv["auth_secret"] != "sec_frp_01" {
		t.Errorf("unexpected server applied backfill: %#v", appliedSrv)
	}

	rePxy, err := app.FindRecordById(collections.CollectionFRPProxies, pxy.Id)
	if err != nil {
		t.Fatal(err)
	}
	if rePxy.GetBool("pending_delete") {
		t.Errorf("upgraded proxy pending_delete = true, want false")
	}
	var appliedPxy map[string]any
	if err := json.Unmarshal([]byte(rePxy.GetString("applied")), &appliedPxy); err != nil {
		t.Fatalf("unmarshal proxy applied: %v (raw=%q)", err, rePxy.GetString("applied"))
	}
	if appliedPxy["name"] != "ssh-home" || appliedPxy["local_ip"] != "192.168.1.10" || appliedPxy["remote_port"] != float64(2222) {
		t.Errorf("unexpected proxy applied backfill: %#v", appliedPxy)
	}

	reVis, err := app.FindRecordById(collections.CollectionFRPVisitors, vis.Id)
	if err != nil {
		t.Fatal(err)
	}
	if reVis.GetBool("pending_delete") {
		t.Errorf("upgraded visitor pending_delete = true, want false")
	}
	var appliedVis map[string]any
	if err := json.Unmarshal([]byte(reVis.GetString("applied")), &appliedVis); err != nil {
		t.Fatalf("unmarshal visitor applied: %v (raw=%q)", err, reVis.GetString("applied"))
	}
	if appliedVis["name"] != "stcp-vis" || appliedVis["server_name"] != "remote-ssh" || appliedVis["bind_port"] != float64(6000) {
		t.Errorf("unexpected visitor applied backfill: %#v", appliedVis)
	}

	// 验证 down 迁移移除字段。
	if _, err := runner.Down(downCountThroughPrefix(t, "1700000021_")); err != nil {
		t.Fatalf("downgrade frp_pending_changes failed: %v", err)
	}
	for _, colName := range []string{
		collections.CollectionFRPServers,
		collections.CollectionFRPProxies,
		collections.CollectionFRPVisitors,
	} {
		col, err := app.FindCollectionByNameOrId(colName)
		if err != nil {
			t.Fatal(err)
		}
		if col.Fields.GetByName("applied") != nil || col.Fields.GetByName("pending_delete") != nil {
			t.Fatalf("%s still has applied or pending_delete after downgrade", colName)
		}
	}
}
