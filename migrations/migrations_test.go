package migrations_test

import (
	"testing"

	"github.com/Derrors/ohmynet/migrations"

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

func TestInitialCollectionsMigration(t *testing.T) {
	app := newTestApp(t)

	// 验证 users 集合已收紧规则且包含 role 字段。
	users, err := app.FindCollectionByNameOrId(migrations.CollectionUsers)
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
	secrets, err := app.FindCollectionByNameOrId(migrations.CollectionSecrets)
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
	auditCol, err := app.FindCollectionByNameOrId(migrations.CollectionAuditLogs)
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
	snapCol, err := app.FindCollectionByNameOrId(migrations.CollectionSnapshots)
	if err != nil {
		t.Fatalf("find snapshots collection: %v", err)
	}
	for _, field := range []string{"module", "target", "content", "content_hash", "parent", "created_by", "applied_at", "note"} {
		if snapCol.Fields.GetByName(field) == nil {
			t.Fatalf("missing snapshots field %q", field)
		}
	}

	// 验证 M1 与 M2a 新增集合及其 API 规则均为 nil。
	customCollections := map[string][]string{
		migrations.CollectionNetdiagReports:  {"report_json", "nat_type", "has_public_ipv4", "has_ipv6", "trigger", "duration_ms", "error", "created", "updated"},
		migrations.CollectionDNSProviders:    {"name", "type", "credential", "enabled", "created", "updated"},
		migrations.CollectionIPSources:       {"name", "kind", "family", "params", "created", "updated"},
		migrations.CollectionDNSRecords:      {"provider", "zone", "name", "type", "source", "ttl", "proxied", "owned_by", "enabled", "verify_ns", "last_ip", "last_sync", "last_error", "remote_id", "next_retry_at", "fail_count", "created", "updated"},
		migrations.CollectionMihomoInstances: {"name", "controller_url", "secret", "config_path", "enabled", "collect_traffic", "created", "updated"},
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
	recCol, _ := app.FindCollectionByNameOrId(migrations.CollectionDNSRecords)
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
	mihomoCol, _ := app.FindCollectionByNameOrId(migrations.CollectionMihomoInstances)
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

	// 验证回滚后再迁移可正常执行（含 M2a、M1 与 M0 全部迁移）。
	runner := core.NewMigrationsRunner(app, core.AppMigrations)
	if _, err := runner.Down(3); err != nil {
		t.Fatalf("migration down: %v", err)
	}
	if _, err := app.FindCollectionByNameOrId(migrations.CollectionMihomoInstances); err == nil {
		t.Fatalf("expected mihomo_instances collection to be deleted on down migration")
	}
	if _, err := app.FindCollectionByNameOrId(migrations.CollectionDNSRecords); err == nil {
		t.Fatalf("expected dns_records collection to be deleted on down migration")
	}
	if _, err := app.FindCollectionByNameOrId(migrations.CollectionSecrets); err == nil {
		t.Fatalf("expected secrets collection to be deleted on down migration")
	}
	if _, err := runner.Up(); err != nil {
		t.Fatalf("migration up again: %v", err)
	}
	if _, err := app.FindCollectionByNameOrId(migrations.CollectionSecrets); err != nil {
		t.Fatalf("expected secrets collection after re-up: %v", err)
	}
	if _, err := app.FindCollectionByNameOrId(migrations.CollectionDNSRecords); err != nil {
		t.Fatalf("expected dns_records collection after re-up: %v", err)
	}
	if _, err := app.FindCollectionByNameOrId(migrations.CollectionMihomoInstances); err != nil {
		t.Fatalf("expected mihomo_instances collection after re-up: %v", err)
	}
}
