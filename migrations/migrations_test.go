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

	// 验证回滚后再迁移可正常执行。
	runner := core.NewMigrationsRunner(app, core.AppMigrations)
	if _, err := runner.Down(1); err != nil {
		t.Fatalf("migration down: %v", err)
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
}
