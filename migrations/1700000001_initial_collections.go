// Package migrations 定义 ohmynet 全部 PocketBase 集合迁移，是集合结构的唯一来源。
package migrations

import (
	"fmt"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

const (
	// CollectionUsers 是 PocketBase 内置用户认证集合名。
	CollectionUsers = "users"
	// CollectionSecrets 存储加密后的外部系统凭据。
	CollectionSecrets = "secrets"
	// CollectionAuditLogs 存储不可变审计日志。
	CollectionAuditLogs = "audit_logs"
	// CollectionSnapshots 存储模块配置快照。
	CollectionSnapshots = "snapshots"
)

func init() {
	m.Register(upInitialCollections, downInitialCollections)
}

func upInitialCollections(app core.App) error {
	if err := configureUsersCollection(app); err != nil {
		return fmt.Errorf("configure users collection: %w", err)
	}
	if err := createSecretsCollection(app); err != nil {
		return fmt.Errorf("create secrets collection: %w", err)
	}
	if err := createAuditLogsCollection(app); err != nil {
		return fmt.Errorf("create audit_logs collection: %w", err)
	}
	if err := createSnapshotsCollection(app); err != nil {
		return fmt.Errorf("create snapshots collection: %w", err)
	}
	return nil
}

func downInitialCollections(app core.App) error {
	for _, name := range []string{CollectionSnapshots, CollectionAuditLogs, CollectionSecrets} {
		col, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			continue
		}
		if err := app.Delete(col); err != nil {
			return fmt.Errorf("delete collection %s: %w", name, err)
		}
	}

	users, err := app.FindCollectionByNameOrId(CollectionUsers)
	if err == nil {
		users.Fields.RemoveByName("role")
		ownerRule := "id = @request.auth.id"
		users.ListRule = types.Pointer(ownerRule)
		users.ViewRule = types.Pointer(ownerRule)
		users.CreateRule = types.Pointer("")
		users.UpdateRule = types.Pointer(ownerRule)
		users.DeleteRule = types.Pointer(ownerRule)
		users.PasswordAuth.Enabled = true
		users.AuthToken.Duration = 604800
		if err := app.Save(users); err != nil {
			return fmt.Errorf("restore users collection: %w", err)
		}
	}
	return nil
}

// configureUsersCollection 收紧默认 users 集合规则并补充 role 字段。
// - 禁止匿名注册或直接通过集合 API 读写用户；
// - 关闭 PocketBase 原生 PasswordAuth 接口，使 /api/auth/login 成为唯一登录入口（减少攻击面）；
// - 缩短 AuthToken 有效期至 24 小时（登出时会进一步轮换 tokenKey 立即吊销）。
func configureUsersCollection(app core.App) error {
	users, err := app.FindCollectionByNameOrId(CollectionUsers)
	if err != nil {
		return err
	}

	users.ListRule = nil
	users.ViewRule = nil
	users.CreateRule = nil
	users.UpdateRule = nil
	users.DeleteRule = nil
	users.PasswordAuth.Enabled = false
	users.AuthToken.Duration = 86400

	if users.Fields.GetByName("role") == nil {
		users.Fields.Add(&core.SelectField{
			Name:      "role",
			Values:    []string{"admin", "viewer"},
			MaxSelect: 1,
		})
	}

	return app.Save(users)
}

// createSecretsCollection 创建密钥库集合，全部 API 规则设为仅 superuser。
func createSecretsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionSecrets); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionSecrets)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	minKeyVersion := 1.0
	col.Fields.Add(
		&core.TextField{
			Name:     "name",
			Required: true,
			Max:      128,
		},
		&core.TextField{
			Name: "kind",
			Max:  64,
		},
		&core.TextField{
			Name: "description",
			Max:  1000,
		},
		&core.TextField{
			Name:     "ciphertext",
			Required: true,
			Hidden:   true,
			Max:      1024 * 1024,
		},
		&core.TextField{
			Name:     "nonce",
			Required: true,
			Hidden:   true,
			Max:      128,
		},
		&core.NumberField{
			Name:     "key_version",
			Required: true,
			OnlyInt:  true,
			Min:      &minKeyVersion,
		},
		&core.TextField{
			Name: "site",
			Max:  64,
		},
		&core.AutodateField{
			Name:     "created",
			OnCreate: true,
		},
		&core.AutodateField{
			Name:     "updated",
			OnCreate: true,
			OnUpdate: true,
		},
	)

	col.AddIndex("idx_secrets_name", true, "name", "")
	return app.Save(col)
}

// createAuditLogsCollection 创建审计日志集合，禁止通过集合 API 修改与删除。
func createAuditLogsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionAuditLogs); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionAuditLogs)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.DateField{
			Name:     "time",
			Required: true,
		},
		&core.TextField{
			Name:     "actor",
			Required: true,
			Max:      128,
		},
		&core.TextField{
			Name:     "action",
			Required: true,
			Max:      128,
		},
		&core.TextField{
			Name: "target",
			Max:  512,
		},
		&core.SelectField{
			Name:      "result",
			Required:  true,
			Values:    []string{"ok", "error"},
			MaxSelect: 1,
		},
		&core.JSONField{
			Name:    "detail",
			MaxSize: 256 * 1024,
		},
		&core.TextField{
			Name: "ip",
			Max:  64,
		},
		&core.TextField{
			Name: "site",
			Max:  64,
		},
	)

	col.AddIndex("idx_audit_logs_time", false, "time", "")
	col.AddIndex("idx_audit_logs_action", false, "action", "")
	col.AddIndex("idx_audit_logs_actor", false, "actor", "")
	return app.Save(col)
}

// createSnapshotsCollection 创建配置快照集合。
func createSnapshotsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionSnapshots); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionSnapshots)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{
			Name:     "module",
			Required: true,
			Max:      64,
		},
		&core.TextField{
			Name:     "target",
			Required: true,
			Max:      512,
		},
		&core.TextField{
			Name: "content",
			Max:  10 * 1024 * 1024,
		},
		&core.TextField{
			Name:     "content_hash",
			Required: true,
			Max:      64,
		},
		&core.TextField{
			Name: "parent",
			Max:  64,
		},
		&core.TextField{
			Name: "created_by",
			Max:  128,
		},
		&core.DateField{
			Name: "applied_at",
		},
		&core.TextField{
			Name: "note",
			Max:  1000,
		},
		&core.TextField{
			Name: "site",
			Max:  64,
		},
		&core.AutodateField{
			Name:     "created",
			OnCreate: true,
		},
		&core.AutodateField{
			Name:     "updated",
			OnCreate: true,
			OnUpdate: true,
		},
	)

	col.AddIndex("idx_snapshots_target", false, "target", "")
	col.AddIndex("idx_snapshots_module_target", false, "module, target", "")
	return app.Save(col)
}
