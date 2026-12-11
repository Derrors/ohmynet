package migrations

import (
	"fmt"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

const (
	// CollectionProxySources 存储代理节点来源（ohmynet 订阅 / 透传 http provider / 本地文件，M4a §2）。
	CollectionProxySources = "proxy_sources"
	// CollectionProxySnapshots 存储订阅抓取加密快照与解析元数据（M4a §2）。
	CollectionProxySnapshots = "proxy_snapshots"
	// CollectionProxyNodesManual 存储用户手动维护的顶层 proxies 加密定义（M4a §2）。
	CollectionProxyNodesManual = "proxy_nodes_manual"
	// CollectionProxyGroups 存储策略组配置（M4a §2）。
	CollectionProxyGroups = "proxy_groups"
	// CollectionProxyRuleProviders 存储透传的 rule-providers 配置（M4a §2）。
	CollectionProxyRuleProviders = "proxy_rule_providers"
	// CollectionProxyRules 存储有序规则文本（不含托管块 rule_direct，M4a §2）。
	CollectionProxyRules = "proxy_rules"
	// CollectionProxyImports 存储导入现有配置的基线记录与往返比较报告（M4a §2）。
	CollectionProxyImports = "proxy_imports"
)

func init() {
	m.Register(upM4aProxyCollections, downM4aProxyCollections)
}

func upM4aProxyCollections(app core.App) error {
	if err := upgradeMihomoInstancesForProxy(app); err != nil {
		return fmt.Errorf("upgrade %s collection for proxy: %w", CollectionMihomoInstances, err)
	}
	if err := createProxySourcesCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionProxySources, err)
	}
	if err := createProxySnapshotsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionProxySnapshots, err)
	}
	if err := createProxyNodesManualCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionProxyNodesManual, err)
	}
	if err := createProxyGroupsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionProxyGroups, err)
	}
	if err := createProxyRuleProvidersCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionProxyRuleProviders, err)
	}
	if err := createProxyRulesCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionProxyRules, err)
	}
	if err := createProxyImportsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionProxyImports, err)
	}
	return nil
}

func downM4aProxyCollections(app core.App) error {
	for _, name := range []string{
		CollectionProxyImports,
		CollectionProxyRules,
		CollectionProxyRuleProviders,
		CollectionProxyGroups,
		CollectionProxyNodesManual,
		CollectionProxySnapshots,
		CollectionProxySources,
	} {
		col, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			continue
		}
		if err := app.Delete(col); err != nil {
			return fmt.Errorf("delete collection %s: %w", name, err)
		}
	}

	if col, err := app.FindCollectionByNameOrId(CollectionMihomoInstances); err == nil {
		col.Fields.RemoveByName("proxy_mode")
		col.Fields.RemoveByName("auto_apply_subscriptions")
		col.Fields.RemoveByName("last_proxy_apply_sha256")
		col.Fields.RemoveByName("last_proxy_apply_state")
		if err := app.Save(col); err != nil {
			return fmt.Errorf("downgrade %s: %w", CollectionMihomoInstances, err)
		}
	}

	// S4：回滚 M4a 迁移时同步清理不再被任何模块使用的 kind="proxy" 孤儿密钥。
	if secCol, err := app.FindCollectionByNameOrId(CollectionSecrets); err == nil {
		var proxySecs []*core.Record
		if err := app.RecordQuery(secCol).
			Where(dbx.HashExp{"kind": "proxy"}).
			All(&proxySecs); err == nil {
			for _, rec := range proxySecs {
				_ = app.Delete(rec)
			}
		}
	}
	return nil
}

func upgradeMihomoInstancesForProxy(app core.App) error {
	col, err := app.FindCollectionByNameOrId(CollectionMihomoInstances)
	if err != nil {
		return err
	}
	changed := false
	if col.Fields.GetByName("proxy_mode") == nil {
		// M11 #3：与 report §2.1 保持一致，使用单选 SelectField 严格约束 off / full 枚举值。
		col.Fields.Add(&core.SelectField{
			Name:      "proxy_mode",
			Values:    []string{"off", "full"},
			MaxSelect: 1,
		})
		changed = true
	}
	if col.Fields.GetByName("auto_apply_subscriptions") == nil {
		col.Fields.Add(&core.BoolField{
			Name: "auto_apply_subscriptions",
		})
		changed = true
	}
	if col.Fields.GetByName("last_proxy_apply_sha256") == nil {
		col.Fields.Add(&core.TextField{
			Name: "last_proxy_apply_sha256",
			Max:  128,
		})
		changed = true
	}
	if col.Fields.GetByName("last_proxy_apply_state") == nil {
		// B4 / M9：记录上次成功 Apply 写入的托管 provider 文件清单与各文件节点数基线。
		col.Fields.Add(&core.JSONField{
			Name:    "last_proxy_apply_state",
			MaxSize: 262144,
		})
		changed = true
	}
	if !changed {
		return nil
	}
	return app.Save(col)
}

func createProxySourcesCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionProxySources); err == nil {
		return nil
	}
	col := core.NewBaseCollection(CollectionProxySources)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{Name: "instance", Required: true, Max: 64},
		&core.TextField{Name: "name", Required: true, Max: 128},
		&core.TextField{Name: "kind", Required: true, Max: 32},
		&core.TextField{Name: "url_secret", Max: 64},
		&core.TextField{Name: "headers_secret", Max: 64},
		&core.TextField{Name: "user_agent", Max: 256},
		&core.BoolField{Name: "allow_private"},
		&core.NumberField{Name: "refresh_interval_sec"},
		&core.TextField{Name: "filter", Max: 1024},
		&core.TextField{Name: "exclude_filter", Max: 1024},
		&core.JSONField{Name: "rename_rules", MaxSize: 65536},
		&core.TextField{Name: "name_prefix", Max: 64},
		&core.JSONField{Name: "health_check", MaxSize: 65536},
		&core.JSONField{Name: "override", MaxSize: 65536},
		&core.JSONField{Name: "raw_options", MaxSize: 131072},
		&core.TextField{Name: "local_path", Max: 512},
		&core.BoolField{Name: "enabled"},
		&core.NumberField{Name: "order"},
		&core.TextField{Name: "last_fetch_at", Max: 64},
		&core.TextField{Name: "last_success_snapshot", Max: 64},
		&core.TextField{Name: "last_error", Max: 1024},
		&core.NumberField{Name: "consecutive_failures"},
		&core.JSONField{Name: "userinfo", MaxSize: 8192},
		&core.AutodateField{Name: "created", OnCreate: true},
		&core.AutodateField{Name: "updated", OnCreate: true, OnUpdate: true},
	)
	col.Indexes = types.JSONArray[string]{
		"CREATE UNIQUE INDEX idx_proxy_sources_instance_name ON proxy_sources (instance, name)",
		"CREATE INDEX idx_proxy_sources_instance_order ON proxy_sources (instance, \"order\")",
	}
	return app.Save(col)
}

func createProxySnapshotsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionProxySnapshots); err == nil {
		return nil
	}
	col := core.NewBaseCollection(CollectionProxySnapshots)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{Name: "source", Required: true, Max: 64},
		&core.TextField{Name: "fetched_at", Required: true, Max: 64},
		&core.TextField{Name: "status", Required: true, Max: 16},
		// 加密后的订阅原文（10 MiB 明文经 AES-GCM + Base64 编码后约 14 MiB，上限留足余量）
		&core.TextField{Name: "content", Max: 20 << 20},
		&core.TextField{Name: "nonce", Max: 128},
		&core.NumberField{Name: "key_version"},
		&core.TextField{Name: "sha256", Max: 128},
		&core.NumberField{Name: "node_count"},
		&core.JSONField{Name: "parse_warnings", MaxSize: 131072},
		&core.TextField{Name: "error", Max: 1024},
		&core.AutodateField{Name: "created", OnCreate: true},
	)
	col.Indexes = types.JSONArray[string]{
		"CREATE INDEX idx_proxy_snapshots_source_fetched ON proxy_snapshots (source, fetched_at)",
	}
	return app.Save(col)
}

func createProxyNodesManualCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionProxyNodesManual); err == nil {
		return nil
	}
	col := core.NewBaseCollection(CollectionProxyNodesManual)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{Name: "instance", Required: true, Max: 64},
		&core.TextField{Name: "name", Required: true, Max: 128},
		&core.TextField{Name: "definition", Required: true, Max: 131072},
		&core.TextField{Name: "nonce", Required: true, Max: 128},
		&core.NumberField{Name: "key_version"},
		&core.NumberField{Name: "order"},
		&core.BoolField{Name: "enabled"},
		&core.AutodateField{Name: "created", OnCreate: true},
		&core.AutodateField{Name: "updated", OnCreate: true, OnUpdate: true},
	)
	col.Indexes = types.JSONArray[string]{
		"CREATE UNIQUE INDEX idx_proxy_nodes_manual_instance_name ON proxy_nodes_manual (instance, name)",
		"CREATE INDEX idx_proxy_nodes_manual_instance_order ON proxy_nodes_manual (instance, \"order\")",
	}
	return app.Save(col)
}

func createProxyGroupsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionProxyGroups); err == nil {
		return nil
	}
	col := core.NewBaseCollection(CollectionProxyGroups)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{Name: "instance", Required: true, Max: 64},
		&core.TextField{Name: "name", Required: true, Max: 128},
		&core.TextField{Name: "type", Required: true, Max: 32},
		&core.JSONField{Name: "members", MaxSize: 131072},
		&core.JSONField{Name: "use", MaxSize: 65536},
		&core.TextField{Name: "filter", Max: 1024},
		&core.TextField{Name: "exclude_filter", Max: 1024},
		&core.JSONField{Name: "options", MaxSize: 131072},
		&core.NumberField{Name: "order"},
		&core.AutodateField{Name: "created", OnCreate: true},
		&core.AutodateField{Name: "updated", OnCreate: true, OnUpdate: true},
	)
	col.Indexes = types.JSONArray[string]{
		"CREATE UNIQUE INDEX idx_proxy_groups_instance_name ON proxy_groups (instance, name)",
		"CREATE INDEX idx_proxy_groups_instance_order ON proxy_groups (instance, \"order\")",
	}
	return app.Save(col)
}

func createProxyRuleProvidersCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionProxyRuleProviders); err == nil {
		return nil
	}
	col := core.NewBaseCollection(CollectionProxyRuleProviders)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{Name: "instance", Required: true, Max: 64},
		&core.TextField{Name: "name", Required: true, Max: 128},
		&core.TextField{Name: "url_secret", Max: 64},
		&core.TextField{Name: "headers_secret", Max: 64},
		&core.JSONField{Name: "definition", MaxSize: 131072},
		&core.NumberField{Name: "order"},
		&core.AutodateField{Name: "created", OnCreate: true},
		&core.AutodateField{Name: "updated", OnCreate: true, OnUpdate: true},
	)
	col.Indexes = types.JSONArray[string]{
		"CREATE UNIQUE INDEX idx_proxy_rule_providers_instance_name ON proxy_rule_providers (instance, name)",
		"CREATE INDEX idx_proxy_rule_providers_instance_order ON proxy_rule_providers (instance, \"order\")",
	}
	return app.Save(col)
}

func createProxyRulesCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionProxyRules); err == nil {
		return nil
	}
	col := core.NewBaseCollection(CollectionProxyRules)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{Name: "instance", Required: true, Max: 64},
		&core.NumberField{Name: "order"},
		&core.TextField{Name: "raw", Required: true, Max: 2048},
		&core.BoolField{Name: "enabled"},
		&core.TextField{Name: "note", Max: 512},
		&core.AutodateField{Name: "created", OnCreate: true},
		&core.AutodateField{Name: "updated", OnCreate: true, OnUpdate: true},
	)
	col.Indexes = types.JSONArray[string]{
		"CREATE INDEX idx_proxy_rules_instance_order ON proxy_rules (instance, \"order\")",
	}
	return app.Save(col)
}

func createProxyImportsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionProxyImports); err == nil {
		return nil
	}
	col := core.NewBaseCollection(CollectionProxyImports)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{Name: "instance", Required: true, Max: 64},
		&core.TextField{Name: "imported_at", Required: true, Max: 64},
		&core.TextField{Name: "source_sha256", Required: true, Max: 128},
		&core.BoolField{Name: "round_trip_ok"},
		&core.JSONField{Name: "report", MaxSize: 1048576},
		&core.AutodateField{Name: "created", OnCreate: true},
	)
	col.Indexes = types.JSONArray[string]{
		"CREATE INDEX idx_proxy_imports_instance_time ON proxy_imports (instance, imported_at)",
	}
	return app.Save(col)
}
