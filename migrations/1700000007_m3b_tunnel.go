package migrations

import (
	"fmt"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

const (
	// CollectionFRPServers 存储受管 frps 服务器连接配置与运行状态（凭据仅存 secrets 引用）。
	CollectionFRPServers = "frp_servers"
	// CollectionFRPProxies 存储受管 frpc 代理配置（敏感凭据均存 secrets 引用）。
	CollectionFRPProxies = "frp_proxies"
	// CollectionFRPVisitors 存储受管 frpc 访问端配置（secret_key 仅存 secrets 引用）。
	CollectionFRPVisitors = "frp_visitors"
)

func init() {
	m.Register(upM3bTunnelCollections, downM3bTunnelCollections)
}

func upM3bTunnelCollections(app core.App) error {
	if err := upgradeMihomoInstancesForAutoApplyOwned(app); err != nil {
		return fmt.Errorf("upgrade %s collection: %w", CollectionMihomoInstances, err)
	}
	if err := createFRPServersCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionFRPServers, err)
	}
	if err := createFRPProxiesCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionFRPProxies, err)
	}
	if err := createFRPVisitorsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionFRPVisitors, err)
	}
	return nil
}

func downM3bTunnelCollections(app core.App) error {
	for _, name := range []string{
		CollectionFRPVisitors,
		CollectionFRPProxies,
		CollectionFRPServers,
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
		col.Fields.RemoveByName("auto_apply_owned")
		if err := app.Save(col); err != nil {
			return fmt.Errorf("downgrade %s: %w", CollectionMihomoInstances, err)
		}
	}
	return nil
}

func upgradeMihomoInstancesForAutoApplyOwned(app core.App) error {
	col, err := app.FindCollectionByNameOrId(CollectionMihomoInstances)
	if err != nil {
		return err
	}
	if col.Fields.GetByName("auto_apply_owned") != nil {
		return nil
	}
	col.Fields.Add(&core.BoolField{Name: "auto_apply_owned"})
	return app.Save(col)
}

func createFRPServersCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionFRPServers); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionFRPServers)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	minPort := 1.0
	maxPort := 65535.0

	col.Fields.Add(
		&core.TextField{
			Name:     "name",
			Required: true,
			Max:      128,
		},
		&core.TextField{
			Name:     "server_addr",
			Required: true,
			Max:      255,
		},
		&core.NumberField{
			Name:     "server_port",
			Required: true,
			OnlyInt:  true,
			Min:      &minPort,
			Max:      &maxPort,
		},
		&core.TextField{
			Name: "user",
			Max:  128,
		},
		&core.SelectField{
			Name:      "auth_method",
			Required:  true,
			Values:    []string{"token", "oidc", "none"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name: "auth_secret",
			Max:  64,
		},
		&core.JSONField{
			Name:    "auth_config",
			MaxSize: 65536,
		},
		&core.JSONField{
			Name:    "transport",
			MaxSize: 65536,
		},
		&core.JSONField{
			Name:    "log_config",
			MaxSize: 8192,
		},
		&core.JSONField{
			Name:    "metadatas",
			MaxSize: 16384,
		},
		&core.TextField{
			Name: "tls_client_key",
			Max:  64,
		},
		&core.TextField{
			Name: "tls_client_cert",
			Max:  65536,
		},
		&core.TextField{
			Name: "tls_trusted_ca",
			Max:  65536,
		},
		&core.BoolField{
			Name: "tls_insecure_skip_verify",
		},
		&core.TextField{
			Name: "description",
			Max:  500,
		},
		&core.BoolField{
			Name: "enabled",
		},
		&core.BoolField{
			Name: "auto_start",
		},
		&core.TextField{
			Name: "owned_by",
			Max:  128,
		},
		&core.SelectField{
			Name:      "status",
			Values:    []string{"stopped", "starting", "running", "error"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name: "last_error",
			Max:  2000,
		},
		&core.JSONField{
			Name:    "resolved_ips",
			MaxSize: 8192,
		},
		&core.TextField{
			Name: "resolved_at",
			Max:  64,
		},
		&core.TextField{
			Name: "bound_local_ip",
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
	col.Indexes = types.JSONArray[string]{
		"CREATE UNIQUE INDEX idx_frp_servers_name ON frp_servers (name)",
	}
	return app.Save(col)
}

func createFRPProxiesCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionFRPProxies); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionFRPProxies)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	minZero := 0.0
	maxPort := 65535.0

	col.Fields.Add(
		&core.TextField{
			Name:     "server",
			Required: true,
			Max:      64,
		},
		&core.TextField{
			Name:     "name",
			Required: true,
			Max:      128,
		},
		&core.SelectField{
			Name:      "proxy_type",
			Required:  true,
			Values:    []string{"tcp", "udp", "http", "https", "tcpmux", "stcp", "xtcp", "sudp"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name: "local_ip",
			Max:  255,
		},
		&core.NumberField{
			Name:    "local_port",
			OnlyInt: true,
			Min:     &minZero,
			Max:     &maxPort,
		},
		&core.NumberField{
			Name:    "remote_port",
			OnlyInt: true,
			Min:     &minZero,
			Max:     &maxPort,
		},
		&core.TextField{
			Name: "subdomain",
			Max:  255,
		},
		&core.JSONField{
			Name:    "custom_domains",
			MaxSize: 16384,
		},
		&core.JSONField{
			Name:    "transport",
			MaxSize: 16384,
		},
		&core.JSONField{
			Name:    "plugin",
			MaxSize: 65536,
		},
		&core.TextField{
			Name: "secret_key",
			Max:  64,
		},
		&core.TextField{
			Name: "http_password",
			Max:  64,
		},
		&core.TextField{
			Name: "plugin_password",
			Max:  64,
		},
		&core.TextField{
			Name: "plugin_tls_key",
			Max:  64,
		},
		&core.JSONField{
			Name:    "allow_users",
			MaxSize: 16384,
		},
		&core.JSONField{
			Name:    "health_check",
			MaxSize: 16384,
		},
		&core.JSONField{
			Name:    "options",
			MaxSize: 32768,
		},
		&core.TextField{
			Name: "description",
			Max:  500,
		},
		&core.BoolField{
			Name: "enabled",
		},
		&core.SelectField{
			Name:      "boot_status",
			Values:    []string{"offline", "online", "error"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name: "last_error",
			Max:  2000,
		},
		&core.TextField{
			Name: "owned_by",
			Max:  128,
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
	col.Indexes = types.JSONArray[string]{
		"CREATE UNIQUE INDEX idx_frp_proxies_server_name ON frp_proxies (server, name)",
		"CREATE INDEX idx_frp_proxies_server ON frp_proxies (server)",
	}
	return app.Save(col)
}

func createFRPVisitorsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionFRPVisitors); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionFRPVisitors)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	minBindPort := -1.0
	maxPort := 65535.0
	minZero := 0.0

	col.Fields.Add(
		&core.TextField{
			Name:     "server",
			Required: true,
			Max:      64,
		},
		&core.TextField{
			Name:     "name",
			Required: true,
			Max:      128,
		},
		&core.SelectField{
			Name:      "visitor_type",
			Required:  true,
			Values:    []string{"stcp", "sudp", "xtcp"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name:     "server_name",
			Required: true,
			Max:      128,
		},
		&core.TextField{
			Name: "server_user",
			Max:  128,
		},
		&core.TextField{
			Name: "secret_key",
			Max:  64,
		},
		&core.TextField{
			Name: "bind_addr",
			Max:  255,
		},
		&core.NumberField{
			Name:    "bind_port",
			OnlyInt: true,
			Min:     &minBindPort,
			Max:     &maxPort,
		},
		&core.BoolField{
			Name: "keep_tunnel_open",
		},
		&core.TextField{
			Name: "fallback_to",
			Max:  64,
		},
		&core.NumberField{
			Name:    "fallback_timeout_ms",
			OnlyInt: true,
			Min:     &minZero,
		},
		&core.JSONField{
			Name:    "transport",
			MaxSize: 16384,
		},
		&core.TextField{
			Name: "description",
			Max:  500,
		},
		&core.BoolField{
			Name: "enabled",
		},
		&core.TextField{
			Name: "owned_by",
			Max:  128,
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
	col.Indexes = types.JSONArray[string]{
		"CREATE UNIQUE INDEX idx_frp_visitors_server_name ON frp_visitors (server, name)",
		"CREATE INDEX idx_frp_visitors_server ON frp_visitors (server)",
	}
	return app.Save(col)
}
