package migrations

import (
	"fmt"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

func init() {
	m.Register(upM3cAgentCollections, downM3cAgentCollections)
}

func upM3cAgentCollections(app core.App) error {
	if err := createAgentsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", collections.CollectionAgents, err)
	}
	if err := createAgentFRPSConfigsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", collections.CollectionAgentFRPSConfigs, err)
	}
	if err := upgradeFRPServersForAgentLink(app); err != nil {
		return fmt.Errorf("upgrade %s collection: %w", collections.CollectionFRPServers, err)
	}
	return nil
}

func downM3cAgentCollections(app core.App) error {
	if col, err := app.FindCollectionByNameOrId(collections.CollectionFRPServers); err == nil {
		col.Fields.RemoveByName("agent")
		col.RemoveIndex("idx_frp_servers_agent")
		if err := app.Save(col); err != nil {
			return fmt.Errorf("downgrade %s: %w", collections.CollectionFRPServers, err)
		}
	}

	for _, name := range []string{
		collections.CollectionAgentFRPSConfigs,
		collections.CollectionAgents,
	} {
		col, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			continue
		}
		if err := app.Delete(col); err != nil {
			return fmt.Errorf("delete collection %s: %w", name, err)
		}
	}
	return nil
}

func createAgentsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(collections.CollectionAgents); err == nil {
		return nil
	}

	col := core.NewBaseCollection(collections.CollectionAgents)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{
			Name:     "name",
			Required: true,
			Max:      128,
		},
		&core.TextField{
			Name:     "url",
			Required: true,
			Max:      512,
		},
		&core.TextField{
			Name:     "spki_sha256",
			Required: true,
			Max:      128,
		},
		&core.TextField{
			Name: "token",
			Max:  64,
		},
		&core.TextField{
			Name: "pending_token",
			Max:  64,
		},
		&core.BoolField{
			Name: "enabled",
		},
		&core.SelectField{
			Name:      "status",
			Values:    []string{"unknown", "online", "offline", "fingerprint_mismatch", "auth_failed"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name: "last_error",
			Max:  2048,
		},
		&core.TextField{
			Name: "last_seen",
			Max:  64,
		},
		&core.TextField{
			Name: "version",
			Max:  128,
		},
		&core.TextField{
			Name: "frp_version",
			Max:  128,
		},
		&core.JSONField{
			Name:    "capabilities",
			MaxSize: 32 * 1024,
		},
		&core.JSONField{
			Name:    "public_ips",
			MaxSize: 32 * 1024,
		},
		&core.JSONField{
			Name:    "resolved_ips",
			MaxSize: 32 * 1024,
		},
		&core.TextField{
			Name: "resolved_at",
			Max:  64,
		},
		&core.BoolField{
			Name: "allow_private_probe_targets",
		},
		&core.BoolField{
			Name: "self_addr_configured",
		},
		&core.BoolField{
			Name: "in_container",
		},
		&core.TextField{
			Name: "frps_ca_cert_pem",
			Max:  64 * 1024,
		},
		&core.TextField{
			Name: "frps_ca_changed_at",
			Max:  64,
		},
		&core.JSONField{
			Name:    "last_frps_status",
			MaxSize: 256 * 1024,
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
		"CREATE UNIQUE INDEX idx_agents_name ON agents (name)",
	}

	return app.Save(col)
}

func createAgentFRPSConfigsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(collections.CollectionAgentFRPSConfigs); err == nil {
		return nil
	}

	agentsCol, err := app.FindCollectionByNameOrId(collections.CollectionAgents)
	if err != nil {
		return fmt.Errorf("find %s collection: %w", collections.CollectionAgents, err)
	}

	col := core.NewBaseCollection(collections.CollectionAgentFRPSConfigs)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.RelationField{
			Name:          "agent",
			Required:      true,
			CollectionId:  agentsCol.Id,
			MaxSelect:     1,
			CascadeDelete: true,
		},
		&core.JSONField{
			Name:    "config",
			MaxSize: 64 * 1024,
		},
		&core.TextField{
			Name: "auth_token",
			Max:  64,
		},
		&core.JSONField{
			Name:    "applied_config",
			MaxSize: 64 * 1024,
		},
		&core.TextField{
			Name: "applied_auth_token",
			Max:  64,
		},
		&core.TextField{
			Name: "applied_version",
			Max:  64,
		},
		&core.TextField{
			Name: "last_applied_at",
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
		"CREATE UNIQUE INDEX idx_agent_frps_configs_agent ON agent_frps_configs (agent)",
	}

	return app.Save(col)
}

func upgradeFRPServersForAgentLink(app core.App) error {
	col, err := app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return err
	}
	if col.Fields.GetByName("agent") != nil {
		return nil
	}
	agentsCol, err := app.FindCollectionByNameOrId(collections.CollectionAgents)
	if err != nil {
		return fmt.Errorf("find %s collection: %w", collections.CollectionAgents, err)
	}

	col.Fields.Add(&core.RelationField{
		Name:          "agent",
		Required:      false,
		CollectionId:  agentsCol.Id,
		MaxSelect:     1,
		CascadeDelete: false,
	})
	col.Indexes = append(col.Indexes, "CREATE INDEX idx_frp_servers_agent ON frp_servers (agent)")
	return app.Save(col)
}
