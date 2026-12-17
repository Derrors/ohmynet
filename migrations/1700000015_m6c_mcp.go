package migrations

import (
	"fmt"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

func init() {
	m.Register(upM6cMCP, downM6cMCP)
}

func upM6cMCP(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(collections.CollectionMCPTokens); err == nil {
		return nil
	}

	col := core.NewBaseCollection(collections.CollectionMCPTokens)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{
			Name:     "name",
			Required: true,
			Min:      1,
			Max:      64,
		},
		&core.TextField{
			Name:     "token_hash",
			Required: true,
			Min:      64,
			Max:      128,
		},
		&core.TextField{
			Name: "token_prefix",
			Max:  32,
		},
		&core.SelectField{
			Name:      "categories",
			Required:  true,
			Values:    []string{"diagnostics", "link", "traffic", "devices", "exposure", "audit"},
			MaxSelect: 6,
		},
		&core.BoolField{
			Name: "enabled",
		},
		&core.DateField{
			Name: "expires_at",
		},
		&core.DateField{
			Name: "last_used_at",
		},
		&core.TextField{
			Name: "created_by",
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
		"CREATE UNIQUE INDEX idx_mcp_tokens_name ON mcp_tokens (name)",
		"CREATE UNIQUE INDEX idx_mcp_tokens_hash ON mcp_tokens (token_hash)",
	}

	if err := app.Save(col); err != nil {
		return fmt.Errorf("create %s collection: %w", collections.CollectionMCPTokens, err)
	}
	return nil
}

func downM6cMCP(app core.App) error {
	if col, err := app.FindCollectionByNameOrId(collections.CollectionMCPTokens); err == nil {
		if err := app.Delete(col); err != nil {
			return fmt.Errorf("delete collection %s: %w", collections.CollectionMCPTokens, err)
		}
	}
	return nil
}
