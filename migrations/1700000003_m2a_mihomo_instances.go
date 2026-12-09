package migrations

import (
	"fmt"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

const (
	// CollectionMihomoInstances 存储受管的 mihomo controller 实例元数据（secret 仅存 secrets 记录 ID）。
	CollectionMihomoInstances = "mihomo_instances"
)

func init() {
	m.Register(upM2aMihomoInstances, downM2aMihomoInstances)
}

func upM2aMihomoInstances(app core.App) error {
	return createMihomoInstancesCollection(app)
}

func downM2aMihomoInstances(app core.App) error {
	col, err := app.FindCollectionByNameOrId(CollectionMihomoInstances)
	if err != nil {
		return nil
	}
	if err := app.Delete(col); err != nil {
		return fmt.Errorf("delete collection %s: %w", CollectionMihomoInstances, err)
	}
	return nil
}

func createMihomoInstancesCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionMihomoInstances); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionMihomoInstances)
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
			Name:     "controller_url",
			Required: true,
			Max:      512,
		},
		&core.TextField{
			Name: "secret",
			Max:  64,
		},
		&core.TextField{
			Name: "config_path",
			Max:  512,
		},
		&core.BoolField{
			Name: "enabled",
		},
		&core.BoolField{
			Name: "collect_traffic",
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
		"CREATE UNIQUE INDEX idx_mihomo_instances_name ON mihomo_instances (name)",
	}
	return app.Save(col)
}
