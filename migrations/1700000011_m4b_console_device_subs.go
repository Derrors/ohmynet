package migrations

import (
	"fmt"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

func init() {
	m.Register(upM4bConsoleAndDeviceSubs, downM4bConsoleAndDeviceSubs)
}

func upM4bConsoleAndDeviceSubs(app core.App) error {
	if err := upgradeMihomoInstancesForM4b(app); err != nil {
		return fmt.Errorf("upgrade %s collection for console and device subscriptions: %w", collections.CollectionMihomoInstances, err)
	}
	if err := createProxyDeviceSubscriptionsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", collections.CollectionProxyDeviceSubscriptions, err)
	}
	return nil
}

func downM4bConsoleAndDeviceSubs(app core.App) error {
	if col, err := app.FindCollectionByNameOrId(collections.CollectionProxyDeviceSubscriptions); err == nil {
		if err := app.Delete(col); err != nil {
			return fmt.Errorf("delete collection %s: %w", collections.CollectionProxyDeviceSubscriptions, err)
		}
	}

	if col, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances); err == nil {
		col.Fields.RemoveByName("speedtest_url")
		col.Fields.RemoveByName("proxy_import_layout")
		if err := app.Save(col); err != nil {
			return fmt.Errorf("downgrade %s: %w", collections.CollectionMihomoInstances, err)
		}
	}

	return nil
}

func upgradeMihomoInstancesForM4b(app core.App) error {
	col, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		return err
	}

	changed := false
	if col.Fields.GetByName("speedtest_url") == nil {
		col.Fields.Add(&core.TextField{
			Name: "speedtest_url",
			Max:  512,
		})
		changed = true
	}
	if col.Fields.GetByName("proxy_import_layout") == nil {
		col.Fields.Add(&core.JSONField{
			Name:    "proxy_import_layout",
			MaxSize: 2 * 1024 * 1024,
		})
		changed = true
	}
	if !changed {
		return nil
	}
	return app.Save(col)
}

func createProxyDeviceSubscriptionsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(collections.CollectionProxyDeviceSubscriptions); err == nil {
		return nil
	}

	instCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		return fmt.Errorf("find %s: %w", collections.CollectionMihomoInstances, err)
	}
	devCol, err := app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		return fmt.Errorf("find %s: %w", collections.CollectionDevices, err)
	}

	col := core.NewBaseCollection(collections.CollectionProxyDeviceSubscriptions)
	col.Fields.Add(
		&core.RelationField{
			Name:          "instance",
			CollectionId:  instCol.Id,
			Required:      true,
			MaxSelect:     1,
			CascadeDelete: true,
		},
		&core.TextField{
			Name:     "name",
			Required: true,
			Max:      128,
		},
		&core.RelationField{
			Name:          "device",
			CollectionId:  devCol.Id,
			Required:      false,
			MaxSelect:     1,
			CascadeDelete: false,
		},
		&core.TextField{
			Name:     "token_hash",
			Required: true,
			Max:      128,
		},
		&core.TextField{
			Name:     "token_prefix",
			Required: true,
			Max:      16,
		},
		&core.BoolField{Name: "enabled"},
		&core.SelectField{
			Name:      "format",
			Required:  true,
			Values:    []string{"mihomo_profile", "mihomo_provider"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name: "template",
			Max:  256 * 1024,
		},
		&core.BoolField{Name: "include_upstream_urls"},
		&core.JSONField{
			Name:    "include_groups",
			MaxSize: 256 * 1024,
		},
		&core.JSONField{
			Name:    "exclude_rules_with_policies",
			MaxSize: 256 * 1024,
		},
		&core.NumberField{
			Name:    "update_interval_hours",
			OnlyInt: true,
		},
		&core.TextField{Name: "last_fetched_at", Max: 64},
		&core.TextField{Name: "last_fetched_ip", Max: 128},
		&core.NumberField{
			Name:    "fetch_count",
			OnlyInt: true,
		},
		&core.TextField{Name: "rotated_at", Max: 64},
		&core.AutodateField{Name: "created", OnCreate: true},
		&core.AutodateField{Name: "updated", OnCreate: true, OnUpdate: true},
	)
	col.Indexes = types.JSONArray[string]{
		"CREATE UNIQUE INDEX idx_proxy_device_subs_instance_name ON proxy_device_subscriptions (instance, name)",
		"CREATE UNIQUE INDEX idx_proxy_device_subs_token_hash ON proxy_device_subscriptions (token_hash)",
		"CREATE INDEX idx_proxy_device_subs_device ON proxy_device_subscriptions (device)",
	}
	return app.Save(col)
}
