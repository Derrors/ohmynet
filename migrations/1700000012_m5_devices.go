package migrations

import (
	"fmt"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

func init() {
	m.Register(upM5Devices, downM5Devices)
}

func upM5Devices(app core.App) error {
	if err := upgradeDevicesForM5(app); err != nil {
		return fmt.Errorf("upgrade %s collection for device discovery and adapters: %w", collections.CollectionDevices, err)
	}
	if err := createDeviceObservationsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", collections.CollectionDeviceObservations, err)
	}
	if err := createDeviceIgnoredMACsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", collections.CollectionDeviceIgnoredMACs, err)
	}
	return nil
}

func downM5Devices(app core.App) error {
	for _, name := range []string{
		collections.CollectionDeviceIgnoredMACs,
		collections.CollectionDeviceObservations,
	} {
		col, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			continue
		}
		if err := app.Delete(col); err != nil {
			return fmt.Errorf("delete collection %s: %w", name, err)
		}
	}

	if col, err := app.FindCollectionByNameOrId(collections.CollectionDevices); err == nil {
		for _, fieldName := range []string{
			"source",
			"confirmed",
			"alias_macs",
			"discovered_ips",
			"hostname",
			"hostname_source",
			"mac_randomized",
			"first_seen",
			"vendor_source",
			"adapter_config",
			"adapter_status",
		} {
			col.Fields.RemoveByName(fieldName)
		}
		kept := make(types.JSONArray[string], 0, len(col.Indexes))
		for _, idx := range col.Indexes {
			if strings.Contains(idx, "idx_devices_confirmed") {
				continue
			}
			kept = append(kept, idx)
		}
		col.Indexes = kept
		if err := app.Save(col); err != nil {
			return fmt.Errorf("downgrade %s collection: %w", collections.CollectionDevices, err)
		}
	}

	return nil
}

func upgradeDevicesForM5(app core.App) error {
	col, err := app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		return err
	}

	changed := false
	if col.Fields.GetByName("source") == nil {
		col.Fields.Add(&core.SelectField{
			Name:      "source",
			Values:    []string{"manual", "discovered"},
			MaxSelect: 1,
		})
		changed = true
	}
	if col.Fields.GetByName("confirmed") == nil {
		col.Fields.Add(&core.BoolField{
			Name: "confirmed",
		})
		changed = true
	}
	if col.Fields.GetByName("alias_macs") == nil {
		col.Fields.Add(&core.JSONField{
			Name:    "alias_macs",
			MaxSize: 4 * 1024,
		})
		changed = true
	}
	if col.Fields.GetByName("discovered_ips") == nil {
		col.Fields.Add(&core.JSONField{
			Name:    "discovered_ips",
			MaxSize: 64 * 1024,
		})
		changed = true
	}
	if col.Fields.GetByName("hostname") == nil {
		col.Fields.Add(&core.TextField{
			Name: "hostname",
			Max:  255,
		})
		changed = true
	}
	if col.Fields.GetByName("hostname_source") == nil {
		col.Fields.Add(&core.TextField{
			Name: "hostname_source",
			Max:  16,
		})
		changed = true
	}
	if col.Fields.GetByName("mac_randomized") == nil {
		col.Fields.Add(&core.BoolField{
			Name: "mac_randomized",
		})
		changed = true
	}
	if col.Fields.GetByName("first_seen") == nil {
		col.Fields.Add(&core.DateField{
			Name: "first_seen",
		})
		changed = true
	}
	if col.Fields.GetByName("vendor_source") == nil {
		col.Fields.Add(&core.TextField{
			Name: "vendor_source",
			Max:  32,
		})
		changed = true
	}
	if col.Fields.GetByName("adapter_config") == nil {
		col.Fields.Add(&core.JSONField{
			Name:    "adapter_config",
			MaxSize: 16 * 1024,
		})
		changed = true
	}
	if col.Fields.GetByName("adapter_status") == nil {
		col.Fields.Add(&core.JSONField{
			Name:    "adapter_status",
			MaxSize: 32 * 1024,
		})
		changed = true
	}

	hasConfirmedIdx := false
	for _, idx := range col.Indexes {
		if strings.Contains(idx, "idx_devices_confirmed") {
			hasConfirmedIdx = true
			break
		}
	}
	if !hasConfirmedIdx {
		col.Indexes = append(col.Indexes, "CREATE INDEX idx_devices_confirmed ON devices (confirmed)")
		changed = true
	}

	if changed {
		if err := app.Save(col); err != nil {
			return err
		}
	}

	// 现有设备迁移后统一标记为 source="manual"、confirmed=true；
	// 已有非空 vendor 标记为 vendor_source="manual" 防止被 OUI 覆盖。
	if _, err := app.DB().NewQuery(fmt.Sprintf(`
		UPDATE {{%s}}
		SET [[source]] = {:src}, [[confirmed]] = 1
		WHERE [[source]] = '' OR [[source]] IS NULL
	`, collections.CollectionDevices)).Bind(dbx.Params{"src": "manual"}).Execute(); err != nil {
		return fmt.Errorf("backfill existing devices source/confirmed: %w", err)
	}
	if _, err := app.DB().NewQuery(fmt.Sprintf(`
		UPDATE {{%s}}
		SET [[vendor_source]] = {:vsrc}
		WHERE [[vendor]] != '' AND ([[vendor_source]] = '' OR [[vendor_source]] IS NULL)
	`, collections.CollectionDevices)).Bind(dbx.Params{"vsrc": "manual"}).Execute(); err != nil {
		return fmt.Errorf("backfill existing devices vendor_source: %w", err)
	}

	return nil
}

func createDeviceObservationsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(collections.CollectionDeviceObservations); err == nil {
		return nil
	}

	col := core.NewBaseCollection(collections.CollectionDeviceObservations)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{
			Name: "mac",
			Max:  32,
		},
		&core.TextField{
			Name: "ip",
			Max:  64,
		},
		&core.SelectField{
			Name:      "source",
			Required:  true,
			Values:    []string{"neighbor", "mdns", "ssdp", "traffic"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name: "hostname",
			Max:  255,
		},
		&core.JSONField{
			Name:    "detail",
			MaxSize: 16 * 1024,
		},
		&core.TextField{
			Name: "interface",
			Max:  64,
		},
		&core.DateField{
			Name: "first_seen",
		},
		&core.DateField{
			Name: "last_seen",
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
		"CREATE UNIQUE INDEX idx_device_obs_unique ON device_observations (mac, ip, source)",
		"CREATE INDEX idx_device_obs_mac ON device_observations (mac)",
		"CREATE INDEX idx_device_obs_last_seen ON device_observations (last_seen)",
	}
	return app.Save(col)
}

func createDeviceIgnoredMACsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(collections.CollectionDeviceIgnoredMACs); err == nil {
		return nil
	}

	col := core.NewBaseCollection(collections.CollectionDeviceIgnoredMACs)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{
			Name:     "mac",
			Required: true,
			Max:      32,
		},
		&core.TextField{
			Name: "note",
			Max:  512,
		},
		&core.AutodateField{
			Name:     "created",
			OnCreate: true,
		},
	)

	col.Indexes = types.JSONArray[string]{
		"CREATE UNIQUE INDEX idx_device_ignored_mac_unique ON device_ignored_macs (mac)",
	}
	return app.Save(col)
}
