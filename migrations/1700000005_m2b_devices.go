package migrations

import (
	"fmt"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

const (
	// CollectionDevices 存储家庭网络设备清单（M2b 起手动维护 IP→设备名，结构与 M5 对齐）。
	CollectionDevices = "devices"
)

func init() {
	m.Register(upM2bDevices, downM2bDevices)
}

func upM2bDevices(app core.App) error {
	return createDevicesCollection(app)
}

func downM2bDevices(app core.App) error {
	col, err := app.FindCollectionByNameOrId(CollectionDevices)
	if err != nil {
		return nil
	}
	if err := app.Delete(col); err != nil {
		return fmt.Errorf("delete collection %s: %w", CollectionDevices, err)
	}
	return nil
}

func createDevicesCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionDevices); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionDevices)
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
		&core.SelectField{
			Name:      "kind",
			Values:    []string{"ont", "router", "switch", "host", "client"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name: "mac",
			Max:  32,
		},
		&core.JSONField{
			Name:    "ips",
			MaxSize: 64 * 1024,
		},
		&core.TextField{
			Name: "vendor",
			Max:  128,
		},
		&core.TextField{
			Name: "adapter",
			Max:  64,
		},
		&core.JSONField{
			Name:    "capabilities",
			MaxSize: 16 * 1024,
		},
		&core.DateField{
			Name: "last_seen",
		},
		&core.TextField{
			Name: "notes",
			Max:  2000,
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

	// mac 非空时全局唯一；允许多个设备暂不填写 mac（空字符串）。
	col.Indexes = types.JSONArray[string]{
		"CREATE UNIQUE INDEX idx_devices_mac_unique ON devices (mac) WHERE mac != ''",
		"CREATE INDEX idx_devices_kind ON devices (kind)",
	}
	return app.Save(col)
}
