package migrations

import (
	"fmt"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"strings"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

func init() {
	m.Register(upDeviceKindAndNameSource, downDeviceKindAndNameSource)
}

func upDeviceKindAndNameSource(app core.App) error {
	col, err := app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		return fmt.Errorf("find %s: %w", collections.CollectionDevices, err)
	}

	changed := false
	if col.Fields.GetByName("kind_source") == nil {
		col.Fields.Add(&core.TextField{
			Name: "kind_source",
			Max:  32,
		})
		changed = true
	}
	if col.Fields.GetByName("name_source") == nil {
		col.Fields.Add(&core.TextField{
			Name: "name_source",
			Max:  32,
		})
		changed = true
	}
	if changed {
		if err := app.Save(col); err != nil {
			return fmt.Errorf("add kind_source and name_source fields to %s: %w", collections.CollectionDevices, err)
		}
	}

	// 回填存量设备来源标记：已确认设备统一标记 manual，未确认设备类型标记 auto，名称结合既有自动命名规则判定。
	var recs []*core.Record
	if err := app.RecordQuery(col).All(&recs); err != nil {
		return fmt.Errorf("list %s for backfill: %w", collections.CollectionDevices, err)
	}
	for _, rec := range recs {
		dirty := false
		confirmed := rec.GetBool("confirmed")
		source := strings.TrimSpace(rec.GetString("source"))

		if strings.TrimSpace(rec.GetString("kind_source")) == "" {
			if confirmed || source == "" || source == "manual" {
				rec.Set("kind_source", "manual")
			} else {
				rec.Set("kind_source", "auto")
			}
			dirty = true
		}

		if strings.TrimSpace(rec.GetString("name_source")) == "" {
			if confirmed || source == "" || source == "manual" {
				rec.Set("name_source", "manual")
			} else if isMigrationAutoPendingName(
				strings.TrimSpace(rec.GetString("name")),
				strings.TrimSpace(rec.GetString("mac")),
				strings.TrimSpace(rec.GetString("hostname")),
				strings.TrimSpace(rec.GetString("model")),
			) {
				rec.Set("name_source", "auto")
			} else {
				rec.Set("name_source", "manual")
			}
			dirty = true
		}

		if dirty {
			if err := app.Save(rec); err != nil {
				return fmt.Errorf("backfill kind_source/name_source for device %s: %w", rec.Id, err)
			}
		}
	}

	return nil
}

func isMigrationAutoPendingName(name, mac, hostname, model string) bool {
	if name == "" {
		return true
	}
	cleanMAC := strings.ReplaceAll(mac, ":", "")
	if len(cleanMAC) >= 6 && name == "Device-"+strings.ToUpper(cleanMAC[len(cleanMAC)-6:]) {
		return true
	}
	if len(cleanMAC) < 6 && name == "Device" {
		return true
	}
	if hostname != "" && name == hostname {
		return true
	}
	if model != "" && name == model {
		return true
	}
	return false
}

func downDeviceKindAndNameSource(app core.App) error {
	col, err := app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		return nil
	}
	changed := false
	for _, fieldName := range []string{"kind_source", "name_source"} {
		if col.Fields.GetByName(fieldName) != nil {
			col.Fields.RemoveByName(fieldName)
			changed = true
		}
	}
	if changed {
		if err := app.Save(col); err != nil {
			return fmt.Errorf("remove kind_source and name_source fields from %s: %w", collections.CollectionDevices, err)
		}
	}
	return nil
}
