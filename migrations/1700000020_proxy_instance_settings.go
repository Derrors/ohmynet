package migrations

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

func init() {
	m.Register(upProxyInstanceSettings, downProxyInstanceSettings)
}

var legacyMihomoProxyFields = []string{
	"proxy_mode",
	"auto_apply_subscriptions",
	"speedtest_url",
	"proxy_import_layout",
	"last_proxy_apply_state",
	"last_proxy_apply_sha256",
}

func upProxyInstanceSettings(app core.App) error {
	instCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		return fmt.Errorf("find %s: %w", collections.CollectionMihomoInstances, err)
	}

	settingsCol, err := ensureProxyInstanceSettingsCollection(app, instCol.Id)
	if err != nil {
		return fmt.Errorf("create %s collection: %w", collections.CollectionProxyInstanceSettings, err)
	}

	// 检查 mihomo_instances 是否仍保留待迁移的代理设置字段。
	hasLegacyField := false
	for _, fname := range legacyMihomoProxyFields {
		if instCol.Fields.GetByName(fname) != nil {
			hasLegacyField = true
			break
		}
	}

	if hasLegacyField {
		var instRecs []*core.Record
		if err := app.RecordQuery(instCol).All(&instRecs); err != nil {
			return fmt.Errorf("list %s for proxy settings migration: %w", collections.CollectionMihomoInstances, err)
		}
		for _, inst := range instRecs {
			var existing []*core.Record
			if err := app.RecordQuery(settingsCol).
				Where(dbx.HashExp{"instance": inst.Id}).
				Limit(1).
				All(&existing); err != nil {
				return fmt.Errorf("check existing %s for instance %s: %w", collections.CollectionProxyInstanceSettings, inst.Id, err)
			}
			var rec *core.Record
			if len(existing) > 0 {
				rec = existing[0]
			} else {
				rec = core.NewRecord(settingsCol)
				rec.Set("instance", inst.Id)
			}
			mode := "off"
			if strings.EqualFold(strings.TrimSpace(inst.GetString("proxy_mode")), "full") {
				mode = "full"
			}
			rec.Set("proxy_mode", mode)
			rec.Set("auto_apply_subscriptions", inst.GetBool("auto_apply_subscriptions"))
			rec.Set("speedtest_url", strings.TrimSpace(inst.GetString("speedtest_url")))
			rec.Set("import_layout", cloneJSONFieldForMigration(inst.GetRaw("proxy_import_layout")))
			rec.Set("last_apply_state", cloneJSONFieldForMigration(inst.GetRaw("last_proxy_apply_state")))
			rec.Set("last_apply_sha256", strings.TrimSpace(inst.GetString("last_proxy_apply_sha256")))
			if err := app.Save(rec); err != nil {
				return fmt.Errorf("migrate proxy settings for instance %s: %w", inst.Id, err)
			}
		}

		for _, fname := range legacyMihomoProxyFields {
			instCol.Fields.RemoveByName(fname)
		}
		if err := app.Save(instCol); err != nil {
			return fmt.Errorf("remove proxy fields from %s: %w", collections.CollectionMihomoInstances, err)
		}
	}

	return nil
}

func downProxyInstanceSettings(app core.App) error {
	instCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		return fmt.Errorf("find %s: %w", collections.CollectionMihomoInstances, err)
	}

	changed := false
	if instCol.Fields.GetByName("proxy_mode") == nil {
		instCol.Fields.Add(&core.SelectField{
			Name:      "proxy_mode",
			Values:    []string{"off", "full"},
			MaxSelect: 1,
		})
		changed = true
	}
	if instCol.Fields.GetByName("auto_apply_subscriptions") == nil {
		instCol.Fields.Add(&core.BoolField{
			Name: "auto_apply_subscriptions",
		})
		changed = true
	}
	if instCol.Fields.GetByName("last_proxy_apply_sha256") == nil {
		instCol.Fields.Add(&core.TextField{
			Name: "last_proxy_apply_sha256",
			Max:  128,
		})
		changed = true
	}
	if instCol.Fields.GetByName("last_proxy_apply_state") == nil {
		instCol.Fields.Add(&core.JSONField{
			Name:    "last_proxy_apply_state",
			MaxSize: 262144,
		})
		changed = true
	}
	if instCol.Fields.GetByName("speedtest_url") == nil {
		instCol.Fields.Add(&core.TextField{
			Name: "speedtest_url",
			Max:  512,
		})
		changed = true
	}
	if instCol.Fields.GetByName("proxy_import_layout") == nil {
		instCol.Fields.Add(&core.JSONField{
			Name:    "proxy_import_layout",
			MaxSize: 2 * 1024 * 1024,
		})
		changed = true
	}
	if changed {
		if err := app.Save(instCol); err != nil {
			return fmt.Errorf("restore proxy fields on %s: %w", collections.CollectionMihomoInstances, err)
		}
	}

	if settingsCol, err := app.FindCollectionByNameOrId(collections.CollectionProxyInstanceSettings); err == nil {
		var settingsRecs []*core.Record
		if err := app.RecordQuery(settingsCol).All(&settingsRecs); err != nil {
			return fmt.Errorf("list %s for downgrade: %w", collections.CollectionProxyInstanceSettings, err)
		}
		for _, sRec := range settingsRecs {
			instID := strings.TrimSpace(sRec.GetString("instance"))
			if instID == "" {
				continue
			}
			inst, err := app.FindRecordById(collections.CollectionMihomoInstances, instID)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					continue
				}
				return fmt.Errorf("find %s %s for downgrade: %w", collections.CollectionMihomoInstances, instID, err)
			}
			mode := "off"
			if strings.EqualFold(strings.TrimSpace(sRec.GetString("proxy_mode")), "full") {
				mode = "full"
			}
			inst.Set("proxy_mode", mode)
			inst.Set("auto_apply_subscriptions", sRec.GetBool("auto_apply_subscriptions"))
			inst.Set("speedtest_url", strings.TrimSpace(sRec.GetString("speedtest_url")))
			inst.Set("proxy_import_layout", cloneJSONFieldForMigration(sRec.GetRaw("import_layout")))
			inst.Set("last_proxy_apply_state", cloneJSONFieldForMigration(sRec.GetRaw("last_apply_state")))
			inst.Set("last_proxy_apply_sha256", strings.TrimSpace(sRec.GetString("last_apply_sha256")))
			if err := app.Save(inst); err != nil {
				return fmt.Errorf("restore proxy fields for instance %s: %w", instID, err)
			}
		}

		if err := app.Delete(settingsCol); err != nil {
			return fmt.Errorf("delete collection %s: %w", collections.CollectionProxyInstanceSettings, err)
		}
	}

	return nil
}

func ensureProxyInstanceSettingsCollection(app core.App, instColID string) (*core.Collection, error) {
	if existing, err := app.FindCollectionByNameOrId(collections.CollectionProxyInstanceSettings); err == nil {
		return existing, nil
	}

	col := core.NewBaseCollection(collections.CollectionProxyInstanceSettings)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.RelationField{
			Name:          "instance",
			CollectionId:  instColID,
			Required:      true,
			MaxSelect:     1,
			CascadeDelete: true,
		},
		&core.SelectField{
			Name:      "proxy_mode",
			Values:    []string{"off", "full"},
			MaxSelect: 1,
		},
		&core.BoolField{
			Name: "auto_apply_subscriptions",
		},
		&core.TextField{
			Name: "speedtest_url",
			Max:  512,
		},
		&core.JSONField{
			Name:    "import_layout",
			MaxSize: 2 * 1024 * 1024,
		},
		&core.JSONField{
			Name:    "last_apply_state",
			MaxSize: 262144,
		},
		&core.TextField{
			Name: "last_apply_sha256",
			Max:  128,
		},
		&core.AutodateField{Name: "created", OnCreate: true},
		&core.AutodateField{Name: "updated", OnCreate: true, OnUpdate: true},
	)
	col.Indexes = types.JSONArray[string]{
		"CREATE UNIQUE INDEX idx_proxy_instance_settings_instance ON proxy_instance_settings (instance)",
	}
	if err := app.Save(col); err != nil {
		return nil, err
	}
	return col, nil
}

func cloneJSONFieldForMigration(raw any) any {
	if raw == nil {
		return nil
	}
	var b []byte
	switch x := raw.(type) {
	case types.JSONRaw:
		b = []byte(x)
	case []byte:
		b = x
	case string:
		b = []byte(x)
	default:
		encoded, err := json.Marshal(x)
		if err != nil {
			return nil
		}
		b = encoded
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`)) {
		return nil
	}
	cp := make(types.JSONRaw, len(trimmed))
	copy(cp, trimmed)
	return cp
}
