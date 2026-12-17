package migrations

import (
	"fmt"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"slices"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

func init() {
	m.Register(upM6bPortMapping, downM6bPortMapping)
}

func upM6bPortMapping(app core.App) error {
	if err := createPortMappingsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", collections.CollectionPortMappings, err)
	}
	if err := upgradeExposuresForM6b(app); err != nil {
		return fmt.Errorf("upgrade %s for port mapping: %w", collections.CollectionExposures, err)
	}
	return nil
}

func downM6bPortMapping(app core.App) error {
	if err := downgradeExposuresForM6b(app); err != nil {
		return fmt.Errorf("downgrade %s for port mapping: %w", collections.CollectionExposures, err)
	}
	if col, err := app.FindCollectionByNameOrId(collections.CollectionPortMappings); err == nil {
		if err := app.Delete(col); err != nil {
			return fmt.Errorf("delete collection %s: %w", collections.CollectionPortMappings, err)
		}
	}
	return nil
}

func createPortMappingsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(collections.CollectionPortMappings); err == nil {
		return nil
	}

	col := core.NewBaseCollection(collections.CollectionPortMappings)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	minExtPort := 1024.0
	minIntPort := 1.0
	maxPort := 65535.0
	minZero := 0.0
	maxLease := 86400.0

	col.Fields.Add(
		&core.TextField{
			Name:     "owner",
			Required: true,
			Max:      128,
		},
		&core.TextField{
			Name: "igd_location_host",
			Max:  128,
		},
		&core.TextField{
			Name: "service_type",
			Max:  128,
		},
		&core.NumberField{
			Name:     "external_port",
			Required: true,
			OnlyInt:  true,
			Min:      &minExtPort,
			Max:      &maxPort,
		},
		&core.SelectField{
			Name:      "protocol",
			Required:  true,
			Values:    []string{"TCP"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name: "internal_client",
			Max:  64,
		},
		&core.NumberField{
			Name:     "internal_port",
			Required: true,
			OnlyInt:  true,
			Min:      &minIntPort,
			Max:      &maxPort,
		},
		&core.NumberField{
			Name:    "lease_seconds",
			OnlyInt: true,
			Min:     &minZero,
			Max:     &maxLease,
		},
		&core.TextField{
			Name: "description",
			Max:  128,
		},
		&core.SelectField{
			Name:      "status",
			Required:  true,
			Values:    []string{"active", "degraded", "error", "removed"},
			MaxSelect: 1,
		},
		&core.DateField{
			Name: "last_renewed_at",
		},
		&core.DateField{
			Name: "expires_at",
		},
		&core.TextField{
			Name: "last_error",
			Max:  1024,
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
		"CREATE UNIQUE INDEX idx_port_mappings_igd_port_proto ON port_mappings (igd_location_host, external_port, protocol)",
		"CREATE INDEX idx_port_mappings_owner ON port_mappings (owner)",
	}
	return app.Save(col)
}

func upgradeExposuresForM6b(app core.App) error {
	col, err := app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return err
	}
	changed := false
	if f, ok := col.Fields.GetByName("strategy").(*core.SelectField); ok {
		if !slices.Contains(f.Values, "port_forward") {
			f.Values = append(f.Values, "port_forward")
			changed = true
		}
	}
	minZero := 0.0
	maxPort := 65535.0
	if col.Fields.GetByName("pf_external_port") == nil {
		col.Fields.Add(&core.NumberField{
			Name:    "pf_external_port",
			OnlyInt: true,
			Min:     &minZero,
			Max:     &maxPort,
		})
		changed = true
	}
	if col.Fields.GetByName("pf_internal_port") == nil {
		col.Fields.Add(&core.NumberField{
			Name:    "pf_internal_port",
			OnlyInt: true,
			Min:     &minZero,
			Max:     &maxPort,
		})
		changed = true
	}
	if !changed {
		return nil
	}
	return app.Save(col)
}

func downgradeExposuresForM6b(app core.App) error {
	col, err := app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return nil
	}
	changed := false
	for _, fieldName := range []string{"pf_external_port", "pf_internal_port"} {
		if col.Fields.GetByName(fieldName) != nil {
			col.Fields.RemoveByName(fieldName)
			changed = true
		}
	}
	if f, ok := col.Fields.GetByName("strategy").(*core.SelectField); ok {
		filtered := make([]string, 0, len(f.Values))
		for _, v := range f.Values {
			if v != "port_forward" {
				filtered = append(filtered, v)
			}
		}
		if len(filtered) != len(f.Values) {
			f.Values = filtered
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return app.Save(col)
}
