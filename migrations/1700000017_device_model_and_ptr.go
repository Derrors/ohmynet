package migrations

import (
	"fmt"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"slices"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

func init() {
	m.Register(upDeviceModelAndPTR, downDeviceModelAndPTR)
}

func upDeviceModelAndPTR(app core.App) error {
	if col, err := app.FindCollectionByNameOrId(collections.CollectionDevices); err != nil {
		return fmt.Errorf("find %s: %w", collections.CollectionDevices, err)
	} else {
		changed := false
		if col.Fields.GetByName("model") == nil {
			col.Fields.Add(&core.TextField{
				Name: "model",
				Max:  128,
			})
			changed = true
		}
		if col.Fields.GetByName("model_source") == nil {
			col.Fields.Add(&core.TextField{
				Name: "model_source",
				Max:  32,
			})
			changed = true
		}
		if changed {
			if err := app.Save(col); err != nil {
				return fmt.Errorf("add model fields to %s: %w", collections.CollectionDevices, err)
			}
		}
	}

	if obsCol, err := app.FindCollectionByNameOrId(collections.CollectionDeviceObservations); err != nil {
		return fmt.Errorf("find %s: %w", collections.CollectionDeviceObservations, err)
	} else if sf, ok := obsCol.Fields.GetByName("source").(*core.SelectField); ok && sf != nil {
		if !slices.Contains(sf.Values, "ptr") {
			sf.Values = append(sf.Values, "ptr")
			if err := app.Save(obsCol); err != nil {
				return fmt.Errorf("add ptr source to %s: %w", collections.CollectionDeviceObservations, err)
			}
		}
	}

	return nil
}

func downDeviceModelAndPTR(app core.App) error {
	if col, err := app.FindCollectionByNameOrId(collections.CollectionDevices); err == nil {
		changed := false
		for _, fieldName := range []string{"model", "model_source"} {
			if col.Fields.GetByName(fieldName) != nil {
				col.Fields.RemoveByName(fieldName)
				changed = true
			}
		}
		if changed {
			if err := app.Save(col); err != nil {
				return fmt.Errorf("remove model fields from %s: %w", collections.CollectionDevices, err)
			}
		}
	}

	if obsCol, err := app.FindCollectionByNameOrId(collections.CollectionDeviceObservations); err == nil {
		if sf, ok := obsCol.Fields.GetByName("source").(*core.SelectField); ok && sf != nil {
			kept := make([]string, 0, len(sf.Values))
			changed := false
			for _, v := range sf.Values {
				if v == "ptr" {
					changed = true
					continue
				}
				kept = append(kept, v)
			}
			if changed {
				sf.Values = kept
				if err := app.Save(obsCol); err != nil {
					return fmt.Errorf("remove ptr source from %s: %w", collections.CollectionDeviceObservations, err)
				}
			}
		}
	}

	return nil
}
