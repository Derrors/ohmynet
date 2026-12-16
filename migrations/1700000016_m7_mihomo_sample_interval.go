package migrations

import (
	"fmt"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

func init() {
	m.Register(upM7MihomoSampleInterval, downM7MihomoSampleInterval)
}

func upM7MihomoSampleInterval(app core.App) error {
	col, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		return fmt.Errorf("find %s: %w", collections.CollectionMihomoInstances, err)
	}
	if col.Fields.GetByName("sample_interval_ms") != nil {
		return nil
	}
	// 不设置非零下限以兼容存量记录（存量记录默认值为 0，由应用层按 1000ms 处理，M7 D1）。
	col.Fields.Add(&core.NumberField{
		Name:    "sample_interval_ms",
		OnlyInt: true,
	})
	if err := app.Save(col); err != nil {
		return fmt.Errorf("add sample_interval_ms to %s: %w", collections.CollectionMihomoInstances, err)
	}
	return nil
}

func downM7MihomoSampleInterval(app core.App) error {
	col, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		return nil
	}
	if col.Fields.GetByName("sample_interval_ms") == nil {
		return nil
	}
	col.Fields.RemoveByName("sample_interval_ms")
	if err := app.Save(col); err != nil {
		return fmt.Errorf("remove sample_interval_ms from %s: %w", collections.CollectionMihomoInstances, err)
	}
	return nil
}
