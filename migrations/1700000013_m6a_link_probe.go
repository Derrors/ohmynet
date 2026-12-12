package migrations

import (
	"fmt"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

const (
	// CollectionLinkProbeTargets 存储链路诊断探测目标（M6a §2）。
	CollectionLinkProbeTargets = "link_probe_targets"
	// CollectionLinkProbeSamples 存储链路诊断原始探测样本（M6a §2 / D9，保留 7 天）。
	CollectionLinkProbeSamples = "link_probe_samples"
	// CollectionLinkProbeHourly 存储链路诊断小时级聚合指标（M6a §2 / D9，保留 90 天）。
	CollectionLinkProbeHourly = "link_probe_hourly"
)

func init() {
	m.Register(upM6aLinkProbe, downM6aLinkProbe)
}

func upM6aLinkProbe(app core.App) error {
	if err := createLinkProbeTargetsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionLinkProbeTargets, err)
	}
	if err := createLinkProbeSamplesCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionLinkProbeSamples, err)
	}
	if err := createLinkProbeHourlyCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionLinkProbeHourly, err)
	}
	return nil
}

func downM6aLinkProbe(app core.App) error {
	for _, name := range []string{
		CollectionLinkProbeHourly,
		CollectionLinkProbeSamples,
		CollectionLinkProbeTargets,
	} {
		col, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			continue
		}
		if err := app.Delete(col); err != nil {
			return fmt.Errorf("delete collection %s: %w", name, err)
		}
	}
	return nil
}

func createLinkProbeTargetsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionLinkProbeTargets); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionLinkProbeTargets)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	minInterval := 60.0
	maxInterval := 86400.0
	col.Fields.Add(
		&core.TextField{
			Name:     "name",
			Required: true,
			Max:      128,
		},
		&core.SelectField{
			Name:      "kind",
			Required:  true,
			Values:    []string{"dns", "tcp", "https", "icmp"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name:     "address",
			Required: true,
			Max:      512,
		},
		&core.TextField{
			Name: "query_name",
			Max:  255,
		},
		&core.JSONField{
			Name:     "paths",
			Required: true,
			MaxSize:  1024,
		},
		&core.SelectField{
			Name:      "region",
			Required:  true,
			Values:    []string{"cn", "intl", "vps", "other"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name: "frp_server",
			Max:  64,
		},
		&core.BoolField{
			Name: "allow_ssh_port",
		},
		&core.BoolField{
			Name: "enabled",
		},
		&core.NumberField{
			Name:    "interval_sec",
			OnlyInt: true,
			Min:     &minInterval,
			Max:     &maxInterval,
		},
		&core.NumberField{
			Name:    "sort",
			OnlyInt: true,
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
		"CREATE INDEX idx_link_probe_targets_sort ON link_probe_targets (sort, name)",
		"CREATE INDEX idx_link_probe_targets_frp_server ON link_probe_targets (frp_server)",
	}
	return app.Save(col)
}

func createLinkProbeSamplesCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionLinkProbeSamples); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionLinkProbeSamples)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	minZero := 0.0
	maxStatus := 999.0
	maxFamily := 6.0
	col.Fields.Add(
		&core.TextField{
			Name:     "target",
			Required: true,
			Max:      64,
		},
		&core.SelectField{
			Name:      "path",
			Required:  true,
			Values:    []string{"direct", "proxy"},
			MaxSelect: 1,
		},
		&core.DateField{
			Name:     "at",
			Required: true,
		},
		&core.BoolField{
			Name: "ok",
		},
		&core.SelectField{
			Name:      "error_category",
			Values:    []string{"timeout", "refused", "reset", "dns", "tls", "http_status", "unreachable", "proxy", "blocked_target", "other"},
			MaxSelect: 1,
		},
		&core.NumberField{
			Name: "dns_ms",
			Min:  &minZero,
		},
		&core.NumberField{
			Name: "connect_ms",
			Min:  &minZero,
		},
		&core.NumberField{
			Name: "tls_ms",
			Min:  &minZero,
		},
		&core.NumberField{
			Name: "ttfb_ms",
			Min:  &minZero,
		},
		&core.NumberField{
			Name: "total_ms",
			Min:  &minZero,
		},
		&core.NumberField{
			Name:    "http_status",
			OnlyInt: true,
			Min:     &minZero,
			Max:     &maxStatus,
		},
		&core.NumberField{
			Name:    "remote_ip_family",
			OnlyInt: true,
			Min:     &minZero,
			Max:     &maxFamily,
		},
		&core.AutodateField{
			Name:     "created",
			OnCreate: true,
		},
	)

	col.Indexes = types.JSONArray[string]{
		"CREATE INDEX idx_link_probe_samples_target_path_at ON link_probe_samples (target, path, at)",
		"CREATE INDEX idx_link_probe_samples_at ON link_probe_samples (at)",
	}
	return app.Save(col)
}

func createLinkProbeHourlyCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionLinkProbeHourly); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionLinkProbeHourly)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	minZero := 0.0
	col.Fields.Add(
		&core.TextField{
			Name:     "target",
			Required: true,
			Max:      64,
		},
		&core.SelectField{
			Name:      "path",
			Required:  true,
			Values:    []string{"direct", "proxy"},
			MaxSelect: 1,
		},
		&core.DateField{
			Name:     "hour",
			Required: true,
		},
		&core.NumberField{
			Name:    "count",
			OnlyInt: true,
			Min:     &minZero,
		},
		&core.NumberField{
			Name:    "ok_count",
			OnlyInt: true,
			Min:     &minZero,
		},
		&core.NumberField{
			Name: "p50_ms",
			Min:  &minZero,
		},
		&core.NumberField{
			Name: "p95_ms",
			Min:  &minZero,
		},
		&core.NumberField{
			Name: "jitter_ms",
			Min:  &minZero,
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
		"CREATE UNIQUE INDEX idx_link_probe_hourly_unique ON link_probe_hourly (target, path, hour)",
		"CREATE INDEX idx_link_probe_hourly_hour ON link_probe_hourly (hour)",
	}
	return app.Save(col)
}
