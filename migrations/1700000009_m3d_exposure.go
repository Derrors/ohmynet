package migrations

import (
	"fmt"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

func init() {
	m.Register(upM3dExposureCollections, downM3dExposureCollections)
}

func upM3dExposureCollections(app core.App) error {
	if err := upgradeDNSProvidersForZones(app); err != nil {
		return fmt.Errorf("upgrade %s collection: %w", collections.CollectionDNSProviders, err)
	}
	if err := upgradeIPSourcesForOwnedBy(app); err != nil {
		return fmt.Errorf("upgrade %s collection: %w", collections.CollectionIPSources, err)
	}
	if err := createServicesCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", collections.CollectionServices, err)
	}
	if err := createExposuresCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", collections.CollectionExposures, err)
	}
	if err := createExposureJobsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", collections.CollectionExposureJobs, err)
	}
	return nil
}

func downM3dExposureCollections(app core.App) error {
	for _, name := range []string{
		collections.CollectionExposureJobs,
		collections.CollectionExposures,
		collections.CollectionServices,
	} {
		col, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			continue
		}
		if err := app.Delete(col); err != nil {
			return fmt.Errorf("delete collection %s: %w", name, err)
		}
	}

	if col, err := app.FindCollectionByNameOrId(collections.CollectionIPSources); err == nil {
		// S3：回退删除 owned_by 字段前，先清理未被引用的受管 ip_sources 行，避免降级后残留可手动修改的孤立行。
		_, _ = app.DB().NewQuery(
			fmt.Sprintf(
				"DELETE FROM %s WHERE owned_by != '' AND id NOT IN (SELECT source FROM %s WHERE source != '')",
				collections.CollectionIPSources,
				collections.CollectionDNSRecords,
			),
		).Execute()
		col.Fields.RemoveByName("owned_by")
		col.RemoveIndex("idx_ip_sources_owned_by")
		if err := app.Save(col); err != nil {
			return fmt.Errorf("downgrade %s: %w", collections.CollectionIPSources, err)
		}
	}
	if col, err := app.FindCollectionByNameOrId(collections.CollectionDNSProviders); err == nil {
		col.Fields.RemoveByName("zones")
		if err := app.Save(col); err != nil {
			return fmt.Errorf("downgrade %s: %w", collections.CollectionDNSProviders, err)
		}
	}
	return nil
}

func upgradeDNSProvidersForZones(app core.App) error {
	col, err := app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	if err != nil {
		return err
	}
	if col.Fields.GetByName("zones") != nil {
		return nil
	}
	col.Fields.Add(&core.JSONField{
		Name:    "zones",
		MaxSize: 65536,
	})
	return app.Save(col)
}

func upgradeIPSourcesForOwnedBy(app core.App) error {
	col, err := app.FindCollectionByNameOrId(collections.CollectionIPSources)
	if err != nil {
		return err
	}
	changed := false
	if col.Fields.GetByName("owned_by") == nil {
		col.Fields.Add(&core.TextField{
			Name: "owned_by",
			Max:  128,
		})
		changed = true
	}
	const idxName = "idx_ip_sources_owned_by"
	if col.GetIndex(idxName) == "" {
		col.AddIndex(idxName, false, "owned_by", "")
		changed = true
	}
	if !changed {
		return nil
	}
	return app.Save(col)
}

func createServicesCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(collections.CollectionServices); err == nil {
		return nil
	}

	col := core.NewBaseCollection(collections.CollectionServices)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	minPort := 1.0
	maxPort := 65535.0
	col.Fields.Add(
		&core.TextField{
			Name:     "name",
			Required: true,
			Max:      128,
		},
		&core.TextField{
			Name: "device",
			Max:  64,
		},
		&core.SelectField{
			Name:      "scheme",
			Required:  true,
			Values:    []string{"http", "https"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name:     "host",
			Required: true,
			Max:      255,
		},
		&core.NumberField{
			Name:     "port",
			Required: true,
			OnlyInt:  true,
			Min:      &minPort,
			Max:      &maxPort,
		},
		&core.BoolField{
			Name: "upstream_tls_skip_verify",
		},
		&core.TextField{
			Name: "note",
			Max:  500,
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
		"CREATE UNIQUE INDEX idx_services_name ON services (name)",
	}
	return app.Save(col)
}

func createExposuresCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(collections.CollectionExposures); err == nil {
		return nil
	}

	col := core.NewBaseCollection(collections.CollectionExposures)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	minZero := 0.0
	maxPort := 65535.0
	maxTTL := 86400.0
	col.Fields.Add(
		&core.TextField{
			Name:     "service",
			Required: true,
			Max:      64,
		},
		&core.TextField{
			Name:     "hostname",
			Required: true,
			Max:      253,
		},
		&core.SelectField{
			Name:      "strategy",
			Required:  true,
			Values:    []string{"auto", "frp", "ipv6", "hybrid"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name: "resolved_strategy",
			Max:  32,
		},
		&core.TextField{
			Name: "resolve_reason",
			Max:  500,
		},
		&core.SelectField{
			Name:      "tls_mode",
			Required:  true,
			Values:    []string{"acme", "passthrough", "none"},
			MaxSelect: 1,
		},
		&core.SelectField{
			Name:      "access",
			Required:  true,
			Values:    []string{"public", "basic_auth", "lan_only"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name: "basic_auth",
			Max:  64,
		},
		&core.BoolField{
			Name: "allow_admin_ui",
		},
		&core.TextField{
			Name: "frp_server",
			Max:  64,
		},
		&core.TextField{
			Name: "frp_public_ipv4",
			Max:  64,
		},
		&core.TextField{
			Name: "frp_public_ipv6",
			Max:  64,
		},
		&core.BoolField{
			Name: "frp_enable_ipv6",
		},
		&core.NumberField{
			Name:    "frp_vhost_https_port",
			OnlyInt: true,
			Min:     &minZero,
			Max:     &maxPort,
		},
		&core.NumberField{
			Name:    "frp_vhost_http_port",
			OnlyInt: true,
			Min:     &minZero,
			Max:     &maxPort,
		},
		&core.NumberField{
			Name:    "ipv6_port",
			OnlyInt: true,
			Min:     &minZero,
			Max:     &maxPort,
		},
		&core.TextField{
			Name: "ipv6_ip_source",
			Max:  64,
		},
		&core.TextField{
			Name:     "dns_provider",
			Required: true,
			Max:      64,
		},
		&core.TextField{
			Name: "dns_zone",
			Max:  255,
		},
		&core.NumberField{
			Name:    "dns_ttl",
			OnlyInt: true,
			Min:     &minZero,
			Max:     &maxTTL,
		},
		&core.BoolField{
			Name: "dns_proxied",
		},
		&core.TextField{
			Name: "acme_account",
			Max:  64,
		},
		&core.BoolField{
			Name: "mihomo_link",
		},
		&core.BoolField{
			Name: "enabled",
		},
		&core.SelectField{
			Name:      "status",
			Required:  true,
			Values:    []string{"draft", "pending", "applying", "active", "degraded", "error", "disabled"},
			MaxSelect: 1,
		},
		&core.JSONField{
			Name:    "status_detail",
			MaxSize: 65536,
		},
		&core.TextField{
			Name: "last_applied_at",
			Max:  64,
		},
		&core.TextField{
			Name: "last_error",
			Max:  4096,
		},
		&core.TextField{
			Name: "plan_fingerprint",
			Max:  128,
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
		"CREATE UNIQUE INDEX idx_exposures_hostname ON exposures (hostname)",
		"CREATE INDEX idx_exposures_service ON exposures (service)",
		"CREATE INDEX idx_exposures_frp_server ON exposures (frp_server)",
	}
	return app.Save(col)
}

func createExposureJobsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(collections.CollectionExposureJobs); err == nil {
		return nil
	}

	col := core.NewBaseCollection(collections.CollectionExposureJobs)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{
			Name:     "exposure",
			Required: true,
			Max:      64,
		},
		&core.TextField{
			Name:     "plan_id",
			Required: true,
			Max:      128,
		},
		&core.TextField{
			Name: "action",
			Max:  32,
		},
		&core.SelectField{
			Name:      "status",
			Required:  true,
			Values:    []string{"running", "succeeded", "failed"},
			MaxSelect: 1,
		},
		&core.JSONField{
			Name:    "result_json",
			MaxSize: 262144,
		},
		&core.TextField{
			Name: "error",
			Max:  4096,
		},
		&core.TextField{
			Name: "actor",
			Max:  128,
		},
		&core.TextField{
			Name: "started_at",
			Max:  64,
		},
		&core.TextField{
			Name: "finished_at",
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
	col.Indexes = types.JSONArray[string]{
		"CREATE INDEX idx_exposure_jobs_exposure_created ON exposure_jobs (exposure, created DESC)",
		"CREATE INDEX idx_exposure_jobs_status ON exposure_jobs (status)",
	}
	return app.Save(col)
}
