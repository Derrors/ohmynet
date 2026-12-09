package migrations

import (
	"fmt"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

const (
	// CollectionNetdiagReports 存储网络诊断环境画像历史报告（最多保留 500 条）。
	CollectionNetdiagReports = "netdiag_reports"
	// CollectionDNSProviders 存储 DDNS 服务商配置（仅引用 secrets ID，不存明文凭据）。
	CollectionDNSProviders = "dns_providers"
	// CollectionIPSources 存储 DDNS IP 来源配置。
	CollectionIPSources = "ip_sources"
	// CollectionDNSRecords 存储 DDNS 解析记录配置与同步状态。
	CollectionDNSRecords = "dns_records"
)

func init() {
	m.Register(upM1NetdiagDDNS, downM1NetdiagDDNS)
}

func upM1NetdiagDDNS(app core.App) error {
	if err := createNetdiagReportsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionNetdiagReports, err)
	}
	if err := createDNSProvidersCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionDNSProviders, err)
	}
	if err := createIPSourcesCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionIPSources, err)
	}
	if err := createDNSRecordsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionDNSRecords, err)
	}
	return nil
}

func downM1NetdiagDDNS(app core.App) error {
	for _, name := range []string{
		CollectionDNSRecords,
		CollectionIPSources,
		CollectionDNSProviders,
		CollectionNetdiagReports,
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

func createNetdiagReportsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionNetdiagReports); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionNetdiagReports)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	minZero := 0.0
	col.Fields.Add(
		&core.TextField{
			Name:     "report_json",
			Required: true,
			Max:      512 * 1024,
		},
		&core.TextField{
			Name: "nat_type",
			Max:  32,
		},
		&core.BoolField{
			Name: "has_public_ipv4",
		},
		&core.BoolField{
			Name: "has_ipv6",
		},
		&core.SelectField{
			Name:      "trigger",
			Required:  true,
			Values:    []string{"scheduled", "manual"},
			MaxSelect: 1,
		},
		&core.NumberField{
			Name:    "duration_ms",
			Min:     &minZero,
			OnlyInt: true,
		},
		&core.TextField{
			Name: "error",
			Max:  8192,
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
		"CREATE INDEX idx_netdiag_reports_created ON netdiag_reports (created DESC)",
	}
	return app.Save(col)
}

func createDNSProvidersCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionDNSProviders); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionDNSProviders)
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
			Name:      "type",
			Required:  true,
			Values:    []string{"cloudflare", "aliyun", "fake"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name: "credential",
			Max:  64,
		},
		&core.BoolField{
			Name: "enabled",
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
		"CREATE UNIQUE INDEX idx_dns_providers_name ON dns_providers (name)",
	}
	return app.Save(col)
}

func createIPSourcesCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionIPSources); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionIPSources)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	minFamily := 4.0
	maxFamily := 6.0
	col.Fields.Add(
		&core.TextField{
			Name:     "name",
			Required: true,
			Max:      128,
		},
		&core.SelectField{
			Name:      "kind",
			Required:  true,
			Values:    []string{"interface", "upnp_wan", "http_echo", "neighbor", "static"},
			MaxSelect: 1,
		},
		&core.NumberField{
			Name:     "family",
			Required: true,
			Min:      &minFamily,
			Max:      &maxFamily,
			OnlyInt:  true,
		},
		&core.TextField{
			Name: "params",
			Max:  65536,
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
		"CREATE UNIQUE INDEX idx_ip_sources_name ON ip_sources (name)",
	}
	return app.Save(col)
}

func createDNSRecordsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionDNSRecords); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionDNSRecords)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	minTTL := 1.0
	maxTTL := 86400.0
	minZero := 0.0
	col.Fields.Add(
		&core.TextField{
			Name:     "provider",
			Required: true,
			Max:      64,
		},
		&core.TextField{
			Name:     "zone",
			Required: true,
			Max:      255,
		},
		&core.TextField{
			Name:     "name",
			Required: true,
			Max:      255,
		},
		&core.SelectField{
			Name:      "type",
			Required:  true,
			Values:    []string{"A", "AAAA"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name:     "source",
			Required: true,
			Max:      64,
		},
		&core.NumberField{
			Name:    "ttl",
			Min:     &minTTL,
			Max:     &maxTTL,
			OnlyInt: true,
		},
		&core.BoolField{
			Name: "proxied",
		},
		&core.TextField{
			Name: "owned_by",
			Max:  128,
		},
		&core.BoolField{
			Name: "enabled",
		},
		&core.BoolField{
			Name: "verify_ns",
		},
		&core.TextField{
			Name: "last_ip",
			Max:  64,
		},
		&core.TextField{
			Name: "last_sync",
			Max:  64,
		},
		&core.TextField{
			Name: "last_error",
			Max:  8192,
		},
		&core.TextField{
			Name: "remote_id",
			Max:  128,
		},
		&core.TextField{
			Name: "next_retry_at",
			Max:  64,
		},
		&core.NumberField{
			Name:    "fail_count",
			Min:     &minZero,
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
		"CREATE UNIQUE INDEX idx_dns_records_unique ON dns_records (provider, zone, name, type)",
		"CREATE INDEX idx_dns_records_provider ON dns_records (provider)",
		"CREATE INDEX idx_dns_records_source ON dns_records (source)",
	}
	return app.Save(col)
}
