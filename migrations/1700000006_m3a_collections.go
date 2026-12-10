package migrations

import (
	"fmt"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

const (
	// CollectionMihomoManagedEntries 存储受管 mihomo 配置文件中的声明式托管条目。
	CollectionMihomoManagedEntries = "mihomo_managed_entries"
	// CollectionACMEAccounts 存储 ACME 账户元数据（私钥仅存 secrets 引用）。
	CollectionACMEAccounts = "acme_accounts"
	// CollectionCertificates 存储 ACME 证书记录与续签状态（私钥仅存 secrets 引用）。
	CollectionCertificates = "certificates"
	// CollectionACMEPendingTXT 持久化待清理的 DNS-01 挑战 TXT 记录，供失败路径与重启补清使用。
	CollectionACMEPendingTXT = "acme_pending_txt"
	// CollectionIngressRoutes 存储统一 HTTPS 入口路由与访问控制规则。
	CollectionIngressRoutes = "ingress_routes"
)

func init() {
	m.Register(upM3aCollections, downM3aCollections)
}

func upM3aCollections(app core.App) error {
	if err := upgradeSnapshotsForEncryption(app); err != nil {
		return fmt.Errorf("upgrade %s collection: %w", CollectionSnapshots, err)
	}
	if err := upgradeMihomoInstancesForManagedConfig(app); err != nil {
		return fmt.Errorf("upgrade %s collection: %w", CollectionMihomoInstances, err)
	}
	if err := createMihomoManagedEntriesCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionMihomoManagedEntries, err)
	}
	if err := createACMEAccountsCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionACMEAccounts, err)
	}
	if err := createCertificatesCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionCertificates, err)
	}
	if err := createACMEPendingTXTCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionACMEPendingTXT, err)
	}
	if err := createIngressRoutesCollection(app); err != nil {
		return fmt.Errorf("create %s collection: %w", CollectionIngressRoutes, err)
	}
	return nil
}

func downM3aCollections(app core.App) error {
	for _, name := range []string{
		CollectionIngressRoutes,
		CollectionACMEPendingTXT,
		CollectionCertificates,
		CollectionACMEAccounts,
		CollectionMihomoManagedEntries,
	} {
		col, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			continue
		}
		if err := app.Delete(col); err != nil {
			return fmt.Errorf("delete collection %s: %w", name, err)
		}
	}

	if col, err := app.FindCollectionByNameOrId(CollectionMihomoInstances); err == nil {
		col.Fields.RemoveByName("manage_config")
		col.Fields.RemoveByName("reload_path")
		if err := app.Save(col); err != nil {
			return fmt.Errorf("downgrade %s: %w", CollectionMihomoInstances, err)
		}
	}
	if col, err := app.FindCollectionByNameOrId(CollectionSnapshots); err == nil {
		col.Fields.RemoveByName("encrypted")
		col.Fields.RemoveByName("nonce")
		col.Fields.RemoveByName("key_version")
		if err := app.Save(col); err != nil {
			return fmt.Errorf("downgrade %s: %w", CollectionSnapshots, err)
		}
	}
	return nil
}

func upgradeSnapshotsForEncryption(app core.App) error {
	col, err := app.FindCollectionByNameOrId(CollectionSnapshots)
	if err != nil {
		return err
	}
	minZero := 0.0
	changed := false
	if col.Fields.GetByName("encrypted") == nil {
		col.Fields.Add(&core.BoolField{Name: "encrypted"})
		changed = true
	}
	if col.Fields.GetByName("nonce") == nil {
		col.Fields.Add(&core.TextField{
			Name:   "nonce",
			Hidden: true,
			Max:    128,
		})
		changed = true
	}
	if col.Fields.GetByName("key_version") == nil {
		col.Fields.Add(&core.NumberField{
			Name:    "key_version",
			OnlyInt: true,
			Min:     &minZero,
		})
		changed = true
	}
	if !changed {
		return nil
	}
	return app.Save(col)
}

func upgradeMihomoInstancesForManagedConfig(app core.App) error {
	col, err := app.FindCollectionByNameOrId(CollectionMihomoInstances)
	if err != nil {
		return err
	}
	changed := false
	if col.Fields.GetByName("manage_config") == nil {
		col.Fields.Add(&core.BoolField{Name: "manage_config"})
		changed = true
	}
	if col.Fields.GetByName("reload_path") == nil {
		col.Fields.Add(&core.TextField{
			Name: "reload_path",
			Max:  512,
		})
		changed = true
	}
	if !changed {
		return nil
	}
	return app.Save(col)
}

func createMihomoManagedEntriesCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionMihomoManagedEntries); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionMihomoManagedEntries)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{
			Name:     "instance",
			Required: true,
			Max:      64,
		},
		&core.SelectField{
			Name:      "kind",
			Required:  true,
			Values:    []string{"rule_direct", "fake_ip_filter", "route_exclude"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name:     "value",
			Required: true,
			Max:      512,
		},
		&core.TextField{
			Name: "owned_by",
			Max:  128,
		},
		&core.TextField{
			Name: "note",
			Max:  500,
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
		"CREATE UNIQUE INDEX idx_mihomo_managed_entries_unique ON mihomo_managed_entries (instance, kind, value)",
		"CREATE INDEX idx_mihomo_managed_entries_instance ON mihomo_managed_entries (instance)",
	}
	return app.Save(col)
}

func createACMEAccountsCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionACMEAccounts); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionACMEAccounts)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.SelectField{
			Name:      "ca",
			Required:  true,
			Values:    []string{"letsencrypt", "letsencrypt_staging", "custom"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name:     "directory_url",
			Required: true,
			Max:      512,
		},
		&core.TextField{
			Name: "email",
			Max:  255,
		},
		&core.TextField{
			Name:     "key",
			Required: true,
			Max:      64,
		},
		&core.TextField{
			Name: "registration_uri",
			Max:  512,
		},
		&core.TextField{
			Name: "ca_bundle",
			Max:  256 * 1024,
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
		"CREATE UNIQUE INDEX idx_acme_accounts_dir_email ON acme_accounts (directory_url, email)",
	}
	return app.Save(col)
}

func createCertificatesCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionCertificates); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionCertificates)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	minZero := 0.0
	col.Fields.Add(
		&core.JSONField{
			Name:     "domains",
			Required: true,
			MaxSize:  64 * 1024,
		},
		&core.TextField{
			Name:     "account",
			Required: true,
			Max:      64,
		},
		&core.TextField{
			Name:     "dns_provider",
			Required: true,
			Max:      64,
		},
		&core.SelectField{
			Name:      "key_type",
			Required:  true,
			Values:    []string{"ec256", "ec384", "rsa2048", "rsa4096"},
			MaxSelect: 1,
		},
		&core.SelectField{
			Name:      "status",
			Required:  true,
			Values:    []string{"pending", "valid", "renewing", "failed", "expired"},
			MaxSelect: 1,
		},
		&core.TextField{
			Name: "cert_pem",
			Max:  512 * 1024,
		},
		&core.TextField{
			Name: "key",
			Max:  64,
		},
		&core.TextField{
			Name: "not_before",
			Max:  64,
		},
		&core.TextField{
			Name: "not_after",
			Max:  64,
		},
		&core.TextField{
			Name: "last_error",
			Max:  8192,
		},
		&core.NumberField{
			Name:    "fail_count",
			OnlyInt: true,
			Min:     &minZero,
		},
		&core.TextField{
			Name: "next_attempt_at",
			Max:  64,
		},
		&core.NumberField{
			Name:    "daily_attempts",
			OnlyInt: true,
			Min:     &minZero,
		},
		&core.TextField{
			Name: "daily_attempts_date",
			Max:  16,
		},
		&core.BoolField{
			Name: "deploy_ingress",
		},
		&core.TextField{
			Name: "export_dir",
			Max:  512,
		},
		&core.TextField{
			Name: "owned_by",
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
		"CREATE INDEX idx_certificates_status ON certificates (status)",
		"CREATE INDEX idx_certificates_account ON certificates (account)",
		"CREATE INDEX idx_certificates_dns_provider ON certificates (dns_provider)",
	}
	return app.Save(col)
}

func createACMEPendingTXTCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionACMEPendingTXT); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionACMEPendingTXT)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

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
			Name:     "fqdn",
			Required: true,
			Max:      512,
		},
		&core.TextField{
			Name:     "value",
			Required: true,
			Max:      512,
		},
		&core.TextField{
			Name: "cert_id",
			Max:  64,
		},
		&core.AutodateField{
			Name:     "created",
			OnCreate: true,
		},
	)
	col.Indexes = types.JSONArray[string]{
		"CREATE UNIQUE INDEX idx_acme_pending_txt_unique ON acme_pending_txt (provider, fqdn, value)",
	}
	return app.Save(col)
}

func createIngressRoutesCollection(app core.App) error {
	if _, err := app.FindCollectionByNameOrId(CollectionIngressRoutes); err == nil {
		return nil
	}

	col := core.NewBaseCollection(CollectionIngressRoutes)
	col.ListRule = nil
	col.ViewRule = nil
	col.CreateRule = nil
	col.UpdateRule = nil
	col.DeleteRule = nil

	col.Fields.Add(
		&core.TextField{
			Name:     "hostname",
			Required: true,
			Max:      255,
		},
		&core.TextField{
			Name:     "upstream",
			Required: true,
			Max:      512,
		},
		&core.BoolField{
			Name: "upstream_tls_skip_verify",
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
		&core.BoolField{
			Name: "enabled",
		},
		&core.TextField{
			Name: "owned_by",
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
		"CREATE UNIQUE INDEX idx_ingress_routes_hostname ON ingress_routes (hostname)",
	}
	return app.Save(col)
}
