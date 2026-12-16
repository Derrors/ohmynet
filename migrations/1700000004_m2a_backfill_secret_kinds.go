package migrations

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"log/slog"
	"sort"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

const trafficSettingsParamID = "ohmynet.traffic.settings"

func init() {
	m.Register(upM2aBackfillSecretKinds, downM2aBackfillSecretKinds)
}

// upM2aBackfillSecretKinds 按现有引用关系为历史密钥补写 kind，确保升级到 S7/R2 作用域隔离后存量数据兼容：
//   - 被 mihomo_instances.secret 引用的写成 "mihomo"；
//   - 被 GeoIP 设置（_params[ohmynet.traffic.settings].geoip_maxmind_license_secret）引用的写成 "maxmind"（已是 "geoip" 则保留）；
//   - 被 dns_providers.credential 引用的保留原非空值，空值写成该 provider 的 type（fake 或多类型冲突写成 "generic"）；
//   - 若同一密钥被两个及以上模块同时引用，不修改其 kind，仅记录警告留给用户手工拆分处理。
func upM2aBackfillSecretKinds(app core.App) error {
	secretsCol, err := app.FindCollectionByNameOrId(collections.CollectionSecrets)
	if err != nil {
		return nil
	}

	type secretRefs struct {
		modules  map[string]struct{}
		dnsTypes map[string]struct{}
	}
	refsByID := make(map[string]*secretRefs)
	addRef := func(secretID, module, dnsType string) {
		secretID = strings.TrimSpace(secretID)
		if secretID == "" {
			return
		}
		entry, ok := refsByID[secretID]
		if !ok {
			entry = &secretRefs{
				modules:  make(map[string]struct{}),
				dnsTypes: make(map[string]struct{}),
			}
			refsByID[secretID] = entry
		}
		entry.modules[module] = struct{}{}
		if dnsType != "" {
			entry.dnsTypes[strings.ToLower(strings.TrimSpace(dnsType))] = struct{}{}
		}
	}

	// 1. 收集 mihomo_instances.secret 引用
	if mihomoCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances); err == nil {
		var recs []*core.Record
		if err := app.RecordQuery(mihomoCol).All(&recs); err != nil {
			return fmt.Errorf("query %s for secret kind backfill: %w", collections.CollectionMihomoInstances, err)
		}
		for _, r := range recs {
			addRef(r.GetString("secret"), "mihomo", "")
		}
	}

	// 2. 收集 GeoIP 设置（_params[ohmynet.traffic.settings].geoip_maxmind_license_secret）引用
	var rawTrafficSettings string
	err = app.DB().
		Select("value").
		From("_params").
		Where(dbx.HashExp{"id": trafficSettingsParamID}).
		Row(&rawTrafficSettings)
	if err == nil && strings.TrimSpace(rawTrafficSettings) != "" {
		var cfg struct {
			GeoIPMaxMindLicenseSecret string `json:"geoip_maxmind_license_secret"`
		}
		if jsonErr := json.Unmarshal([]byte(rawTrafficSettings), &cfg); jsonErr == nil {
			addRef(cfg.GeoIPMaxMindLicenseSecret, "geoip", "")
		}
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read %s for secret kind backfill: %w", trafficSettingsParamID, err)
	}

	// 3. 收集 dns_providers.credential 引用及其 provider type
	if dnsCol, err := app.FindCollectionByNameOrId(collections.CollectionDNSProviders); err == nil {
		var recs []*core.Record
		if err := app.RecordQuery(dnsCol).All(&recs); err != nil {
			return fmt.Errorf("query %s for secret kind backfill: %w", collections.CollectionDNSProviders, err)
		}
		for _, r := range recs {
			addRef(r.GetString("credential"), "ddns", r.GetString("type"))
		}
	}

	if len(refsByID) == 0 {
		return nil
	}

	// 4. 遍历被引用密钥并按模块引用关系补写 kind
	var allSecrets []*core.Record
	if err := app.RecordQuery(secretsCol).All(&allSecrets); err != nil {
		return fmt.Errorf("query %s for kind backfill: %w", collections.CollectionSecrets, err)
	}

	for _, sec := range allSecrets {
		ref, ok := refsByID[sec.Id]
		if !ok {
			continue
		}
		if len(ref.modules) > 1 {
			mods := make([]string, 0, len(ref.modules))
			for mod := range ref.modules {
				mods = append(mods, mod)
			}
			sort.Strings(mods)
			slog.Warn("secret is referenced by multiple modules; skipping automatic kind backfill — please split into separate secrets and update kind manually",
				"secret_id", sec.Id,
				"secret_name", sec.GetString("name"),
				"modules", strings.Join(mods, ","),
				"current_kind", sec.GetString("kind"),
			)
			continue
		}

		curRaw := strings.TrimSpace(sec.GetString("kind"))
		curLower := strings.ToLower(curRaw)
		var targetKind string

		switch {
		case hasModule(ref.modules, "mihomo"):
			if curLower != "mihomo" {
				targetKind = "mihomo"
			}
		case hasModule(ref.modules, "geoip"):
			if curLower != "maxmind" && curLower != "geoip" {
				targetKind = "maxmind"
			}
		case hasModule(ref.modules, "ddns"):
			// 被 DNSProvider 引用的保留原非空值，仅空值时写成该 provider 的 type。
			if curRaw == "" {
				targetKind = resolveBackfillDNSKind(ref.dnsTypes)
			}
		}

		if targetKind == "" || targetKind == curRaw {
			continue
		}
		sec.Set("kind", targetKind)
		if err := app.Save(sec); err != nil {
			return fmt.Errorf("backfill kind=%q for secret %s: %w", targetKind, sec.Id, err)
		}
	}

	return nil
}

func downM2aBackfillSecretKinds(_ core.App) error {
	// 数据补写迁移的回滚保持无害空操作，避免误清空用户已有或手工设置的密钥 kind。
	return nil
}

func hasModule(mods map[string]struct{}, name string) bool {
	_, ok := mods[name]
	return ok
}

func resolveBackfillDNSKind(dnsTypes map[string]struct{}) string {
	if len(dnsTypes) == 1 {
		for t := range dnsTypes {
			switch t {
			case "cloudflare", "aliyun", "dnspod":
				return t
			}
		}
	}
	return "generic"
}
