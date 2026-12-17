package migrations

import (
	"fmt"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"regexp"
	"strings"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

const (
	agentFRPSRevertSecretDesc   = "Restored by agent frps snapshot revert"
	agentFRPSRollbackSecretDesc = "Restored by agent frps rollback"
)

var agentFRPSSystemSecretNamePattern = regexp.MustCompile(`^agent-[a-z0-9_-]*-frps-token-[0-9a-f]+$`)

func init() {
	m.Register(upSecretSystemOwnerAndTunnelOwnedBy, downSecretSystemOwnerAndTunnelOwnedBy)
}

func upSecretSystemOwnerAndTunnelOwnedBy(app core.App) error {
	// 1. 为 secrets 新增只读系统所有者字段（system_owner，形如 "agent:<agentID>"）。
	secCol, err := app.FindCollectionByNameOrId(collections.CollectionSecrets)
	if err != nil {
		return fmt.Errorf("find %s: %w", collections.CollectionSecrets, err)
	}
	if secCol.Fields.GetByName("system_owner") == nil {
		secCol.Fields.Add(&core.TextField{
			Name: "system_owner",
			Max:  128,
		})
		if err := app.Save(secCol); err != nil {
			return fmt.Errorf("add system_owner to %s: %w", collections.CollectionSecrets, err)
		}
	}

	// 2. 存量回填：仅当同时满足命名格式、精确系统说明、且恰好被单一 agent 的 frps 配置引用时才回填 system_owner。
	refsBySecret := make(map[string]map[string]struct{})
	if cfgCol, cErr := app.FindCollectionByNameOrId(collections.CollectionAgentFRPSConfigs); cErr == nil {
		var cfgRecs []*core.Record
		if err := app.RecordQuery(cfgCol).All(&cfgRecs); err != nil {
			return fmt.Errorf("list %s for secret system_owner backfill: %w", collections.CollectionAgentFRPSConfigs, err)
		}
		for _, cfg := range cfgRecs {
			agentID := strings.TrimSpace(cfg.GetString("agent"))
			if agentID == "" {
				continue
			}
			for _, field := range []string{"auth_token", "applied_auth_token"} {
				secID := strings.TrimSpace(cfg.GetString(field))
				if secID == "" {
					continue
				}
				if refsBySecret[secID] == nil {
					refsBySecret[secID] = make(map[string]struct{})
				}
				refsBySecret[secID][agentID] = struct{}{}
			}
		}
	}

	var secRecs []*core.Record
	if err := app.RecordQuery(secCol).All(&secRecs); err != nil {
		return fmt.Errorf("list %s for system_owner backfill: %w", collections.CollectionSecrets, err)
	}
	for _, rec := range secRecs {
		if strings.TrimSpace(rec.GetString("system_owner")) != "" {
			continue
		}
		name := strings.TrimSpace(rec.GetString("name"))
		if !agentFRPSSystemSecretNamePattern.MatchString(name) {
			continue
		}
		desc := strings.TrimSpace(rec.GetString("description"))
		if desc != agentFRPSRevertSecretDesc && desc != agentFRPSRollbackSecretDesc {
			continue
		}
		owners := refsBySecret[rec.Id]
		if len(owners) != 1 {
			continue
		}
		for agentID := range owners {
			rec.Set("system_owner", "agent:"+agentID)
		}
		if err := app.Save(rec); err != nil {
			return fmt.Errorf("backfill system_owner for secret %s: %w", rec.Id, err)
		}
	}

	// 3. 删除 frp_servers 与 frp_visitors 中永不被写入的 owned_by 字段（frp_proxies 保留 owned_by）。
	for _, colName := range []string{collections.CollectionFRPServers, collections.CollectionFRPVisitors} {
		col, err := app.FindCollectionByNameOrId(colName)
		if err != nil {
			return fmt.Errorf("find %s: %w", colName, err)
		}
		if col.Fields.GetByName("owned_by") != nil {
			col.Fields.RemoveByName("owned_by")
			if err := app.Save(col); err != nil {
				return fmt.Errorf("remove owned_by from %s: %w", colName, err)
			}
		}
	}

	return nil
}

func downSecretSystemOwnerAndTunnelOwnedBy(app core.App) error {
	for _, colName := range []string{collections.CollectionFRPServers, collections.CollectionFRPVisitors} {
		if col, err := app.FindCollectionByNameOrId(colName); err == nil {
			if col.Fields.GetByName("owned_by") == nil {
				col.Fields.Add(&core.TextField{
					Name: "owned_by",
					Max:  128,
				})
				if err := app.Save(col); err != nil {
					return fmt.Errorf("restore owned_by on %s: %w", colName, err)
				}
			}
		}
	}
	if secCol, err := app.FindCollectionByNameOrId(collections.CollectionSecrets); err == nil {
		if secCol.Fields.GetByName("system_owner") != nil {
			secCol.Fields.RemoveByName("system_owner")
			if err := app.Save(secCol); err != nil {
				return fmt.Errorf("remove system_owner from %s: %w", collections.CollectionSecrets, err)
			}
		}
	}
	return nil
}
