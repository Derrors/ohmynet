package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/proxy"
)

// proxyMihomoConfigAdapter 将 managed.Service 适配为 proxy.MihomoConfigBridge，
// 使 internal/proxy 无需导入 internal/mihomo/managed 即可经由 mihomo_config 执行多文件写入与快照读取（M4a D2、A4 #3）。
type proxyMihomoConfigAdapter struct {
	svc *managed.Service
}

func (a *proxyMihomoConfigAdapter) ReadConfigAndProviders(ctx context.Context, instanceID string) ([]byte, string, map[string][]byte, map[string]string, error) {
	cfg, cfgSHA, provs, provSHAs, err := a.svc.ReadConfigAndProviders(ctx, instanceID)
	if err != nil {
		return nil, "", nil, nil, translateManagedError(err)
	}
	return cfg, cfgSHA, provs, provSHAs, nil
}

func (a *proxyMihomoConfigAdapter) ReplaceTopLevelSections(raw []byte, desiredSections map[string]string, sectionPresent map[string]bool) ([]byte, string, error) {
	res, err := managed.ReplaceTopLevelSections(raw, desiredSections, sectionPresent)
	if err != nil {
		return nil, "", translateManagedError(err)
	}
	return res.NewBytes, res.AfterSHA256, nil
}

func (a *proxyMihomoConfigAdapter) ExtractTopLevelSections(raw []byte, keys []string) (map[string]string, map[string]bool, error) {
	sections, present, err := managed.ExtractTopLevelSections(raw, keys)
	if err != nil {
		return nil, nil, translateManagedError(err)
	}
	return sections, present, nil
}

func (a *proxyMihomoConfigAdapter) ExecuteProxyFull(ctx context.Context, actor, ip string, spec proxy.ConfigApplySpec) (*reconcile.Result, error) {
	mode := spec.Mode
	if mode == "" {
		mode = managed.ChangeKindProxyFull
	}
	res, err := a.svc.ExecuteProxyFull(ctx, actor, ip, managed.ProxyFullApplySpec{
		PlanID:                 spec.PlanID,
		InstanceID:             spec.InstanceID,
		Mode:                   mode,
		ExpectedConfigSHA256:   spec.ExpectedConfigSHA256,
		ExpectedProviderSHA256: spec.ExpectedProviderSHA256,
		NewConfigBytes:         spec.NewConfigBytes,
		DesiredProviderFiles:   spec.DesiredProviderFiles,
		ExpectedProviderCounts: spec.ExpectedProviderCounts,
		ExpectedRuleCount:      spec.ExpectedRuleCount,
		SnapshotNote:           spec.SnapshotNote,
		AuditAction:            spec.AuditAction,
		AuditDetail:            spec.AuditDetail,
	})
	if err != nil {
		return res, translateManagedError(err)
	}
	return res, nil
}

func (a *proxyMihomoConfigAdapter) ListSnapshots(ctx context.Context, instanceID string) ([]proxy.ConfigSnapshotSummary, error) {
	items, err := a.svc.ListSnapshots(ctx, instanceID)
	if err != nil {
		return nil, translateManagedError(err)
	}
	out := make([]proxy.ConfigSnapshotSummary, 0, len(items))
	for _, it := range items {
		out = append(out, proxy.ConfigSnapshotSummary{
			ID:          it.ID,
			Target:      it.Target,
			ContentHash: it.ContentHash,
			Encrypted:   it.Encrypted,
			Parent:      it.Parent,
			CreatedBy:   it.CreatedBy,
			AppliedAt:   it.AppliedAt,
			Note:        it.Note,
			Created:     it.Created,
		})
	}
	return out, nil
}

func (a *proxyMihomoConfigAdapter) ReadSnapshotBundle(ctx context.Context, instanceID, snapshotID string) (*proxy.ConfigSnapshotBundle, *proxy.ConfigSnapshotSummary, error) {
	bundle, meta, err := a.svc.ReadSnapshotBundle(ctx, instanceID, snapshotID)
	if err != nil {
		return nil, nil, translateManagedError(err)
	}
	var outBundle *proxy.ConfigSnapshotBundle
	if bundle != nil {
		outBundle = &proxy.ConfigSnapshotBundle{
			Version:       bundle.Version,
			ConfigYAML:    bundle.ConfigYAML,
			ProviderFiles: bundle.ProviderFiles,
		}
	}
	var outMeta *proxy.ConfigSnapshotSummary
	if meta != nil {
		outMeta = &proxy.ConfigSnapshotSummary{
			ID:          meta.ID,
			Target:      meta.Target,
			ContentHash: meta.ContentHash,
			Encrypted:   meta.Encrypted,
			Parent:      meta.Parent,
			CreatedBy:   meta.CreatedBy,
			AppliedAt:   meta.AppliedAt,
			Note:        meta.Note,
			Created:     meta.Created,
		}
	}
	return outBundle, outMeta, nil
}

func (a *proxyMihomoConfigAdapter) ListEnabledDirectRules(ctx context.Context, instanceID string) ([]proxy.ManagedDirectRule, error) {
	entries, err := a.svc.ListEnabledDirectRules(ctx, instanceID)
	if err != nil {
		return nil, translateManagedError(err)
	}
	out := make([]proxy.ManagedDirectRule, 0, len(entries))
	for _, e := range entries {
		out = append(out, proxy.ManagedDirectRule{
			Value:   e.Value,
			OwnedBy: e.OwnedBy,
		})
	}
	return out, nil
}

func (a *proxyMihomoConfigAdapter) ListUnknownProviderFiles(ctx context.Context, instanceID string, desiredFiles map[string]bool) ([]string, error) {
	items, err := a.svc.ListUnknownProviderFiles(ctx, instanceID, desiredFiles)
	if err != nil {
		return nil, translateManagedError(err)
	}
	return items, nil
}

func translateManagedError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, managed.ErrConfigModifiedExternally):
		return fmt.Errorf("%w: %v", proxy.ErrExternalModification, err)
	case errors.Is(err, managed.ErrManageConfigDisabled):
		return fmt.Errorf("%w: %v", proxy.ErrManageConfigRequired, err)
	case errors.Is(err, managed.ErrVerifyFailed):
		return fmt.Errorf("%w: %v", proxy.ErrVerifyFailed, err)
	case errors.Is(err, managed.ErrNotFound):
		return fmt.Errorf("%w: %v", proxy.ErrNotFound, err)
	case errors.Is(err, managed.ErrConflict):
		return fmt.Errorf("%w: %v", proxy.ErrConflict, err)
	case errors.Is(err, managed.ErrInvalidInput), errors.Is(err, managed.ErrUnsupportedYAML):
		return fmt.Errorf("%w: %v", proxy.ErrInvalidInput, err)
	default:
		return err
	}
}

// managedFullModeProxyAdapter 将 proxy.Service 适配为 managed.FullModeProxyBridge，
// 支持 proxy_mode=full 下的 OwnerSync 与 auto_apply_owned（M4a A5 #2）。
type managedFullModeProxyAdapter struct {
	svc *proxy.Service
}

func (a *managedFullModeProxyAdapter) OnManagedDirectRulesChanged(ctx context.Context, actor, instanceID, owner string, autoApplyOwned bool) (*managed.FullModeOwnerSyncResult, error) {
	planID, hasChanges, autoApplied, skipped, skipReason, planErr, applyErr :=
		a.svc.OnManagedDirectRulesChanged(ctx, actor, instanceID, owner, autoApplyOwned)
	return &managed.FullModeOwnerSyncResult{
		PlanID:              planID,
		HasChanges:          hasChanges,
		AutoApplied:         autoApplied,
		AutoApplySkipped:    skipped,
		AutoApplySkipReason: skipReason,
		PlanError:           planErr,
		ApplyError:          applyErr,
	}, nil
}
