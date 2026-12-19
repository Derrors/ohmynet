package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/mihomo"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type ImportRecordDTO struct {
	ID           string        `json:"id"`
	Instance     string        `json:"instance"`
	ImportedAt   string        `json:"imported_at"`
	SourceSHA256 string        `json:"source_sha256"`
	RoundTripOK  bool          `json:"round_trip_ok"`
	Report       *ImportReport `json:"report"`
	Created      string        `json:"created"`
}

// -----------------------------------------------------------------------------
// Persistent Import（只读 config.yaml，落库 ohmynet 自有表并生成往返比较报告）
// -----------------------------------------------------------------------------

type stagedImportSecrets struct {
	sourceURLSecrets []string
	sourceHdrSecrets []string
	rpURLSecrets     []string
	rpHdrSecrets     []string
	createdIDs       []string
}

// ImportInstanceConfig 只读读取目标 mihomo 实例的 config.yaml，将其 5 个接管键拆解存入 ohmynet 表，
// 并立即执行语义往返比较、记录 proxy_imports 报告（绝不修改 config.yaml 或磁盘文件）。
func (s *Service) ImportInstanceConfig(ctx context.Context, actor, ip, instanceID string, opts ImportOptions) (*ImportRecordDTO, error) {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if !inst.ManageConfig {
		return nil, ErrManageConfigRequired
	}
	if s.mihomoConfig == nil {
		return nil, errors.New("mihomo config bridge unavailable")
	}

	lock := s.instanceLock(inst.ID)
	lock.Lock()
	defer lock.Unlock()

	// 1. 读取配置并执行纯解析与初始检查。
	rawCfg, _, _, _, err := s.mihomoConfig.ReadConfigAndProviders(ctx, inst.ID)
	if err != nil {
		return nil, fmt.Errorf("read config.yaml for import: %w", err)
	}
	cfgDir := filepath.Dir(strings.TrimSpace(inst.ConfigPath))
	bundle, err := ParseConfigForImport(rawCfg, cfgDir, opts)
	if err != nil {
		return nil, err
	}

	// 2. 记录待替换旧密钥并将新导入凭据暂存到密钥库（中途失败立即回滚新密钥）。
	supersededSecretIDs := s.collectSupersededImportSecretIDs(inst.ID)
	staged, err := s.stageImportSecrets(ctx, actor, ip, bundle)
	if err != nil {
		return nil, err
	}

	// 3. 单事务替换该实例在 proxy_* 业务表中的基线数据（失败时清理本次新建密钥）。
	nowStr := s.now().UTC().Format(time.RFC3339)
	impRec, err := s.persistImportedBaselineTx(ctx, inst, bundle, staged, nowStr)
	if err != nil {
		s.deleteSecretsBestEffort(ctx, actor, ip, staged.createdIDs)
		return nil, fmt.Errorf("persist imported proxy baseline: %w", err)
	}

	// 第一事务已提交并删除旧来源/规则提供者记录：无论后续往返验证写回事务是否遇并发冲突，
	// 均须立即尽力清理不再被引用的旧凭据密钥（secretSvc.Delete 内置引用检查保证安全），避免孤儿密钥泄漏。
	s.deleteUniqueSecretsBestEffort(ctx, actor, ip, supersededSecretIDs)

	// 4. 提交后从持久化 DB 重新装配编译并做语义往返验证，再在校验事务中更新导入记录。
	bundle.Report.RoundTrip = s.verifyPersistedImportRoundTrip(ctx, inst.ID, rawCfg, bundle)
	if s.beforeImportRoundTripSaveHook != nil {
		s.beforeImportRoundTripSaveHook(inst.ID)
	}
	impRec, err = s.commitImportRoundTripTx(ctx, inst, impRec, bundle)
	if err != nil {
		return nil, err
	}

	// 5. 清空旧已部署产物引用、刷新脏标记与缓存，并记录审计日志。
	s.invalidateDeployedArtifactLocked(ctx, actor, ip, inst.ID)

	dto := recordToImportDTO(impRec)
	if dto.RoundTripOK {
		s.clearInstanceDirty(inst.ID)
		s.invalidateDeviceSubCacheForInstance(inst.ID)
	} else {
		s.markInstanceModelChanged(inst.ID)
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.import",
		Target: inst.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"import_id":     dto.ID,
			"source_sha256": dto.SourceSHA256,
			"round_trip_ok": dto.RoundTripOK,
			"counts":        bundle.Report.Counts,
		},
		IP: ip,
	})
	return &dto, nil
}

// collectSupersededImportSecretIDs 收集重导前被旧来源/旧规则提供者引用的密钥 ID，供提交后清理孤儿密钥。
func (s *Service) collectSupersededImportSecretIDs(instanceID string) []string {
	var ids []string
	if oldSrcs, err := s.listSourceRecords(instanceID); err == nil {
		for _, r := range oldSrcs {
			if sid := strings.TrimSpace(r.GetString("url_secret")); sid != "" {
				ids = append(ids, sid)
			}
			if sid := strings.TrimSpace(r.GetString("headers_secret")); sid != "" {
				ids = append(ids, sid)
			}
		}
	}
	if oldRPs, err := s.listRuleProviderRecords(instanceID); err == nil {
		for _, r := range oldRPs {
			if sid := strings.TrimSpace(r.GetString("url_secret")); sid != "" {
				ids = append(ids, sid)
			}
			if sid := strings.TrimSpace(r.GetString("headers_secret")); sid != "" {
				ids = append(ids, sid)
			}
		}
	}
	return ids
}

// stageImportSecrets 将导入来源与规则提供者的 URL/Headers 凭据写入密钥库；中途出错自动回滚已建密钥。
func (s *Service) stageImportSecrets(ctx context.Context, actor, ip string, bundle *ParsedImportBundle) (*stagedImportSecrets, error) {
	staged := &stagedImportSecrets{
		sourceURLSecrets: make([]string, len(bundle.Sources)),
		sourceHdrSecrets: make([]string, len(bundle.Sources)),
		rpURLSecrets:     make([]string, len(bundle.RuleProviders)),
		rpHdrSecrets:     make([]string, len(bundle.RuleProviders)),
	}
	for i, src := range bundle.Sources {
		if src.RawURL != "" {
			sid, sErr := s.createOrUpdateManagedSecret(ctx, actor, ip, "", "proxy-imp-url-"+src.Name, src.RawURL)
			if sErr != nil {
				s.deleteSecretsBestEffort(ctx, actor, ip, staged.createdIDs)
				return nil, fmt.Errorf("store imported source %q url secret: %w", src.Name, sErr)
			}
			staged.sourceURLSecrets[i] = sid
			staged.createdIDs = append(staged.createdIDs, sid)
		}
		if len(src.RawHeaders) > 0 {
			rawHdr, _ := json.Marshal(src.RawHeaders)
			sid, sErr := s.createOrUpdateManagedSecret(ctx, actor, ip, "", "proxy-imp-hdr-"+src.Name, string(rawHdr))
			if sErr != nil {
				s.deleteSecretsBestEffort(ctx, actor, ip, staged.createdIDs)
				return nil, fmt.Errorf("store imported source %q headers secret: %w", src.Name, sErr)
			}
			staged.sourceHdrSecrets[i] = sid
			staged.createdIDs = append(staged.createdIDs, sid)
		}
	}
	for i, rp := range bundle.RuleProviders {
		if rp.RawURL != "" {
			sid, sErr := s.createOrUpdateManagedSecret(ctx, actor, ip, "", "proxy-imp-rp-url-"+rp.Name, rp.RawURL)
			if sErr != nil {
				s.deleteSecretsBestEffort(ctx, actor, ip, staged.createdIDs)
				return nil, fmt.Errorf("store imported rule-provider %q url secret: %w", rp.Name, sErr)
			}
			staged.rpURLSecrets[i] = sid
			staged.createdIDs = append(staged.createdIDs, sid)
		}
		if len(rp.RawHeaders) > 0 {
			rawHdr, _ := json.Marshal(rp.RawHeaders)
			sid, sErr := s.createOrUpdateManagedSecret(ctx, actor, ip, "", "proxy-imp-rp-hdr-"+rp.Name, string(rawHdr))
			if sErr != nil {
				s.deleteSecretsBestEffort(ctx, actor, ip, staged.createdIDs)
				return nil, fmt.Errorf("store imported rule-provider %q headers secret: %w", rp.Name, sErr)
			}
			staged.rpHdrSecrets[i] = sid
			staged.createdIDs = append(staged.createdIDs, sid)
		}
	}
	return staged, nil
}

func (s *Service) deleteSecretsBestEffort(ctx context.Context, actor, ip string, ids []string) {
	if s.secrets == nil || len(ids) == 0 {
		return
	}
	for _, sid := range ids {
		_ = s.secrets.Delete(ctx, actor, ip, sid)
	}
}

func (s *Service) deleteUniqueSecretsBestEffort(ctx context.Context, actor, ip string, ids []string) {
	if s.secrets == nil || len(ids) == 0 {
		return
	}
	seen := make(map[string]bool, len(ids))
	for _, sid := range ids {
		if seen[sid] {
			continue
		}
		seen[sid] = true
		_ = s.secrets.Delete(ctx, actor, ip, sid)
	}
}

// persistImportedBaselineTx 在单事务内复核实例路径未变、清理旧基线并写入导入后的全部模型记录。
func (s *Service) persistImportedBaselineTx(
	ctx context.Context,
	inst *mihomo.InstanceDTO,
	bundle *ParsedImportBundle,
	staged *stagedImportSecrets,
	nowStr string,
) (*core.Record, error) {
	var impRec *core.Record
	err := s.app.RunInTransaction(func(txApp core.App) error {
		// 事务内确认实例仍在且路径未发生并发变更，避免导入结果覆盖并发路径变更复位。
		txInst, iErr := s.getInstanceInTx(ctx, txApp, inst.ID)
		if iErr != nil {
			return iErr
		}
		if !txInst.ManageConfig {
			return ErrManageConfigRequired
		}
		if strings.TrimSpace(txInst.ConfigPath) != strings.TrimSpace(inst.ConfigPath) ||
			strings.TrimSpace(txInst.ReloadPath) != strings.TrimSpace(inst.ReloadPath) {
			return fmt.Errorf("%w: instance config path changed during import", ErrConflict)
		}

		if err := s.clearInstanceProxyBaselineInTx(txApp, inst.ID); err != nil {
			return err
		}
		if err := s.insertImportedManualNodesInTx(txApp, inst.ID, bundle.ManualNodes); err != nil {
			return err
		}
		if err := s.insertImportedSourcesInTx(txApp, inst.ID, bundle.Sources, staged, nowStr); err != nil {
			return err
		}
		if err := s.insertImportedGroupsAndRulesInTx(txApp, inst.ID, bundle, staged); err != nil {
			return err
		}

		// 保存导入时的键序与空键元数据到 proxy_instance_settings.import_layout（纯结构不含凭据）。
		if _, layoutErr := s.upsertInstanceSettingsInTx(txApp, inst.ID, func(rec *core.Record, _ InstanceSettings) (bool, error) {
			rec.Set("import_layout", bundle.Layout)
			return true, nil
		}); layoutErr != nil {
			return layoutErr
		}

		// 保存 proxy_imports 报告
		impCol, err := txApp.FindCollectionByNameOrId(collections.CollectionProxyImports)
		if err != nil {
			return err
		}
		impRec = core.NewRecord(impCol)
		impRec.Set("instance", inst.ID)
		impRec.Set("imported_at", nowStr)
		impRec.Set("source_sha256", bundle.Report.SourceSHA256)
		// 事务内先以 round_trip_ok=false 落库，待持久化往返校验通过并在新事务中复核实例/路径未变后再更新。
		impRec.Set("round_trip_ok", false)
		impRec.Set("report", bundle.Report)
		return txApp.Save(impRec)
	})
	return impRec, err
}

func (s *Service) clearInstanceProxyBaselineInTx(txApp core.App, instanceID string) error {
	// 清理该实例原有基线配置（保留历史 proxy_imports 记录以供追溯）
	if srcCol, err := txApp.FindCollectionByNameOrId(collections.CollectionProxySources); err == nil {
		var oldSrcs []*core.Record
		if err := txApp.RecordQuery(srcCol).Where(dbx.HashExp{"instance": instanceID}).All(&oldSrcs); err == nil {
			for _, osr := range oldSrcs {
				if err := s.deleteAllSnapshotsForSource(txApp, osr.Id, true); err != nil {
					return err
				}
			}
			for _, osr := range oldSrcs {
				if err := txApp.Delete(osr); err != nil {
					return err
				}
			}
		}
	}
	for _, colName := range []string{
		collections.CollectionProxyRules,
		collections.CollectionProxyRuleProviders,
		collections.CollectionProxyGroups,
		collections.CollectionProxyNodesManual,
	} {
		col, err := txApp.FindCollectionByNameOrId(colName)
		if err != nil {
			return err
		}
		var oldRecs []*core.Record
		if err := txApp.RecordQuery(col).Where(dbx.HashExp{"instance": instanceID}).All(&oldRecs); err != nil {
			return err
		}
		for _, r := range oldRecs {
			if err := txApp.Delete(r); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) insertImportedManualNodesInTx(txApp core.App, instanceID string, nodes []ImportedManualNode) error {
	mnCol, err := txApp.FindCollectionByNameOrId(collections.CollectionProxyNodesManual)
	if err != nil {
		return err
	}
	for _, mn := range nodes {
		rawJSON, err := json.Marshal(mn.Node)
		if err != nil {
			return err
		}
		rec := core.NewRecord(mnCol)
		rec.Id = core.GenerateDefaultRandomId()
		cipher, nonce, keyVer, err := secret.SealRecord(s.masterKey, secret.ProxyManualNodeDomain(), rec.Id, string(rawJSON))
		if err != nil {
			return err
		}
		rec.Set("instance", instanceID)
		rec.Set("name", mn.Name)
		rec.Set("definition", cipher)
		rec.Set("nonce", nonce)
		rec.Set("key_version", keyVer)
		rec.Set("order", mn.Order)
		rec.Set("enabled", true)
		if err := txApp.Save(rec); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) insertImportedSourcesInTx(
	txApp core.App,
	instanceID string,
	sources []ImportedSource,
	staged *stagedImportSecrets,
	nowStr string,
) error {
	srcCol, err := txApp.FindCollectionByNameOrId(collections.CollectionProxySources)
	if err != nil {
		return err
	}
	snapCol, err := txApp.FindCollectionByNameOrId(collections.CollectionProxySnapshots)
	if err != nil {
		return err
	}
	for i, src := range sources {
		rec := core.NewRecord(srcCol)
		rec.Id = core.GenerateDefaultRandomId()
		rec.Set("instance", instanceID)
		rec.Set("name", src.Name)
		rec.Set("kind", src.Kind)
		rec.Set("url_secret", staged.sourceURLSecrets[i])
		rec.Set("headers_secret", staged.sourceHdrSecrets[i])
		rec.Set("user_agent", DefaultUserAgent)
		rec.Set("allow_private", false)
		rec.Set("refresh_interval_sec", DefaultRefreshIntervalSec)
		rec.Set("rename_rules", []RenameRule{})
		if src.Kind == SourceKindPassthroughHTTP {
			rec.Set("raw_options", src.RawOptions)
		} else {
			rec.Set("health_check", src.HealthCheck)
			rec.Set("override", src.Override)
			rec.Set("local_path", src.LocalPath)
		}
		rec.Set("enabled", true)
		rec.Set("order", src.Order)

		if src.Kind == SourceKindLocalFile && len(src.FileRawBytes) > 0 {
			snRec := core.NewRecord(snapCol)
			snRec.Id = core.GenerateDefaultRandomId()
			cipher, nonce, keyVer, encErr := secret.SealRecord(s.masterKey, secret.ProxySnapshotDomain(), snRec.Id, string(src.FileRawBytes))
			if encErr != nil {
				return encErr
			}
			snRec.Set("source", rec.Id)
			snRec.Set("fetched_at", nowStr)
			snRec.Set("status", SnapshotStatusOK)
			snRec.Set("content", cipher)
			snRec.Set("nonce", nonce)
			snRec.Set("key_version", keyVer)
			snRec.Set("sha256", sha256HexBytes(src.FileRawBytes))
			snRec.Set("node_count", len(src.FileNodes))
			snRec.Set("parse_warnings", []string{})
			if err := txApp.Save(snRec); err != nil {
				return err
			}
			rec.Set("last_fetch_at", nowStr)
			rec.Set("last_success_snapshot", snRec.Id)
		}
		if err := txApp.Save(rec); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) insertImportedGroupsAndRulesInTx(
	txApp core.App,
	instanceID string,
	bundle *ParsedImportBundle,
	staged *stagedImportSecrets,
) error {
	// 写入策略组
	grpCol, err := txApp.FindCollectionByNameOrId(collections.CollectionProxyGroups)
	if err != nil {
		return err
	}
	for _, g := range bundle.Groups {
		rec := core.NewRecord(grpCol)
		rec.Set("instance", instanceID)
		rec.Set("name", g.Name)
		rec.Set("type", g.Type)
		rec.Set("members", nonNilStrings(g.Members))
		rec.Set("use", nonNilStrings(g.Use))
		rec.Set("filter", g.Filter)
		rec.Set("exclude_filter", g.ExcludeFilter)
		rec.Set("options", g.Options)
		rec.Set("order", g.Order)
		if err := txApp.Save(rec); err != nil {
			return err
		}
	}

	// 写入 rule-providers
	rpCol, err := txApp.FindCollectionByNameOrId(collections.CollectionProxyRuleProviders)
	if err != nil {
		return err
	}
	for i, rp := range bundle.RuleProviders {
		rec := core.NewRecord(rpCol)
		rec.Set("instance", instanceID)
		rec.Set("name", rp.Name)
		rec.Set("url_secret", staged.rpURLSecrets[i])
		rec.Set("headers_secret", staged.rpHdrSecrets[i])
		rec.Set("definition", rp.Definition)
		rec.Set("order", rp.Order)
		if err := txApp.Save(rec); err != nil {
			return err
		}
	}

	// 写入规则
	ruleCol, err := txApp.FindCollectionByNameOrId(collections.CollectionProxyRules)
	if err != nil {
		return err
	}
	for _, r := range bundle.Rules {
		rec := core.NewRecord(ruleCol)
		rec.Set("instance", instanceID)
		rec.Set("order", r.Order)
		rec.Set("raw", r.Raw)
		rec.Set("enabled", true)
		if err := txApp.Save(rec); err != nil {
			return err
		}
	}
	return nil
}

// verifyPersistedImportRoundTrip 在事务提交后从数据库重新装配并编译，与原始 config.yaml 执行语义往返比较。
func (s *Service) verifyPersistedImportRoundTrip(ctx context.Context, instanceID string, rawCfg []byte, bundle *ParsedImportBundle) *RoundTripResult {
	origFileProviders := make(map[string][]byte)
	for _, src := range bundle.Sources {
		if src.Kind == SourceKindLocalFile && len(src.FileRawBytes) > 0 {
			origFileProviders[src.Name] = src.FileRawBytes
		}
	}
	persistedRT := &RoundTripResult{Equivalent: false}
	persistedIn, aErr := s.assembleCompileInput(ctx, instanceID)
	if aErr != nil {
		persistedRT.DisallowedDiffs = append(persistedRT.DisallowedDiffs, RoundTripDiffItem{
			Kind:    "persist_assemble_error",
			Path:    "$",
			Message: fmt.Sprintf("assemble compile input from persisted DB failed: %v", aErr),
		})
		return persistedRT
	}
	// 往返比较沿用原文件中的托管块 rule_direct 集合（可能尚未写入 mihomo_managed_entries）。
	if len(persistedIn.ManagedDirectRules) == 0 && len(bundle.ManagedDirect) > 0 {
		persistedIn.ManagedDirectRules = bundle.ManagedDirect
	}
	persistedCompiled, cErr := Compile(persistedIn)
	if cErr != nil {
		persistedRT.DisallowedDiffs = append(persistedRT.DisallowedDiffs, RoundTripDiffItem{
			Kind:    "persist_compile_error",
			Path:    "$",
			Message: fmt.Sprintf("compile from persisted DB failed: %v", cErr),
		})
		return persistedRT
	}
	bundle.Report.CompileWarnings = persistedCompiled.Warnings
	rt, rtErr := CompareImportRoundTrip(rawCfg, origFileProviders, persistedCompiled, bundle.Report.LostCommentCount)
	if rtErr != nil {
		persistedRT.DisallowedDiffs = append(persistedRT.DisallowedDiffs, RoundTripDiffItem{
			Kind:    "persist_roundtrip_error",
			Path:    "$",
			Message: fmt.Sprintf("round-trip comparison from persisted DB failed: %v", rtErr),
		})
		return persistedRT
	}
	return rt
}

// commitImportRoundTripTx 在事务中复核实例路径与 import_layout 未发生并发变动，然后更新导入往返结果。
func (s *Service) commitImportRoundTripTx(
	ctx context.Context,
	inst *mihomo.InstanceDTO,
	impRec *core.Record,
	bundle *ParsedImportBundle,
) (*core.Record, error) {
	wantLayoutJSON, _ := json.Marshal(bundle.Layout)
	var updated *core.Record
	if saveErr := s.app.RunInTransaction(func(txApp core.App) error {
		txInst, iErr := s.getInstanceInTx(ctx, txApp, inst.ID)
		if iErr != nil {
			return fmt.Errorf("%w: instance changed during import verification: %v", ErrConflict, iErr)
		}
		if !txInst.ManageConfig {
			return fmt.Errorf("%w: instance manage_config disabled during import verification", ErrConflict)
		}
		if strings.TrimSpace(txInst.ConfigPath) != strings.TrimSpace(inst.ConfigPath) ||
			strings.TrimSpace(txInst.ReloadPath) != strings.TrimSpace(inst.ReloadPath) {
			return fmt.Errorf("%w: instance config path changed during import verification", ErrConflict)
		}
		curSettings, sErr := s.getInstanceSettings(txApp, inst.ID)
		if sErr != nil {
			return fmt.Errorf("reload proxy instance settings during import verification: %w", sErr)
		}
		if bundle.Layout != nil {
			gotLayoutJSON, _ := json.Marshal(curSettings.ImportLayout)
			if curSettings.ImportLayout == nil || string(gotLayoutJSON) != string(wantLayoutJSON) {
				return fmt.Errorf("%w: import layout was reset during import verification", ErrConflict)
			}
		}
		freshImp, fErr := txApp.FindRecordById(collections.CollectionProxyImports, impRec.Id)
		if fErr != nil || freshImp == nil {
			return fmt.Errorf("%w: import record changed during import verification", ErrConflict)
		}
		freshImp.Set("round_trip_ok", bundle.Report.RoundTrip.Equivalent)
		freshImp.Set("report", bundle.Report)
		if err := txApp.Save(freshImp); err != nil {
			return err
		}
		updated = freshImp
		return nil
	}); saveErr != nil {
		if errors.Is(saveErr, ErrConflict) {
			return nil, saveErr
		}
		return nil, fmt.Errorf("update import round-trip result: %w", saveErr)
	}
	return updated, nil
}

func (s *Service) ListImports(ctx context.Context, instanceID string) ([]ImportRecordDTO, error) {
	if _, err := s.getInstance(ctx, instanceID); err != nil {
		return nil, err
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyImports)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": strings.TrimSpace(instanceID)}).
		OrderBy("imported_at DESC", "created DESC").
		Limit(20).
		All(&recs); err != nil {
		return nil, err
	}
	out := make([]ImportRecordDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, recordToImportDTO(r))
	}
	return out, nil
}

func (s *Service) latestImportRecord(instanceID string) (*core.Record, error) {
	return s.latestImportRecordInApp(s.app, instanceID)
}

func (s *Service) latestImportRecordInApp(qApp core.App, instanceID string) (*core.Record, error) {
	col, err := qApp.FindCollectionByNameOrId(collections.CollectionProxyImports)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := qApp.RecordQuery(col).
		Where(dbx.HashExp{"instance": strings.TrimSpace(instanceID)}).
		OrderBy("imported_at DESC", "created DESC").
		Limit(1).
		All(&recs); err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	return recs[0], nil
}

func recordToImportDTO(r *core.Record) ImportRecordDTO {
	return ImportRecordDTO{
		ID:           r.Id,
		Instance:     r.GetString("instance"),
		ImportedAt:   r.GetString("imported_at"),
		SourceSHA256: r.GetString("source_sha256"),
		RoundTripOK:  r.GetBool("round_trip_ok"),
		Report:       decodeJSONField[*ImportReport](r, "report"),
		Created:      r.GetString("created"),
	}
}
