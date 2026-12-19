package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type cachedFRPSPlan struct {
	Plan        *reconcile.Plan
	Preview     FRPSPlanPreview
	AgentID     string
	Mode        string // apply | revert
	SnapshotID  string
	ExpectedVer string
	DesiredCfg  agentproto.FRPSConfig
	DesiredSec  string
	RevertToken string // 仅 revert 模式使用（已解密快照中的明文 token，仅存内存不落 API/日志）
	ExpiresAt   time.Time

	// 精确追踪本步骤是否真正向 agent 发起过修改请求以及修改前版本，避免失败回滚误回推到更旧快照。
	execMu               sync.Mutex
	putAttempted         bool
	putRejectedUnchanged bool
	beforeVer            string
	beforeConfigured     bool
}

type frpsReconcileState struct {
	AgentID        string                       `json:"agent_id"`
	Version        string                       `json:"version,omitempty"`
	SnapshotID     string                       `json:"snapshot_id,omitempty"`
	Config         agentproto.FRPSConfig        `json:"config"`
	AuthTokenState string                       `json:"auth_token_state,omitempty"`
	Diffs          []agentproto.ConfigFieldDiff `json:"diffs,omitempty"`
}

const frpsPlanPayloadKey = "frps_plan"

var _ reconcile.Module = (*Service)(nil)

func extractCachedFRPSPlan(c reconcile.Change) *cachedFRPSPlan {
	if c.Payload == nil {
		return nil
	}
	v, ok := c.Payload[frpsPlanPayloadKey]
	if !ok {
		return nil
	}
	p, _ := v.(*cachedFRPSPlan)
	return p
}

// Name 实现 reconcile.Module。
func (s *Service) Name() string {
	return ReconcilerModuleName
}

// Plan 实现 reconcile.Module（只读，不修改 agent）。
func (s *Service) Plan(ctx context.Context, desired any) (*reconcile.Plan, error) {
	agentID, ok := desired.(string)
	if !ok || strings.TrimSpace(agentID) == "" {
		return nil, fmt.Errorf("%w: desired must be agent ID string", ErrInvalidInput)
	}
	_, plan, err := s.buildApplyPlan(ctx, agentID)
	if err != nil {
		return nil, err
	}
	return plan, nil
}

// ApplyChange 实现 reconcile.Module：
// 1. 将推送前的配置（含此前 token）加密存入 snapshots（target=agent_frps:<agent_id>）；
// 2. 带 If-Match 推送到 agent；
// 3. 成功后更新 applied_version、必要时同步 frp 密钥库，并触发关联 frp_server 热加载（失败则 frpc 不变）。
func (s *Service) ApplyChange(ctx context.Context, c reconcile.Change) error {
	agentID := strings.TrimPrefix(strings.TrimSpace(c.Target), "agent_frps:")
	if agentID == "" {
		return fmt.Errorf("%w: invalid reconcile target %q", ErrInvalidInput, c.Target)
	}

	activePlan := extractCachedFRPSPlan(c)
	if activePlan == nil {
		return fmt.Errorf("%w: missing execution plan context for agent %s", ErrPlanNotFound, agentID)
	}

	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return err
	}
	cfgRec, err := s.findOrInitFRPSConfigRecord(agentID)
	if err != nil {
		return err
	}

	// 读取推送前的 agent 配置和已知的前一版 token，加密保存快照。
	liveBefore, err := s.getFRPSConfigWithRecovery(ctx, rec)
	if err != nil {
		return err
	}
	if activePlan.ExpectedVer != "" && liveBefore.Version != activePlan.ExpectedVer {
		return fmt.Errorf("%w: agent config changed (expected version %s, got %s); please preview again",
			ErrVersionConflict, activePlan.ExpectedVer, liveBefore.Version)
	}

	if err := s.savePreApplyFRPSBackupSnapshot(ctx, agentID, cfgRec, liveBefore, activePlan.Mode); err != nil {
		return err
	}

	// 解析本次要推送的明文 token。
	tokenToPush, err := s.resolveFRPSTokenToPush(ctx, activePlan)
	if err != nil {
		return err
	}
	appliedSecID := strings.TrimSpace(activePlan.DesiredSec)

	activePlan.execMu.Lock()
	activePlan.putAttempted = true
	activePlan.putRejectedUnchanged = false
	activePlan.beforeVer = liveBefore.Version
	activePlan.beforeConfigured = liveBefore.Configured
	activePlan.execMu.Unlock()

	putResp, err := s.putFRPSConfigWithRecovery(ctx, rec, activePlan.ExpectedVer, agentproto.PutFRPSConfigRequest{
		Config:    activePlan.DesiredCfg,
		AuthToken: &tokenToPush,
	})
	if err != nil {
		// 412 If-Match 冲突 / 400 参数校验失败 / 401 认证失败 / SPKI 不符均代表 agent 未发生任何配置变更。
		if errors.Is(err, ErrVersionConflict) || errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrAuthFailed) || errors.Is(err, agentproto.ErrSPKIMismatch) {
			activePlan.execMu.Lock()
			activePlan.putRejectedUnchanged = true
			activePlan.execMu.Unlock()
		}
		return err
	}

	// 回滚模式同步恢复 ohmynet 侧期望配置及关联的 frp 密钥库引用（绝不静默覆写其他密钥的值），
	// 确保关联 frp_server 获得与回滚一致的端口和 token。
	if activePlan.Mode == "revert" {
		resolvedSecID, rErr := s.ensureRevertFRPSAuthSecret(ctx, agentID, rec, cfgRec, activePlan, tokenToPush)
		if rErr != nil {
			return rErr
		}
		appliedSecID = resolvedSecID
		cfgRec.Set("auth_token", resolvedSecID)
		cfgRec.Set("config", mustJSON(putResp.Config))
	}

	cfgRec.Set("applied_config", mustJSON(putResp.Config))
	cfgRec.Set("applied_auth_token", appliedSecID)
	cfgRec.Set("applied_version", putResp.Version)
	cfgRec.Set("last_applied_at", s.now().UTC().Format(time.RFC3339))
	if err := s.app.Save(cfgRec); err != nil {
		return fmt.Errorf("save agent frps applied state: %w", err)
	}

	// 同步保存当前已生效版本的加密快照（供后续历史回滚使用）与最新状态缓存。
	s.saveAppliedFRPSSnapshot(ctx, agentID, putResp, tokenToPush, appliedSecID, activePlan.Mode)

	_ = s.updateAgentRuntimeCols(agentID, map[string]any{
		"status":           StatusOnline,
		"last_error":       "",
		"last_seen":        s.now().UTC().Format(time.RFC3339),
		"last_frps_status": mustJSON(putResp.Status),
	})

	reconcile.SetStepDetail(ctx, "applied_version", putResp.Version)
	reconcile.SetStepDetail(ctx, "bind_port", putResp.Config.BindPort)

	// agent 配置先 Apply 成功，再通知 tunnel 热加载关联的 frp_server（失败时不触发）。
	s.notifyFRPSConfigApplied(ctx, agentID)
	return nil
}

func (s *Service) savePreApplyFRPSBackupSnapshot(
	ctx context.Context,
	agentID string,
	cfgRec *core.Record,
	liveBefore *agentproto.GetFRPSConfigResponse,
	mode string,
) error {
	// 「推送前」的配置与 token 一律以 applied_*（当前版本基线）为准，绝不使用期望值 auth_token。
	prevTokenPlain, prevSecID := s.loadPreviousAppliedToken(ctx, agentID, cfgRec, liveBefore.Version)
	snapPayload, err := json.Marshal(encryptedFRPSSnapshotPayload{
		Configured:   liveBefore.Configured,
		Version:      liveBefore.Version,
		Config:       liveBefore.Config,
		AuthToken:    prevTokenPlain,
		AuthSecretID: prevSecID,
		CapturedAt:   s.now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return fmt.Errorf("marshal frps snapshot: %w", err)
	}
	if s.snapshots == nil || !liveBefore.Configured || s.hasSnapshotForVersion(ctx, agentID, liveBefore.Version) {
		return nil
	}
	appliedNow := s.now().UTC()
	snap, _, snapErr := s.snapshots.Save(ctx, snapshot.SaveInput{
		Module:    ReconcilerModuleName,
		Target:    frpsSnapshotTarget(agentID),
		Content:   string(snapPayload),
		Encrypted: true,
		CreatedBy: SystemActorAgent,
		AppliedAt: &appliedNow,
		Note:      fmt.Sprintf("before %s (v%s)", mode, liveBefore.Version),
	})
	if snapErr != nil {
		return fmt.Errorf("save encrypted frps backup snapshot: %w", snapErr)
	}
	reconcile.SetStepDetail(ctx, "backup_snapshot_id", snap.ID)
	return nil
}

func (s *Service) resolveFRPSTokenToPush(ctx context.Context, activePlan *cachedFRPSPlan) (string, error) {
	var tokenToPush string
	if activePlan.Mode == "revert" {
		tokenToPush = strings.TrimSpace(activePlan.RevertToken)
	} else if appliedSecID := strings.TrimSpace(activePlan.DesiredSec); appliedSecID != "" {
		plain, rErr := s.secrets.Resolve(secret.WithCaller(ctx, ReconcilerModuleName), appliedSecID)
		if rErr != nil {
			return "", fmt.Errorf("resolve frps auth token secret: %w", rErr)
		}
		tokenToPush = strings.TrimSpace(plain)
	}
	if tokenToPush == "" {
		return "", fmt.Errorf("%w: frps auth_token is required", ErrInvalidInput)
	}
	return tokenToPush, nil
}

func (s *Service) ensureRevertFRPSAuthSecret(
	ctx context.Context,
	agentID string,
	rec *core.Record,
	cfgRec *core.Record,
	activePlan *cachedFRPSPlan,
	tokenToPush string,
) (string, error) {
	candidates := []string{
		strings.TrimSpace(activePlan.DesiredSec),
		strings.TrimSpace(cfgRec.GetString("applied_auth_token")),
		strings.TrimSpace(cfgRec.GetString("auth_token")),
	}
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		if plain, rErr := s.secrets.Resolve(secret.WithCaller(ctx, ReconcilerModuleName), cand); rErr == nil && strings.TrimSpace(plain) == tokenToPush {
			return cand, nil
		}
	}
	created, cErr := s.secrets.Create(ctx, SystemActorAgent, "", secret.CreateInput{
		Name:        fmt.Sprintf("agent-%s-frps-token-%s", sanitizeSecretNamePart(rec.GetString("name")), shortRandHex(4)),
		Kind:        secret.KindFRP,
		Description: "Restored by agent frps snapshot revert",
		Value:       tokenToPush,
		SystemOwner: agentSystemOwner(agentID),
	})
	if cErr != nil {
		return "", fmt.Errorf("restore frps auth token secret on revert: %w", cErr)
	}
	return created.ID, nil
}

func (s *Service) saveAppliedFRPSSnapshot(
	ctx context.Context,
	agentID string,
	putResp *agentproto.PutFRPSConfigResponse,
	tokenToPush, appliedSecID, mode string,
) {
	if s.snapshots == nil {
		return
	}
	appliedPayload, mErr := json.Marshal(encryptedFRPSSnapshotPayload{
		Configured:   true,
		Version:      putResp.Version,
		Config:       putResp.Config,
		AuthToken:    tokenToPush,
		AuthSecretID: appliedSecID,
		CapturedAt:   s.now().UTC().Format(time.RFC3339),
	})
	if mErr != nil {
		return
	}
	appliedNow := s.now().UTC()
	if appliedSnap, _, sErr := s.snapshots.Save(ctx, snapshot.SaveInput{
		Module:    ReconcilerModuleName,
		Target:    frpsSnapshotTarget(agentID),
		Content:   string(appliedPayload),
		Encrypted: true,
		CreatedBy: SystemActorAgent,
		AppliedAt: &appliedNow,
		Note:      fmt.Sprintf("applied v%s (%s)", putResp.Version, mode),
	}); sErr == nil {
		reconcile.SetStepDetail(ctx, "applied_snapshot_id", appliedSnap.ID)
	}
}

// RevertChange 实现 reconcile.Module：
// 只有确认 agent 确实被本步骤改过（发起过 PUT 且未明确拒改，且 agent 当前版本 != c.Before.Version）时才回滚，
// 并且只恢复版本号精确等于 c.Before.Version 的那份加密快照；否则不改动 agent 与 frpc，直接返回 nil（无需回滚）。
func (s *Service) RevertChange(ctx context.Context, c reconcile.Change) error {
	agentID := strings.TrimPrefix(strings.TrimSpace(c.Target), "agent_frps:")
	if agentID == "" || s.snapshots == nil {
		return nil
	}

	beforeVer := extractBeforeVersion(c.Before)
	activePlan := extractCachedFRPSPlan(c)
	if activePlan != nil {
		activePlan.execMu.Lock()
		attempted := activePlan.putAttempted
		rejectedUnchanged := activePlan.putRejectedUnchanged
		planBeforeVer := activePlan.beforeVer
		activePlan.execMu.Unlock()

		// 未调用 PUT（如前置 If-Match 检查失败）或 agent 明确返回 412/400/401/SPKI 拒绝时，agent 未被本步改动，禁止回滚。
		if !attempted || rejectedUnchanged {
			s.logger.Info("agent frps revert skipped: agent was not modified by failed step",
				"agent_id", agentID, "put_attempted", attempted, "rejected_unchanged", rejectedUnchanged)
			return nil
		}
		if planBeforeVer != "" {
			beforeVer = planBeforeVer
		}
	}

	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return err
	}
	live, err := s.getFRPSConfigWithRecovery(ctx, rec)
	if err != nil {
		return err
	}
	// 核验 agent 当前实际版本；若与修改前版本一致（如 agent 新配置启动失败自行回退，或超时前未落盘），无需回滚。
	if beforeVer == "" || live.Version == beforeVer {
		s.logger.Info("agent frps revert skipped: live version matches pre-change version",
			"agent_id", agentID, "version", live.Version)
		return nil
	}

	// 只允许恢复版本号精确等于 beforeVer（c.Before.Version）的那份加密快照，绝不回推更旧版本。
	if beforeVer == "0" {
		return fmt.Errorf("agent transitioned from unconfigured (v0) to v%s during failed apply; manual review required", live.Version)
	}
	snaps, err := s.snapshots.List(ctx, frpsSnapshotTarget(agentID))
	if err != nil {
		return err
	}
	var payload encryptedFRPSSnapshotPayload
	found := false
	for _, sn := range snaps {
		_, raw, dErr := s.snapshots.GetDecrypted(ctx, sn.ID)
		if dErr != nil {
			continue
		}
		var cand encryptedFRPSSnapshotPayload
		if json.Unmarshal([]byte(raw), &cand) != nil || !cand.Configured || cand.AuthToken == "" {
			continue
		}
		if cand.Version == beforeVer {
			payload = cand
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("no encrypted snapshot found matching pre-change version v%s for rollback", beforeVer)
	}

	tok := strings.TrimSpace(payload.AuthToken)
	putResp, err := s.putFRPSConfigWithRecovery(ctx, rec, live.Version, agentproto.PutFRPSConfigRequest{
		Config:    payload.Config,
		AuthToken: &tok,
	})
	if err != nil {
		return err
	}

	// 执行器回滚成功后，同步更新 applied_*、恢复匹配的 frp 密钥引用并写入新版本的加密快照，保持基线完全一致。
	cfgRec, cfgErr := s.findOrInitFRPSConfigRecord(agentID)
	resolvedSecID := ""
	if cfgErr == nil && cfgRec != nil {
		resolvedSecID = s.resolveOrCreateFRPSecretForToken(ctx, rec, cfgRec, payload.AuthSecretID, tok)
		cfgRec.Set("config", mustJSON(putResp.Config))
		cfgRec.Set("applied_config", mustJSON(putResp.Config))
		if resolvedSecID != "" {
			cfgRec.Set("auth_token", resolvedSecID)
			cfgRec.Set("applied_auth_token", resolvedSecID)
		}
		cfgRec.Set("applied_version", putResp.Version)
		cfgRec.Set("last_applied_at", s.now().UTC().Format(time.RFC3339))
		_ = s.app.Save(cfgRec)
	}
	if s.snapshots != nil {
		if appliedPayload, mErr := json.Marshal(encryptedFRPSSnapshotPayload{
			Configured:   true,
			Version:      putResp.Version,
			Config:       putResp.Config,
			AuthToken:    tok,
			AuthSecretID: resolvedSecID,
			CapturedAt:   s.now().UTC().Format(time.RFC3339),
		}); mErr == nil {
			appliedNow := s.now().UTC()
			_, _, _ = s.snapshots.Save(ctx, snapshot.SaveInput{
				Module:    ReconcilerModuleName,
				Target:    frpsSnapshotTarget(agentID),
				Content:   string(appliedPayload),
				Encrypted: true,
				CreatedBy: SystemActorAgent,
				AppliedAt: &appliedNow,
				Note:      fmt.Sprintf("applied v%s (rollback)", putResp.Version),
			})
		}
	}
	_ = s.updateAgentRuntimeCols(agentID, map[string]any{
		"status":           StatusOnline,
		"last_error":       "",
		"last_seen":        s.now().UTC().Format(time.RFC3339),
		"last_frps_status": mustJSON(putResp.Status),
	})
	s.notifyFRPSConfigApplied(ctx, agentID)
	return nil
}

func extractBeforeVersion(before any) string {
	switch v := before.(type) {
	case frpsReconcileState:
		return strings.TrimSpace(v.Version)
	case *frpsReconcileState:
		if v != nil {
			return strings.TrimSpace(v.Version)
		}
	case map[string]any:
		if s, ok := v["version"].(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func (s *Service) resolveOrCreateFRPSecretForToken(ctx context.Context, rec *coreRecordAlias, cfgRec *coreRecordAlias, preferredSecID, tokenPlain string) string {
	candidates := []string{
		strings.TrimSpace(preferredSecID),
		strings.TrimSpace(cfgRec.GetString("applied_auth_token")),
		strings.TrimSpace(cfgRec.GetString("auth_token")),
	}
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		if plain, rErr := s.secrets.Resolve(secret.WithCaller(ctx, ReconcilerModuleName), cand); rErr == nil && strings.TrimSpace(plain) == tokenPlain {
			return cand
		}
	}
	created, cErr := s.secrets.Create(ctx, SystemActorAgent, "", secret.CreateInput{
		Name:        fmt.Sprintf("agent-%s-frps-token-%s", sanitizeSecretNamePart(rec.GetString("name")), shortRandHex(4)),
		Kind:        secret.KindFRP,
		Description: "Restored by agent frps rollback",
		Value:       tokenPlain,
		SystemOwner: agentSystemOwner(rec.Id),
	})
	if cErr != nil {
		return ""
	}
	return created.ID
}

// PreviewFRPSConfig 生成 frps 配置推送预览计划（不修改 agent，token 仅显示状态标签）。
func (s *Service) PreviewFRPSConfig(ctx context.Context, agentID string) (*FRPSPlanPreview, error) {
	preview, _, err := s.buildApplyPlan(ctx, agentID)
	if err != nil {
		return nil, err
	}
	return preview, nil
}

func (s *Service) buildApplyPlan(ctx context.Context, agentID string) (*FRPSPlanPreview, *reconcile.Plan, error) {
	// 预览路径可能触发 pending_token 自动恢复，必须持有 per-agent 锁避免与 Poll/Rotate 竞态。
	unlock := s.lockAgent(agentID)
	defer unlock()

	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return nil, nil, err
	}
	cfgRec, err := s.findOrInitFRPSConfigRecord(agentID)
	if err != nil {
		return nil, nil, err
	}
	desiredCfg := decodeFRPSConfig(cfgRec)
	desiredNorm, err := agentproto.NormalizeAndValidateFRPSConfig(desiredCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	desiredSecID := strings.TrimSpace(cfgRec.GetString("auth_token"))
	if desiredSecID == "" {
		return nil, nil, fmt.Errorf("%w: please select an frp auth_token secret before previewing", ErrInvalidInput)
	}
	// 校验密钥存在且属于 frp kind（不把明文放入 preview/plan！）
	desiredTokenPlain, err := s.secrets.Resolve(secret.WithCaller(ctx, ReconcilerModuleName), desiredSecID)
	if err != nil {
		return nil, nil, err
	}

	live, err := s.getFRPSConfigWithRecovery(ctx, rec)
	if err != nil {
		return nil, nil, err
	}

	tokenStatus := "unchanged"
	if !live.AuthTokenSet {
		tokenStatus = "set"
	} else {
		prevToken, _ := s.loadPreviousAppliedToken(ctx, agentID, cfgRec, live.Version)
		if prevToken == "" || prevToken != strings.TrimSpace(desiredTokenPlain) {
			tokenStatus = "changed"
		}
	}

	diffs := agentproto.DiffFRPSConfig(live.Config, live.Configured, desiredNorm, tokenStatus)
	noop := len(diffs) == 0 && live.Configured

	planID := randomPlanID()
	target := frpsSnapshotTarget(agentID)
	preview := FRPSPlanPreview{
		PlanID:            planID,
		AgentID:           agentID,
		AgentName:         rec.GetString("name"),
		Target:            target,
		Mode:              "apply",
		CurrentVersion:    live.Version,
		CurrentConfigured: live.Configured,
		Noop:              noop,
		Diffs:             diffs,
	}
	if !desiredNorm.EffectiveTLSForce() {
		preview.Warnings = append(preview.Warnings, "frps_tls_force_disabled")
	}

	op := reconcile.OpUpdate
	if !live.Configured {
		op = reconcile.OpCreate
	}
	if noop {
		op = reconcile.OpNoop
	}
	plan := &reconcile.Plan{
		ID:     planID,
		Source: fmt.Sprintf("agent_frps:apply:%s", agentID),
		Changes: []reconcile.Change{
			{
				Module: ReconcilerModuleName,
				Target: target,
				Op:     op,
				Before: frpsReconcileState{
					AgentID: agentID,
					Version: live.Version,
					Config:  live.Config,
				},
				After: frpsReconcileState{
					AgentID:        agentID,
					Config:         desiredNorm,
					AuthTokenState: tokenStatus,
					Diffs:          diffs,
				},
				Reversible: true,
			},
		},
	}

	cached := &cachedFRPSPlan{
		Plan:        plan,
		Preview:     preview,
		AgentID:     agentID,
		Mode:        "apply",
		ExpectedVer: live.Version,
		DesiredCfg:  desiredNorm,
		DesiredSec:  desiredSecID,
	}
	plan.Changes[0].Payload = map[string]any{frpsPlanPayloadKey: cached}
	entry := s.plans.Put(planID, agentID, "", cached)
	cached.ExpiresAt = entry.ExpiresAt

	return &preview, plan, nil
}

// PreviewRevertFRPSConfig 预览将指定加密快照恢复到 agent 的字段 diff（不暴露明文 token）。
func (s *Service) PreviewRevertFRPSConfig(ctx context.Context, agentID, snapshotID string) (*FRPSPlanPreview, error) {
	if s.snapshots == nil {
		return nil, errors.New("snapshot service is unavailable")
	}
	// 预览回滚路径可能触发 pending_token 自动恢复，必须持有 per-agent 锁。
	unlock := s.lockAgent(agentID)
	defer unlock()

	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return nil, err
	}
	snap, rawPlain, err := s.snapshots.GetDecrypted(ctx, snapshotID)
	if err != nil {
		return nil, err
	}
	if snap.Target != frpsSnapshotTarget(agentID) || snap.Module != ReconcilerModuleName {
		return nil, fmt.Errorf("%w: snapshot does not belong to this agent", ErrInvalidInput)
	}
	var payload encryptedFRPSSnapshotPayload
	if err := json.Unmarshal([]byte(rawPlain), &payload); err != nil {
		return nil, fmt.Errorf("decode frps snapshot payload: %w", err)
	}
	if !payload.Configured || strings.TrimSpace(payload.AuthToken) == "" {
		return nil, fmt.Errorf("%w: snapshot has no restorable frps configuration", ErrInvalidInput)
	}
	targetNorm, err := agentproto.NormalizeAndValidateFRPSConfig(payload.Config)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	live, err := s.getFRPSConfigWithRecovery(ctx, rec)
	if err != nil {
		return nil, err
	}
	cfgRec, _ := s.findOrInitFRPSConfigRecord(agentID)
	prevToken, _ := s.loadPreviousAppliedToken(ctx, agentID, cfgRec, live.Version)
	tokenStatus := "unchanged"
	if !live.AuthTokenSet {
		tokenStatus = "set"
	} else if prevToken == "" || prevToken != strings.TrimSpace(payload.AuthToken) {
		tokenStatus = "changed"
	}

	diffs := agentproto.DiffFRPSConfig(live.Config, live.Configured, targetNorm, tokenStatus)
	noop := len(diffs) == 0 && live.Configured
	planID := randomPlanID()
	target := frpsSnapshotTarget(agentID)
	preview := FRPSPlanPreview{
		PlanID:            planID,
		AgentID:           agentID,
		AgentName:         rec.GetString("name"),
		Target:            target,
		Mode:              "revert",
		SnapshotID:        snapshotID,
		CurrentVersion:    live.Version,
		CurrentConfigured: live.Configured,
		Noop:              noop,
		Diffs:             diffs,
	}

	op := reconcile.OpUpdate
	if noop {
		op = reconcile.OpNoop
	}
	plan := &reconcile.Plan{
		ID:     planID,
		Source: fmt.Sprintf("agent_frps:revert:%s", agentID),
		Changes: []reconcile.Change{
			{
				Module: ReconcilerModuleName,
				Target: target,
				Op:     op,
				Before: frpsReconcileState{
					AgentID: agentID,
					Version: live.Version,
					Config:  live.Config,
				},
				After: frpsReconcileState{
					AgentID:        agentID,
					SnapshotID:     snapshotID,
					Config:         targetNorm,
					AuthTokenState: tokenStatus,
					Diffs:          diffs,
				},
				Reversible: true,
			},
		},
	}

	cached := &cachedFRPSPlan{
		Plan:        plan,
		Preview:     preview,
		AgentID:     agentID,
		Mode:        "revert",
		SnapshotID:  snapshotID,
		ExpectedVer: live.Version,
		DesiredCfg:  targetNorm,
		DesiredSec:  payload.AuthSecretID,
		RevertToken: payload.AuthToken,
	}
	plan.Changes[0].Payload = map[string]any{frpsPlanPayloadKey: cached}
	entry := s.plans.Put(planID, agentID, "", cached)
	cached.ExpiresAt = entry.ExpiresAt

	return &preview, nil
}

// ApplyFRPSPlan 经由 reconcile.Executor 执行已预览确认的 apply 或 revert 计划。
func (s *Service) ApplyFRPSPlan(ctx context.Context, actor, ip, agentID, planID string) (*reconcile.Result, error) {
	if strings.TrimSpace(planID) == "" {
		return nil, fmt.Errorf("%w: plan_id is required; preview changes first", ErrInvalidInput)
	}
	if s.executor == nil {
		return nil, errors.New("reconcile executor is unavailable")
	}

	cached, err := s.plans.ConsumeIf(planID, "", func(item *cachedFRPSPlan) error {
		if item.AgentID != agentID {
			return ErrPlanNotFound
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, planstore.ErrNotFound) || errors.Is(err, ErrPlanNotFound) {
			return nil, ErrPlanNotFound
		}
		return nil, err
	}

	// 按 agentID 串行化 Apply，避免同一 agent 并发推送冲突。
	unlock := s.lockAgent(agentID)
	defer unlock()

	if cached.Plan != nil && len(cached.Plan.Changes) > 0 {
		cached.Plan.Changes[0].Payload = map[string]any{frpsPlanPayloadKey: cached}
	}

	res, execErr := s.executor.Execute(ctx, actor, cached.Plan)
	if execErr != nil {
		return res, execErr
	}
	if res != nil && !res.Success {
		return res, res.Err
	}
	return res, nil
}

// ListFRPSSnapshots 列出指定 agent 的加密 frps 配置历史快照元数据（Content 始终为空）。
func (s *Service) ListFRPSSnapshots(ctx context.Context, agentID string) ([]snapshot.Snapshot, error) {
	if _, err := s.findAgentRecord(agentID); err != nil {
		return nil, err
	}
	if s.snapshots == nil {
		return []snapshot.Snapshot{}, nil
	}
	return s.snapshots.List(ctx, frpsSnapshotTarget(agentID))
}

// loadPreviousAppliedToken 优先按 applied_auth_token 读取当前已生效版本的 token 与密钥 ID，
// 仅当 applied_auth_token 为空或版本不一致时才按精确版本号匹配历史加密快照。
func (s *Service) loadPreviousAppliedToken(ctx context.Context, agentID string, cfgRec *coreRecordAlias, liveVersion string) (string, string) {
	if cfgRec != nil {
		appliedVer := strings.TrimSpace(cfgRec.GetString("applied_version"))
		secID := strings.TrimSpace(cfgRec.GetString("applied_auth_token"))
		if secID != "" && (liveVersion == "" || appliedVer == liveVersion) {
			if plain, err := s.secrets.Resolve(secret.WithCaller(ctx, ReconcilerModuleName), secID); err == nil && strings.TrimSpace(plain) != "" {
				return strings.TrimSpace(plain), secID
			}
		}
	}
	if s.snapshots != nil && strings.TrimSpace(liveVersion) != "" {
		if snaps, err := s.snapshots.List(ctx, frpsSnapshotTarget(agentID)); err == nil && len(snaps) > 0 {
			for _, sn := range snaps {
				if _, raw, dErr := s.snapshots.GetDecrypted(ctx, sn.ID); dErr == nil {
					var p encryptedFRPSSnapshotPayload
					if json.Unmarshal([]byte(raw), &p) == nil && p.Configured && p.Version == liveVersion && strings.TrimSpace(p.AuthToken) != "" {
						return strings.TrimSpace(p.AuthToken), strings.TrimSpace(p.AuthSecretID)
					}
				}
			}
		}
	}
	return "", ""
}

func (s *Service) hasSnapshotForVersion(ctx context.Context, agentID, version string) bool {
	if s.snapshots == nil || strings.TrimSpace(version) == "" {
		return false
	}
	snaps, err := s.snapshots.List(ctx, frpsSnapshotTarget(agentID))
	if err != nil {
		return false
	}
	for _, sn := range snaps {
		_, raw, dErr := s.snapshots.GetDecrypted(ctx, sn.ID)
		if dErr != nil {
			continue
		}
		var p encryptedFRPSSnapshotPayload
		if json.Unmarshal([]byte(raw), &p) == nil && p.Configured && p.Version == version && p.AuthToken != "" {
			return true
		}
	}
	return false
}

func frpsSnapshotTarget(agentID string) string {
	return "agent_frps:" + strings.TrimSpace(agentID)
}
