package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/migrations"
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
}

type frpsReconcileState struct {
	AgentID        string                       `json:"agent_id"`
	Version        string                       `json:"version,omitempty"`
	SnapshotID     string                       `json:"snapshot_id,omitempty"`
	Config         agentproto.FRPSConfig        `json:"config"`
	AuthTokenState string                       `json:"auth_token_state,omitempty"`
	Diffs          []agentproto.ConfigFieldDiff `json:"diffs,omitempty"`
}

// Name 实现 reconcile.Module（§5.2）。
func (s *Service) Name() string {
	return ReconcilerModuleName
}

// Plan 实现 reconcile.Module（只读，不修改 agent）。
func (s *Service) Plan(ctx context.Context, desired any) (*reconcile.Plan, error) {
	agentID, ok := desired.(string)
	if !ok || strings.TrimSpace(agentID) == "" {
		return nil, fmt.Errorf("%w: desired must be agent ID string", ErrInvalidInput)
	}
	preview, plan, err := s.buildApplyPlan(ctx, agentID)
	if err != nil {
		return nil, err
	}
	_ = preview
	return plan, nil
}

// Observe 实现 reconcile.Module：从 agent 拉取当前 frps 配置与状态摘要（不含 token 明文）。
func (s *Service) Observe(ctx context.Context) (any, error) {
	agents, err := s.ListAgents(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(agents))
	for _, ag := range agents {
		out = append(out, map[string]any{
			"agent_id": ag.ID,
			"name":     ag.Name,
			"status":   ag.Status,
		})
	}
	return out, nil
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

	s.applyPlanMu.Lock()
	activePlan := s.activeApplyPlan[agentID]
	s.applyPlanMu.Unlock()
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

	// 读取推送前的 agent 配置和已知的前一版 token，加密保存快照（§5.2）。
	liveBefore, err := s.getFRPSConfigWithRecovery(ctx, rec)
	if err != nil {
		return err
	}
	if activePlan.ExpectedVer != "" && liveBefore.Version != activePlan.ExpectedVer {
		return fmt.Errorf("%w: agent config changed (expected version %s, got %s); please preview again",
			ErrVersionConflict, activePlan.ExpectedVer, liveBefore.Version)
	}

	prevTokenPlain := s.loadPreviousAppliedToken(ctx, agentID, cfgRec)
	snapPayload, err := json.Marshal(encryptedFRPSSnapshotPayload{
		Configured:   liveBefore.Configured,
		Version:      liveBefore.Version,
		Config:       liveBefore.Config,
		AuthToken:    prevTokenPlain,
		AuthSecretID: strings.TrimSpace(cfgRec.GetString("auth_token")),
		CapturedAt:   s.now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return fmt.Errorf("marshal frps snapshot: %w", err)
	}

	var backupSnapID string
	if s.snapshots != nil && liveBefore.Configured && !s.hasSnapshotForVersion(ctx, agentID, liveBefore.Version) {
		appliedNow := s.now().UTC()
		snap, _, snapErr := s.snapshots.Save(ctx, snapshot.SaveInput{
			Module:    ReconcilerModuleName,
			Target:    frpsSnapshotTarget(agentID),
			Content:   string(snapPayload),
			Encrypted: true,
			CreatedBy: SystemActorAgent,
			AppliedAt: &appliedNow,
			Note:      fmt.Sprintf("before %s (v%s)", activePlan.Mode, liveBefore.Version),
		})
		if snapErr != nil {
			return fmt.Errorf("save encrypted frps backup snapshot: %w", snapErr)
		}
		backupSnapID = snap.ID
		reconcile.SetStepDetail(ctx, "backup_snapshot_id", backupSnapID)
	}

	// 解析本次要推送的明文 token。
	var tokenToPush string
	appliedSecID := strings.TrimSpace(activePlan.DesiredSec)
	if activePlan.Mode == "revert" {
		tokenToPush = strings.TrimSpace(activePlan.RevertToken)
	} else {
		if appliedSecID != "" {
			plain, rErr := s.secrets.Resolve(secret.WithCaller(ctx, ReconcilerModuleName), appliedSecID)
			if rErr != nil {
				return fmt.Errorf("resolve frps auth token secret: %w", rErr)
			}
			tokenToPush = strings.TrimSpace(plain)
		}
	}
	if tokenToPush == "" {
		return fmt.Errorf("%w: frps auth_token is required", ErrInvalidInput)
	}

	putResp, err := s.putFRPSConfigWithRecovery(ctx, rec, activePlan.ExpectedVer, agentproto.PutFRPSConfigRequest{
		Config:    activePlan.DesiredCfg,
		AuthToken: &tokenToPush,
	})
	if err != nil {
		return err
	}

	// 回滚模式同步恢复 ohmynet 侧期望配置及关联的 frp 密钥库引用（绝不静默覆写其他密钥的值），
	// 确保关联 frp_server 获得与回滚一致的端口和 token。
	if activePlan.Mode == "revert" {
		resolvedSecID := ""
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
				resolvedSecID = cand
				break
			}
		}
		if resolvedSecID == "" {
			created, cErr := s.secrets.Create(ctx, SystemActorAgent, "", secret.CreateInput{
				Name:        fmt.Sprintf("agent-%s-frps-token-%s", sanitizeSecretNamePart(rec.GetString("name")), shortRandHex(4)),
				Kind:        secret.KindFRP,
				Description: "Restored by agent frps snapshot revert",
				Value:       tokenToPush,
			})
			if cErr != nil {
				return fmt.Errorf("restore frps auth token secret on revert: %w", cErr)
			}
			resolvedSecID = created.ID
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
	if s.snapshots != nil {
		appliedPayload, mErr := json.Marshal(encryptedFRPSSnapshotPayload{
			Configured:   true,
			Version:      putResp.Version,
			Config:       putResp.Config,
			AuthToken:    tokenToPush,
			AuthSecretID: appliedSecID,
			CapturedAt:   s.now().UTC().Format(time.RFC3339),
		})
		if mErr == nil {
			appliedNow := s.now().UTC()
			if appliedSnap, _, sErr := s.snapshots.Save(ctx, snapshot.SaveInput{
				Module:    ReconcilerModuleName,
				Target:    frpsSnapshotTarget(agentID),
				Content:   string(appliedPayload),
				Encrypted: true,
				CreatedBy: SystemActorAgent,
				AppliedAt: &appliedNow,
				Note:      fmt.Sprintf("applied v%s (%s)", putResp.Version, activePlan.Mode),
			}); sErr == nil {
				reconcile.SetStepDetail(ctx, "applied_snapshot_id", appliedSnap.ID)
			}
		}
	}

	_ = s.updateAgentRuntimeCols(agentID, map[string]any{
		"status":           StatusOnline,
		"last_error":       "",
		"last_seen":        s.now().UTC().Format(time.RFC3339),
		"last_frps_status": mustJSON(putResp.Status),
	})

	reconcile.SetStepDetail(ctx, "applied_version", putResp.Version)
	reconcile.SetStepDetail(ctx, "bind_port", putResp.Config.BindPort)

	// §5.2：agent 配置先 Apply 成功，再通知 tunnel 热加载关联的 frp_server（失败时不触发）。
	s.notifyFRPSConfigApplied(ctx, agentID)
	return nil
}

// RevertChange 实现 reconcile.Module：依据加密快照推送回上一版配置（用于多步编排回滚）。
func (s *Service) RevertChange(ctx context.Context, c reconcile.Change) error {
	agentID := strings.TrimPrefix(strings.TrimSpace(c.Target), "agent_frps:")
	if agentID == "" || s.snapshots == nil {
		return nil
	}
	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return err
	}
	live, err := s.getFRPSConfigWithRecovery(ctx, rec)
	if err != nil {
		return err
	}
	snaps, err := s.snapshots.List(ctx, frpsSnapshotTarget(agentID))
	if err != nil || len(snaps) == 0 {
		return err
	}
	// 找到最近一条与当前版本不同的可恢复快照。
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
		if cand.Version != "" && cand.Version == live.Version {
			continue
		}
		payload = cand
		found = true
		break
	}
	if !found {
		return nil
	}
	tok := payload.AuthToken
	putResp, err := s.putFRPSConfigWithRecovery(ctx, rec, live.Version, agentproto.PutFRPSConfigRequest{
		Config:    payload.Config,
		AuthToken: &tok,
	})
	if err != nil {
		return err
	}
	if cfgRec, err := s.findOrInitFRPSConfigRecord(agentID); err == nil {
		cfgRec.Set("config", mustJSON(putResp.Config))
		cfgRec.Set("applied_config", mustJSON(putResp.Config))
		if payload.AuthSecretID != "" {
			cfgRec.Set("auth_token", payload.AuthSecretID)
			cfgRec.Set("applied_auth_token", payload.AuthSecretID)
		}
		cfgRec.Set("applied_version", putResp.Version)
		cfgRec.Set("last_applied_at", s.now().UTC().Format(time.RFC3339))
		_ = s.app.Save(cfgRec)
	}
	s.notifyFRPSConfigApplied(ctx, agentID)
	return nil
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
		prevToken := s.loadPreviousAppliedToken(ctx, agentID, cfgRec)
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

	s.plansMu.Lock()
	s.pruneExpiredPlansLocked()
	s.plans[planID] = &cachedFRPSPlan{
		Plan:        plan,
		Preview:     preview,
		AgentID:     agentID,
		Mode:        "apply",
		ExpectedVer: live.Version,
		DesiredCfg:  desiredNorm,
		DesiredSec:  desiredSecID,
		ExpiresAt:   s.now().Add(DefaultPlanTTL),
	}
	s.plansMu.Unlock()

	return &preview, plan, nil
}

// PreviewRevertFRPSConfig 预览将指定加密快照恢复到 agent 的字段 diff（不暴露明文 token）。
func (s *Service) PreviewRevertFRPSConfig(ctx context.Context, agentID, snapshotID string) (*FRPSPlanPreview, error) {
	if s.snapshots == nil {
		return nil, errors.New("snapshot service is unavailable")
	}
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
	prevToken := s.loadPreviousAppliedToken(ctx, agentID, cfgRec)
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

	s.plansMu.Lock()
	s.pruneExpiredPlansLocked()
	s.plans[planID] = &cachedFRPSPlan{
		Plan:        plan,
		Preview:     preview,
		AgentID:     agentID,
		Mode:        "revert",
		SnapshotID:  snapshotID,
		ExpectedVer: live.Version,
		DesiredCfg:  targetNorm,
		DesiredSec:  payload.AuthSecretID,
		RevertToken: payload.AuthToken,
		ExpiresAt:   s.now().Add(DefaultPlanTTL),
	}
	s.plansMu.Unlock()

	return &preview, nil
}

// ApplyFRPSPlan 经由 reconcile.Executor 执行已预览确认的 apply 或 revert 计划（§5.2）。
func (s *Service) ApplyFRPSPlan(ctx context.Context, actor, ip, agentID, planID string) (*reconcile.Result, error) {
	if strings.TrimSpace(planID) == "" {
		return nil, fmt.Errorf("%w: plan_id is required; preview changes first", ErrInvalidInput)
	}
	if s.executor == nil {
		return nil, errors.New("reconcile executor is unavailable")
	}

	s.plansMu.Lock()
	s.pruneExpiredPlansLocked()
	cached, ok := s.plans[planID]
	if ok && cached.AgentID != agentID {
		ok = false
	}
	if ok {
		delete(s.plans, planID)
	}
	s.plansMu.Unlock()
	if !ok {
		return nil, ErrPlanNotFound
	}

	// 按 agentID 串行化 Apply，避免同一 agent 并发推送冲突。
	unlock := s.lockAgent(agentID)
	defer unlock()

	s.applyPlanMu.Lock()
	s.activeApplyPlan[agentID] = cached
	s.applyPlanMu.Unlock()
	defer func() {
		s.applyPlanMu.Lock()
		delete(s.activeApplyPlan, agentID)
		s.applyPlanMu.Unlock()
	}()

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

func (s *Service) loadPreviousAppliedToken(ctx context.Context, agentID string, cfgRec *coreRecordAlias) string {
	if s.snapshots != nil {
		if snaps, err := s.snapshots.List(ctx, frpsSnapshotTarget(agentID)); err == nil && len(snaps) > 0 {
			for _, sn := range snaps {
				if strings.HasPrefix(sn.Note, "applied ") {
					if _, raw, dErr := s.snapshots.GetDecrypted(ctx, sn.ID); dErr == nil {
						var p encryptedFRPSSnapshotPayload
						if json.Unmarshal([]byte(raw), &p) == nil && p.AuthToken != "" {
							return p.AuthToken
						}
					}
					break
				}
			}
		}
	}
	if cfgRec != nil {
		if secID := strings.TrimSpace(cfgRec.GetString("applied_auth_token")); secID != "" {
			if plain, err := s.secrets.Resolve(secret.WithCaller(ctx, ReconcilerModuleName), secID); err == nil {
				return strings.TrimSpace(plain)
			}
		}
	}
	return ""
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

func (s *Service) pruneExpiredPlansLocked() {
	now := s.now()
	for id, p := range s.plans {
		if now.After(p.ExpiresAt) {
			delete(s.plans, id)
		}
	}
}

// ensureCollectionConstUsed 防止未使用 migrations 导入误报（服务文件也依赖它）。
var _ = migrations.CollectionAgents
