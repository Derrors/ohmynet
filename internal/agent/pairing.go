package agent

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/tlsutil"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// PairAgent 执行一次性配对：先以 SPKI 固定连接验证 agent 身份再发送配对码，将换取的长期 token 存入密钥库 kind=agent。
func (s *Service) PairAgent(ctx context.Context, actor, ip string, in PairInput) (*AgentDTO, error) {
	name, normURL, normSPKI, pairCode, err := s.validatePairAgentInput(in)
	if err != nil {
		return nil, err
	}

	// 通过 netx SPKI 固定客户端发起配对（指纹不符在 TLS 握手即断开，不发出配对码）。
	pairResp, err := s.client.Pair(ctx, normURL, normSPKI, pairCode, "ohmynet")
	if err != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "agent.pair",
			Target: name,
			Result: audit.ResultError,
			Detail: map[string]any{
				"url":         normURL,
				"spki_sha256": normSPKI,
				"error":       sanitizeError(err),
			},
			IP: ip,
		})
		return nil, err
	}
	if strings.TrimSpace(pairResp.Token) == "" {
		return nil, errors.New("agent returned empty token")
	}

	frpsCA := strings.TrimSpace(pairResp.AgentInfo.FRPSCACertPEM)
	if frpsCA != "" {
		if err := tlsutil.ValidatePublicCertificatePEM(frpsCA); err != nil {
			// CA 校验失败时主动吊销刚签发的 token，避免 agent 侧残留孤儿客户端。
			_ = s.client.RevokeToken(ctx, normURL, normSPKI, pairResp.Token)
			return nil, fmt.Errorf("agent returned invalid frps CA certificate: %w", err)
		}
	}

	// 将长期 token 存入密钥库 kind=agent。
	secMeta, err := s.secrets.Create(ctx, actor, ip, secret.CreateInput{
		Name:        fmt.Sprintf("agent-%s-token-%s", sanitizeSecretNamePart(name), shortRandHex(4)),
		Kind:        secret.KindAgent,
		Description: fmt.Sprintf("Paired bearer token for VPS agent %s", name),
		Value:       pairResp.Token,
	})
	if err != nil {
		// 写密钥库失败时尝试撤销刚签发的 token，避免 agent 侧残留孤儿客户端。
		_ = s.client.RevokeToken(ctx, normURL, normSPKI, pairResp.Token)
		return nil, fmt.Errorf("save agent token to secret store: %w", err)
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	initialState := s.fetchInitialFRPSState(ctx, normURL, normSPKI, pairResp.Token)
	agentRec, err := s.persistPairedAgentTx(name, normURL, normSPKI, secMeta.ID, frpsCA, enabled, pairResp, initialState)
	if err != nil {
		_ = s.client.RevokeToken(ctx, normURL, normSPKI, pairResp.Token)
		_ = s.secrets.Delete(ctx, actor, ip, secMeta.ID)
		return nil, err
	}
	if s.client != nil {
		s.client.AllowAgent(agentRec.Id)
	}

	// 立即解析 agent 地址并触发 TUN 排除同步（解析失败不阻塞保存）。
	_ = s.RefreshAgentDNS(ctx, agentRec.Id)
	if fresh, fErr := s.findAgentRecord(agentRec.Id); fErr == nil {
		agentRec = fresh
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "agent.pair",
		Target: agentRec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":                        name,
			"url":                         normURL,
			"spki_sha256":                 normSPKI,
			"version":                     pairResp.AgentInfo.Version,
			"allow_private_probe_targets": pairResp.AgentInfo.AllowPrivateProbeTargets,
		},
		IP: ip,
	})

	dto := s.recordToAgentDTO(agentRec)
	return &dto, nil
}

type initialAgentFRPSState struct {
	cfg        agentproto.FRPSConfig
	appliedVer string
	configured bool
	status     *agentproto.FRPSStatusResponse
}

func (s *Service) validatePairAgentInput(in PairInput) (name, normURL, normSPKI, pairCode string, err error) {
	name = strings.TrimSpace(in.Name)
	if name == "" || len(name) > 128 {
		return "", "", "", "", fmt.Errorf("%w: agent name is required (max 128 chars)", ErrInvalidInput)
	}
	normURL, _, err = ValidateAgentURL(in.URL)
	if err != nil {
		return "", "", "", "", err
	}
	normSPKI, err = agentproto.NormalizeSPKISHA256(in.SPKISHA256)
	if err != nil {
		return "", "", "", "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	pairCode = strings.TrimSpace(in.PairCode)
	if pairCode == "" {
		return "", "", "", "", fmt.Errorf("%w: pair_code is required", ErrInvalidInput)
	}
	if err := s.ensureUniqueAgentName(name, ""); err != nil {
		return "", "", "", "", err
	}
	return name, normURL, normSPKI, pairCode, nil
}

func (s *Service) fetchInitialFRPSState(ctx context.Context, normURL, normSPKI, token string) initialAgentFRPSState {
	// 拉取当前 frps 配置与状态（若失败不阻塞配对，稍后由巡检补齐）。
	state := initialAgentFRPSState{
		cfg:        agentproto.DefaultFRPSConfig(),
		appliedVer: "0",
	}
	if curCfg, cfgErr := s.client.GetFRPSConfig(ctx, normURL, normSPKI, token); cfgErr == nil && curCfg != nil {
		state.appliedVer = curCfg.Version
		if curCfg.Configured {
			state.cfg = curCfg.Config
			state.configured = true
		}
	}
	if st, stErr := s.client.GetFRPSStatus(ctx, normURL, normSPKI, token); stErr == nil {
		state.status = st
	}
	return state
}

func (s *Service) persistPairedAgentTx(
	name, normURL, normSPKI, secretID, frpsCA string,
	enabled bool,
	pairResp *agentproto.PairResponse,
	initial initialAgentFRPSState,
) (*core.Record, error) {
	var agentRec *core.Record
	err := s.app.RunInTransaction(func(txApp core.App) error {
		agCol, cErr := txApp.FindCollectionByNameOrId(collections.CollectionAgents)
		if cErr != nil {
			return cErr
		}
		rec := core.NewRecord(agCol)
		rec.Set("name", name)
		rec.Set("url", normURL)
		rec.Set("spki_sha256", normSPKI)
		rec.Set("token", secretID)
		rec.Set("pending_token", "")
		rec.Set("enabled", enabled)
		rec.Set("status", StatusOnline)
		rec.Set("last_error", "")
		rec.Set("last_seen", s.now().UTC().Format(time.RFC3339))
		rec.Set("version", pairResp.AgentInfo.Version)
		rec.Set("frp_version", pairResp.AgentInfo.FRPVersion)
		rec.Set("capabilities", mustJSON(pairResp.AgentInfo.Capabilities))
		rec.Set("public_ips", mustJSON(pairResp.AgentInfo.PublicIPs))
		rec.Set("resolved_ips", "[]")
		rec.Set("resolved_at", "")
		rec.Set("allow_private_probe_targets", pairResp.AgentInfo.AllowPrivateProbeTargets)
		rec.Set("self_addr_configured", pairResp.AgentInfo.SelfAddrConfigured)
		rec.Set("in_container", pairResp.AgentInfo.InContainer)
		rec.Set("frps_ca_cert_pem", frpsCA)
		rec.Set("frps_ca_changed_at", "")
		if initial.status != nil {
			rec.Set("last_frps_status", mustJSON(initial.status))
		}
		if err := txApp.Save(rec); err != nil {
			return mapSaveError(err, "agent name already exists")
		}

		cfgCol, cErr := txApp.FindCollectionByNameOrId(collections.CollectionAgentFRPSConfigs)
		if cErr != nil {
			return cErr
		}
		cfgRec := core.NewRecord(cfgCol)
		cfgRec.Set("agent", rec.Id)
		cfgRec.Set("config", mustJSON(initial.cfg))
		cfgRec.Set("auth_token", "")
		if initial.configured {
			cfgRec.Set("applied_config", mustJSON(initial.cfg))
		}
		cfgRec.Set("applied_version", initial.appliedVer)
		cfgRec.Set("last_applied_at", "")
		if err := txApp.Save(cfgRec); err != nil {
			return err
		}
		agentRec = rec
		return nil
	})
	return agentRec, err
}

// ListAgents 列出所有已配对 VPS agent（不含凭据明文）。
func (s *Service) ListAgents(_ context.Context) ([]AgentDTO, error) {
	recs, err := s.app.FindAllRecords(collections.CollectionAgents)
	if err != nil {
		return nil, err
	}
	sort.Slice(recs, func(i, j int) bool {
		return recs[i].GetString("name") < recs[j].GetString("name")
	})
	out := make([]AgentDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToAgentDTO(r))
	}
	return out, nil
}

// GetAgent 获取单个 agent 详情（含期望 frps 配置与最新状态缓存）。
func (s *Service) GetAgent(_ context.Context, id string) (*AgentDTO, error) {
	rec, err := s.findAgentRecord(id)
	if err != nil {
		return nil, err
	}
	dto := s.recordToAgentDTO(rec)
	return &dto, nil
}

// UpdateAgent 更新 agent 名称、启用状态或确认清除 CA 变更提示。
func (s *Service) UpdateAgent(ctx context.Context, actor, ip, id string, in UpdateAgentInput) (*AgentDTO, error) {
	unlock := s.lockAgent(id)
	defer unlock()

	rec, err := s.findAgentRecord(id)
	if err != nil {
		return nil, err
	}
	cols := map[string]any{}
	prevEnabled := rec.GetBool("enabled")
	nextEnabled := prevEnabled

	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" || len(name) > 128 {
			return nil, fmt.Errorf("%w: agent name is required (max 128 chars)", ErrInvalidInput)
		}
		if name != rec.GetString("name") {
			if err := s.ensureUniqueAgentName(name, id); err != nil {
				return nil, err
			}
			cols["name"] = name
		}
	}
	if in.Enabled != nil {
		nextEnabled = *in.Enabled
		cols["enabled"] = nextEnabled
	}
	if in.AckFRPSCAChanged != nil && *in.AckFRPSCAChanged {
		cols["frps_ca_changed_at"] = ""
	}
	if len(cols) > 0 {
		if err := s.updateAgentRuntimeCols(id, cols); err != nil {
			return nil, mapSaveError(err, "agent name already exists")
		}
	}

	fresh, err := s.findAgentRecord(id)
	if err != nil {
		return nil, err
	}
	if prevEnabled != nextEnabled {
		if !nextEnabled {
			if s.client != nil {
				s.client.DisableAgent(id)
			}
			s.syncAgentTUNExclude(ctx, id, fresh.GetString("name"), fresh.GetString("url"), false, nil)
		} else {
			if s.client != nil {
				s.client.EnableAgent(id)
			}
			ips := decodeStringSlice(fresh, "resolved_ips")
			if len(ips) > 0 {
				s.syncAgentTUNExclude(ctx, id, fresh.GetString("name"), fresh.GetString("url"), true, ips)
			}
		}
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "agent.update",
		Target: id,
		Result: audit.ResultOK,
		Detail: cols,
		IP:     ip,
	})
	dto := s.recordToAgentDTO(fresh)
	return &dto, nil
}

// RotateToken 执行两阶段 token 换发：
// 1. 调 POST /v1/token/rotate 获取待确认新 token（10 分钟有效，旧 token 仍有效）；
// 2. 先将新 token 写入密钥库（kind=agent）并记为 pending_token；若写库失败直接返回，旧 token 完好无损；
// 3. 用新 token 调 POST /v1/token/confirm；成功后切换正式 token 并立即删除旧密钥；
// 4. 若 confirm 网络失败，保留 pending_token，下次访问自动重试 confirm；若 pending 已超时则自动回退到旧 token。
func (s *Service) RotateToken(ctx context.Context, actor, ip, agentID string) (*AgentDTO, error) {
	unlock := s.lockAgent(agentID)
	defer unlock()

	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return nil, err
	}

	activeToken, err := s.resolveActiveTokenWithRecoveryLocked(ctx, rec)
	if err != nil {
		return nil, err
	}

	agentCtx := s.clientContextForRecord(ctx, rec)
	baseURL := rec.GetString("url")
	spki := rec.GetString("spki_sha256")
	rotResp, err := s.client.RotateToken(agentCtx, baseURL, spki, activeToken)
	if err != nil {
		s.handleAgentCallFailure(ctx, rec, err)
		return nil, err
	}
	if strings.TrimSpace(rotResp.Token) == "" {
		return nil, errors.New("agent returned empty rotated token")
	}

	// 1. 先把新 token 作为「待确认」写入密钥库（写库失败时旧 token 完全不受影响）。
	pendingMeta, err := s.secrets.Create(ctx, actor, ip, secret.CreateInput{
		Name:        fmt.Sprintf("agent-%s-token-%s", sanitizeSecretNamePart(rec.GetString("name")), shortRandHex(4)),
		Kind:        secret.KindAgent,
		Description: fmt.Sprintf("Rotated bearer token for VPS agent %s", rec.GetString("name")),
		Value:       rotResp.Token,
	})
	if err != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "agent.token.rotate",
			Target: agentID,
			Result: audit.ResultError,
			Detail: map[string]any{"stage": "secret_create", "error": sanitizeError(err)},
			IP:     ip,
		})
		return nil, fmt.Errorf("store rotated agent token: %w", err)
	}

	oldPendingID := strings.TrimSpace(rec.GetString("pending_token"))
	if err := s.updateAgentRuntimeCols(agentID, map[string]any{"pending_token": pendingMeta.ID}); err != nil {
		_ = s.secrets.Delete(ctx, actor, ip, pendingMeta.ID)
		return nil, err
	}
	if oldPendingID != "" && oldPendingID != pendingMeta.ID {
		_ = s.secrets.Delete(ctx, actor, ip, oldPendingID)
	}

	// 2. 用新 token 调 POST /v1/token/confirm 使新 token 正式生效并作废旧 token。
	if err := s.client.ConfirmToken(agentCtx, baseURL, spki, rotResp.Token); err != nil {
		if errors.Is(err, ErrPendingTokenInvalid) {
			_ = s.updateAgentRuntimeCols(agentID, map[string]any{"pending_token": ""})
			_ = s.secrets.Delete(ctx, actor, ip, pendingMeta.ID)
		}
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "agent.token.rotate",
			Target: agentID,
			Result: audit.ResultError,
			Detail: map[string]any{"stage": "confirm", "pending_kept": !errors.Is(err, ErrPendingTokenInvalid), "error": sanitizeError(err)},
			IP:     ip,
		})
		return nil, err
	}

	oldTokenID := strings.TrimSpace(rec.GetString("token"))
	if err := s.updateAgentRuntimeCols(agentID, map[string]any{
		"token":         pendingMeta.ID,
		"pending_token": "",
		"status":        StatusOnline,
		"last_error":    "",
		"last_seen":     s.now().UTC().Format(time.RFC3339),
	}); err != nil {
		return nil, err
	}
	if oldTokenID != "" && oldTokenID != pendingMeta.ID {
		if delErr := s.secrets.Delete(ctx, actor, ip, oldTokenID); delErr != nil {
			s.logger.Warn("failed to delete superseded agent token secret", "secret_id", oldTokenID, "error", delErr)
		}
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "agent.token.rotate",
		Target: agentID,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": rec.GetString("name")},
		IP:     ip,
	})

	fresh, err := s.findAgentRecord(agentID)
	if err != nil {
		return nil, err
	}
	dto := s.recordToAgentDTO(fresh)
	return &dto, nil
}

// DeleteAgent 解除配对并删除 agent 记录：
// - 若仍有 frp_servers 关联该 agent，即使 force=true 也必须返回 409 Conflict；
// - 先尝试在 agent 侧吊销当前 token；agent 不可达时仅当 force=true 允许强制删除；
// - 清理关联密钥、加密快照与 mihomo agent:<id> TUN 排除条目。
func (s *Service) DeleteAgent(ctx context.Context, actor, ip, agentID string, force bool) error {
	unlock := s.lockAgent(agentID)
	defer unlock()

	// 持有 linkLock 串行化删除检查与 tunnel 关联写入（锁序 agentLock -> serverLock -> linkLock）。
	unlockLink := s.LockAgentLink(agentID)
	defer unlockLink()

	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return err
	}

	// 存在关联 frp_server 时一律返回 409 Conflict（强制删除同样受限）；
	// 缺少引用检查器时闭环拒绝，绝不静默放行删除。
	s.hooksMu.RLock()
	refChecker := s.frpServerRefChecker
	s.hooksMu.RUnlock()
	if refChecker == nil {
		return fmt.Errorf("%w: FRPServerRefChecker", ErrDependencyMissing)
	}
	refs, refErr := refChecker(ctx, agentID)
	if refErr != nil {
		return fmt.Errorf("check referencing frp servers: %w", refErr)
	}
	if len(refs) > 0 {
		return &InUseError{AgentID: agentID, References: refs}
	}

	baseURL := rec.GetString("url")
	spki := rec.GetString("spki_sha256")
	name := rec.GetString("name")
	tokenID := strings.TrimSpace(rec.GetString("token"))
	pendingID := strings.TrimSpace(rec.GetString("pending_token"))

	revokedRemote := false
	if activeTok, tokErr := s.resolveActiveTokenWithRecoveryLocked(ctx, rec); tokErr == nil && activeTok != "" {
		if revErr := s.client.RevokeToken(s.clientContextForRecord(ctx, rec), baseURL, spki, activeTok); revErr != nil {
			if !force && !errors.Is(revErr, ErrAuthFailed) {
				return fmt.Errorf("%w: revoke remote agent token failed (use force=true to remove local record): %v", ErrUnreachable, revErr)
			}
			s.logger.Warn("remote token revoke skipped/failed on force delete", "agent_id", agentID, "error", sanitizeError(revErr))
		} else {
			revokedRemote = true
		}
	} else if !force && tokErr != nil {
		return tokErr
	}

	// 清理 mihomo agent:<id> TUN 排除条目。
	s.syncAgentTUNExclude(ctx, agentID, name, baseURL, false, nil)

	// 清理关联的加密快照。
	if s.snapshots != nil {
		_, _ = s.snapshots.DeleteByTarget(ctx, ReconcilerModuleName, frpsSnapshotTarget(agentID))
	}

	// 删除 agent 记录（级联删除 agent_frps_configs）；先收集关联配置中的 frp 密钥供后续按系统所有者清理。
	systemSecretCandidates := make(map[string]struct{})
	if cfgRec, cErr := s.findFRPSConfigRecord(agentID); cErr == nil && cfgRec != nil {
		for _, field := range []string{"auth_token", "applied_auth_token"} {
			if secID := strings.TrimSpace(cfgRec.GetString(field)); secID != "" {
				systemSecretCandidates[secID] = struct{}{}
			}
		}
	}
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete agent record: %w", err)
	}
	if s.client != nil {
		s.client.DeleteAgent(agentID)
	}

	// 清理仅属于本 agent 的 token / pending_token 密钥。
	for _, secID := range []string{tokenID, pendingID} {
		if secID != "" {
			if delErr := s.secrets.Delete(ctx, actor, ip, secID); delErr != nil && !errors.Is(delErr, secret.ErrNotFound) {
				s.logger.Warn("cleanup agent secret failed", "secret_id", secID, "error", delErr)
			}
		}
	}

	// 清理系统为该 agent 自动生成的 frp 密钥；用户自建密钥绝不自动删除，仍被其他资源引用（ErrInUse）时保留并记 Info。
	owner := agentSystemOwner(agentID)
	if metas, listErr := s.secrets.List(ctx); listErr == nil {
		for _, meta := range metas {
			if strings.TrimSpace(meta.SystemOwner) == owner {
				systemSecretCandidates[meta.ID] = struct{}{}
			}
		}
	} else {
		s.logger.Warn("list secrets for agent system-secret cleanup failed", "agent_id", agentID, "error", listErr)
	}
	for secID := range systemSecretCandidates {
		if secID == "" || secID == tokenID || secID == pendingID {
			continue
		}
		meta, gErr := s.secrets.Get(ctx, secID)
		if gErr != nil {
			if !errors.Is(gErr, secret.ErrNotFound) {
				s.logger.Warn("inspect candidate agent frp secret failed", "agent_id", agentID, "secret_id", secID, "error", gErr)
			}
			continue
		}
		if strings.TrimSpace(meta.SystemOwner) != owner {
			continue
		}
		if delErr := s.secrets.Delete(ctx, actor, ip, secID); delErr != nil {
			if errors.Is(delErr, secret.ErrInUse) {
				s.logger.Info("retained system-generated agent frp secret still in use", "agent_id", agentID, "secret_id", secID)
			} else if !errors.Is(delErr, secret.ErrNotFound) {
				s.logger.Warn("cleanup system-generated agent frp secret failed", "agent_id", agentID, "secret_id", secID, "error", delErr)
			}
		}
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "agent.delete",
		Target: agentID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":           name,
			"force":          force,
			"revoked_remote": revokedRemote,
		},
		IP: ip,
	})
	return nil
}

func (s *Service) resolveActiveTokenWithRecoveryLocked(ctx context.Context, rec *core.Record) (string, error) {
	agentID := rec.Id
	baseURL := rec.GetString("url")
	spki := rec.GetString("spki_sha256")

	pendingID := strings.TrimSpace(rec.GetString("pending_token"))
	if pendingID != "" {
		pendingPlain, pErr := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), pendingID)
		if pErr != nil {
			if errors.Is(pErr, secret.ErrNotFound) {
				// pending 密钥不存在则清理字段回退旧 token
				_ = s.updateAgentRuntimeCols(agentID, map[string]any{"pending_token": ""})
				rec.Set("pending_token", "")
			} else {
				return "", fmt.Errorf("resolve pending agent token: %w", pErr)
			}
		} else {
			confirmErr := s.client.ConfirmToken(s.clientContextForRecord(ctx, rec), baseURL, spki, strings.TrimSpace(pendingPlain))
			if confirmErr == nil {
				oldTokenID := strings.TrimSpace(rec.GetString("token"))
				_ = s.updateAgentRuntimeCols(agentID, map[string]any{
					"token":         pendingID,
					"pending_token": "",
				})
				rec.Set("token", pendingID)
				rec.Set("pending_token", "")
				if oldTokenID != "" && oldTokenID != pendingID {
					_ = s.secrets.Delete(ctx, SystemActorAgent, "", oldTokenID)
				}
				return strings.TrimSpace(pendingPlain), nil
			}
			if errors.Is(confirmErr, ErrPendingTokenInvalid) {
				// pending 已超时/失效：丢弃 pending_token，回退到仍有效的旧 token。
				_ = s.updateAgentRuntimeCols(agentID, map[string]any{"pending_token": ""})
				rec.Set("pending_token", "")
				_ = s.secrets.Delete(ctx, SystemActorAgent, "", pendingID)
			} else {
				// SPKI 不符或网络中断：保留 pending_token，返回错误。
				return "", confirmErr
			}
		}
	}

	tokenID := strings.TrimSpace(rec.GetString("token"))
	if tokenID == "" {
		return "", ErrAuthFailed
	}
	plain, err := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), tokenID)
	if err != nil {
		return "", fmt.Errorf("resolve agent token: %w", err)
	}
	return strings.TrimSpace(plain), nil
}

// clientContextForRecord 仅对当前处于启用状态的 agent 标记池化归属；
// 对已禁用记录（即使允许临时手动请求）省略 agent ID，确保走一次性连接且绝不重建常驻池项。
func (s *Service) clientContextForRecord(ctx context.Context, rec *core.Record) context.Context {
	if rec == nil || !rec.GetBool("enabled") {
		return ctx
	}
	return WithAgentID(ctx, rec.Id)
}

func (s *Service) getInfoWithRecoveryLocked(ctx context.Context, rec *core.Record) (*agentproto.InfoResponse, error) {
	tok, err := s.resolveActiveTokenWithRecoveryLocked(ctx, rec)
	if err != nil {
		return nil, err
	}
	return s.client.GetInfo(s.clientContextForRecord(ctx, rec), rec.GetString("url"), rec.GetString("spki_sha256"), tok)
}

func (s *Service) getFRPSStatusWithRecoveryLocked(ctx context.Context, rec *core.Record) (*agentproto.FRPSStatusResponse, error) {
	tok, err := s.resolveActiveTokenWithRecoveryLocked(ctx, rec)
	if err != nil {
		return nil, err
	}
	return s.client.GetFRPSStatus(s.clientContextForRecord(ctx, rec), rec.GetString("url"), rec.GetString("spki_sha256"), tok)
}

func (s *Service) getFRPSConfigWithRecovery(ctx context.Context, rec *core.Record) (*agentproto.GetFRPSConfigResponse, error) {
	tok, err := s.resolveActiveTokenWithRecoveryLocked(ctx, rec)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.GetFRPSConfig(s.clientContextForRecord(ctx, rec), rec.GetString("url"), rec.GetString("spki_sha256"), tok)
	if err != nil {
		s.handleAgentCallFailure(ctx, rec, err)
		return nil, err
	}
	return resp, nil
}

func (s *Service) putFRPSConfigWithRecovery(ctx context.Context, rec *core.Record, ifMatch string, req agentproto.PutFRPSConfigRequest) (*agentproto.PutFRPSConfigResponse, error) {
	tok, err := s.resolveActiveTokenWithRecoveryLocked(ctx, rec)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.PutFRPSConfig(s.clientContextForRecord(ctx, rec), rec.GetString("url"), rec.GetString("spki_sha256"), tok, ifMatch, req)
	if err != nil {
		if !errors.Is(err, ErrVersionConflict) && !errors.Is(err, ErrInvalidInput) {
			s.handleAgentCallFailure(ctx, rec, err)
		}
		return nil, err
	}
	return resp, nil
}

// handleAgentCallFailure 区分指纹不符、认证失败与普通离线，并在进入指纹不符/认证失败时写审计。
func (s *Service) handleAgentCallFailure(ctx context.Context, rec *core.Record, callErr error) {
	if callErr == nil || ctx.Err() != nil {
		return
	}
	prevStatus := rec.GetString("status")
	nextStatus := StatusOffline
	auditAction := ""
	switch {
	case errors.Is(callErr, agentproto.ErrSPKIMismatch):
		nextStatus = StatusFingerprintMismatch
		auditAction = "agent.status.fingerprint_mismatch"
	case errors.Is(callErr, ErrAuthFailed):
		nextStatus = StatusAuthFailed
		auditAction = "agent.status.auth_failed"
	}

	errMsg := sanitizeError(callErr)
	_ = s.updateAgentRuntimeCols(rec.Id, map[string]any{
		"status":     nextStatus,
		"last_error": errMsg,
	})
	if auditAction != "" && prevStatus != nextStatus {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  SystemActorAgent,
			Action: auditAction,
			Target: rec.Id,
			Result: audit.ResultError,
			Detail: map[string]any{
				"name":        rec.GetString("name"),
				"url":         rec.GetString("url"),
				"prev_status": prevStatus,
				"next_status": nextStatus,
				"error":       errMsg,
			},
		})
	}
}
