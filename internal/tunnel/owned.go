package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// OwnerConflictError 携带同名或同域名冲突的既有代理 ID、所有者与具体冲突标识，供 Exposure 预检与回滚冲突返回 409。
type OwnerConflictError struct {
	ConflictID    string `json:"conflict_id"`
	ConflictOwner string `json:"conflict_owner,omitempty"`
	Resource      string `json:"resource"`
	ConflictName  string `json:"conflict_name,omitempty"`
	ConflictField string `json:"conflict_field,omitempty"`
	Detail        string `json:"detail"`
}

func (e *OwnerConflictError) Error() string { return e.Detail }
func (e *OwnerConflictError) Unwrap() error { return ErrOwnerConflict }

// OwnedProxySpec 描述外部所有者（如 exposure:<id>）声明的一条 frp 代理期望状态。
type OwnedProxySpec struct {
	Name                 string   `json:"name"`
	ProxyType            string   `json:"proxy_type"` // https | http
	LocalIP              string   `json:"local_ip"`
	LocalPort            int      `json:"local_port"`
	CustomDomains        []string `json:"custom_domains"`
	ProxyProtocolVersion string   `json:"proxy_protocol_version,omitempty"` // "v2" | ""
	Description          string   `json:"description,omitempty"`
	Enabled              bool     `json:"enabled"`
}

// OwnedProxyChangeState 存储在 reconcile.Change.Before / After 中的受管 frp 代理状态（绝不含凭据）。
type OwnedProxyChangeState struct {
	Owner                string   `json:"owned_by"`
	ServerID             string   `json:"server_id"`
	Name                 string   `json:"name"`
	ProxyType            string   `json:"proxy_type"`
	LocalIP              string   `json:"local_ip"`
	LocalPort            int      `json:"local_port"`
	CustomDomains        []string `json:"custom_domains"`
	ProxyProtocolVersion string   `json:"proxy_protocol_version,omitempty"`
	Description          string   `json:"description,omitempty"`
	Enabled              bool     `json:"enabled"`
}

// RegisterServerRefChecker 注册删除 frp_server 前的跨模块引用检查器（供 exposure 注册）。
func (s *Service) RegisterServerRefChecker(fn func(ctx context.Context, serverID string) ([]string, error)) {
	if fn == nil {
		return
	}
	s.serverRefCheckersMu.Lock()
	s.serverRefCheckers = append(s.serverRefCheckers, fn)
	s.serverRefCheckersMu.Unlock()
}

// ValidateRequiredDeps 校验删除 frp_server 前所需的跨模块引用检查器已注册。
func (s *Service) ValidateRequiredDeps() error {
	if s == nil {
		return nil
	}
	s.serverRefCheckersMu.RLock()
	count := len(s.serverRefCheckers)
	s.serverRefCheckersMu.RUnlock()
	if count == 0 {
		return fmt.Errorf("%w: ServerRefChecker", ErrDependencyMissing)
	}
	return nil
}

// IsServerRunning 返回指定 frp_server 当前在引擎中是否处于运行状态（供 Exposure 预检与健康检查使用）。
func (s *Service) IsServerRunning(serverID string) bool {
	return s.engine != nil && s.engine.IsRunning(strings.TrimSpace(serverID))
}

// ProxyRuntimeStatuses 返回指定运行中服务器下各代理的实时 frpc 运行状态映射（key 为代理名）。
func (s *Service) ProxyRuntimeStatuses(serverID string) map[string]frpengine.ProxyRuntimeState {
	if s.engine == nil {
		return nil
	}
	return s.engine.ProxyStatuses(strings.TrimSpace(serverID))
}

// EngineReconcileCount 返回指定服务器累计完成热加载的次数（用于只读诊断与确定性测试断言）。
func (s *Service) EngineReconcileCount(serverID string) int64 {
	if s.engine == nil {
		return 0
	}
	return s.engine.ReconcileCount(strings.TrimSpace(serverID))
}

var _ reconcile.StepApplier = (*Service)(nil)

// Name 实现 reconcile.StepApplier。
func (s *Service) Name() string {
	return ModuleName
}

// ApplyChange 实现 reconcile.StepApplier：同时支持手动服务器整组配置变更与 owned_by 非空的受管代理变更。
func (s *Service) ApplyChange(ctx context.Context, c reconcile.Change) error {
	if c.Op == reconcile.OpNoop {
		return nil
	}
	if afterManual, isManual, err := decodeManualServerChangeState(c.After); err != nil {
		return err
	} else if isManual {
		beforeManual, _, bErr := decodeManualServerChangeState(c.Before)
		if bErr != nil {
			return bErr
		}
		return s.applyManualServerChange(ctx, c, beforeManual, afterManual)
	}

	switch c.Op {
	case reconcile.OpCreate, reconcile.OpUpdate:
		after, err := decodeOwnedProxyState(c.After)
		if err != nil {
			return err
		}
		if strings.TrimSpace(after.Owner) == "" {
			return fmt.Errorf("%w: tunnel owned change requires non-empty owner", ErrInvalidInput)
		}
		dto, err := s.UpsertOwnedProxy(ctx, after.Owner, after.ServerID, OwnedProxySpec{
			Name:                 after.Name,
			ProxyType:            after.ProxyType,
			LocalIP:              after.LocalIP,
			LocalPort:            after.LocalPort,
			CustomDomains:        after.CustomDomains,
			ProxyProtocolVersion: after.ProxyProtocolVersion,
			Description:          after.Description,
			Enabled:              after.Enabled,
		})
		if err != nil {
			return err
		}
		reconcile.SetStepDetail(ctx, "proxy_id", dto.ID)
		reconcile.SetStepDetail(ctx, "server_id", dto.ServerID)
		reconcile.SetStepDetail(ctx, "name", dto.Name)
		return nil

	case reconcile.OpDelete:
		before, err := decodeOwnedProxyState(c.Before)
		if err != nil {
			return err
		}
		if strings.TrimSpace(before.Owner) == "" {
			return fmt.Errorf("%w: tunnel owned change requires non-empty owner", ErrInvalidInput)
		}
		return s.DeleteOwnedProxy(ctx, before.Owner, before.ServerID, before.Name)

	default:
		return fmt.Errorf("unsupported tunnel change op %q", c.Op)
	}
}

// RevertChange 实现 reconcile.StepApplier：幂等回滚手动服务器配置变更或受管代理变更。
func (s *Service) RevertChange(ctx context.Context, c reconcile.Change) error {
	if c.Op == reconcile.OpNoop {
		return nil
	}
	if beforeManual, isManual, err := decodeManualServerChangeState(c.Before); err != nil {
		return err
	} else if isManual {
		return s.revertManualServerChange(ctx, c, beforeManual)
	}

	switch c.Op {
	case reconcile.OpCreate:
		after, err := decodeOwnedProxyState(c.After)
		if err != nil {
			return err
		}
		if strings.TrimSpace(after.Owner) == "" {
			return fmt.Errorf("%w: tunnel owned change requires non-empty owner", ErrInvalidInput)
		}
		return s.DeleteOwnedProxy(ctx, after.Owner, after.ServerID, after.Name)

	case reconcile.OpUpdate:
		before, err := decodeOwnedProxyState(c.Before)
		if err != nil {
			return err
		}
		if strings.TrimSpace(before.Owner) == "" {
			return fmt.Errorf("%w: tunnel owned change requires non-empty owner", ErrInvalidInput)
		}
		if after, aErr := decodeOwnedProxyState(c.After); aErr == nil && after.Owner == before.Owner &&
			(after.ServerID != before.ServerID || after.Name != before.Name) {
			_ = s.DeleteOwnedProxy(ctx, after.Owner, after.ServerID, after.Name)
		}
		_, err = s.UpsertOwnedProxy(ctx, before.Owner, before.ServerID, OwnedProxySpec{
			Name:                 before.Name,
			ProxyType:            before.ProxyType,
			LocalIP:              before.LocalIP,
			LocalPort:            before.LocalPort,
			CustomDomains:        before.CustomDomains,
			ProxyProtocolVersion: before.ProxyProtocolVersion,
			Description:          before.Description,
			Enabled:              before.Enabled,
		})
		return err

	case reconcile.OpDelete:
		before, err := decodeOwnedProxyState(c.Before)
		if err != nil {
			return err
		}
		if strings.TrimSpace(before.Owner) == "" {
			return fmt.Errorf("%w: tunnel owned change requires non-empty owner", ErrInvalidInput)
		}
		_, err = s.UpsertOwnedProxy(ctx, before.Owner, before.ServerID, OwnedProxySpec{
			Name:                 before.Name,
			ProxyType:            before.ProxyType,
			LocalIP:              before.LocalIP,
			LocalPort:            before.LocalPort,
			CustomDomains:        before.CustomDomains,
			ProxyProtocolVersion: before.ProxyProtocolVersion,
			Description:          before.Description,
			Enabled:              before.Enabled,
		})
		return err

	default:
		return fmt.Errorf("unsupported tunnel revert op %q", c.Op)
	}
}

// CheckManualProxyConflict 检查同一 frp_server 上是否已有手动代理或其他所有者代理使用了相同代理名称或相同 custom_domain（覆盖期望状态与已发布 applied 状态）。
func (s *Service) CheckManualProxyConflict(serverID, proxyName, hostname, owner string) (*OwnerConflictError, error) {
	srvID := strings.TrimSpace(serverID)
	wantName := strings.TrimSpace(proxyName)
	wantDomain := strings.TrimRight(strings.ToLower(strings.TrimSpace(hostname)), ".")
	cleanOwner := strings.TrimSpace(owner)
	if srvID == "" || (wantName == "" && wantDomain == "") {
		return nil, nil
	}
	proxies, err := s.listProxyRecords(srvID)
	if err != nil {
		return nil, err
	}
	for _, p := range proxies {
		existingOwner := strings.TrimSpace(p.GetString("owned_by"))
		if existingOwner == cleanOwner {
			continue
		}
		nameConflict := false
		domainConflict := false
		// 即使手动代理已标记 pending_delete，在发布删除前其当前 name 列仍占用 (server, name) 唯一索引，必须纳入名称冲突检出。
		if wantName != "" && strings.TrimSpace(p.GetString("name")) == wantName {
			nameConflict = true
		}
		if !p.GetBool("pending_delete") && wantDomain != "" {
			domains := lowerNonEmpty(decodeStringSlice(p, "custom_domains"))
			if slices.Contains(domains, wantDomain) {
				domainConflict = true
			}
		}
		if !nameConflict && !domainConflict {
			ap, decErr := decodeAppliedProxy(p)
			if decErr != nil {
				return nil, decErr
			}
			if ap != nil {
				if wantName != "" && strings.TrimSpace(ap.Name) == wantName {
					nameConflict = true
				}
				if wantDomain != "" {
					appliedDomains := lowerNonEmpty(ap.CustomDomains)
					if slices.Contains(appliedDomains, wantDomain) {
						domainConflict = true
					}
				}
			}
		}
		if nameConflict || domainConflict {
			ownerDesc := "manual frp proxy"
			if existingOwner != "" {
				ownerDesc = fmt.Sprintf("owner %q", existingOwner)
			}
			conflictName := wantDomain
			conflictField := "custom_domains"
			detail := fmt.Sprintf("frp proxy custom_domain %q on server %s conflicts with existing %s %q (id=%s)", wantDomain, srvID, ownerDesc, p.GetString("name"), p.Id)
			if nameConflict {
				conflictName = wantName
				conflictField = "name"
				detail = fmt.Sprintf("frp proxy name %q on server %s conflicts with existing %s %q (id=%s)", wantName, srvID, ownerDesc, p.GetString("name"), p.Id)
			}
			return &OwnerConflictError{
				ConflictID:    p.Id,
				ConflictOwner: existingOwner,
				Resource:      "frp_proxy",
				ConflictName:  conflictName,
				ConflictField: conflictField,
				Detail:        detail,
			}, nil
		}
	}
	return nil, nil
}

// UpsertOwnedProxy 按所有者幂等创建或更新一条受管 https/http frp 代理：
// 与手动服务器 Apply 共用 per-server 锁，同时写入期望配置与 applied，并在服务器运行时仅热加载已发布配置，不顺带发布其他手动待发布变更。
func (s *Service) UpsertOwnedProxy(ctx context.Context, owner, serverID string, spec OwnedProxySpec) (*ProxyDTO, error) {
	cleanOwner, norm, err := s.prepareOwnedProxyInput(ctx, owner, spec)
	if err != nil {
		return nil, err
	}

	cleanSrvID := strings.TrimSpace(serverID)
	srvID, saved, err := s.upsertOwnedProxyLocked(cleanSrvID, cleanOwner, spec, norm)
	if err != nil {
		return nil, err
	}

	if s.engine.IsRunning(srvID) {
		s.engine.RequestReload(srvID)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  audit.SystemActor(ModuleName),
		Action: "tunnel.proxy.upsert_owned",
		Target: saved.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"owner":          cleanOwner,
			"server_id":      srvID,
			"name":           norm.Name,
			"proxy_type":     norm.ProxyType,
			"custom_domains": norm.CustomDomains,
			"enabled":        spec.Enabled,
		},
	})
	dto, err := s.recordToProxyDTO(saved)
	if err != nil {
		return nil, err
	}
	return &dto, nil
}

func (s *Service) prepareOwnedProxyInput(ctx context.Context, owner string, spec OwnedProxySpec) (string, ProxyInput, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return "", ProxyInput{}, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	pType := strings.ToLower(strings.TrimSpace(spec.ProxyType))
	if pType != "https" && pType != "http" {
		return "", ProxyInput{}, fmt.Errorf("%w: owned proxy type must be https or http, got %q", ErrInvalidInput, spec.ProxyType)
	}
	if len(spec.CustomDomains) == 0 {
		return "", ProxyInput{}, fmt.Errorf("%w: owned proxy requires custom_domains", ErrInvalidInput)
	}

	var transport map[string]any
	if ppv := strings.ToLower(strings.TrimSpace(spec.ProxyProtocolVersion)); ppv != "" {
		if ppv != "v1" && ppv != "v2" {
			return "", ProxyInput{}, fmt.Errorf("%w: invalid proxy_protocol_version %q", ErrInvalidInput, spec.ProxyProtocolVersion)
		}
		transport = map[string]any{"proxyProtocolVersion": ppv}
	}

	proxyName := strings.TrimSpace(spec.Name)
	if proxyName == "" {
		proxyName = fmt.Sprintf("exp-%s-%s", strings.TrimPrefix(cleanOwner, "exposure:"), pType)
	}
	en := spec.Enabled
	in := ProxyInput{
		Name:          proxyName,
		ProxyType:     pType,
		LocalIP:       strings.TrimSpace(spec.LocalIP),
		LocalPort:     spec.LocalPort,
		CustomDomains: spec.CustomDomains,
		Transport:     transport,
		Description:   strings.TrimSpace(spec.Description),
		Enabled:       &en,
	}
	norm, err := s.validateProxyInput(ctx, in, en)
	if err != nil {
		return "", ProxyInput{}, err
	}
	return cleanOwner, norm, nil
}

func (s *Service) upsertOwnedProxyLocked(cleanSrvID, cleanOwner string, spec OwnedProxySpec, norm ProxyInput) (string, *core.Record, error) {
	unlock := s.lockServer(cleanSrvID)
	defer unlock()

	if err := s.ensureServerNotPublishing(cleanSrvID); err != nil {
		return "", nil, err
	}
	srv, err := s.findServerRecord(cleanSrvID)
	if err != nil {
		return "", nil, err
	}
	appliedSrv, err := decodeAppliedServer(srv)
	if err != nil {
		return "", nil, err
	}
	if appliedSrv == nil || srv.GetBool("pending_delete") {
		return "", nil, fmt.Errorf("%w: server %s is not published or is pending deletion", ErrServerUnavailable, srv.Id)
	}
	for _, d := range spec.CustomDomains {
		if conflict, cErr := s.CheckManualProxyConflict(srv.Id, norm.Name, d, cleanOwner); cErr != nil {
			return "", nil, cErr
		} else if conflict != nil {
			return "", nil, conflict
		}
	}

	en := spec.Enabled
	appliedCfg := normalizeAppliedProxy(AppliedProxyConfig{
		Name:           norm.Name,
		ProxyType:      norm.ProxyType,
		LocalIP:        norm.LocalIP,
		LocalPort:      norm.LocalPort,
		RemotePort:     norm.RemotePort,
		Subdomain:      norm.Subdomain,
		CustomDomains:  norm.CustomDomains,
		Transport:      norm.Transport,
		Plugin:         norm.Plugin,
		SecretKey:      norm.SecretKey,
		HTTPPassword:   norm.HTTPPassword,
		PluginPassword: norm.PluginPassword,
		PluginTLSKey:   norm.PluginTLSKey,
		AllowUsers:     norm.AllowUsers,
		HealthCheck:    norm.HealthCheck,
		Options:        norm.Options,
		Description:    norm.Description,
		Enabled:        en,
	})
	appliedJSON, err := encodeAppliedJSON(appliedCfg)
	if err != nil {
		return "", nil, err
	}

	var saved *core.Record
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		rec, txErr := upsertOwnedProxyInTx(txApp, srv.Id, cleanOwner, norm, en, appliedCfg, appliedJSON)
		if txErr != nil {
			return txErr
		}
		saved = rec
		return nil
	}); err != nil {
		return "", nil, err
	}

	if reloaded, rErr := s.findProxyRecord(saved.Id); rErr == nil {
		saved = reloaded
	}
	return srv.Id, saved, nil
}

func upsertOwnedProxyInTx(
	txApp core.App,
	srvID, cleanOwner string,
	norm ProxyInput,
	en bool,
	appliedCfg AppliedProxyConfig,
	appliedJSON string,
) (*core.Record, error) {
	col, cErr := txApp.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if cErr != nil {
		return nil, cErr
	}
	var allOnServer []*core.Record
	if qErr := txApp.RecordQuery(col).Where(dbx.HashExp{"server": srvID}).All(&allOnServer); qErr != nil {
		return nil, qErr
	}

	var rec *core.Record
	for _, other := range allOnServer {
		existingOwner := strings.TrimSpace(other.GetString("owned_by"))
		desiredName := strings.TrimSpace(other.GetString("name"))
		appliedOther, decErr := decodeAppliedProxy(other)
		if decErr != nil {
			return nil, decErr
		}
		appliedName := ""
		if appliedOther != nil {
			appliedName = strings.TrimSpace(appliedOther.Name)
		}

		if desiredName == norm.Name && existingOwner == cleanOwner {
			rec = other
			continue
		}
		if existingOwner != cleanOwner {
			if desiredName == norm.Name || (appliedName != "" && appliedName == norm.Name) {
				ownerDesc := "manual frp proxy"
				if existingOwner != "" {
					ownerDesc = fmt.Sprintf("owner %q", existingOwner)
				}
				return nil, &OwnerConflictError{
					ConflictID:    other.Id,
					ConflictOwner: existingOwner,
					Resource:      "frp_proxy",
					ConflictName:  norm.Name,
					ConflictField: "name",
					Detail:        fmt.Sprintf("frp proxy name %q on server %s conflicts with existing %s (id=%s)", norm.Name, srvID, ownerDesc, other.Id),
				}
			}
		}
	}

	// 构造与所有其他代理（同时覆盖期望与已发布 applied 配置）的生效冲突校验集合。
	otherEffective := make([]effectiveProxyEntry, 0, len(allOnServer)*2)
	selfID := ""
	if rec != nil {
		selfID = rec.Id
	}
	for _, other := range allOnServer {
		if other.Id == selfID {
			continue
		}
		if !other.GetBool("pending_delete") {
			otherEffective = append(otherEffective, effectiveProxyFromApplied(other.Id, srvID, other.GetString("owned_by"), desiredProxyConfigFromRecord(other)))
		}
		ap, decErr := decodeAppliedProxy(other)
		if decErr != nil {
			return nil, decErr
		}
		if ap != nil {
			otherEffective = append(otherEffective, effectiveProxyFromApplied(other.Id+":applied", srvID, other.GetString("owned_by"), *ap))
		}
	}
	if err := checkProxyConflictsAgainst(effectiveProxyFromApplied(selfID, srvID, cleanOwner, appliedCfg), otherEffective); err != nil {
		return nil, err
	}

	if rec != nil {
		cols := proxyConfigCols(norm, en)
		cols["applied"] = appliedJSON
		cols["pending_delete"] = false
		if !en {
			cols["boot_status"] = "offline"
			cols["last_error"] = ""
		}
		if err := updateProxyColsTx(txApp, rec.Id, cols); err != nil {
			return nil, err
		}
		return rec, nil
	}

	rec = core.NewRecord(col)
	rec.Set("server", srvID)
	applyProxyFields(rec, norm, en)
	rec.Set("boot_status", "offline")
	rec.Set("last_error", "")
	rec.Set("owned_by", cleanOwner)
	rec.Set("applied", appliedJSON)
	rec.Set("pending_delete", false)
	if err := txApp.Save(rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// DeleteOwnedProxy 按所有者幂等删除受管 frp 代理，并与手动 Apply 共用 per-server 锁。
// 当 name 非空时仅删除 (serverID, name) 匹配的该代理；当 name 为空时删除该所有者（及可选 serverID）下的全部代理。
func (s *Service) DeleteOwnedProxy(ctx context.Context, owner, serverID, name string) error {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	srvID := strings.TrimSpace(serverID)
	cleanName := strings.TrimSpace(name)

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		return err
	}

	if cleanName != "" && srvID != "" {
		unlock := s.lockServer(srvID)
		if err := s.ensureServerNotPublishing(srvID); err != nil {
			unlock()
			return err
		}
		var recs []*core.Record
		if err := s.app.RecordQuery(col).Where(dbx.HashExp{"server": srvID, "name": cleanName}).Limit(1).All(&recs); err != nil {
			unlock()
			return err
		}
		if len(recs) == 0 {
			unlock()
			return nil // 幂等
		}
		rec := recs[0]
		existingOwner := strings.TrimSpace(rec.GetString("owned_by"))
		if existingOwner != cleanOwner {
			unlock()
			return &OwnerConflictError{
				ConflictID:    rec.Id,
				ConflictOwner: existingOwner,
				Resource:      "frp_proxy",
				ConflictName:  cleanName,
				ConflictField: "name",
				Detail:        fmt.Sprintf("cannot delete frp proxy %q: owned by %q, not %q", cleanName, existingOwner, cleanOwner),
			}
		}
		if err := s.app.Delete(rec); err != nil {
			unlock()
			return fmt.Errorf("delete owned frp proxy: %w", err)
		}
		unlock()
		if s.engine.IsRunning(srvID) {
			s.engine.RequestReload(srvID)
		}
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  audit.SystemActor(ModuleName),
			Action: "tunnel.proxy.delete_owned",
			Target: rec.Id,
			Result: audit.ResultOK,
			Detail: map[string]any{"owner": cleanOwner, "server_id": srvID, "name": cleanName},
		})
		return nil
	}

	filter := dbx.HashExp{"owned_by": cleanOwner}
	if srvID != "" {
		filter["server"] = srvID
	}
	if cleanName != "" {
		filter["name"] = cleanName
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(filter).All(&recs); err != nil {
		return err
	}
	serverSet := make(map[string]struct{})
	for _, r := range recs {
		serverSet[r.GetString("server")] = struct{}{}
	}
	serverIDs := make([]string, 0, len(serverSet))
	for sid := range serverSet {
		serverIDs = append(serverIDs, sid)
	}
	slices.Sort(serverIDs)

	for _, sid := range serverIDs {
		unlock := s.lockServer(sid)
		if err := s.ensureServerNotPublishing(sid); err != nil {
			unlock()
			return err
		}
		srvFilter := dbx.HashExp{"owned_by": cleanOwner, "server": sid}
		if cleanName != "" {
			srvFilter["name"] = cleanName
		}
		var srvRecs []*core.Record
		if err := s.app.RecordQuery(col).Where(srvFilter).All(&srvRecs); err != nil {
			unlock()
			return err
		}
		for _, r := range srvRecs {
			if err := s.app.Delete(r); err != nil {
				unlock()
				return fmt.Errorf("delete owned frp proxy %s: %w", r.Id, err)
			}
		}
		unlock()
		if s.engine.IsRunning(sid) {
			s.engine.RequestReload(sid)
		}
	}
	return nil
}

// ListOwned 列出属于指定所有者的全部 frp 代理。
func (s *Service) ListOwned(_ context.Context, owner string) ([]ProxyDTO, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"owned_by": cleanOwner}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	out := make([]ProxyDTO, 0, len(recs))
	for _, r := range recs {
		dto, dtoErr := s.recordToProxyDTO(r)
		if dtoErr != nil {
			return nil, dtoErr
		}
		out = append(out, dto)
	}
	return out, nil
}

// ListAllOwnedByPrefix 列出所有 owned_by 以指定前缀（如 "exposure:"）开头的 frp 代理，供孤儿扫描使用。
func (s *Service) ListAllOwnedByPrefix(_ context.Context, prefix string) ([]ProxyDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.NewExp("[[owned_by]] LIKE {:pfx}", dbx.Params{"pfx": prefix + "%"})).
		OrderBy("owned_by ASC", "created ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	out := make([]ProxyDTO, 0, len(recs))
	for _, r := range recs {
		dto, dtoErr := s.recordToProxyDTO(r)
		if dtoErr != nil {
			return nil, dtoErr
		}
		out = append(out, dto)
	}
	return out, nil
}

func decodeOwnedProxyState(v any) (*OwnedProxyChangeState, error) {
	if v == nil {
		return nil, errors.New("tunnel owned change state is nil")
	}
	switch s := v.(type) {
	case *OwnedProxyChangeState:
		if s == nil {
			return nil, errors.New("tunnel owned change state is nil")
		}
		return s, nil
	case OwnedProxyChangeState:
		return &s, nil
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("encode tunnel change state: %w", err)
		}
		var out OwnedProxyChangeState
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("decode tunnel change state: %w", err)
		}
		return &out, nil
	}
}
