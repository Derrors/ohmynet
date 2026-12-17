package tunnel

import (
	"context"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// Visitor CRUD & 批量启停
// -----------------------------------------------------------------------------

// ListVisitors 列出指定服务器下的全部访问者。
func (s *Service) ListVisitors(_ context.Context, serverID string) ([]VisitorDTO, error) {
	if _, err := s.findServerRecord(serverID); err != nil {
		return nil, err
	}
	recs, err := s.listVisitorRecords(serverID)
	if err != nil {
		return nil, err
	}
	out := make([]VisitorDTO, 0, len(recs))
	for _, r := range recs {
		dto, dtoErr := s.recordToVisitorDTO(r)
		if dtoErr != nil {
			return nil, dtoErr
		}
		out = append(out, dto)
	}
	return out, nil
}

// CreateVisitor 在指定服务器下新建一条访问者期望配置（不立即生效，需经预览与应用发布）。
func (s *Service) CreateVisitor(ctx context.Context, actor, ip, serverID string, in VisitorInput) (*VisitorDTO, error) {
	cleanSrvID := strings.TrimSpace(serverID)
	unlock := s.lockServer(cleanSrvID)
	if err := s.ensureServerNotPublishing(cleanSrvID); err != nil {
		unlock()
		return nil, err
	}
	srv, err := s.findServerRecord(cleanSrvID)
	if err != nil {
		unlock()
		return nil, err
	}
	if srv.GetBool("pending_delete") {
		unlock()
		return nil, fmt.Errorf("%w: server %q is pending deletion", ErrConflict, srv.GetString("name"))
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	norm, err := s.validateVisitorInput(ctx, srv.Id, "", in, enabled)
	if err != nil {
		unlock()
		return nil, err
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
	if err != nil {
		unlock()
		return nil, err
	}
	rec := core.NewRecord(col)
	rec.Set("server", srv.Id)
	applyVisitorFields(rec, norm, enabled)
	rec.Set("applied", "")
	rec.Set("pending_delete", false)

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if err := ensureUniqueVisitorNameTx(txApp, srv.Id, norm.Name, ""); err != nil {
			return err
		}
		if err := checkVisitorConflicts(txApp, rec); err != nil {
			return err
		}
		return txApp.Save(rec)
	}); err != nil {
		unlock()
		return nil, mapSaveError(err, "visitor name already exists on this server")
	}
	unlock()

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.visitor.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"server_id":    srv.Id,
			"name":         norm.Name,
			"visitor_type": norm.VisitorType,
			"enabled":      enabled,
		},
		IP: ip,
	})
	dto, err := s.recordToVisitorDTO(rec)
	if err != nil {
		return nil, err
	}
	return &dto, nil
}

// UpdateVisitor 更新单条访问者期望配置（不立即热加载；清理不再被期望或 applied 引用的旧密钥）。
func (s *Service) UpdateVisitor(ctx context.Context, actor, ip, id string, in VisitorInput) (*VisitorDTO, error) {
	initialRec, err := s.findVisitorRecord(id)
	if err != nil {
		return nil, err
	}
	serverID := initialRec.GetString("server")
	unlock := s.lockServer(serverID)
	if err := s.ensureServerNotPublishing(serverID); err != nil {
		unlock()
		return nil, err
	}

	rec, err := s.findVisitorRecord(id)
	if err != nil {
		unlock()
		return nil, err
	}
	if rec.GetBool("pending_delete") {
		unlock()
		return nil, fmt.Errorf("%w: visitor %q is pending deletion", ErrConflict, rec.GetString("name"))
	}
	if srv, serr := s.findServerRecord(serverID); serr == nil && srv.GetBool("pending_delete") {
		unlock()
		return nil, fmt.Errorf("%w: server %q is pending deletion", ErrConflict, srv.GetString("name"))
	}

	enabled := rec.GetBool("enabled")
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	norm, err := s.validateVisitorInput(ctx, serverID, rec.Id, in, enabled)
	if err != nil {
		unlock()
		return nil, err
	}

	oldSecret := strings.TrimSpace(rec.GetString("secret_key"))
	applyVisitorFields(rec, norm, enabled)
	visCols := visitorConfigCols(desiredVisitorConfigFromRecord(rec))

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if err := ensureUniqueVisitorNameTx(txApp, serverID, norm.Name, rec.Id); err != nil {
			return err
		}
		if err := checkVisitorConflicts(txApp, rec); err != nil {
			return err
		}
		return applyVisitorColsTx(txApp, rec.Id, visCols)
	}); err != nil {
		unlock()
		return nil, mapSaveError(err, "visitor name already exists on this server")
	}
	if reloaded, rerr := s.findVisitorRecord(rec.Id); rerr == nil {
		rec = reloaded
	}
	unlock()

	if oldSecret != "" && oldSecret != strings.TrimSpace(rec.GetString("secret_key")) {
		s.cleanupUnreferencedSecrets(ctx, actor, ip, []string{oldSecret})
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.visitor.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"server_id":    serverID,
			"name":         norm.Name,
			"visitor_type": norm.VisitorType,
			"enabled":      enabled,
		},
		IP: ip,
	})
	dto, err := s.recordToVisitorDTO(rec)
	if err != nil {
		return nil, err
	}
	return &dto, nil
}

// DeleteVisitor 删除单条访问者：从未发布的行直接物理删除；已发布的行仅标记 pending_delete，发布后物理删除。
func (s *Service) DeleteVisitor(ctx context.Context, actor, ip, id string) error {
	initialRec, err := s.findVisitorRecord(id)
	if err != nil {
		return err
	}
	serverID := initialRec.GetString("server")
	unlock := s.lockServer(serverID)
	if err := s.ensureServerNotPublishing(serverID); err != nil {
		unlock()
		return err
	}

	rec, err := s.findVisitorRecord(id)
	if err != nil {
		unlock()
		return err
	}
	name := rec.GetString("name")
	secID := strings.TrimSpace(rec.GetString("secret_key"))

	appliedVis, decErr := decodeAppliedVisitor(rec)
	if decErr != nil {
		unlock()
		return decErr
	}
	mode := "pending_delete"
	if appliedVis == nil {
		mode = "immediate"
		if err := s.app.Delete(rec); err != nil {
			unlock()
			return fmt.Errorf("delete frp visitor: %w", err)
		}
		unlock()
		if secID != "" {
			s.cleanupUnreferencedSecrets(ctx, actor, ip, []string{secID})
		}
	} else {
		if err := applyVisitorColsTx(s.app, rec.Id, map[string]any{"pending_delete": true}); err != nil {
			unlock()
			return fmt.Errorf("mark frp visitor pending_delete: %w", err)
		}
		unlock()
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.visitor.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"server_id": serverID,
			"name":      name,
			"mode":      mode,
		},
		IP: ip,
	})
	return nil
}

// BatchSetVisitorsEnabled 批量启用或禁用访问者的期望状态（不立即热加载，全事务校验冲突）。
func (s *Service) BatchSetVisitorsEnabled(ctx context.Context, actor, ip string, in BatchEnableInput) (*BatchEnableResult, error) {
	ids := dedupeNonEmpty(in.IDs)
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: ids is required", ErrInvalidInput)
	}

	serverSet := make(map[string]struct{})
	for _, id := range ids {
		rec, err := s.findVisitorRecord(id)
		if err != nil {
			return nil, fmt.Errorf("%w: visitor %s", ErrNotFound, id)
		}
		serverSet[rec.GetString("server")] = struct{}{}
	}
	lockedServers := make([]string, 0, len(serverSet))
	for sid := range serverSet {
		lockedServers = append(lockedServers, sid)
	}
	for i := 0; i < len(lockedServers); i++ {
		for j := i + 1; j < len(lockedServers); j++ {
			if lockedServers[j] < lockedServers[i] {
				lockedServers[i], lockedServers[j] = lockedServers[j], lockedServers[i]
			}
		}
	}
	unlocks := make([]func(), 0, len(lockedServers))
	for _, sid := range lockedServers {
		unlocks = append(unlocks, s.lockServer(sid))
	}
	defer func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}()
	for _, sid := range lockedServers {
		if err := s.ensureServerNotPublishing(sid); err != nil {
			return nil, err
		}
	}

	updated := 0
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		for _, id := range ids {
			rec, err := txApp.FindRecordById(collections.CollectionFRPVisitors, id)
			if err != nil {
				return fmt.Errorf("%w: visitor %s", ErrNotFound, id)
			}
			if rec.GetBool("pending_delete") {
				return fmt.Errorf("%w: visitor %q is pending deletion", ErrConflict, rec.GetString("name"))
			}
			if srv, serr := txApp.FindRecordById(collections.CollectionFRPServers, rec.GetString("server")); serr == nil && srv.GetBool("pending_delete") {
				return fmt.Errorf("%w: server %q is pending deletion", ErrConflict, srv.GetString("name"))
			}
			if in.Enabled {
				if reason := visitorUnsupportedReason(rec.GetString("visitor_type"), rec.GetString("bind_addr")); reason != "" {
					return fmt.Errorf("%w: visitor %q: %s", ErrUnsupportedAtRuntime, rec.GetString("name"), reason)
				}
			}
			if rec.GetBool("enabled") == in.Enabled {
				continue
			}
			rec.Set("enabled", in.Enabled)
			if err := checkVisitorConflicts(txApp, rec); err != nil {
				return err
			}
			if err := applyVisitorColsTx(txApp, rec.Id, map[string]any{"enabled": in.Enabled}); err != nil {
				return err
			}
			updated++
		}
		return nil
	}); err != nil {
		return nil, err
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.visitor.batch_enable",
		Target: fmt.Sprintf("count:%d", updated),
		Result: audit.ResultOK,
		Detail: map[string]any{
			"enabled": in.Enabled,
			"ids":     ids,
			"updated": updated,
		},
		IP: ip,
	})
	return &BatchEnableResult{Updated: updated}, nil
}

func (s *Service) validateVisitorInput(ctx context.Context, serverID, selfID string, in VisitorInput, enabled bool) (VisitorInput, error) {
	return s.validateVisitorInputCore(ctx, serverID, selfID, in, enabled, false)
}

func (s *Service) validateVisitorInputCore(ctx context.Context, serverID, selfID string, in VisitorInput, enabled, fromImport bool) (VisitorInput, error) {
	out := in
	out.Name = strings.TrimSpace(in.Name)
	out.VisitorType = strings.ToLower(strings.TrimSpace(in.VisitorType))
	out.ServerName = strings.TrimSpace(in.ServerName)
	out.ServerUser = strings.TrimSpace(in.ServerUser)
	out.BindAddr = strings.TrimSpace(in.BindAddr)
	out.FallbackTo = strings.TrimSpace(in.FallbackTo)
	out.Description = strings.TrimSpace(in.Description)

	if out.Name == "" || len(out.Name) > 128 {
		return out, fmt.Errorf("%w: visitor name is required (max 128 chars)", ErrInvalidInput)
	}
	if !frpengine.AllStoredVisitorTypes[out.VisitorType] {
		return out, fmt.Errorf("%w: unsupported visitor_type %q", ErrInvalidInput, out.VisitorType)
	}
	if out.ServerName == "" {
		return out, fmt.Errorf("%w: server_name is required", ErrInvalidInput)
	}
	if out.BindPort < -1 || out.BindPort > 65535 {
		return out, fmt.Errorf("%w: bind_port must be -1..65535", ErrInvalidInput)
	}
	if out.BindAddr != "" && (!fromImport || enabled) {
		if err := frpengine.ValidateLocalTargetHost(out.BindAddr); err != nil {
			return out, fmt.Errorf("%w: bind_addr: %v", ErrInvalidInput, err)
		}
	}
	var err error
	if len(out.Transport) > 0 {
		out.Transport, err = frpengine.CanonicalizeTransportMap(out.Transport)
		if err != nil {
			return out, fmt.Errorf("%w: transport: %v", ErrInvalidInput, err)
		}
	}
	if err := checkNoPlaintextSecretsInJSON("transport", out.Transport); err != nil {
		return out, err
	}
	if enabled {
		if reason := visitorUnsupportedReason(out.VisitorType, out.BindAddr); reason != "" {
			return out, fmt.Errorf("%w: %s", ErrUnsupportedAtRuntime, reason)
		}
	}

	if out.SecretKey, err = s.validateFRPSecretRef(ctx, "secret_key", out.SecretKey); err != nil {
		return out, err
	}

	if out.FallbackTo != "" && serverID != "" {
		if out.FallbackTo == selfID && selfID != "" {
			return out, fmt.Errorf("%w: visitor cannot fallback to itself", ErrInvalidInput)
		}
		target, err := s.findVisitorRecord(out.FallbackTo)
		if err != nil || target.GetString("server") != serverID || target.GetBool("pending_delete") {
			return out, fmt.Errorf("%w: fallback_to must reference a visitor on the same server", ErrInvalidInput)
		}
	}

	if out.Transport == nil {
		out.Transport = map[string]any{}
	}
	return out, nil
}

func (s *Service) findVisitorRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionFRPVisitors, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) listVisitorRecords(serverID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"server": serverID}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	return recs, nil
}

func ensureUniqueVisitorNameTx(txApp core.App, serverID, name, excludeID string) error {
	exprs := []dbx.Expression{dbx.HashExp{"server": serverID, "name": name}}
	if excludeID != "" {
		exprs = append(exprs, dbx.Not(dbx.HashExp{"id": excludeID}))
	}
	recs, err := txApp.FindAllRecords(collections.CollectionFRPVisitors, exprs...)
	if err != nil {
		return err
	}
	if len(recs) > 0 {
		return fmt.Errorf("%w: visitor name %q already exists on this server", ErrConflict, name)
	}
	return nil
}

func applyVisitorFields(rec *core.Record, in VisitorInput, enabled bool) {
	rec.Set("name", in.Name)
	rec.Set("visitor_type", in.VisitorType)
	rec.Set("server_name", in.ServerName)
	rec.Set("server_user", in.ServerUser)
	rec.Set("secret_key", in.SecretKey)
	rec.Set("bind_addr", in.BindAddr)
	rec.Set("bind_port", in.BindPort)
	rec.Set("keep_tunnel_open", in.KeepTunnelOpen)
	rec.Set("fallback_to", in.FallbackTo)
	rec.Set("fallback_timeout_ms", in.FallbackTimeoutMs)
	rec.Set("transport", mustJSON(in.Transport))
	rec.Set("description", in.Description)
	rec.Set("enabled", enabled)
}

func (s *Service) recordToVisitorDTO(r *core.Record) (VisitorDTO, error) {
	av, err := decodeAppliedVisitor(r)
	if err != nil {
		return VisitorDTO{}, err
	}
	pendingAction, err := visitorPendingAction(r)
	if err != nil {
		return VisitorDTO{}, err
	}
	return VisitorDTO{
		ID:                r.Id,
		ServerID:          r.GetString("server"),
		Name:              r.GetString("name"),
		VisitorType:       r.GetString("visitor_type"),
		ServerName:        r.GetString("server_name"),
		ServerUser:        r.GetString("server_user"),
		SecretKey:         r.GetString("secret_key"),
		BindAddr:          r.GetString("bind_addr"),
		BindPort:          r.GetInt("bind_port"),
		KeepTunnelOpen:    r.GetBool("keep_tunnel_open"),
		FallbackTo:        r.GetString("fallback_to"),
		FallbackTimeoutMs: r.GetInt("fallback_timeout_ms"),
		Transport:         decodeJSONMap(r, "transport"),
		Description:       r.GetString("description"),
		Enabled:           r.GetBool("enabled"),
		Published:         av != nil,
		PendingAction:     pendingAction,
		UnsupportedReason: visitorUnsupportedReason(r.GetString("visitor_type"), r.GetString("bind_addr")),
		Created:           r.GetString("created"),
		Updated:           r.GetString("updated"),
	}, nil
}
