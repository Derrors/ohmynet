package tunnel

import (
	"context"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"
	"github.com/Derrors/ohmynet/migrations"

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
		out = append(out, s.recordToVisitorDTO(r))
	}
	return out, nil
}

// CreateVisitor 在指定服务器下新建一条访问者。
func (s *Service) CreateVisitor(ctx context.Context, actor, ip, serverID string, in VisitorInput) (*VisitorDTO, error) {
	srv, err := s.findServerRecord(serverID)
	if err != nil {
		return nil, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	norm, err := s.validateVisitorInput(ctx, srv.Id, "", in, enabled)
	if err != nil {
		return nil, err
	}

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPVisitors)
	if err != nil {
		return nil, err
	}
	rec := core.NewRecord(col)
	rec.Set("server", srv.Id)
	applyVisitorFields(rec, norm, enabled)
	rec.Set("owned_by", "")

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if err := ensureUniqueVisitorNameTx(txApp, srv.Id, norm.Name, ""); err != nil {
			return err
		}
		if err := checkVisitorConflicts(txApp, rec); err != nil {
			return err
		}
		return txApp.Save(rec)
	}); err != nil {
		return nil, mapSaveError(err, "visitor name already exists on this server")
	}

	if s.engine.IsRunning(srv.Id) {
		s.engine.RequestReload(srv.Id)
	}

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
	dto := s.recordToVisitorDTO(rec)
	return &dto, nil
}

// UpdateVisitor 更新单条访问者配置。
func (s *Service) UpdateVisitor(ctx context.Context, actor, ip, id string, in VisitorInput) (*VisitorDTO, error) {
	rec, err := s.findVisitorRecord(id)
	if err != nil {
		return nil, err
	}
	serverID := rec.GetString("server")
	enabled := rec.GetBool("enabled")
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	norm, err := s.validateVisitorInput(ctx, serverID, rec.Id, in, enabled)
	if err != nil {
		return nil, err
	}

	oldSecret := strings.TrimSpace(rec.GetString("secret_key"))
	applyVisitorFields(rec, norm, enabled)

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if err := ensureUniqueVisitorNameTx(txApp, serverID, norm.Name, rec.Id); err != nil {
			return err
		}
		if err := checkVisitorConflicts(txApp, rec); err != nil {
			return err
		}
		return txApp.Save(rec)
	}); err != nil {
		return nil, mapSaveError(err, "visitor name already exists on this server")
	}

	if oldSecret != "" && oldSecret != strings.TrimSpace(rec.GetString("secret_key")) {
		s.cleanupUnreferencedSecrets(ctx, actor, ip, []string{oldSecret})
	}

	if s.engine.IsRunning(serverID) {
		s.engine.RequestReload(serverID)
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
	dto := s.recordToVisitorDTO(rec)
	return &dto, nil
}

// DeleteVisitor 删除单条访问者（受 owned_by 保护）并级联清理不再被引用的关联密钥。
func (s *Service) DeleteVisitor(ctx context.Context, actor, ip, id string) error {
	rec, err := s.findVisitorRecord(id)
	if err != nil {
		return err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return fmt.Errorf("%w: owned by %q", ErrOwnedByReadOnly, owner)
	}
	serverID := rec.GetString("server")
	name := rec.GetString("name")
	secID := strings.TrimSpace(rec.GetString("secret_key"))

	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete frp visitor: %w", err)
	}
	if secID != "" {
		s.cleanupUnreferencedSecrets(ctx, actor, ip, []string{secID})
	}

	if s.engine.IsRunning(serverID) {
		s.engine.RequestReload(serverID)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.visitor.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"server_id": serverID,
			"name":      name,
		},
		IP: ip,
	})
	return nil
}

// BatchSetVisitorsEnabled 批量启用或禁用访问者（全事务校验端口冲突与 Q1 限制）。
func (s *Service) BatchSetVisitorsEnabled(ctx context.Context, actor, ip string, in BatchEnableInput) (*BatchEnableResult, error) {
	ids := dedupeNonEmpty(in.IDs)
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: ids is required", ErrInvalidInput)
	}

	affectedServers := make(map[string]struct{})
	updated := 0

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		for _, id := range ids {
			rec, err := txApp.FindRecordById(migrations.CollectionFRPVisitors, id)
			if err != nil {
				return fmt.Errorf("%w: visitor %s", ErrNotFound, id)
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
			if err := txApp.Save(rec); err != nil {
				return err
			}
			affectedServers[rec.GetString("server")] = struct{}{}
			updated++
		}
		return nil
	}); err != nil {
		return nil, err
	}

	for srvID := range affectedServers {
		if s.engine.IsRunning(srvID) {
			s.engine.RequestReload(srvID)
		}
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
		if err != nil || target.GetString("server") != serverID {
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
	rec, err := s.app.FindRecordById(migrations.CollectionFRPVisitors, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) listVisitorRecords(serverID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPVisitors)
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
	recs, err := txApp.FindAllRecords(migrations.CollectionFRPVisitors, exprs...)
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

func (s *Service) recordToVisitorDTO(r *core.Record) VisitorDTO {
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
		OwnedBy:           r.GetString("owned_by"),
		UnsupportedReason: visitorUnsupportedReason(r.GetString("visitor_type"), r.GetString("bind_addr")),
		Created:           r.GetString("created"),
		Updated:           r.GetString("updated"),
	}
}
