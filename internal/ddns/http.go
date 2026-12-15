package ddns

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/httperr"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册 DDNS 全部 HTTP 接口（读需登录，写需 admin）。
// 严格遵循 Q2 约定：dns_records 不提供直接 POST/PUT/DELETE，全部变更走 plan → apply；
// 仅保留 PATCH /api/ddns/records/{id} 且只允许修改 enabled 字段。
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	se.Router.GET("/api/ddns/meta", s.handleMeta).Bind(auth.RequireUser())

	// DNS 服务商
	se.Router.GET("/api/ddns/providers", s.handleListProviders).Bind(auth.RequireUser())
	se.Router.POST("/api/ddns/providers", s.handleCreateProvider).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.PUT("/api/ddns/providers/{id}", s.handleUpdateProvider).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.DELETE("/api/ddns/providers/{id}", s.handleDeleteProvider).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.POST("/api/ddns/providers/{id}/validate", s.handleValidateProvider).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.GET("/api/ddns/providers/{id}/zones", s.handleListProviderZones).Bind(auth.RequireRole(auth.RoleAdmin))

	// 仅在显式开启 fake DNS（--dev 或 OHMYNET_ENABLE_FAKE_DNS=1）时注册 admin 调试接口（M3d A1）。
	if s.FakeProviderEnabled() {
		s.logger.Warn("FAKE DNS DEBUG ENDPOINTS ENABLED (/api/ddns/fake/*) — for dev/test environments only; do NOT enable in production")
		se.Router.GET("/api/ddns/fake/records", s.handleFakeListRecords).Bind(auth.RequireRole(auth.RoleAdmin))
		se.Router.PUT("/api/ddns/fake/fault", s.handleFakeSetFault).Bind(auth.RequireRole(auth.RoleAdmin))
		se.Router.DELETE("/api/ddns/fake/fault", s.handleFakeClearFault).Bind(auth.RequireRole(auth.RoleAdmin))
	}

	// IP 来源
	se.Router.GET("/api/ddns/ip-sources", s.handleListIPSources).Bind(auth.RequireUser())
	se.Router.POST("/api/ddns/ip-sources", s.handleCreateIPSource).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.PUT("/api/ddns/ip-sources/{id}", s.handleUpdateIPSource).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.DELETE("/api/ddns/ip-sources/{id}", s.handleDeleteIPSource).Bind(auth.RequireRole(auth.RoleAdmin))

	// DDNS 记录（读 + 仅修改 enabled 的 PATCH + Plan/Apply + 立即同步）
	se.Router.GET("/api/ddns/records", s.handleListRecords).Bind(auth.RequireUser())
	se.Router.GET("/api/ddns/records/{id}", s.handleGetRecord).Bind(auth.RequireUser())
	se.Router.PATCH("/api/ddns/records/{id}", s.handlePatchRecordEnabled).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.POST("/api/ddns/records/plan", s.handleCreateRecordPlan).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.POST("/api/ddns/records/{id}/plan", s.handleRecordPlan).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.POST("/api/ddns/plans/{id}/apply", s.handleApplyPlan).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.POST("/api/ddns/records/{id}/sync", s.handleSyncRecord).Bind(auth.RequireRole(auth.RoleAdmin))
}

func (s *Service) handleMeta(e *core.RequestEvent) error {
	return e.JSON(http.StatusOK, map[string]any{
		"fake_provider_enabled": s.FakeProviderEnabled(),
		"provider_types":        s.SupportedProviderTypes(),
		"ip_source_kinds": []string{
			ipsource.KindInterface,
			ipsource.KindUPnPWAN,
			ipsource.KindHTTPEcho,
			ipsource.KindNeighbor,
			ipsource.KindStatic,
		},
	})
}

func (s *Service) handleListProviders(e *core.RequestEvent) error {
	items, err := s.ListProviders(e.Request.Context())
	if err != nil {
		return e.InternalServerError("failed to list dns providers", err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateProvider(e *core.RequestEvent) error {
	var in ProviderInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateProvider(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), in)
	if err != nil {
		return s.writeDDNSError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateProvider(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in ProviderInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.UpdateProvider(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, in)
	if err != nil {
		return s.writeDDNSError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteProvider(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	if err := s.DeleteProvider(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id); err != nil {
		return s.writeDDNSError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleValidateProvider(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	if err := s.ValidateProvider(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id); err != nil {
		if errors.Is(err, ErrNotFound) {
			return e.NotFoundError("dns provider not found", nil)
		}
		return e.JSON(http.StatusOK, map[string]any{
			"valid": false,
			"error": err.Error(),
		})
	}
	return e.JSON(http.StatusOK, map[string]any{
		"valid": true,
	})
}

func (s *Service) handleListProviderZones(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	zones, err := s.ListProviderZones(e.Request.Context(), id, true)
	if err != nil {
		return s.writeDDNSError(e, err)
	}
	if zones == nil {
		zones = []string{}
	}
	return e.JSON(http.StatusOK, map[string]any{
		"zones": zones,
	})
}

func (s *Service) handleFakeListRecords(e *core.RequestEvent) error {
	store := s.registry.FakeStore()
	if store == nil {
		return e.NotFoundError("fake dns is disabled", nil)
	}
	pid := strings.TrimSpace(e.Request.URL.Query().Get("provider_id"))
	if pid != "" {
		prov, err := s.GetProvider(e.Request.Context(), pid)
		if err != nil {
			return s.writeDDNSError(e, err)
		}
		if prov.Type != provider.TypeFake {
			return e.BadRequestError("fake debug endpoint only applies to fake DNS providers", nil)
		}
		return e.JSON(http.StatusOK, map[string]any{
			"provider_id": pid,
			"records":     store.Snapshot(pid),
		})
	}
	return e.JSON(http.StatusOK, map[string]any{
		"records_by_provider": store.SnapshotAll(),
	})
}

type fakeFaultRequest struct {
	ProviderID string `json:"provider_id"`
	Op         string `json:"op"`
	Error      string `json:"error"`
}

func (s *Service) handleFakeSetFault(e *core.RequestEvent) error {
	store := s.registry.FakeStore()
	if store == nil {
		return e.NotFoundError("fake dns is disabled", nil)
	}
	var req fakeFaultRequest
	if err := e.BindBody(&req); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	pid := strings.TrimSpace(req.ProviderID)
	if pid != "" {
		prov, err := s.GetProvider(e.Request.Context(), pid)
		if err != nil {
			return s.writeDDNSError(e, err)
		}
		if prov.Type != provider.TypeFake {
			return e.BadRequestError("fake fault injection only applies to fake DNS providers", nil)
		}
	}
	if err := store.SetFault(pid, req.Op, req.Error); err != nil {
		return e.BadRequestError(err.Error(), nil)
	}
	return e.JSON(http.StatusOK, map[string]any{
		"ok":          true,
		"provider_id": pid,
		"op":          req.Op,
	})
}

func (s *Service) handleFakeClearFault(e *core.RequestEvent) error {
	store := s.registry.FakeStore()
	if store == nil {
		return e.NotFoundError("fake dns is disabled", nil)
	}
	pid := strings.TrimSpace(e.Request.URL.Query().Get("provider_id"))
	if pid != "" {
		prov, err := s.GetProvider(e.Request.Context(), pid)
		if err != nil {
			return s.writeDDNSError(e, err)
		}
		if prov.Type != provider.TypeFake {
			return e.BadRequestError("fake fault injection only applies to fake DNS providers", nil)
		}
	}
	store.ClearFaults(pid)
	return e.JSON(http.StatusOK, map[string]any{
		"ok":          true,
		"provider_id": pid,
	})
}

func (s *Service) handleListIPSources(e *core.RequestEvent) error {
	items, err := s.ListIPSources()
	if err != nil {
		return e.InternalServerError("failed to list ip sources", err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateIPSource(e *core.RequestEvent) error {
	var in IPSourceInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateIPSource(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), in)
	if err != nil {
		return s.writeDDNSError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateIPSource(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in IPSourceInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.UpdateIPSource(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, in)
	if err != nil {
		return s.writeDDNSError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteIPSource(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	if err := s.DeleteIPSource(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id); err != nil {
		return s.writeDDNSError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleListRecords(e *core.RequestEvent) error {
	items, err := s.ListRecords()
	if err != nil {
		return e.InternalServerError("failed to list dns records", err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetRecord(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	item, err := s.GetRecord(id)
	if err != nil {
		return s.writeDDNSError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

// handlePatchRecordEnabled 仅允许修改 enabled 字段，body 中包含其他任何字段一律返回 400。
func (s *Service) handlePatchRecordEnabled(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	body, err := io.ReadAll(io.LimitReader(e.Request.Body, 4096))
	if err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil || len(raw) == 0 {
		return e.BadRequestError("request body must be a JSON object with only the \"enabled\" boolean field", nil)
	}
	if len(raw) != 1 {
		return e.BadRequestError("PATCH /api/ddns/records/{id} only allows modifying \"enabled\"", nil)
	}
	enabledRaw, ok := raw["enabled"]
	if !ok {
		return e.BadRequestError("PATCH /api/ddns/records/{id} only allows modifying \"enabled\"", nil)
	}
	var enabled bool
	if err := json.Unmarshal(enabledRaw, &enabled); err != nil {
		return e.BadRequestError("\"enabled\" must be a boolean", nil)
	}

	item, err := s.SetRecordEnabled(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, enabled)
	if err != nil {
		return s.writeDDNSError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleCreateRecordPlan(e *core.RequestEvent) error {
	var in RecordDraft
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	preview, err := s.PreviewCreatePlan(e.Request.Context(), auth.ActorFromEvent(e), in)
	if err != nil {
		return s.writeDDNSError(e, err)
	}
	return e.JSON(http.StatusOK, preview)
}

func (s *Service) handleRecordPlan(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var req RecordPlanRequest
	if e.Request.ContentLength != 0 {
		if err := e.BindBody(&req); err != nil && !errors.Is(err, io.EOF) {
			return e.BadRequestError("invalid request body", nil)
		}
	}
	preview, err := s.PreviewRecordPlan(e.Request.Context(), auth.ActorFromEvent(e), id, req)
	if err != nil {
		return s.writeDDNSError(e, err)
	}
	return e.JSON(http.StatusOK, preview)
}

func (s *Service) handleApplyPlan(e *core.RequestEvent) error {
	planID := e.Request.PathValue("id")
	resp, err := s.ApplyPlan(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), planID)
	if err != nil {
		if resp != nil && resp.LocalPersistFailed {
			return httperr.Write5xx(e, s.logger, http.StatusInternalServerError, "local_persist_failed", "remote DNS updated but local state persistence failed", err, map[string]any{
				"local_persist_failed": true,
				"manual_actions":       resp.ManualActions,
				"result":               resp.Result,
			})
		}
		return s.writeDDNSError(e, err)
	}
	return e.JSON(http.StatusOK, resp)
}

func (s *Service) handleSyncRecord(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	resp, err := s.SyncRecord(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id)
	if err != nil {
		return s.writeDDNSError(e, err)
	}
	return e.JSON(http.StatusOK, resp)
}

func (s *Service) writeDDNSError(e *core.RequestEvent, err error) error {
	var refErr *ReferenceError
	if errors.As(err, &refErr) {
		return e.JSON(http.StatusConflict, map[string]any{
			"code":                http.StatusConflict,
			"message":             refErr.Error(),
			"resource":            refErr.Resource,
			"referencing_records": refErr.Records,
		})
	}
	var ownerErr *OwnerConflictError
	if errors.As(err, &ownerErr) {
		return e.JSON(http.StatusConflict, map[string]any{
			"code":           http.StatusConflict,
			"reason":         "owner_conflict",
			"conflict_id":    ownerErr.ConflictID,
			"conflict_owner": ownerErr.ConflictOwner,
			"resource":       ownerErr.Resource,
			"message":        ownerErr.Error(),
		})
	}
	switch {
	case errors.Is(err, ErrNotFound):
		return e.NotFoundError(err.Error(), nil)
	case errors.Is(err, ErrPlanForbidden):
		return e.ForbiddenError(err.Error(), nil)
	case errors.Is(err, ErrOwnedByReadOnly):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"reason":  "owned_by_readonly",
			"message": err.Error(),
		})
	case errors.Is(err, ErrPlanExpired):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"reason":  "plan_expired",
			"message": err.Error(),
		})
	case errors.Is(err, ErrPlanAlreadyUsed):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"reason":  "plan_already_used",
			"message": err.Error(),
		})
	case errors.Is(err, ErrPlanLocalDrifted):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"reason":  "local_drifted",
			"message": err.Error(),
		})
	case errors.Is(err, ErrPlanDrifted):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"reason":  "remote_drifted",
			"message": err.Error(),
		})
	case errors.Is(err, ErrConflict):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": err.Error(),
		})
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ipsource.ErrInvalidConfig), errors.Is(err, ipsource.ErrInvalidPublicIP), errors.Is(err, provider.ErrUnsupportedProvider), errors.Is(err, provider.ErrInvalidCredential):
		return e.BadRequestError(err.Error(), nil)
	default:
		return httperr.WriteInternal(e, s.logger, err)
	}
}
