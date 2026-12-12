package device

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/Derrors/ohmynet/internal/core/auth"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册 /api/devices REST 路由：读接口需登录，写接口仅管理员。
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	userAuth := auth.RequireUser()
	adminOnly := auth.RequireRole(auth.RoleAdmin)

	se.Router.GET("/api/devices", s.handleList).Bind(userAuth)
	se.Router.GET("/api/devices/topology", s.handleTopology).Bind(userAuth)
	se.Router.GET("/api/devices/discovery/ignored-macs", s.handleListIgnoredMACs).Bind(userAuth)
	se.Router.POST("/api/devices/discovery/ignored-macs", s.handleIgnoreMAC).Bind(adminOnly)
	se.Router.DELETE("/api/devices/discovery/ignored-macs/{id}", s.handleUnignoreMAC).Bind(adminOnly)

	se.Router.GET("/api/devices/discovery/settings", s.handleGetDiscoverySettings).Bind(adminOnly)
	se.Router.PUT("/api/devices/discovery/settings", s.handleUpdateDiscoverySettings).Bind(adminOnly)
	// S4：发现运行状态包含配置、网卡名与源错误明细，收紧为管理员专用。
	se.Router.GET("/api/devices/discovery/status", s.handleGetDiscoveryStatus).Bind(adminOnly)
	se.Router.POST("/api/devices/discovery/run", s.handleRunDiscovery).Bind(adminOnly)

	se.Router.GET("/api/devices/{id}", s.handleGet).Bind(userAuth)
	se.Router.GET("/api/devices/{id}/observations", s.handleListObservations).Bind(userAuth)
	se.Router.POST("/api/devices", s.handleCreate).Bind(adminOnly)
	se.Router.PUT("/api/devices/{id}", s.handleUpdate).Bind(adminOnly)
	se.Router.PATCH("/api/devices/{id}", s.handleUpdate).Bind(adminOnly)
	se.Router.DELETE("/api/devices/{id}", s.handleDelete).Bind(adminOnly)

	se.Router.POST("/api/devices/{id}/confirm", s.handleConfirm).Bind(adminOnly)
	se.Router.POST("/api/devices/{id}/merge", s.handleMerge).Bind(adminOnly)
	se.Router.POST("/api/devices/{id}/ignore", s.handleIgnoreDevice).Bind(adminOnly)

	se.Router.PUT("/api/devices/{id}/adapter", s.handleConfigureAdapter).Bind(adminOnly)
	se.Router.DELETE("/api/devices/{id}/adapter", s.handleDetachAdapter).Bind(adminOnly)
	se.Router.POST("/api/devices/{id}/adapter/refresh", s.handleRefreshAdapter).Bind(adminOnly)

	// M6b UPnP 端口映射管理路由（仅管理员，§4）。
	se.Router.GET("/api/device/port-mapping/settings", s.handleGetPortMappingSettings).Bind(adminOnly)
	se.Router.PUT("/api/device/port-mapping/settings", s.handleUpdatePortMappingSettings).Bind(adminOnly)
	se.Router.GET("/api/device/port-mappings", s.handleListPortMappings).Bind(adminOnly)
	se.Router.POST("/api/device/port-mappings/scan-orphans", s.handleScanOrphanPortMappings).Bind(adminOnly)
}

func (s *Service) handleList(e *core.RequestEvent) error {
	items, err := s.List(e.Request.Context())
	if err != nil {
		return writeDeviceError(e, err)
	}
	if !isAdminRequest(e) {
		for i := range items {
			redactAdapterConfigForViewer(&items[i])
		}
	}
	kinds := append([]string(nil), AllowedKinds...)
	return e.JSON(http.StatusOK, map[string]any{
		"items":                 items,
		"allowed_kinds":         kinds,
		"unmatched_traffic_ips": s.UnmatchedTrafficIPs(),
	})
}

func (s *Service) handleGet(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	item, err := s.Get(e.Request.Context(), id)
	if err != nil {
		return writeDeviceError(e, err)
	}
	if !isAdminRequest(e) {
		redactAdapterConfigForViewer(item)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleListObservations(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	limit := 50
	if raw := e.Request.URL.Query().Get("limit"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}
	items, err := s.ListObservations(e.Request.Context(), id, limit)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{
		"items": items,
	})
}

func (s *Service) handleCreate(e *core.RequestEvent) error {
	var in CreateInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.Create(e.Request.Context(), actorID(e), e.RealIP(), in)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdate(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in UpdateInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.Update(e.Request.Context(), actorID(e), e.RealIP(), id, in)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDelete(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	if err := s.Delete(e.Request.Context(), actorID(e), e.RealIP(), id); err != nil {
		return writeDeviceError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleConfirm(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in ConfirmInput
	if e.Request.ContentLength > 0 {
		if err := e.BindBody(&in); err != nil {
			return e.BadRequestError("invalid request body", nil)
		}
	}
	item, err := s.Confirm(e.Request.Context(), actorID(e), e.RealIP(), id, in)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleMerge(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in MergeDeviceInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.MergeInto(e.Request.Context(), actorID(e), e.RealIP(), id, in.TargetDeviceID)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleIgnoreDevice(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in IgnoreInput
	if e.Request.ContentLength > 0 {
		if err := e.BindBody(&in); err != nil {
			return e.BadRequestError("invalid request body", nil)
		}
	}
	item, err := s.IgnoreDevice(e.Request.Context(), actorID(e), e.RealIP(), id, in.Note)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleListIgnoredMACs(e *core.RequestEvent) error {
	items, err := s.ListIgnoredMACs(e.Request.Context())
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{
		"items": items,
	})
}

func (s *Service) handleIgnoreMAC(e *core.RequestEvent) error {
	var in IgnoreMACInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.IgnoreMAC(e.Request.Context(), actorID(e), e.RealIP(), in)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUnignoreMAC(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	if err := s.UnignoreMAC(e.Request.Context(), actorID(e), e.RealIP(), id); err != nil {
		return writeDeviceError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleGetDiscoverySettings(e *core.RequestEvent) error {
	return e.JSON(http.StatusOK, s.GetDiscoverySettings())
}

func (s *Service) handleUpdateDiscoverySettings(e *core.RequestEvent) error {
	var in DiscoverySettings
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	saved, err := s.UpdateDiscoverySettings(e.Request.Context(), actorID(e), e.RealIP(), in)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, saved)
}

func (s *Service) handleGetDiscoveryStatus(e *core.RequestEvent) error {
	return e.JSON(http.StatusOK, s.GetDiscoveryStatus())
}

func (s *Service) handleRunDiscovery(e *core.RequestEvent) error {
	sum, err := s.RunDiscoveryNow(e.Request.Context(), actorID(e), e.RealIP())
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, sum)
}

func (s *Service) handleConfigureAdapter(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in ONTAdapterConfigInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	dto, err := s.ConfigureONTAdapter(e.Request.Context(), actorID(e), e.RealIP(), id, in)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, dto)
}

func (s *Service) handleDetachAdapter(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	dto, err := s.DetachONTAdapter(e.Request.Context(), actorID(e), e.RealIP(), id)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, dto)
}

func (s *Service) handleRefreshAdapter(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	status, cached, err := s.RefreshONTAdapter(e.Request.Context(), actorID(e), e.RealIP(), id, true)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{
		"status": status,
		"cached": cached,
	})
}

func (s *Service) handleTopology(e *core.RequestEvent) error {
	topo, err := s.BuildTopology(e.Request.Context())
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, topo)
}

func (s *Service) handleGetPortMappingSettings(e *core.RequestEvent) error {
	return e.JSON(http.StatusOK, s.GetPortMappingSettings())
}

func (s *Service) handleUpdatePortMappingSettings(e *core.RequestEvent) error {
	var in PortMappingSettingsUpdateInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	updated, err := s.UpdatePortMappingSettings(e.Request.Context(), actorID(e), e.RealIP(), in)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, updated)
}

func (s *Service) handleListPortMappings(e *core.RequestEvent) error {
	items, err := s.ListManagedPortMappings(e.Request.Context())
	if err != nil {
		return writeDeviceError(e, err)
	}
	orphans, scannedAt := s.CachedRouterOrphanPortMappings()
	return e.JSON(http.StatusOK, map[string]any{
		"items":               items,
		"router_orphans":      orphans,
		"last_orphan_scan_at": scannedAt,
	})
}

func (s *Service) handleScanOrphanPortMappings(e *core.RequestEvent) error {
	res, err := s.ScanOrphanPortMappings(e.Request.Context(), actorID(e), e.RealIP(), true)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func actorID(e *core.RequestEvent) string {
	if e.Auth != nil {
		return e.Auth.Id
	}
	return "unknown"
}

func isAdminRequest(e *core.RequestEvent) bool {
	return e != nil && e.Auth != nil && e.Auth.GetString("role") == auth.RoleAdmin
}

// redactAdapterConfigForViewer 按 S9 与 review-ont-1 #4 对非管理员隐藏光猫管理地址、账号与角色，仅保留只读状态与开关信息。
func redactAdapterConfigForViewer(d *DeviceDTO) {
	if d == nil || d.AdapterConfig == nil {
		return
	}
	cp := *d.AdapterConfig
	cp.Address = ""
	cp.Username = ""
	cp.AccountType = ""
	d.AdapterConfig = &cp
}

func writeDeviceError(e *core.RequestEvent, err error) error {
	var pme *PortMappingError
	if errors.As(err, &pme) {
		status := http.StatusConflict
		if pme.ReasonCode == ReasonPortMappingDisabled {
			status = http.StatusConflict
		}
		return e.JSON(status, map[string]any{
			"code":        status,
			"reason_code": pme.ReasonCode,
			"message":     pme.Error(),
		})
	}
	switch {
	case errors.Is(err, ErrNotFound):
		return e.NotFoundError(err.Error(), nil)
	case errors.Is(err, ErrOrphanScanRateLimited):
		return e.JSON(http.StatusTooManyRequests, map[string]any{
			"code":    http.StatusTooManyRequests,
			"message": err.Error(),
		})
	case errors.Is(err, ErrConflict), errors.Is(err, ErrDiscoveryDisabled), errors.Is(err, ErrPortMappingDisabled):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": err.Error(),
		})
	case errors.Is(err, ErrInvalidInput):
		return e.BadRequestError(err.Error(), nil)
	default:
		return e.InternalServerError(err.Error(), nil)
	}
}
