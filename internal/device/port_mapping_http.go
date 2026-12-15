package device

import (
	"net/http"

	"github.com/Derrors/ohmynet/internal/core/auth"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// registerPortMappingRoutes 注册 UPnP 端口映射管理 REST 路由（仅管理员，M6b §4）。
func (s *Service) registerPortMappingRoutes(se *core.ServeEvent) {
	adminOnly := auth.RequireRole(auth.RoleAdmin)

	se.Router.GET("/api/device/port-mapping/settings", s.handleGetPortMappingSettings).Bind(adminOnly)
	se.Router.PUT("/api/device/port-mapping/settings", s.handleUpdatePortMappingSettings).Bind(adminOnly)
	se.Router.GET("/api/device/port-mappings", s.handleListPortMappings).Bind(adminOnly)
	se.Router.POST("/api/device/port-mappings/scan-orphans", s.handleScanOrphanPortMappings).Bind(adminOnly)
}

func (s *Service) handleGetPortMappingSettings(e *core.RequestEvent) error {
	return e.JSON(http.StatusOK, s.GetPortMappingSettings())
}

func (s *Service) handleUpdatePortMappingSettings(e *core.RequestEvent) error {
	var in PortMappingSettingsUpdateInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	updated, err := s.UpdatePortMappingSettings(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), in)
	if err != nil {
		return s.writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, updated)
}

func (s *Service) handleListPortMappings(e *core.RequestEvent) error {
	items, err := s.ListManagedPortMappings(e.Request.Context())
	if err != nil {
		return s.writeDeviceError(e, err)
	}
	orphans, scannedAt := s.CachedRouterOrphanPortMappings()
	return e.JSON(http.StatusOK, map[string]any{
		"items":               items,
		"router_orphans":      orphans,
		"last_orphan_scan_at": scannedAt,
	})
}

func (s *Service) handleScanOrphanPortMappings(e *core.RequestEvent) error {
	res, err := s.ScanOrphanPortMappings(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), true)
	if err != nil {
		return s.writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}
