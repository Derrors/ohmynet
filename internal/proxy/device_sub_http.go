package proxy

import (
	"net/http"

	"github.com/Derrors/ohmynet/internal/core/auth"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/hook"
)

func (s *Service) registerDeviceSubRoutes(se *core.ServeEvent, userAuth, adminOnly *hook.Handler[*core.RequestEvent]) {
	instBase := "/api/proxy/instances/{id}"

	// 按设备订阅管理接口（全部仅限管理员，§6 #11）
	se.Router.GET(instBase+"/device-subscriptions", s.handleListDeviceSubscriptions).Bind(adminOnly)
	se.Router.POST(instBase+"/device-subscriptions", s.handleCreateDeviceSubscription).Bind(adminOnly)
	se.Router.PUT("/api/proxy/device-subscriptions/{subId}", s.handleUpdateDeviceSubscription).Bind(adminOnly)
	se.Router.DELETE("/api/proxy/device-subscriptions/{subId}", s.handleDeleteDeviceSubscription).Bind(adminOnly)
	se.Router.POST("/api/proxy/device-subscriptions/{subId}/rotate", s.handleRotateDeviceSubscription).Bind(adminOnly)
	se.Router.POST("/api/proxy/device-subscriptions/{subId}/preview", s.handlePreviewDeviceSubscription).Bind(adminOnly)

	// 设备页关联订阅摘要（仅含非敏感字段，已登录用户可读，§5）
	se.Router.GET("/api/proxy/devices/{deviceId}/subscriptions", s.handleListDeviceSubscriptionsByDevice).Bind(userAuth)
}

func (s *Service) handleListDeviceSubscriptions(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	res, err := s.ListDeviceSubscriptions(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	res.ViaIngress = s.isViaIngressRequest(e.Request)
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleCreateDeviceSubscription(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in DeviceSubscriptionInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	res, err := s.CreateDeviceSubscription(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, in)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusCreated, res)
}

func (s *Service) handleUpdateDeviceSubscription(e *core.RequestEvent) error {
	subID := e.Request.PathValue("subId")
	var in DeviceSubscriptionInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	res, err := s.UpdateDeviceSubscription(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), subID, in)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleDeleteDeviceSubscription(e *core.RequestEvent) error {
	subID := e.Request.PathValue("subId")
	if err := s.DeleteDeviceSubscription(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), subID); err != nil {
		return s.writeError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleRotateDeviceSubscription(e *core.RequestEvent) error {
	subID := e.Request.PathValue("subId")
	res, err := s.RotateDeviceSubscription(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), subID)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handlePreviewDeviceSubscription(e *core.RequestEvent) error {
	subID := e.Request.PathValue("subId")
	var override *DeviceSubscriptionPreviewInput
	if e.Request.ContentLength > 0 {
		var in DeviceSubscriptionPreviewInput
		if err := e.BindBody(&in); err != nil {
			return e.BadRequestError("invalid request body", nil)
		}
		override = &in
	}
	res, err := s.PreviewDeviceSubscription(e.Request.Context(), subID, override)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleListDeviceSubscriptionsByDevice(e *core.RequestEvent) error {
	deviceID := e.Request.PathValue("deviceId")
	items, err := s.ListDeviceSubscriptionsByDevice(e.Request.Context(), deviceID)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}
