package proxy

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/httperr"
	"github.com/Derrors/ohmynet/internal/core/reconcile"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册 M4a 代理配置接管的全部 HTTP API 路由（只读接口 RequireUser，写接口 RequireRole(admin)）。
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	userAuth := auth.RequireUser()
	adminOnly := auth.RequireRole(auth.RoleAdmin)

	// 公共辅助：规则语法校验与地域正则预设
	se.Router.POST("/api/proxy/rules/validate", s.handleValidateRule).Bind(userAuth)
	se.Router.GET("/api/proxy/region-presets", s.handleListRegionPresets).Bind(userAuth)

	instBase := "/api/proxy/instances/{id}"

	// 实例接管状态、模式切换与设置
	se.Router.GET(instBase+"/status", s.handleGetInstanceStatus).Bind(userAuth)
	se.Router.PUT(instBase+"/mode", s.handleSwitchProxyMode).Bind(adminOnly)
	se.Router.PUT(instBase+"/settings", s.handleUpdateInstanceSettings).Bind(adminOnly)

	// 导入与往返比较历史
	se.Router.POST(instBase+"/import", s.handleImportInstanceConfig).Bind(adminOnly)
	se.Router.GET(instBase+"/imports", s.handleListImports).Bind(userAuth)

	// 节点来源（订阅 / http 透传 / 本地只读文件）、刷新、快照与节点浏览
	se.Router.GET(instBase+"/sources", s.handleListSources).Bind(userAuth)
	se.Router.POST(instBase+"/sources", s.handleCreateSource).Bind(adminOnly)
	se.Router.PUT("/api/proxy/sources/{sourceId}", s.handleUpdateSource).Bind(adminOnly)
	se.Router.DELETE("/api/proxy/sources/{sourceId}", s.handleDeleteSource).Bind(adminOnly)
	se.Router.POST("/api/proxy/sources/{sourceId}/refresh", s.handleRefreshSource).Bind(adminOnly)
	se.Router.GET("/api/proxy/sources/{sourceId}/snapshots", s.handleListSourceSnapshots).Bind(userAuth)
	se.Router.GET("/api/proxy/sources/{sourceId}/nodes", s.handleListSourceNodes).Bind(userAuth)

	// 手动节点（脱敏浏览、加密存储）
	se.Router.GET(instBase+"/manual-nodes", s.handleListManualNodes).Bind(userAuth)
	se.Router.POST(instBase+"/manual-nodes", s.handleCreateManualNode).Bind(adminOnly)
	se.Router.PUT("/api/proxy/manual-nodes/{nodeId}", s.handleUpdateManualNode).Bind(adminOnly)
	se.Router.DELETE("/api/proxy/manual-nodes/{nodeId}", s.handleDeleteManualNode).Bind(adminOnly)

	// 策略组（列表、增删改、排序、成员预览）
	se.Router.GET(instBase+"/groups", s.handleListGroups).Bind(userAuth)
	se.Router.POST(instBase+"/groups", s.handleCreateGroup).Bind(adminOnly)
	se.Router.PUT("/api/proxy/groups/{groupId}", s.handleUpdateGroup).Bind(adminOnly)
	se.Router.DELETE("/api/proxy/groups/{groupId}", s.handleDeleteGroup).Bind(adminOnly)
	se.Router.PUT(instBase+"/groups/reorder", s.handleReorderGroups).Bind(adminOnly)
	se.Router.POST(instBase+"/groups/preview-members", s.handlePreviewGroupMembers).Bind(userAuth)

	// 规则提供者
	se.Router.GET(instBase+"/rule-providers", s.handleListRuleProviders).Bind(userAuth)
	se.Router.POST(instBase+"/rule-providers", s.handleCreateRuleProvider).Bind(adminOnly)
	se.Router.PUT("/api/proxy/rule-providers/{providerId}", s.handleUpdateRuleProvider).Bind(adminOnly)
	se.Router.DELETE("/api/proxy/rule-providers/{providerId}", s.handleDeleteRuleProvider).Bind(adminOnly)

	// 规则与只读托管块 rule_direct
	se.Router.GET(instBase+"/rules", s.handleListRules).Bind(userAuth)
	se.Router.POST(instBase+"/rules", s.handleCreateRule).Bind(adminOnly)
	se.Router.PUT("/api/proxy/rules/{ruleId}", s.handleUpdateRule).Bind(adminOnly)
	se.Router.DELETE("/api/proxy/rules/{ruleId}", s.handleDeleteRule).Bind(adminOnly)
	se.Router.PUT(instBase+"/rules/reorder", s.handleReorderRules).Bind(adminOnly)
	se.Router.GET(instBase+"/managed-rules", s.handleListManagedDirectRules).Bind(userAuth)

	// 预览、Apply、配置快照历史与回滚预览
	se.Router.POST(instBase+"/preview", s.handlePreviewApply).Bind(adminOnly)
	se.Router.POST(instBase+"/apply", s.handleApplyPlan).Bind(adminOnly)
	se.Router.GET(instBase+"/config-snapshots", s.handleListConfigSnapshots).Bind(userAuth)
	se.Router.POST(instBase+"/config-snapshots/{snapId}/preview-rollback", s.handlePreviewRollback).Bind(adminOnly)

	// M4b：运行时控制台与按设备订阅路由（D1/D2/D3/D4/D5/D7）
	s.registerConsoleRoutes(se, userAuth, adminOnly)
	s.registerDeviceSubRoutes(se, userAuth, adminOnly)
}

func (s *Service) handleValidateRule(e *core.RequestEvent) error {
	var body struct {
		Rule string `json:"rule"`
	}
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	parsed, err := ParseAndValidateRule(body.Rule)
	if err != nil {
		return e.JSON(http.StatusOK, map[string]any{
			"valid": false,
			"error": err.Error(),
		})
	}
	return e.JSON(http.StatusOK, map[string]any{
		"valid":  true,
		"parsed": parsed,
	})
}

func (s *Service) handleListRegionPresets(e *core.RequestEvent) error {
	return e.JSON(http.StatusOK, map[string]any{"items": RegionPresets})
}

func (s *Service) handleGetInstanceStatus(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	st, err := s.GetInstanceStatus(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, st)
}

func (s *Service) handleSwitchProxyMode(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var body struct {
		ProxyMode string `json:"proxy_mode"`
	}
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	st, err := s.SwitchProxyMode(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, body.ProxyMode)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, st)
}

func (s *Service) handleUpdateInstanceSettings(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var body InstanceSettingsInput
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	st, err := s.ApplyInstanceSettings(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, body)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, st)
}

func (s *Service) handleImportInstanceConfig(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var opts ImportOptions
	// 请求体允许为空（全部采用默认选项）
	if e.Request.ContentLength > 0 {
		if err := e.BindBody(&opts); err != nil {
			return e.BadRequestError("invalid request body", nil)
		}
	}
	rec, err := s.ImportInstanceConfig(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, opts)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, rec)
}

func (s *Service) handleListImports(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	items, err := s.ListImports(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleListSources(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	items, err := s.ListSources(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateSource(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in SourceInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateSource(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, in)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateSource(e *core.RequestEvent) error {
	sourceID := e.Request.PathValue("sourceId")
	var in SourceInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.UpdateSource(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), sourceID, in)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteSource(e *core.RequestEvent) error {
	sourceID := e.Request.PathValue("sourceId")
	if err := s.DeleteSource(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), sourceID); err != nil {
		return s.writeError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleRefreshSource(e *core.RequestEvent) error {
	sourceID := e.Request.PathValue("sourceId")
	res, err := s.RefreshSource(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), sourceID)
	if err != nil {
		if res != nil {
			status := s.statusForError(err)
			if status >= http.StatusInternalServerError {
				return httperr.Write5xx(e, s.logger, status, "proxy_refresh_failed", "subscription refresh failed", err, map[string]any{"result": res})
			}
			return s.write4xxWithExtra(e, status, err, map[string]any{"result": res})
		}
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleListSourceSnapshots(e *core.RequestEvent) error {
	sourceID := e.Request.PathValue("sourceId")
	items, err := s.ListSourceSnapshots(e.Request.Context(), sourceID)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleListSourceNodes(e *core.RequestEvent) error {
	sourceID := e.Request.PathValue("sourceId")
	items, err := s.ListSourceNodes(e.Request.Context(), sourceID)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleListManualNodes(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	items, err := s.ListManualNodes(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateManualNode(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in ManualNodeInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateManualNode(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, in)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateManualNode(e *core.RequestEvent) error {
	nodeID := e.Request.PathValue("nodeId")
	var in ManualNodeInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.UpdateManualNode(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), nodeID, in)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteManualNode(e *core.RequestEvent) error {
	nodeID := e.Request.PathValue("nodeId")
	if err := s.DeleteManualNode(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), nodeID); err != nil {
		return s.writeError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleListGroups(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	items, err := s.ListGroups(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateGroup(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in GroupInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateGroup(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, in)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateGroup(e *core.RequestEvent) error {
	groupID := e.Request.PathValue("groupId")
	var in GroupInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.UpdateGroup(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), groupID, in)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteGroup(e *core.RequestEvent) error {
	groupID := e.Request.PathValue("groupId")
	if err := s.DeleteGroup(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), groupID); err != nil {
		return s.writeError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleReorderGroups(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	if err := s.ReorderGroups(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, body.IDs); err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"ok": true})
}

func (s *Service) handlePreviewGroupMembers(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var body struct {
		Use           []string `json:"use"`
		Filter        string   `json:"filter"`
		ExcludeFilter string   `json:"exclude_filter"`
	}
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	members, err := s.PreviewGroupMembers(e.Request.Context(), id, body.Use, body.Filter, body.ExcludeFilter)
	if err != nil {
		return s.writeError(e, err)
	}
	if members == nil {
		members = []string{}
	}
	return e.JSON(http.StatusOK, map[string]any{"members": members, "count": len(members)})
}

func (s *Service) handleListRuleProviders(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	items, err := s.ListRuleProviders(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateRuleProvider(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in RuleProviderInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateRuleProvider(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, in)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateRuleProvider(e *core.RequestEvent) error {
	providerID := e.Request.PathValue("providerId")
	var in RuleProviderInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.UpdateRuleProvider(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), providerID, in)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteRuleProvider(e *core.RequestEvent) error {
	providerID := e.Request.PathValue("providerId")
	if err := s.DeleteRuleProvider(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), providerID); err != nil {
		return s.writeError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleListRules(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	items, err := s.ListRules(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateRule(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in RuleInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateRule(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, in)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateRule(e *core.RequestEvent) error {
	ruleID := e.Request.PathValue("ruleId")
	var in RuleInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.UpdateRule(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), ruleID, in)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteRule(e *core.RequestEvent) error {
	ruleID := e.Request.PathValue("ruleId")
	if err := s.DeleteRule(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), ruleID); err != nil {
		return s.writeError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleReorderRules(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	if err := s.ReorderRules(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, body.IDs); err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"ok": true})
}

func (s *Service) handleListManagedDirectRules(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	items, err := s.ListManagedDirectRules(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handlePreviewApply(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	preview, err := s.PreviewApply(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, preview)
}

func (s *Service) handleApplyPlan(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var body struct {
		PlanID string `json:"plan_id"`
	}
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	res, err := s.ApplyPlan(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, strings.TrimSpace(body.PlanID))
	if err != nil {
		if res != nil {
			status := s.statusForError(err)
			extra := map[string]any{"result": res}
			if code, params, ok := reconcile.ExtractCodedError(err); ok {
				extra["error_code"] = code
				if len(params) > 0 {
					extra["error_params"] = params
				}
			}
			if status >= http.StatusInternalServerError {
				return httperr.Write5xx(e, s.logger, status, "proxy_apply_failed", "proxy apply operation failed", err, extra)
			}
			return s.write4xxWithExtra(e, status, err, extra)
		}
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleListConfigSnapshots(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	items, err := s.ListConfigSnapshots(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handlePreviewRollback(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	snapID := e.Request.PathValue("snapId")
	var body struct {
		Scope string `json:"scope"`
	}
	if e.Request.ContentLength > 0 {
		if err := e.BindBody(&body); err != nil {
			return e.BadRequestError("invalid request body", nil)
		}
	}
	preview, err := s.PreviewRollback(e.Request.Context(), id, snapID, body.Scope)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, preview)
}

func (s *Service) statusForError(err error) int {
	switch {
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrInvalidInput),
		errors.Is(err, ErrForbiddenField),
		errors.Is(err, ErrCompileFailed),
		errors.Is(err, ErrUnsupportedFormat),
		errors.Is(err, ErrResponseTooLarge),
		errors.Is(err, ErrForbiddenSSRF),
		errors.Is(err, ErrHTTPSDowngrade),
		errors.Is(err, ErrTooManyRedirects):
		return http.StatusBadRequest
	case errors.Is(err, ErrConflict),
		errors.Is(err, ErrReadOnlyMode),
		errors.Is(err, ErrManageConfigRequired),
		errors.Is(err, ErrImportRequired),
		errors.Is(err, ErrExternalModification),
		errors.Is(err, ErrPlanExpired),
		errors.Is(err, ErrDeployedArtifactMissing):
		return http.StatusConflict
	case errors.Is(err, ErrRateLimited):
		return http.StatusTooManyRequests
	case errors.Is(err, ErrVerifyFailed),
		errors.Is(err, ErrUpstream):
		return http.StatusBadGateway
	case errors.Is(err, ErrConsoleUnavailable):
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

func (s *Service) writeError(e *core.RequestEvent, err error) error {
	status := s.statusForError(err)
	switch status {
	case http.StatusNotFound:
		return e.NotFoundError(err.Error(), nil)
	case http.StatusBadRequest:
		return e.BadRequestError(err.Error(), nil)
	case http.StatusTooManyRequests:
		var rlErr *RateLimitError
		retryAfter := 60
		if errors.As(err, &rlErr) && rlErr.RetryAfterSeconds > 0 {
			retryAfter = rlErr.RetryAfterSeconds
		}
		e.Response.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		return e.JSON(http.StatusTooManyRequests, map[string]any{
			"code":        http.StatusTooManyRequests,
			"message":     err.Error(),
			"retry_after": retryAfter,
		})
	case http.StatusConflict:
		body := map[string]any{
			"code":    http.StatusConflict,
			"message": err.Error(),
		}
		if code, params, ok := reconcile.ExtractCodedError(err); ok {
			body["error_code"] = code
			if len(params) > 0 {
				body["error_params"] = params
			}
		}
		return e.JSON(http.StatusConflict, body)
	case http.StatusBadGateway, http.StatusServiceUnavailable:
		var extra map[string]any
		if code, params, ok := reconcile.ExtractCodedError(err); ok {
			extra = map[string]any{"error_code": code}
			if len(params) > 0 {
				extra["error_params"] = params
			}
		}
		if status == http.StatusBadGateway {
			return httperr.Write5xx(e, s.logger, http.StatusBadGateway, httperr.CodeBadGateway, "upstream proxy operation failed", err, extra)
		}
		return httperr.Write5xx(e, s.logger, http.StatusServiceUnavailable, httperr.CodeServiceUnavailable, "proxy service temporarily unavailable", err, extra)
	default:
		return httperr.WriteInternal(e, s.logger, err)
	}
}

func (s *Service) write4xxWithExtra(e *core.RequestEvent, status int, err error, extra map[string]any) error {
	body := make(map[string]any, len(extra)+2)
	for k, v := range extra {
		body[k] = v
	}
	body["code"] = status
	body["message"] = err.Error()
	switch status {
	case http.StatusBadRequest:
		return e.JSON(http.StatusBadRequest, body)
	case http.StatusNotFound:
		return e.JSON(http.StatusNotFound, body)
	case http.StatusConflict:
		return e.JSON(http.StatusConflict, body)
	case http.StatusTooManyRequests:
		return e.JSON(http.StatusTooManyRequests, body)
	default:
		return httperr.WriteInternal(e, s.logger, err)
	}
}
