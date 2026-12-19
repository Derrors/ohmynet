// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/stats/stats.controller.ts
package traffic

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/httperr"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册所有 /api/traffic/* 查询、实时推送与管理接口。
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	userAuth := auth.RequireUser()
	adminOnly := auth.RequireRole(auth.RoleAdmin)

	// 汇总与分页维度查询（登录用户只读）
	se.Router.GET("/api/traffic/summary", s.handleSummary).Bind(userAuth)
	se.Router.GET("/api/traffic/global", s.handleGlobal).Bind(userAuth)

	se.Router.GET("/api/traffic/domains", s.handleDomains).Bind(userAuth)
	se.Router.GET("/api/traffic/domains/proxy-stats", s.handleDomainProxyStats).Bind(userAuth)
	se.Router.GET("/api/traffic/domains/ip-details", s.handleDomainIPDetails).Bind(userAuth)

	se.Router.GET("/api/traffic/ips", s.handleIPs).Bind(userAuth)
	se.Router.GET("/api/traffic/ips/proxy-stats", s.handleIPProxyStats).Bind(userAuth)
	se.Router.GET("/api/traffic/ips/domain-details", s.handleIPDomainDetails).Bind(userAuth)

	se.Router.GET("/api/traffic/proxies", s.handleProxies).Bind(userAuth)
	se.Router.GET("/api/traffic/proxies/domains", s.handleProxyDomains).Bind(userAuth)
	se.Router.GET("/api/traffic/proxies/ips", s.handleProxyIPs).Bind(userAuth)

	se.Router.GET("/api/traffic/rules", s.handleRules).Bind(userAuth)
	se.Router.GET("/api/traffic/rules/domains", s.handleRuleDomains).Bind(userAuth)
	se.Router.GET("/api/traffic/rules/ips", s.handleRuleIPs).Bind(userAuth)
	se.Router.GET("/api/traffic/rules/domains/proxy-stats", s.handleRuleDomainProxyStats).Bind(userAuth)
	se.Router.GET("/api/traffic/rules/domains/ip-details", s.handleRuleDomainIPDetails).Bind(userAuth)
	se.Router.GET("/api/traffic/rules/ips/proxy-stats", s.handleRuleIPProxyStats).Bind(userAuth)
	se.Router.GET("/api/traffic/rules/ips/domain-details", s.handleRuleIPDomainDetails).Bind(userAuth)
	se.Router.GET("/api/traffic/rules/chain-flow", s.handleRuleChainFlow).Bind(userAuth)
	se.Router.GET("/api/traffic/rules/chain-flow-all", s.handleAllRuleChainFlows).Bind(userAuth)
	se.Router.GET("/api/traffic/rule-proxy-map", s.handleRuleProxyMap).Bind(userAuth)

	se.Router.GET("/api/traffic/countries", s.handleCountries).Bind(userAuth)
	se.Router.GET("/api/traffic/devices", s.handleDevices).Bind(userAuth)
	se.Router.GET("/api/traffic/devices/domains", s.handleDeviceDomains).Bind(userAuth)
	se.Router.GET("/api/traffic/devices/ips", s.handleDeviceIPs).Bind(userAuth)

	se.Router.GET("/api/traffic/hourly", s.handleHourly).Bind(userAuth)
	se.Router.GET("/api/traffic/trend", s.handleTrend).Bind(userAuth)
	se.Router.GET("/api/traffic/trend/aggregated", s.handleTrendAggregated).Bind(userAuth)

	// 入站流量只读查询接口（仅 GET，RequireUser 与现有 /api/traffic/* 只读查询一致；无任何写方法）
	se.Router.GET("/api/traffic/inbound/summary", s.handleInboundSummary).Bind(userAuth)
	se.Router.GET("/api/traffic/inbound/trend", s.handleInboundTrend).Bind(userAuth)
	se.Router.GET("/api/traffic/inbound/routes", s.handleInboundRoutes).Bind(userAuth)
	se.Router.GET("/api/traffic/inbound/exposures", s.handleInboundExposures).Bind(userAuth)
	se.Router.GET("/api/traffic/inbound/tunnels", s.handleInboundTunnels).Bind(userAuth)

	// 网站图标代理与只读状态（RequireUser；默认关闭，开启后仅由后端经 netx 代理所选服务商）
	se.Router.GET("/api/traffic/favicon/config", s.handleGetFaviconConfig).Bind(userAuth)
	se.Router.GET("/api/traffic/favicon", s.handleGetFavicon).Bind(userAuth)

	// 实时 WebSocket 一次性票据签发（登录用户）与握手入口（票据 + 同源校验）
	se.Router.POST("/api/traffic/ws-ticket", s.handleIssueWSTicket).Bind(userAuth)
	se.Router.GET("/api/traffic/ws", s.handleWSUpgrade)

	// 管理接口（仅 admin）
	se.Router.GET("/api/traffic/settings", s.handleGetSettings).Bind(adminOnly)
	se.Router.PUT("/api/traffic/settings", s.handleUpdateSettings).Bind(adminOnly)
	se.Router.POST("/api/traffic/geoip/download", s.handleDownloadGeoIP).Bind(adminOnly)
	se.Router.GET("/api/traffic/status", s.handleStatus).Bind(adminOnly)
}

func parseRangeAndInstance(e *core.RequestEvent, s *Service) (*mihomo.InstanceDTO, query.TimeRange, error) {
	q := e.Request.URL.Query()
	tr, err := query.ParseTimeRange(q.Get("start"), q.Get("end"))
	if err != nil {
		return nil, query.TimeRange{}, e.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
	inst, err := s.ResolveInstance(e.Request.Context(), q.Get("instance"))
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) {
			return nil, query.TimeRange{}, e.JSON(http.StatusNotFound, map[string]string{"error": "No instance specified or active"})
		}
		return nil, query.TimeRange{}, httperr.WriteInternal(e, s.logger, err)
	}
	return inst, tr, nil
}

func parseQueryLimit(raw string, fallback, maxVal int) int {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fallback
	}
	v, err := strconv.Atoi(s)
	if err != nil || v <= 0 {
		return fallback
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

func parseQueryOffset(raw string) int {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func (s *Service) handleSummary(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	res, err := s.GetSummary(e.Request.Context(), inst, tr)
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleGlobal(e *core.RequestEvent) error {
	res, err := s.GetGlobalSummary(e.Request.Context())
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleDomains(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	ownOnly := strings.EqualFold(strings.TrimSpace(q.Get("own_service")), "true") || strings.TrimSpace(q.Get("own_service")) == "1"
	res, err := s.GetDomainsPaginated(e.Request.Context(), inst.ID, tr, realtime.PageOptions{
		Offset:         parseQueryOffset(q.Get("offset")),
		Limit:          parseQueryLimit(q.Get("limit"), 50, 200),
		SortBy:         q.Get("sortBy"),
		SortOrder:      q.Get("sortOrder"),
		Search:         q.Get("search"),
		OwnServiceOnly: ownOnly,
	})
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleDomainProxyStats(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	domain := strings.TrimSpace(q.Get("domain"))
	if domain == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "Domain parameter is required"})
	}
	res, err := s.repo.GetDomainProxyStats(e.Request.Context(), inst.ID, domain, tr.Start, tr.End, q.Get("sourceIP"), q.Get("sourceChain"))
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleDomainIPDetails(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	domain := strings.TrimSpace(q.Get("domain"))
	if domain == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "Domain parameter is required"})
	}
	limit := parseQueryLimit(q.Get("limit"), 100, 2000)
	res, err := s.repo.GetDomainIPDetails(e.Request.Context(), inst.ID, domain, tr.Start, tr.End, limit, q.Get("sourceIP"), q.Get("sourceChain"))
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleIPs(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	res, err := s.GetIPsPaginated(e.Request.Context(), inst.ID, tr, realtime.PageOptions{
		Offset:    parseQueryOffset(q.Get("offset")),
		Limit:     parseQueryLimit(q.Get("limit"), 50, 200),
		SortBy:    q.Get("sortBy"),
		SortOrder: q.Get("sortOrder"),
		Search:    q.Get("search"),
	})
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleIPProxyStats(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	ip := strings.TrimSpace(q.Get("ip"))
	if ip == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "IP parameter is required"})
	}
	res, err := s.repo.GetIPProxyStats(e.Request.Context(), inst.ID, ip, tr.Start, tr.End, q.Get("sourceIP"), q.Get("sourceChain"))
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleIPDomainDetails(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	ip := strings.TrimSpace(q.Get("ip"))
	if ip == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "IP parameter is required"})
	}
	limit := parseQueryLimit(q.Get("limit"), 100, 2000)
	res, err := s.repo.GetIPDomainDetails(e.Request.Context(), inst.ID, ip, tr.Start, tr.End, limit, q.Get("sourceIP"), q.Get("sourceChain"))
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleProxies(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	res, err := s.GetProxyStats(e.Request.Context(), inst.ID, tr)
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleProxyDomains(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	chain := strings.TrimSpace(q.Get("chain"))
	if chain == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "Chain parameter is required"})
	}
	res, err := s.GetProxyDomains(e.Request.Context(), inst.ID, chain, tr, parseQueryLimit(q.Get("limit"), 5000, 20000))
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleProxyIPs(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	chain := strings.TrimSpace(q.Get("chain"))
	if chain == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "Chain parameter is required"})
	}
	res, err := s.GetProxyIPs(e.Request.Context(), inst.ID, chain, tr, parseQueryLimit(q.Get("limit"), 5000, 20000))
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleRules(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	res, err := s.GetRuleStats(e.Request.Context(), inst.ID, tr)
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleRuleDomains(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	rule := strings.TrimSpace(q.Get("rule"))
	if rule == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "Rule parameter is required"})
	}
	res, err := s.GetRuleDomains(e.Request.Context(), inst.ID, rule, tr, parseQueryLimit(q.Get("limit"), 5000, 20000))
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleRuleIPs(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	rule := strings.TrimSpace(q.Get("rule"))
	if rule == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "Rule parameter is required"})
	}
	res, err := s.GetRuleIPs(e.Request.Context(), inst.ID, rule, tr, parseQueryLimit(q.Get("limit"), 5000, 20000))
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleRuleDomainProxyStats(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	rule, domain := strings.TrimSpace(q.Get("rule")), strings.TrimSpace(q.Get("domain"))
	if rule == "" || domain == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "Rule and domain parameters are required"})
	}
	res, err := s.repo.GetRuleDomainProxyStats(e.Request.Context(), inst.ID, rule, domain, tr.Start, tr.End)
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleRuleDomainIPDetails(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	rule, domain := strings.TrimSpace(q.Get("rule")), strings.TrimSpace(q.Get("domain"))
	if rule == "" || domain == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "Rule and domain parameters are required"})
	}
	res, err := s.repo.GetRuleDomainIPDetails(e.Request.Context(), inst.ID, rule, domain, tr.Start, tr.End, parseQueryLimit(q.Get("limit"), 100, 2000))
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleRuleIPProxyStats(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	rule, ip := strings.TrimSpace(q.Get("rule")), strings.TrimSpace(q.Get("ip"))
	if rule == "" || ip == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "Rule and IP parameters are required"})
	}
	res, err := s.repo.GetRuleIPProxyStats(e.Request.Context(), inst.ID, rule, ip, tr.Start, tr.End)
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleRuleIPDomainDetails(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	rule, ip := strings.TrimSpace(q.Get("rule")), strings.TrimSpace(q.Get("ip"))
	if rule == "" || ip == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "Rule and IP parameters are required"})
	}
	res, err := s.repo.GetRuleIPDomainDetails(e.Request.Context(), inst.ID, rule, ip, tr.Start, tr.End, parseQueryLimit(q.Get("limit"), 100, 2000))
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleRuleChainFlow(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	rule := strings.TrimSpace(e.Request.URL.Query().Get("rule"))
	if rule == "" {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "Rule parameter is required"})
	}
	res, err := s.GetRuleChainFlow(e.Request.Context(), inst.ID, rule, tr)
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleAllRuleChainFlows(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	res, err := s.GetAllRuleChainFlows(e.Request.Context(), inst.ID, tr)
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleRuleProxyMap(e *core.RequestEvent) error {
	inst, err := s.ResolveInstance(e.Request.Context(), e.Request.URL.Query().Get("instance"))
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) {
			return e.JSON(http.StatusNotFound, map[string]string{"error": "No instance specified or active"})
		}
		return httperr.WriteInternal(e, s.logger, err)
	}
	res, err := s.repo.GetRuleProxyMap(e.Request.Context(), inst.ID)
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleCountries(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	limit := parseQueryLimit(e.Request.URL.Query().Get("limit"), 50, 2000)
	res, err := s.GetCountryStats(e.Request.Context(), inst.ID, tr, limit)
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleDevices(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	limit := parseQueryLimit(e.Request.URL.Query().Get("limit"), 50, 2000)
	res, err := s.GetDeviceStats(e.Request.Context(), inst.ID, tr, limit)
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleDeviceDomains(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	res, err := s.GetDeviceDomains(e.Request.Context(), inst.ID, q.Get("sourceIP"), tr, parseQueryLimit(q.Get("limit"), 5000, 20000))
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleDeviceIPs(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	res, err := s.GetDeviceIPs(e.Request.Context(), inst.ID, q.Get("sourceIP"), tr, parseQueryLimit(q.Get("limit"), 5000, 20000))
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleHourly(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	hours := parseQueryLimit(e.Request.URL.Query().Get("hours"), 24, 24*30)
	res, err := s.GetHourlyStats(e.Request.Context(), inst.ID, tr, hours)
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleTrend(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	minutes := parseQueryLimit(e.Request.URL.Query().Get("minutes"), 30, 60*24*7)
	res, err := s.GetTrafficTrend(e.Request.Context(), inst.ID, tr, minutes)
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleTrendAggregated(e *core.RequestEvent) error {
	inst, tr, doneErr := parseRangeAndInstance(e, s)
	if inst == nil {
		return doneErr
	}
	q := e.Request.URL.Query()
	minutes := parseQueryLimit(q.Get("minutes"), 30, 60*24*7)
	bucket := parseQueryLimit(q.Get("bucketMinutes"), 1, 24*60)
	tzOffset := ParseTZOffsetMinutes(q.Get("tzOffsetMinutes"))
	res, err := s.GetTrafficTrendAggregated(e.Request.Context(), inst.ID, tr, minutes, bucket, tzOffset)
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleGetFaviconConfig(e *core.RequestEvent) error {
	return e.JSON(http.StatusOK, s.GetFaviconConfig())
}

func (s *Service) handleGetFavicon(e *core.RequestEvent) error {
	q := e.Request.URL.Query()
	domain := q.Get("domain")
	expectedProvider := q.Get("provider")
	res, err := s.fetchFavicon(e.Request.Context(), domain, expectedProvider)
	if err != nil {
		switch {
		case errors.Is(err, ErrFaviconDisabled):
			return e.JSON(http.StatusForbidden, map[string]string{"error": err.Error()})
		case errors.Is(err, ErrFaviconProviderMismatch):
			effective := ""
			var mismatchErr *FaviconProviderMismatchError
			if errors.As(err, &mismatchErr) {
				effective = mismatchErr.EffectiveProvider
			}
			e.Response.Header().Set("Cache-Control", "no-store")
			return e.JSON(http.StatusConflict, map[string]string{
				"error":    err.Error(),
				"code":     "favicon_provider_mismatch",
				"provider": effective,
			})
		case errors.Is(err, ErrFaviconInvalidDomain):
			return e.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		case errors.Is(err, ErrFaviconRateLimited):
			retryAfter := 60
			var rlErr *FaviconRateLimitError
			if errors.As(err, &rlErr) && rlErr.RetryAfterSeconds > 0 {
				retryAfter = rlErr.RetryAfterSeconds
			}
			e.Response.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			return e.JSON(http.StatusTooManyRequests, map[string]string{"error": err.Error()})
		default:
			return e.JSON(http.StatusBadGateway, map[string]string{"error": "failed to fetch favicon"})
		}
	}
	if res.Provider != "" {
		e.Response.Header().Set("X-Favicon-Provider", res.Provider)
	}
	e.Response.Header().Set("Cache-Control", "private, max-age=86400")
	e.Response.Header().Set("Content-Disposition", "inline")
	e.Response.Header().Set("X-Content-Type-Options", "nosniff")
	e.Response.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	return e.Blob(http.StatusOK, res.ContentType, res.Data)
}

func (s *Service) handleIssueWSTicket(e *core.RequestEvent) error {
	if e.Auth == nil {
		return e.JSON(http.StatusUnauthorized, map[string]string{"error": "authentication required"})
	}
	res, err := s.ws.IssueTicket(e.Auth.Id, e.Auth.TokenKey())
	if err != nil {
		if errors.Is(err, streamguard.ErrTicketRateLimited) {
			retryAfter := 60
			var rlErr *streamguard.TicketRateLimitError
			if errors.As(err, &rlErr) && rlErr.RetryAfterSeconds > 0 {
				retryAfter = rlErr.RetryAfterSeconds
			}
			e.Response.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			return e.JSON(http.StatusTooManyRequests, map[string]string{"error": err.Error()})
		}
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleWSUpgrade(e *core.RequestEvent) error {
	s.ws.ServeHTTP(e.Response, e.Request)
	return nil
}

func (s *Service) handleGetSettings(e *core.RequestEvent) error {
	return e.JSON(http.StatusOK, s.GetSettings())
}

type optionalInt struct {
	present bool
	value   int
}

func (o *optionalInt) UnmarshalJSON(data []byte) error {
	o.present = true
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] == '"' || trimmed[0] == '{' || trimmed[0] == '[' || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("%w: retention_cumulative_days must be an integer between %d and %d", ErrInvalidSettings, minCumulativeDays, maxCumulativeDays)
	}
	v, err := strconv.Atoi(string(trimmed))
	if err != nil {
		return fmt.Errorf("%w: retention_cumulative_days must be an integer between %d and %d", ErrInvalidSettings, minCumulativeDays, maxCumulativeDays)
	}
	o.value = v
	return nil
}

type updateSettingsRequest struct {
	Settings
	RetentionCumulativeDays optionalInt `json:"retention_cumulative_days"`
}

func (s *Service) handleUpdateSettings(e *core.RequestEvent) error {
	var req updateSettingsRequest
	if err := e.BindBody(&req); err != nil {
		if errors.Is(err, ErrInvalidSettings) {
			return e.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		return e.JSON(http.StatusBadRequest, map[string]string{"error": "invalid request body"})
	}
	in := req.Settings
	if req.RetentionCumulativeDays.present {
		in.RetentionCumulativeDays = req.RetentionCumulativeDays.value
	}
	res, err := s.updateSettings(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), in, req.RetentionCumulativeDays.present)
	if err != nil {
		var mmdbErr *MissingMMDBError
		if errors.As(err, &mmdbErr) {
			return e.JSON(http.StatusBadRequest, map[string]any{
				"error":              mmdbErr.Error(),
				"missing_mmdb_files": mmdbErr.Missing,
			})
		}
		if errors.Is(err, ErrFaviconClearPending) {
			return httperr.Write5xx(
				e,
				s.logger,
				http.StatusServiceUnavailable,
				"favicon_cache_clear_pending",
				"favicon cache clear is still pending",
				err,
				map[string]any{"favicon_cache_clear_pending": true},
			)
		}
		if errors.Is(err, ErrInvalidSettings) {
			return e.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleDownloadGeoIP(e *core.RequestEvent) error {
	res, err := s.DownloadGeoIP(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP())
	if err != nil {
		return httperr.WriteBadGateway(e, s.logger, "geoip_download_failed", "failed to download GeoIP database", err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleStatus(e *core.RequestEvent) error {
	res, err := s.Status(e.Request.Context())
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}
