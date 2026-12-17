package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
)

type toolExecFunc func(ctx context.Context, rawArgs json.RawMessage) (result map[string]any, auditArgs map[string]any, err error)

type registeredTool struct {
	descriptor ToolDescriptor
	exec       toolExecFunc
}

func readOnlyAnnotations() ToolAnnotations {
	return ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: boolPtr(false),
		IdempotentHint:  true,
		OpenWorldHint:   boolPtr(false),
	}
}

func (s *Service) registerAllTools() {
	list := []registeredTool{
		// 1. diagnostics
		{
			descriptor: ToolDescriptor{
				Name:        "get_network_profile",
				Category:    CategoryDiagnostics,
				Description: "Get the latest stored network diagnostic profile (NAT type, egress, IPv6, available exposure paths, recommendations, and timestamp). Read-only; does not trigger a new diagnostic run.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execGetNetworkProfile,
		},
		{
			descriptor: ToolDescriptor{
				Name:        "list_network_reports",
				Category:    CategoryDiagnostics,
				Description: "List historical stored network diagnostic report summaries (time, NAT type, key flags). Read-only.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"limit":{"type":"integer","minimum":1,"maximum":500,"default":50,"description":"Maximum number of reports to return (1-500, default 50)."}},"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execListNetworkReports,
		},
		// 2. link
		{
			descriptor: ToolDescriptor{
				Name:        "get_link_status",
				Category:    CategoryLink,
				Description: "Get current M6a link probe statuses, recent window loss/latency percentiles, composite diagnosis conclusion and rule number, and stored frpc status. Read-only; does not send probes.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execGetLinkStatus,
		},
		{
			descriptor: ToolDescriptor{
				Name:        "get_link_samples",
				Category:    CategoryLink,
				Description: "Query stored link probe samples or hourly rollup buckets (auto-selected granularity) for a target, path, and time range (max 31 days). Read-only.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"target_id":{"type":"string","minLength":1,"description":"Link probe target ID."},"path":{"type":"string","enum":["direct","proxy"],"default":"direct","description":"Probe path (direct or proxy)."},"from":{"type":"string","format":"date-time","description":"Start time in RFC3339 format (optional, defaults to 24h before to)."},"to":{"type":"string","format":"date-time","description":"End time in RFC3339 format (optional, defaults to now)."}},"required":["target_id"],"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execGetLinkSamples,
		},
		// 3. traffic
		{
			descriptor: ToolDescriptor{
				Name:        "get_traffic_summary",
				Category:    CategoryTraffic,
				Description: "Get stored traffic summary (total upload, download, bytes, connections, unique domains/IPs) within an optional time range (max 31 days). Read-only.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"instance":{"type":"string","description":"Optional mihomo instance ID or name."},"from":{"type":"string","format":"date-time","description":"Start time in RFC3339 format (optional)."},"to":{"type":"string","format":"date-time","description":"End time in RFC3339 format (optional)."}},"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execGetTrafficSummary,
		},
		{
			descriptor: ToolDescriptor{
				Name:        "get_traffic_top",
				Category:    CategoryTraffic,
				Description: "Get top N traffic entries by dimension (domain, ip, device, proxy, rule, or country) within an optional time range (max 31 days). Device names are enriched from the stored device inventory. Read-only.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"dimension":{"type":"string","enum":["domain","ip","device","proxy","rule","country"],"description":"Aggregation dimension."},"instance":{"type":"string","description":"Optional mihomo instance ID or name."},"from":{"type":"string","format":"date-time","description":"Start time in RFC3339 format (optional)."},"to":{"type":"string","format":"date-time","description":"End time in RFC3339 format (optional)."},"limit":{"type":"integer","minimum":1,"maximum":500,"default":50,"description":"Maximum items to return (1-500, default 50)."}},"required":["dimension"],"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execGetTrafficTop,
		},
		{
			descriptor: ToolDescriptor{
				Name:        "get_traffic_trend",
				Category:    CategoryTraffic,
				Description: "Get stored traffic trend points with automatic bucket granularity within an optional time range (defaults to last 24h, max 31 days). Read-only.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"instance":{"type":"string","description":"Optional mihomo instance ID or name."},"from":{"type":"string","format":"date-time","description":"Start time in RFC3339 format (optional)."},"to":{"type":"string","format":"date-time","description":"End time in RFC3339 format (optional)."}},"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execGetTrafficTrend,
		},
		{
			descriptor: ToolDescriptor{
				Name:        "get_inbound_traffic",
				Category:    CategoryTraffic,
				Description: "Get stored inbound traffic statistics by scope (route, exposure, or tunnel) within an optional time range (defaults to last 24h; must stay within configured traffic retention days, max 31 days). Never persists visitor IPs; XTCP tunnels are marked p2p_not_counted=true. Read-only.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"scope":{"type":"string","enum":["route","exposure","tunnel"],"description":"Inbound aggregation scope (route, exposure, or tunnel)."},"id":{"type":"string","description":"Optional filter ID (route_id for route, exposure_id for exposure, server_id for tunnel)."},"from":{"type":"string","format":"date-time","description":"Start time in RFC3339 format (optional)."},"to":{"type":"string","format":"date-time","description":"End time in RFC3339 format (optional)."},"limit":{"type":"integer","minimum":1,"maximum":500,"default":50,"description":"Maximum items to return (1-500, default 50)."}},"required":["scope"],"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execGetInboundTraffic,
		},
		// 4. devices
		{
			descriptor: ToolDescriptor{
				Name:        "list_devices",
				Category:    CategoryDevices,
				Description: "List stored LAN devices (name, kind, MAC, IPs, vendor, source, confirmation state, last seen). Read-only; never scans the LAN or exposes adapter credentials.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"confirmed":{"type":"string","enum":["all","confirmed","pending"],"default":"all","description":"Filter by confirmation state."},"limit":{"type":"integer","minimum":1,"maximum":500,"default":50,"description":"Maximum devices to return (1-500, default 50)."}},"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execListDevices,
		},
		{
			descriptor: ToolDescriptor{
				Name:        "get_device",
				Category:    CategoryDevices,
				Description: "Get a single stored device and its recent observations (capped by observations_limit). Read-only; never exposes adapter credentials.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"device_id":{"type":"string","minLength":1,"description":"Device ID."},"observations_limit":{"type":"integer","minimum":1,"maximum":500,"default":50,"description":"Maximum recent observations to include (1-500, default 50)."}},"required":["device_id"],"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execGetDevice,
		},
		{
			descriptor: ToolDescriptor{
				Name:        "get_topology",
				Category:    CategoryDevices,
				Description: "Get stored logical network topology and latest stored ONT read-only status (PON, optical power, WAN, uptime). Read-only; never logs into the ONT.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execGetTopology,
		},
		// 5. exposure
		{
			descriptor: ToolDescriptor{
				Name:        "list_exposures",
				Category:    CategoryExposure,
				Description: "List stored service exposures (hostname, strategy, resolved_strategy, status, visitor URLs). Read-only; does not trigger health refreshes.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"status":{"type":"string","enum":["all","active","degraded","pending","disabled","draft","error"],"default":"all","description":"Optional status filter."},"limit":{"type":"integer","minimum":1,"maximum":500,"default":50,"description":"Maximum exposures to return (1-500, default 50)."}},"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execListExposures,
		},
		{
			descriptor: ToolDescriptor{
				Name:        "get_exposure",
				Category:    CategoryExposure,
				Description: "Get a single stored exposure and its stored status_detail (certificate, ingress, tunnel, DNS, port_mapping, mihomo components). Read-only; does not trigger health refreshes or SOAP requests.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"exposure_id":{"type":"string","minLength":1,"description":"Exposure ID."}},"required":["exposure_id"],"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execGetExposure,
		},
		{
			descriptor: ToolDescriptor{
				Name:        "get_tunnel_status",
				Category:    CategoryExposure,
				Description: "Get stored frp server and proxy connection statuses and redacted recent errors. Read-only; excludes tokens and configuration exports.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execGetTunnelStatus,
		},
		// 6. audit
		{
			descriptor: ToolDescriptor{
				Name:        "list_audit_logs",
				Category:    CategoryAudit,
				Description: "Query stored audit logs filtered by optional module, action_prefix, time range (max 31 days), and limit (1-500). Read-only.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"module":{"type":"string","description":"Optional module name prefix (e.g. exposure, device, mcp, auth)."},"action_prefix":{"type":"string","description":"Optional action prefix filter (e.g. mcp.tool_call)."},"from":{"type":"string","format":"date-time","description":"Start time in RFC3339 format (optional)."},"to":{"type":"string","format":"date-time","description":"End time in RFC3339 format (optional)."},"limit":{"type":"integer","minimum":1,"maximum":500,"default":50,"description":"Maximum audit entries to return (1-500, default 50)."}},"additionalProperties":false}`),
				Annotations: readOnlyAnnotations(),
			},
			exec: s.execListAuditLogs,
		},
	}

	s.tools = list
	s.toolsByName = make(map[string]registeredTool, len(list))
	for _, item := range list {
		s.toolsByName[item.descriptor.Name] = item
	}
}

// toolsForToken 返回指定已认证 token 类别白名单内可见的工具列表（D2/D6）。
func (s *Service) toolsForToken(tok *authenticatedToken) []ToolDescriptor {
	out := make([]ToolDescriptor, 0, len(s.tools))
	for _, t := range s.tools {
		if tok != nil && tok.allowsCategory(t.descriptor.Category) {
			out = append(out, t.descriptor)
		}
	}
	return out
}

// allowTokenRequest 在类别鉴权和工具执行之前检查单 token 滑动窗口限流，超限时按 token+来源去重写入审计。
func (s *Service) allowTokenRequest(ctx context.Context, tok *authenticatedToken, sourceIP, target string) (bool, time.Duration) {
	allowed, retryAfter := s.rateLimiter.Allow(tok.ID, s.now())
	if allowed {
		return true, 0
	}
	if s.shouldLogRejectAudit("rate_limited", tok.ID, sourceIP) {
		if target == "" {
			target = "/api/mcp/v1"
		}
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Time:   s.now().UTC(),
			Actor:  "mcp:" + tok.Name,
			Action: AuditActionToolCall,
			Target: target,
			Result: audit.ResultError,
			IP:     sourceIP,
			Detail: map[string]any{
				"token_prefix": tok.TokenPrefix,
				"error_code":   "rate_limited",
			},
		})
	}
	return false, retryAfter
}

// callToolForToken 执行单次工具调用并完成限流、权限校验、参数校验、脱敏、256 KiB 裁剪与审计记录。
func (s *Service) callToolForToken(ctx context.Context, tok *authenticatedToken, sourceIP, name string, rawArgs json.RawMessage) (*CallOutcome, time.Duration, error) {
	trimmedName := strings.TrimSpace(name)
	if allowed, retryAfter := s.allowTokenRequest(ctx, tok, sourceIP, trimmedName); !allowed {
		return nil, retryAfter, ErrRateLimited
	}

	tool, ok := s.toolsByName[trimmedName]
	if !ok {
		return nil, 0, fmt.Errorf("%w: unknown tool %q", ErrNotFound, name)
	}
	if !tok.allowsCategory(tool.descriptor.Category) {
		if s.shouldLogRejectAudit("forbidden_category", tok.ID, sourceIP) {
			audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
				Time:   s.now().UTC(),
				Actor:  "mcp:" + tok.Name,
				Action: AuditActionToolCall,
				Target: tool.descriptor.Name,
				Result: audit.ResultError,
				IP:     sourceIP,
				Detail: map[string]any{
					"token_prefix": tok.TokenPrefix,
					"category":     tool.descriptor.Category,
					"error_code":   "forbidden_category",
				},
			})
		}
		return nil, 0, fmt.Errorf("%w: tool %q requires category %q", ErrForbidden, tool.descriptor.Name, tool.descriptor.Category)
	}

	argKeys, cleanRaw, parseErr := extractArgKeys(rawArgs)
	if parseErr != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Time:   s.now().UTC(),
			Actor:  "mcp:" + tok.Name,
			Action: AuditActionToolCall,
			Target: tool.descriptor.Name,
			Result: audit.ResultError,
			IP:     sourceIP,
			Detail: map[string]any{
				"token_prefix": tok.TokenPrefix,
				"error_code":   "invalid_json",
			},
		})
		return nil, 0, fmt.Errorf("%w: %v", ErrInvalidInput, parseErr)
	}

	resultMap, auditArgs, execErr := tool.exec(ctx, cleanRaw)
	if execErr != nil {
		execErr = normalizeReaderError(execErr)
		errCode := classifyToolErrorCode(execErr)
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Time:   s.now().UTC(),
			Actor:  "mcp:" + tok.Name,
			Action: AuditActionToolCall,
			Target: tool.descriptor.Name,
			Result: audit.ResultError,
			IP:     sourceIP,
			Detail: buildToolAuditDetail(tok.TokenPrefix, argKeys, auditArgs, 0, false, errCode),
		})
		return nil, 0, execErr
	}

	var sanitized map[string]any
	if resultMap == nil {
		sanitized = map[string]any{}
	} else {
		var normOK bool
		sanitized, normOK = sanitizeResult(s.redactKey, resultMap).(map[string]any)
		if !normOK || sanitized == nil {
			audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
				Time:   s.now().UTC(),
				Actor:  "mcp:" + tok.Name,
				Action: AuditActionToolCall,
				Target: tool.descriptor.Name,
				Result: audit.ResultError,
				IP:     sourceIP,
				Detail: buildToolAuditDetail(tok.TokenPrefix, argKeys, auditArgs, 0, false, "marshal_error"),
			})
			return nil, 0, fmt.Errorf("normalize tool result failed")
		}
	}

	payload, itemCount, truncated, marshalErr := marshalWithSizeCap(sanitized, s.maxResultBytes)
	if marshalErr != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Time:   s.now().UTC(),
			Actor:  "mcp:" + tok.Name,
			Action: AuditActionToolCall,
			Target: tool.descriptor.Name,
			Result: audit.ResultError,
			IP:     sourceIP,
			Detail: buildToolAuditDetail(tok.TokenPrefix, argKeys, auditArgs, 0, false, "marshal_error"),
		})
		return nil, 0, marshalErr
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Time:   s.now().UTC(),
		Actor:  "mcp:" + tok.Name,
		Action: AuditActionToolCall,
		Target: tool.descriptor.Name,
		Result: audit.ResultOK,
		IP:     sourceIP,
		Detail: buildToolAuditDetail(tok.TokenPrefix, argKeys, auditArgs, itemCount, truncated, ""),
	})

	return &CallOutcome{
		Payload:   payload,
		ItemCount: itemCount,
		Truncated: truncated,
	}, 0, nil
}

func buildToolAuditDetail(prefix string, argKeys []string, safeArgs map[string]any, itemCount int, truncated bool, errCode string) map[string]any {
	detail := map[string]any{
		"token_prefix": prefix,
		"arg_keys":     argKeys,
		"item_count":   itemCount,
		"truncated":    truncated,
	}
	if len(safeArgs) > 0 {
		detail["args"] = safeArgs
	}
	if errCode != "" {
		detail["error_code"] = errCode
	}
	return detail
}

func normalizeReaderError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrReaderUnavailable) {
		return err
	}
	var nf interface{ IsNotFound() bool }
	if errors.As(err, &nf) && nf.IsNotFound() {
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	}
	var inv interface{ IsInvalidInput() bool }
	if errors.As(err, &inv) && inv.IsInvalidInput() {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return err
}

// StructToMap 将任意只读 DTO 结构序列化为通用 map 视图，供组合根薄适配器复用。
func StructToMap(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

// StructsToMaps 将只读 DTO 切片转换为通用 map 切片，供组合根薄适配器复用。
func StructsToMaps[T any](items []T) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		m, err := StructToMap(it)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

func classifyToolErrorCode(err error) string {
	switch {
	case errors.Is(err, ErrInvalidInput):
		return "invalid_input"
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrReaderUnavailable):
		return "reader_unavailable"
	default:
		return "internal_error"
	}
}

func extractArgKeys(raw json.RawMessage) ([]string, json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return []string{}, json.RawMessage(`{}`), nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &m); err != nil {
		return nil, nil, fmt.Errorf("arguments must be a JSON object")
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, trimmed, nil
}

func decodeStrictArgs(raw json.RawMessage, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("%w: trailing data in arguments", ErrInvalidInput)
	}
	return nil
}

func parseLimitArg(v *int) (int, error) {
	if v == nil {
		return DefaultListLimit, nil
	}
	if *v < 1 || *v > MaxListLimit {
		return 0, fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalidInput, MaxListLimit)
	}
	return *v, nil
}

func parseOptionalTimeRange(fromRaw, toRaw string, now time.Time) (*time.Time, *time.Time, error) {
	fromStr := strings.TrimSpace(fromRaw)
	toStr := strings.TrimSpace(toRaw)
	var fromPtr, toPtr *time.Time
	if fromStr != "" {
		t, err := time.Parse(time.RFC3339, fromStr)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: from must be RFC3339 timestamp", ErrInvalidInput)
		}
		u := t.UTC()
		fromPtr = &u
	}
	if toStr != "" {
		t, err := time.Parse(time.RFC3339, toStr)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: to must be RFC3339 timestamp", ErrInvalidInput)
		}
		u := t.UTC()
		toPtr = &u
	}
	if fromPtr != nil && toPtr == nil {
		u := now.UTC()
		toPtr = &u
	}
	if fromPtr == nil && toPtr != nil {
		u := toPtr.Add(-24 * time.Hour)
		fromPtr = &u
	}
	if fromPtr != nil && toPtr != nil {
		if toPtr.Before(*fromPtr) {
			return nil, nil, fmt.Errorf("%w: to must be greater than or equal to from", ErrInvalidInput)
		}
		if toPtr.Sub(*fromPtr) > MaxTimeRangeDuration {
			return nil, nil, fmt.Errorf("%w: time range cannot exceed 31 days", ErrInvalidInput)
		}
	}
	return fromPtr, toPtr, nil
}

// -----------------------------------------------------------------------------
// 14 个只读工具执行器
// -----------------------------------------------------------------------------

func (s *Service) execGetNetworkProfile(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct{}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	if s.readers.Diagnostics == nil {
		return nil, nil, ErrReaderUnavailable
	}
	res, err := s.readers.Diagnostics.GetLatestNetworkProfile(ctx)
	return res, nil, err
}

func (s *Service) execListNetworkReports(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct {
		Limit *int `json:"limit"`
	}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	limit, err := parseLimitArg(args.Limit)
	if err != nil {
		return nil, nil, err
	}
	if s.readers.Diagnostics == nil {
		return nil, nil, ErrReaderUnavailable
	}
	items, total, err := s.readers.Diagnostics.ListNetworkReports(ctx, limit)
	if err != nil {
		return nil, nil, err
	}
	return map[string]any{
		"total": total,
		"limit": limit,
		"items": items,
	}, map[string]any{"limit": limit}, nil
}

func (s *Service) execGetLinkStatus(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct{}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	if s.readers.Link == nil {
		return nil, nil, ErrReaderUnavailable
	}
	res, err := s.readers.Link.GetLinkStatus(ctx)
	return res, nil, err
}

func (s *Service) execGetLinkSamples(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct {
		TargetID string `json:"target_id"`
		Path     string `json:"path"`
		From     string `json:"from"`
		To       string `json:"to"`
	}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	targetID := strings.TrimSpace(args.TargetID)
	if targetID == "" {
		return nil, nil, fmt.Errorf("%w: target_id is required", ErrInvalidInput)
	}
	pathVal := strings.ToLower(strings.TrimSpace(args.Path))
	if pathVal == "" {
		pathVal = "direct"
	}
	if pathVal != "direct" && pathVal != "proxy" {
		return nil, nil, fmt.Errorf("%w: path must be direct or proxy", ErrInvalidInput)
	}
	now := s.now().UTC()
	fromPtr, toPtr, err := parseOptionalTimeRange(args.From, args.To, now)
	if err != nil {
		return nil, nil, err
	}
	var fromTime, toTime time.Time
	if fromPtr == nil || toPtr == nil {
		toTime = now
		fromTime = now.Add(-24 * time.Hour)
	} else {
		fromTime = *fromPtr
		toTime = *toPtr
	}
	if s.readers.Link == nil {
		return nil, nil, ErrReaderUnavailable
	}
	res, err := s.readers.Link.QueryLinkSamples(ctx, targetID, pathVal, fromTime, toTime)
	return res, map[string]any{"path": pathVal}, err
}

func (s *Service) execGetTrafficSummary(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct {
		Instance string `json:"instance"`
		From     string `json:"from"`
		To       string `json:"to"`
	}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	fromPtr, toPtr, err := parseOptionalTimeRange(args.From, args.To, s.now())
	if err != nil {
		return nil, nil, err
	}
	if s.readers.Traffic == nil {
		return nil, nil, ErrReaderUnavailable
	}
	res, err := s.readers.Traffic.GetTrafficSummary(ctx, strings.TrimSpace(args.Instance), fromPtr, toPtr)
	return res, nil, err
}

func (s *Service) execGetTrafficTop(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct {
		Dimension string `json:"dimension"`
		Instance  string `json:"instance"`
		From      string `json:"from"`
		To        string `json:"to"`
		Limit     *int   `json:"limit"`
	}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	dim := strings.ToLower(strings.TrimSpace(args.Dimension))
	switch dim {
	case "domain", "ip", "device", "proxy", "rule", "country":
	default:
		return nil, nil, fmt.Errorf("%w: dimension must be one of domain, ip, device, proxy, rule, country", ErrInvalidInput)
	}
	limit, err := parseLimitArg(args.Limit)
	if err != nil {
		return nil, nil, err
	}
	fromPtr, toPtr, err := parseOptionalTimeRange(args.From, args.To, s.now())
	if err != nil {
		return nil, nil, err
	}
	if s.readers.Traffic == nil {
		return nil, nil, ErrReaderUnavailable
	}
	res, err := s.readers.Traffic.GetTrafficTop(ctx, strings.TrimSpace(args.Instance), dim, fromPtr, toPtr, limit)
	return res, map[string]any{"dimension": dim, "limit": limit}, err
}

func (s *Service) execGetTrafficTrend(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct {
		Instance string `json:"instance"`
		From     string `json:"from"`
		To       string `json:"to"`
	}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	fromPtr, toPtr, err := parseOptionalTimeRange(args.From, args.To, s.now())
	if err != nil {
		return nil, nil, err
	}
	if s.readers.Traffic == nil {
		return nil, nil, ErrReaderUnavailable
	}
	res, err := s.readers.Traffic.GetTrafficTrend(ctx, strings.TrimSpace(args.Instance), fromPtr, toPtr)
	return res, nil, err
}

func (s *Service) execGetInboundTraffic(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct {
		Scope string `json:"scope"`
		ID    string `json:"id"`
		From  string `json:"from"`
		To    string `json:"to"`
		Limit *int   `json:"limit"`
	}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	scope := strings.ToLower(strings.TrimSpace(args.Scope))
	switch scope {
	case "route", "exposure", "tunnel":
	default:
		return nil, nil, fmt.Errorf("%w: scope must be one of route, exposure, tunnel", ErrInvalidInput)
	}
	limit, err := parseLimitArg(args.Limit)
	if err != nil {
		return nil, nil, err
	}
	fromPtr, toPtr, err := parseOptionalTimeRange(args.From, args.To, s.now())
	if err != nil {
		return nil, nil, err
	}
	if s.readers.Traffic == nil {
		return nil, nil, ErrReaderUnavailable
	}
	res, err := s.readers.Traffic.GetInboundTraffic(ctx, scope, strings.TrimSpace(args.ID), fromPtr, toPtr, limit)
	if err == nil && res != nil {
		res["scope"] = scope
	}
	return res, map[string]any{"scope": scope, "limit": limit}, err
}

func (s *Service) execListDevices(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct {
		Confirmed string `json:"confirmed"`
		Limit     *int   `json:"limit"`
	}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	confirmedFilter := strings.ToLower(strings.TrimSpace(args.Confirmed))
	if confirmedFilter == "" {
		confirmedFilter = "all"
	}
	if confirmedFilter != "all" && confirmedFilter != "confirmed" && confirmedFilter != "pending" {
		return nil, nil, fmt.Errorf("%w: confirmed must be all, confirmed, or pending", ErrInvalidInput)
	}
	limit, err := parseLimitArg(args.Limit)
	if err != nil {
		return nil, nil, err
	}
	if s.readers.Devices == nil {
		return nil, nil, ErrReaderUnavailable
	}
	all, err := s.readers.Devices.ListDevices(ctx)
	if err != nil {
		return nil, nil, err
	}
	filtered := make([]map[string]any, 0, len(all))
	for _, dev := range all {
		conf, _ := dev["confirmed"].(bool)
		if confirmedFilter == "confirmed" && !conf {
			continue
		}
		if confirmedFilter == "pending" && conf {
			continue
		}
		filtered = append(filtered, dev)
	}
	total := len(filtered)
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	return map[string]any{
		"total": total,
		"limit": limit,
		"items": filtered,
	}, map[string]any{"confirmed": confirmedFilter, "limit": limit}, nil
}

func (s *Service) execGetDevice(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct {
		DeviceID          string `json:"device_id"`
		ObservationsLimit *int   `json:"observations_limit"`
	}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	devID := strings.TrimSpace(args.DeviceID)
	if devID == "" {
		return nil, nil, fmt.Errorf("%w: device_id is required", ErrInvalidInput)
	}
	obsLimit, err := parseLimitArg(args.ObservationsLimit)
	if err != nil {
		return nil, nil, err
	}
	if s.readers.Devices == nil {
		return nil, nil, ErrReaderUnavailable
	}
	res, err := s.readers.Devices.GetDevice(ctx, devID, obsLimit)
	return res, map[string]any{"observations_limit": obsLimit}, err
}

func (s *Service) execGetTopology(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct{}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	if s.readers.Devices == nil {
		return nil, nil, ErrReaderUnavailable
	}
	res, err := s.readers.Devices.GetTopology(ctx)
	return res, nil, err
}

func (s *Service) execListExposures(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct {
		Status string `json:"status"`
		Limit  *int   `json:"limit"`
	}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	statusFilter := strings.ToLower(strings.TrimSpace(args.Status))
	if statusFilter == "" {
		statusFilter = "all"
	}
	switch statusFilter {
	case "all", "active", "degraded", "pending", "disabled", "draft", "error":
	default:
		return nil, nil, fmt.Errorf("%w: unsupported status filter %q", ErrInvalidInput, args.Status)
	}
	limit, err := parseLimitArg(args.Limit)
	if err != nil {
		return nil, nil, err
	}
	if s.readers.Exposure == nil {
		return nil, nil, ErrReaderUnavailable
	}
	all, err := s.readers.Exposure.ListExposures(ctx)
	if err != nil {
		return nil, nil, err
	}
	filtered := make([]map[string]any, 0, len(all))
	for _, item := range all {
		st, _ := item["status"].(string)
		if statusFilter != "all" && st != statusFilter {
			continue
		}
		filtered = append(filtered, item)
	}
	total := len(filtered)
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	return map[string]any{
		"total": total,
		"limit": limit,
		"items": filtered,
	}, map[string]any{"status": statusFilter, "limit": limit}, nil
}

func (s *Service) execGetExposure(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct {
		ExposureID string `json:"exposure_id"`
	}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	expID := strings.TrimSpace(args.ExposureID)
	if expID == "" {
		return nil, nil, fmt.Errorf("%w: exposure_id is required", ErrInvalidInput)
	}
	if s.readers.Exposure == nil {
		return nil, nil, ErrReaderUnavailable
	}
	res, err := s.readers.Exposure.GetExposure(ctx, expID)
	return res, nil, err
}

func (s *Service) execGetTunnelStatus(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct{}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	if s.readers.Exposure == nil {
		return nil, nil, ErrReaderUnavailable
	}
	res, err := s.readers.Exposure.GetTunnelStatus(ctx)
	return res, nil, err
}

func (s *Service) execListAuditLogs(ctx context.Context, raw json.RawMessage) (map[string]any, map[string]any, error) {
	var args struct {
		Module       string `json:"module"`
		ActionPrefix string `json:"action_prefix"`
		From         string `json:"from"`
		To           string `json:"to"`
		Limit        *int   `json:"limit"`
	}
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, nil, err
	}
	limit, err := parseLimitArg(args.Limit)
	if err != nil {
		return nil, nil, err
	}
	fromPtr, toPtr, err := parseOptionalTimeRange(args.From, args.To, s.now())
	if err != nil {
		return nil, nil, err
	}
	if s.readers.Audit == nil {
		return nil, nil, ErrReaderUnavailable
	}
	items, total, err := s.readers.Audit.ListAuditLogs(ctx, strings.TrimSpace(args.Module), strings.TrimSpace(args.ActionPrefix), fromPtr, toPtr, limit)
	if err != nil {
		return nil, nil, err
	}
	return map[string]any{
		"total": total,
		"limit": limit,
		"items": items,
	}, map[string]any{"limit": limit}, nil
}
