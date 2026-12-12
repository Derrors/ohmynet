package mcp

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/redact"
)

const truncationHintText = "结果超过 256 KiB 上限，已截断；请缩小时间范围或减小 limit"

var (
	mcpTokenValueRe    = regexp.MustCompile(`omn_(?:mcp|sub)_[A-Za-z0-9_-]{8,}`)
	bearerAuthHeaderRe = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9+/=._-]{8,}`)
	pemBlockRe         = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
)

// sensitiveKeySubstrings 匹配绝不允许出现在 MCP 工具响应中的敏感字段名（D9）。
var sensitiveKeySubstrings = []string{
	"password",
	"secret",
	"credential",
	"private_key",
	"token_hash",
	"plaintext_token",
	"auth_config",
	"auth_token",
	"access_token",
	"refresh_token",
	"subscription_url",
	"upstream_url",
	"upstream_urls",
	"basic_auth",
	"tls_client_key",
	"cookie",
	"authorization",
	"ciphertext",
	"nonce",
}

// safeKeySuffixes 允许保留的非敏感统计/前缀/配置状态布尔字段。
var safeKeySuffixes = []string{
	"_configured",
	"_prefix",
	"_count",
	"_enabled",
	"_at",
	"_ms",
	"_seconds",
	"_warning",
}

func isSensitiveKey(k string) bool {
	lower := strings.ToLower(strings.TrimSpace(k))
	if lower == "" {
		return false
	}
	if lower == "token_prefix" || lower == "token_count" || lower == "auth_method" {
		return false
	}
	for _, suf := range safeKeySuffixes {
		if strings.HasSuffix(lower, suf) {
			return false
		}
	}
	if lower == "token" || lower == "secret" || lower == "password" {
		return true
	}
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// sanitizeResult 对工具结果递归执行 D9 脱敏：移除/遮蔽敏感键、URL 凭据/query、明文 token 与 PEM 块。
func sanitizeResult(key []byte, v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if isSensitiveKey(k) {
				continue
			}
			out[k] = sanitizeResult(key, val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = sanitizeResult(key, item)
		}
		return out
	case []map[string]any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = sanitizeResult(key, item)
		}
		return out
	case string:
		return sanitizeString(key, x)
	default:
		return v
	}
}

func sanitizeString(key []byte, s string) string {
	if s == "" {
		return ""
	}
	out := redact.StringURLsWithKey(key, s)
	out = pemBlockRe.ReplaceAllStringFunc(out, func(m string) string {
		return redact.TokenWithKey(key, m)
	})
	out = mcpTokenValueRe.ReplaceAllStringFunc(out, func(m string) string {
		return redact.TokenWithKey(key, m)
	})
	out = bearerAuthHeaderRe.ReplaceAllStringFunc(out, func(m string) string {
		parts := strings.SplitN(m, " ", 2)
		if len(parts) == 2 {
			return parts[0] + " " + redact.TokenWithKey(key, parts[1])
		}
		return redact.TokenWithKey(key, m)
	})
	return out
}

// primaryListKeys 按优先级列举可安全截断的结果列表键名（D7）。
var primaryListKeys = []string{
	"items",
	"samples",
	"raw",
	"hourly",
	"points",
	"observations",
	"targets",
	"devices",
	"exposures",
	"proxies",
	"servers",
	"nodes",
	"edges",
	"reports",
}

// marshalWithSizeCap 将脱敏后的结果序列化为不超过 maxBytes（默认 256 KiB）的 JSON。
// 若超限，则通过二分缩减主列表并在顶层标注 truncated=true 与 truncation_hint（D7）。
func marshalWithSizeCap(data map[string]any, maxBytes int) (raw json.RawMessage, itemCount int, truncated bool, err error) {
	if maxBytes <= 0 {
		maxBytes = MaxResultBytes
	}
	if data == nil {
		data = map[string]any{}
	}

	rawBytes, err := json.Marshal(data)
	if err != nil {
		return nil, 0, false, err
	}
	if len(rawBytes) <= maxBytes {
		return json.RawMessage(rawBytes), countResultItems(data), false, nil
	}

	trimmed := make(map[string]any, len(data)+2)
	for k, v := range data {
		trimmed[k] = v
	}
	trimmed["truncated"] = true
	trimmed["truncation_hint"] = truncationHintText

	for len(rawBytes) > maxBytes {
		listKey, slice := findLargestSliceField(trimmed)
		if listKey == "" || len(slice) == 0 {
			break
		}
		lo, hi := 0, len(slice)-1
		best := 0
		for lo <= hi {
			mid := lo + (hi-lo)/2
			trimmed[listKey] = slice[:mid]
			b, mErr := json.Marshal(trimmed)
			if mErr != nil {
				return nil, 0, true, mErr
			}
			if len(b) <= maxBytes {
				best = mid
				lo = mid + 1
			} else {
				hi = mid - 1
			}
		}
		trimmed[listKey] = slice[:best]
		rawBytes, err = json.Marshal(trimmed)
		if err != nil {
			return nil, 0, true, err
		}
		if best == 0 {
			continue
		}
		break
	}

	for limit := 4096; len(rawBytes) > maxBytes && limit >= 64; limit /= 2 {
		trimmed = truncateLongStringsMap(trimmed, limit)
		trimmed["truncated"] = true
		trimmed["truncation_hint"] = truncationHintText
		rawBytes, err = json.Marshal(trimmed)
		if err != nil {
			return nil, 0, true, err
		}
	}

	if len(rawBytes) > maxBytes {
		fallback, _ := json.Marshal(map[string]any{
			"truncated":       true,
			"truncation_hint": truncationHintText,
		})
		return json.RawMessage(fallback), 0, true, nil
	}
	return json.RawMessage(rawBytes), countResultItems(trimmed), true, nil
}

func findLargestSliceField(m map[string]any) (string, []any) {
	bestKey := ""
	var bestSlice []any
	for _, k := range primaryListKeys {
		if sl, ok := m[k].([]any); ok && len(sl) > len(bestSlice) {
			bestKey = k
			bestSlice = sl
		}
	}
	if bestKey != "" {
		return bestKey, bestSlice
	}
	for k, v := range m {
		if sl, ok := v.([]any); ok && len(sl) > len(bestSlice) {
			bestKey = k
			bestSlice = sl
		}
	}
	return bestKey, bestSlice
}

func countResultItems(m map[string]any) int {
	for _, k := range primaryListKeys {
		if sl, ok := m[k].([]any); ok {
			return len(sl)
		}
	}
	return 1
}

func truncateLongStringsMap(m map[string]any, maxLen int) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = truncateLongStringsVal(v, maxLen)
	}
	return out
}

func truncateLongStringsVal(v any, maxLen int) any {
	switch x := v.(type) {
	case string:
		if len(x) > maxLen {
			return x[:maxLen] + "...(truncated)"
		}
		return x
	case map[string]any:
		return truncateLongStringsMap(x, maxLen)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = truncateLongStringsVal(item, maxLen)
		}
		return out
	default:
		return v
	}
}
