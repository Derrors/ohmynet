package mcp

import (
	"encoding/json"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/redact"
)

const truncationHintText = "结果超过 256 KiB 上限，已截断；请缩小时间范围或减小 limit"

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

// sanitizeResult 先将任意工具结果经 JSON 归一，再递归剔除敏感键并对字符串执行统一脱敏，
// 确保带类型的 Go 结构体、切片与自定义映射均无法绕过脱敏与裁剪。
func sanitizeResult(key []byte, v any) any {
	if v == nil {
		return nil
	}
	norm, ok := redact.NormalizeJSONValue(v)
	if !ok {
		return nil
	}
	return sanitizeNormalizedValue(key, norm)
}

func sanitizeNormalizedValue(key []byte, v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if isSensitiveKey(k) {
				continue
			}
			out[k] = sanitizeNormalizedValue(key, val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = sanitizeNormalizedValue(key, item)
		}
		return out
	case string:
		return redact.TextWithKey(key, x)
	default:
		return v
	}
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

	for limit := 4096; len(rawBytes) > maxBytes && limit >= 32; limit /= 2 {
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

func truncateLongStringsMap(m map[string]any, maxRunes int) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = truncateLongStringsVal(v, maxRunes)
	}
	return out
}

func truncateLongStringsVal(v any, maxRunes int) any {
	switch x := v.(type) {
	case string:
		if maxRunes <= 0 || len(x) <= maxRunes {
			return x
		}
		runes := []rune(x)
		if len(runes) > maxRunes {
			return string(runes[:maxRunes]) + "...(truncated)"
		}
		return x
	case map[string]any:
		return truncateLongStringsMap(x, maxRunes)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = truncateLongStringsVal(item, maxRunes)
		}
		return out
	default:
		return v
	}
}
