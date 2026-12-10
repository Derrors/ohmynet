// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/frpconfig/redact.go
package frpengine

import (
	"encoding/json"
	"net/url"
	"strings"
)

// RedactedValue 替换未勾选「包含凭据」导出或脱敏输出中的敏感字段值。
const RedactedValue = "<redacted>"

var secretKeys = map[string]bool{
	"token": true, "password": true, "secretkey": true, "clientsecret": true,
	"httppassword": true, "httppwd": true, "httppasswd": true, "pwd": true, "sk": true,
	"oidctoken": true, "oidcclientsecret": true, "groupkey": true,
	"authorization": true, "proxyauthorization": true, "cookie": true, "setcookie": true,
	"accesskey": true, "apikey": true, "accesstoken": true, "refreshtoken": true,
	"authtoken": true, "bearertoken": true,
	"privatekey": true, "keyfile": true, "keypath": true, "passwd": true,
}

func normalizedSecretKey(k string) string {
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(k))
}

// IsSecretKey 返回给定字段名（忽略大小写与下划线/连字符）是否属于敏感凭据键。
func IsSecretKey(k string) bool {
	norm := normalizedSecretKey(k)
	if secretKeys[norm] {
		return true
	}
	return strings.HasSuffix(norm, "password") ||
		strings.HasSuffix(norm, "passwd") ||
		strings.HasSuffix(norm, "secret") ||
		strings.HasSuffix(norm, "secretkey") ||
		strings.HasSuffix(norm, "token") ||
		strings.HasSuffix(norm, "privatekey")
}

// FindPlaintextSecretField 递归扫描 JSON 对象或切片，检查是否包含任何非空明文凭据键、私钥 PEM 或带 userinfo/凭据查询串的 URL。
// 若命中返回命中的键名（绝不返回凭据值本身，避免错误信息泄露哨兵，M3b Q3 #1）。
func FindPlaintextSecretField(v any) (string, bool) {
	return findPlaintextSecret(v, "")
}

func findPlaintextSecret(v any, path string) (string, bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			if IsSecretKey(k) {
				// loadBalancer.groupKey 尚未拆分为独立密钥库列，允许存入 options（脱敏导出时仍由 Redact 替换为 <redacted>）。
				if normalizedSecretKey(k) == "groupkey" && strings.HasSuffix(strings.ToLower(path), "loadbalancer") {
					continue
				}
				if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
					return childPath, true
				}
			}
			if hit, found := findPlaintextSecret(val, childPath); found {
				return hit, true
			}
		}
	case []any:
		for _, item := range x {
			if hit, found := findPlaintextSecret(item, path); found {
				return hit, true
			}
		}
	case string:
		if isPrivateKeyPEM(x) {
			if path == "" {
				return "private_key", true
			}
			return path, true
		}
		if hasURLSecret(x) {
			if path == "" {
				return "url_credentials", true
			}
			return path, true
		}
	}
	return "", false
}

func isPrivateKeyPEM(s string) bool {
	upper := strings.ToUpper(s)
	return strings.Contains(upper, "-----BEGIN") && strings.Contains(upper, "PRIVATE KEY")
}

func hasURLSecret(x string) bool {
	if strings.Contains(x, "://") && strings.Contains(x, "@") {
		u, err := url.Parse(x)
		if err != nil {
			return true
		}
		if u.Scheme != "" && u.Host != "" && u.User != nil {
			return true
		}
	}
	if !strings.Contains(x, "://") {
		return false
	}
	u, err := url.Parse(x)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	if u.User != nil {
		return true
	}
	for k := range u.Query() {
		if IsSecretKey(k) && strings.TrimSpace(u.Query().Get(k)) != "" {
			return true
		}
	}
	return false
}

// Plain 构造隔离的 JSON 结构副本，并在 includeSecrets == false 时对解码后的值做递归结构化脱敏
// （不依赖正则文本替换，防止转义或大小写绕过）。
func Plain(v any, includeSecrets bool) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	if !includeSecrets {
		out = Redact(out)
	}
	return out, nil
}

// Redact 递归脱敏映射/数组/字符串中的凭据键、PEM 块与 URL 凭据。
func Redact(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, value := range x {
			if IsSecretKey(k) {
				if s, ok := value.(string); ok && s != "" {
					x[k] = RedactedValue
					continue
				}
			}
			x[k] = Redact(value)
		}
	case []any:
		for i := range x {
			x[i] = Redact(x[i])
		}
	case string:
		if strings.Contains(x, "-----BEGIN") {
			return RedactedValue
		}
		u, err := url.Parse(x)
		if err != nil {
			if strings.Contains(x, "://") && strings.Contains(x, "@") {
				return RedactedValue
			}
			return x
		}
		if u.Scheme == "" || u.Host == "" {
			return x
		}
		changed := false
		if u.User != nil {
			u.User = url.User(RedactedValue)
			changed = true
		}
		q := u.Query()
		for k := range q {
			if IsSecretKey(k) {
				q.Set(k, RedactedValue)
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
			return u.String()
		}
	}
	return v
}
