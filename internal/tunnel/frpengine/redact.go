// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/frpconfig/redact.go
package frpengine

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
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
	"accesskey": true, "apikey": true, "xapikey": true, "xauthkey": true, "xaccesskey": true,
	"accesstoken": true, "refreshtoken": true, "clientassertion": true,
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
	case map[string]string:
		for k, s := range x {
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			if IsSecretKey(k) {
				if normalizedSecretKey(k) == "groupkey" && strings.HasSuffix(strings.ToLower(path), "loadbalancer") {
					continue
				}
				if strings.TrimSpace(s) != "" {
					return childPath, true
				}
			}
			if hit, found := findPlaintextSecret(s, childPath); found {
				return hit, true
			}
		}
	case []string:
		for _, item := range x {
			if hit, found := findPlaintextSecret(item, path); found {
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
	if strings.Contains(upper, "-----BEGIN") && strings.Contains(upper, "PRIVATE KEY") {
		return true
	}
	rest := []byte(s)
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if strings.Contains(strings.ToUpper(block.Type), "PRIVATE KEY") {
			return true
		}
		rest = next
	}
	return false
}

// ContainsPrivateKeyPEM 判断字符串是否包含任意私钥 PEM 块（含文本片段与标准 PEM 块）。
func ContainsPrivateKeyPEM(s string) bool {
	return isPrivateKeyPEM(s)
}

// ValidatePublicCertificatePEM 校验公开证书/CA PEM 字段（M3b review-1 B5）：
//   - 空值允许；
//   - 严禁包含私钥 PEM；
//   - 必须至少包含一个有效 PEM 块，且所有 PEM 块类型均必须为 "CERTIFICATE"；
//   - 不允许尾部残留未闭合的 "-----BEGIN" 块。
func ValidatePublicCertificatePEM(s string) error {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil
	}
	if ContainsPrivateKeyPEM(trimmed) {
		return errors.New("private key PEM is forbidden in public certificate field")
	}
	rest := []byte(trimmed)
	blocks := 0
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			if strings.Contains(strings.ToUpper(string(rest)), "-----BEGIN") {
				return errors.New("malformed or unclosed PEM block in public certificate field")
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("public certificate field only accepts CERTIFICATE PEM blocks, got %q", block.Type)
		}
		blocks++
		rest = next
	}
	if blocks == 0 {
		return errors.New("public certificate field must contain valid CERTIFICATE PEM")
	}
	return nil
}

// RedactPublicPEM 纵深防御：若公开 PEM 字段中意外出现私钥 PEM，则替换为 RedactedValue（review-1 B5）。
func RedactPublicPEM(s string) string {
	if ContainsPrivateKeyPEM(s) {
		return RedactedValue
	}
	return s
}

// RedactPrivateKeyPEMInMap 纵深防御：深拷贝 map 并把任意字符串值中意外包含的私钥 PEM 替换为 RedactedValue（review-1 B5）。
func RedactPrivateKeyPEMInMap(m map[string]any) map[string]any {
	if len(m) == 0 {
		return m
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = redactPrivateKeyPEMValue(v)
	}
	return out
}

func redactPrivateKeyPEMValue(v any) any {
	switch x := v.(type) {
	case string:
		if ContainsPrivateKeyPEM(x) {
			return RedactedValue
		}
		return x
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = redactPrivateKeyPEMValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactPrivateKeyPEMValue(item)
		}
		return out
	default:
		return v
	}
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
