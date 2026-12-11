package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"gopkg.in/yaml.v3"
)

// RedactToken 生成确定性的脱敏占位符 `«redacted:<sha256前8位>»`（§7）。
// 只要原值变化，前 8 位哈希即变化，便于用户在全文 diff 中判断该秘密值是否发生改动。
func RedactToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return fmt.Sprintf("«redacted:%s»", hex.EncodeToString(sum[:])[:8])
}

// RedactURLQueryAndUserInfo 脱敏 URL 中的 userinfo 与 query（保留 scheme/host/path，§7）。
func RedactURLQueryAndUserInfo(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return RedactToken(raw)
	}
	var b strings.Builder
	b.WriteString(u.Scheme)
	b.WriteString("://")
	if u.User != nil {
		b.WriteString(RedactToken(u.User.String()))
		b.WriteByte('@')
	}
	b.WriteString(u.Host)
	b.WriteString(u.EscapedPath())
	if u.RawQuery != "" {
		b.WriteByte('?')
		b.WriteString(RedactToken(u.RawQuery))
	}
	if u.Fragment != "" {
		b.WriteByte('#')
		b.WriteString(RedactToken(u.Fragment))
	}
	return b.String()
}

var inlineURLPattern = regexp.MustCompile(`https?://[^\s'"<>]+`)

// RedactStringURLs 扫描任意字符串中嵌入的 http(s) URL，仅对其 userinfo 与 query 执行脱敏。
func RedactStringURLs(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	return inlineURLPattern.ReplaceAllStringFunc(s, func(match string) string {
		u, err := url.Parse(match)
		if err != nil || (u.User == nil && u.RawQuery == "" && u.Fragment == "") {
			return match
		}
		return RedactURLQueryAndUserInfo(match)
	})
}

// RedactYAMLForPreview 在生成全文预览 diff 之前，基于 YAML AST 对全部敏感键与 URL/header 做彻底脱敏（§7）：
//   - 键名属于 SensitiveRedactKeys（password、uuid、private-key、pre-shared-key、auth、auth-str、
//     token、secret、psk、obfs-password、short-id、public-key）以及 `url`：值替换为 `«redacted:<hash8>»`；
//   - 键名为 `header` 或 `headers`：其下所有嵌套标量值全部替换为 `«redacted:<hash8>»`；
//   - 其他字符串标量若包含 URL 的 query 或 userinfo，同样脱敏；
//   - 同时递归处理任意嵌套的 mapping 与 sequence，绝不遗漏 controller secret、节点密码或 provider URL。
func RedactYAMLForPreview(raw []byte) (string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return "", fmt.Errorf("parse YAML for redaction: %w", err)
	}
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		redactYAMLNode(doc.Content[0], false)
	}
	out, err := encodeYAMLNode(&doc)
	if err != nil {
		return "", fmt.Errorf("encode redacted YAML: %w", err)
	}
	return string(out), nil
}

func redactYAMLNode(n *yaml.Node, redactAllScalars bool) {
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			redactYAMLNode(c, redactAllScalars)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			kNode := n.Content[i]
			vNode := n.Content[i+1]
			keyLower := strings.ToLower(strings.TrimSpace(kNode.Value))
			if redactAllScalars || keyLower == "header" || keyLower == "headers" {
				redactYAMLNode(vNode, true)
				continue
			}
			if keyLower == "url" || SensitiveRedactKeys[keyLower] {
				redactSubtreeScalars(vNode)
				continue
			}
			redactYAMLNode(vNode, false)
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			redactYAMLNode(item, redactAllScalars)
		}
	case yaml.ScalarNode:
		if redactAllScalars {
			if n.Value != "" {
				n.Tag = "!!str"
				n.Style = 0
				n.Value = RedactToken(n.Value)
			}
			return
		}
		if n.Tag == "" || n.Tag == "!!str" {
			n.Value = RedactStringURLs(n.Value)
		}
	}
}

func redactSubtreeScalars(n *yaml.Node) {
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Value != "" {
			n.Tag = "!!str"
			n.Style = 0
			n.Value = RedactToken(n.Value)
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			redactSubtreeScalars(c)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			redactSubtreeScalars(n.Content[i+1])
		}
	}
}

// RedactedUnifiedDiff 先分别脱敏前后 YAML，再计算行级 unified diff（§7）。
func RedactedUnifiedDiff(beforeName string, beforeRaw []byte, afterName string, afterRaw []byte) (string, error) {
	beforeRedacted, err := RedactYAMLForPreview(beforeRaw)
	if err != nil {
		return "", fmt.Errorf("redact before config: %w", err)
	}
	afterRedacted, err := RedactYAMLForPreview(afterRaw)
	if err != nil {
		return "", fmt.Errorf("redact after config: %w", err)
	}
	return snapshot.UnifiedDiff(beforeName, beforeRedacted, afterName, afterRedacted), nil
}

// RedactProxyNodeForAPI 返回可安全通过 HTTP API 展示的节点副本：所有敏感字段替换为 «redacted:<hash8>»。
func RedactProxyNodeForAPI(node ProxyNode) ProxyNode {
	if node == nil {
		return nil
	}
	redacted, _ := redactAnyMap(map[string]any(node), false).(map[string]any)
	return ProxyNode(redacted)
}

func redactAnyMap(v any, redactAll bool) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			kl := strings.ToLower(strings.TrimSpace(k))
			if redactAll || kl == "header" || kl == "headers" {
				out[k] = redactAnyMap(val, true)
				continue
			}
			if kl == "url" || SensitiveRedactKeys[kl] {
				out[k] = redactAnyLeaf(val)
				continue
			}
			out[k] = redactAnyMap(val, false)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactAnyMap(item, redactAll)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, s := range x {
			if redactAll {
				out[i] = RedactToken(s)
			} else {
				out[i] = RedactStringURLs(s)
			}
		}
		return out
	case string:
		if redactAll {
			if x == "" {
				return ""
			}
			return RedactToken(x)
		}
		return RedactStringURLs(x)
	default:
		if redactAll && x != nil {
			return RedactToken(fmt.Sprint(x))
		}
		return x
	}
}

func redactAnyLeaf(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case map[string]any:
		return redactAnyMap(x, true)
	case []any:
		return redactAnyMap(x, true)
	case []string:
		return redactAnyMap(x, true)
	default:
		s := fmt.Sprint(x)
		if s == "" {
			return ""
		}
		return RedactToken(s)
	}
}
