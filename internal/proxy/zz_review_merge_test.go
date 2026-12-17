package proxy

import (
	"reflect"
	"testing"
)

// 探针：API 返回脱敏节点 → UI 原样回传更新 → 嵌套脱敏值是否被还原（否则 «redacted:…» 字面量被写入节点定义）。
func TestZZReviewMergeRedactedNested(t *testing.T) {
	orig := ProxyNode{
		"name": "n", "type": "ss", "server": "203.0.113.1", "port": 443, "cipher": "aes-128-gcm", "password": "top",
		"plugin": "shadow-tls", "plugin-opts": map[string]any{"host": "a.example.com", "password": "nested", "version": 3},
		"ws-opts": map[string]any{"headers": map[string]any{"Host": "cdn.example.com"}},
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	back := mergeRedactedNodeFieldsWithKey(key, orig, RedactProxyNodeForAPIWithKey(key, orig))
	if !reflect.DeepEqual(map[string]any(orig), map[string]any(back)) {
		t.Errorf("round-trip through API redaction corrupts node:\norig=%v\nback=%v", orig, back)
	}
}
