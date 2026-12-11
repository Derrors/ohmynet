// Adapted from neko-cube (https://github.com/serenader2014/neko-cube, commit 1f1b2ba73446, MIT License).
// Ported test cases per M4a spec §9 #5 and qa.md A3:
//   - subscription.test.ts:24  ("parses base64 encoded uri subscriptions")
//   - subscription.test.ts:53  ("filters placeholder clash yaml proxies")
// (Compiler test cases from compile.test.ts:6, 71, 129, 245, 284, 331, 398, 443 are added alongside compiler.go.)
package proxy_test

import (
	"encoding/base64"
	"testing"

	"github.com/Derrors/ohmynet/internal/proxy"
)

func TestNekoCubeSubscriptionPortedCases(t *testing.T) {
	t.Run("subscription.test.ts:24 parses base64 encoded uri subscriptions", func(t *testing.T) {
		rawURIs := "hysteria2://password@example.com:443/?insecure=1&sni=cdn.example.com#%F0%9F%87%AF%F0%9F%87%B5%E6%97%A5%E6%9C%AC\n" +
			"vless://uuid@example.com:443?type=ws&encryption=none&security=tls&host=cdn.example.com&path=%2Fws&sni=cdn.example.com#US-01"
		encoded := base64.StdEncoding.EncodeToString([]byte(rawURIs))

		parsed, err := proxy.ParseSubscription([]byte(encoded))
		if err != nil {
			t.Fatalf("ParseSubscription: %v", err)
		}
		if parsed.Format != proxy.FormatBase64URI {
			t.Fatalf("expected format %q, got %q", proxy.FormatBase64URI, parsed.Format)
		}
		if len(parsed.Nodes) != 2 {
			t.Fatalf("expected 2 proxies, got %d", len(parsed.Nodes))
		}
		if parsed.Nodes[0].Type() != "hysteria2" {
			t.Errorf("node[0].type = %q, want hysteria2", parsed.Nodes[0].Type())
		}
		if parsed.Nodes[0].Name() != "🇯🇵日本" {
			t.Errorf("node[0].name = %q, want 🇯🇵日本", parsed.Nodes[0].Name())
		}
		if parsed.Nodes[1].Type() != "vless" {
			t.Errorf("node[1].type = %q, want vless", parsed.Nodes[1].Type())
		}
		wsOpts, ok := parsed.Nodes[1]["ws-opts"].(map[string]any)
		if !ok {
			t.Fatalf("expected ws-opts map on vless node, got %#v", parsed.Nodes[1]["ws-opts"])
		}
		if wsOpts["path"] != "/ws" {
			t.Errorf("ws-opts.path = %v, want /ws", wsOpts["path"])
		}
		headers, ok := wsOpts["headers"].(map[string]any)
		if !ok || headers["Host"] != "cdn.example.com" {
			t.Errorf("ws-opts.headers = %#v, want Host=cdn.example.com", wsOpts["headers"])
		}
	})

	t.Run("subscription.test.ts:53 filters placeholder clash yaml proxies", func(t *testing.T) {
		rawYAML := `
proxies:
  - name: "当前Clash客户端不支持本机场协议"
    type: ss
    server: 127.0.0.1
    port: 1234
    password: test
    cipher: aes-256-gcm
  - name: "HK 01"
    type: ss
    server: 192.0.2.1
    port: 443
    password: test
    cipher: aes-256-gcm
`
		parsed, err := proxy.ParseSubscription([]byte(rawYAML))
		if err != nil {
			t.Fatalf("ParseSubscription: %v", err)
		}
		processed, err := proxy.ProcessNodes(parsed.Nodes, proxy.ProcessOptions{
			IsSubscription: true,
			Deduplicate:    true,
		})
		if err != nil {
			t.Fatalf("ProcessNodes: %v", err)
		}
		if len(processed.Nodes) != 1 {
			t.Fatalf("expected 1 proxy after placeholder filter, got %d (%+v)", len(processed.Nodes), processed.Nodes)
		}
		if processed.Nodes[0].Name() != "HK 01" {
			t.Errorf("surviving proxy = %q, want %q", processed.Nodes[0].Name(), "HK 01")
		}
	})
}
