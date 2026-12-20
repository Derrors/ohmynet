package proxy_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/proxy"
)

func TestParseSubscriptionFormatsAndSevenURISchemes(t *testing.T) {
	t.Parallel()
	// 1. Clash YAML：只取 proxies，忽略其他顶层键并告警。
	clashYAML := `
mixed-port: 7890
allow-lan: true
dns:
  enable: true
proxies:
  - name: "HK 01"
    type: ss
    server: 192.0.2.10
    port: 443
    cipher: aes-256-gcm
    password: secret-pass-value
proxy-groups:
  - name: PROXY
    type: select
    proxies: ["HK 01"]
rules:
  - MATCH,PROXY
`
	res, err := proxy.ParseSubscription([]byte(clashYAML))
	if err != nil {
		t.Fatalf("ParseSubscription Clash YAML: %v", err)
	}
	if res.Format != proxy.FormatClashYAML {
		t.Fatalf("expected format %q, got %q", proxy.FormatClashYAML, res.Format)
	}
	if len(res.Nodes) != 1 || res.Nodes[0].Name() != "HK 01" || res.Nodes[0].Type() != "ss" {
		t.Fatalf("unexpected Clash YAML nodes: %+v", res.Nodes)
	}
	joinedWarn := strings.Join(res.Warnings, "; ")
	for _, ignoredKey := range []string{"allow-lan", "dns", "mixed-port", "proxy-groups", "rules"} {
		if !strings.Contains(joinedWarn, ignoredKey) {
			t.Errorf("expected ignored top-level key %q in warnings, got: %v", ignoredKey, res.Warnings)
		}
	}

	// 2. 全部 7 种 URI scheme 各一个 fixture + 未知 scheme 跳过并告警（明文与 Base64 均测）。
	vmessJSON := `{"v":"2","ps":"VMess-JP","add":"198.51.100.11","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","scy":"auto","net":"ws","path":"/vm","host":"vm.example.com","tls":"tls","sni":"vm.example.com"}`
	ssCreds := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:ss-pass-01"))
	uris := []string{
		"ss://" + ssCreds + "@192.0.2.11:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dobfs.example.com#SS-HK",
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON)),
		"vless://22222222-2222-2222-2222-222222222222@198.51.100.12:443?type=ws&security=reality&sni=cdn.example.com&pbk=pubkey123&sid=abcd&fp=chrome&path=%2Fvless&host=cdn.example.com#VLESS-US",
		"trojan://trojan-pass@203.0.113.13:443?sni=tj.example.com&allowInsecure=1&type=grpc&serviceName=tjgrpc#Trojan-SG",
		"hysteria2://hy2-pass@203.0.113.14:8443/?sni=hy2.example.com&insecure=1&obfs=salamander&obfs-password=obfs-secret#HY2-JP",
		"tuic://33333333-3333-3333-3333-333333333333:tuic-pass@192.0.2.15:443?sni=tuic.example.com&alpn=h3&congestion_control=bbr&udp_relay_mode=native#TUIC-UK",
		"anytls://any-pass@198.51.100.16:443?sni=any.example.com&alpn=h2,http/1.1&insecure=1#AnyTLS-DE",
		"unknownproto://foo@192.0.2.99:443#ShouldSkip",
	}
	plainText := strings.Join(uris, "\n")

	for _, tc := range []struct {
		name   string
		input  []byte
		format string
	}{
		{"plain_uri", []byte(plainText), proxy.FormatPlainURI},
		{"base64_uri", []byte(base64.StdEncoding.EncodeToString([]byte(plainText))), proxy.FormatBase64URI},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := proxy.ParseSubscription(tc.input)
			if err != nil {
				t.Fatalf("ParseSubscription(%s): %v", tc.name, err)
			}
			if got.Format != tc.format {
				t.Fatalf("expected format %q, got %q", tc.format, got.Format)
			}
			if len(got.Nodes) != 7 {
				t.Fatalf("expected 7 parsed nodes, got %d (%+v)", len(got.Nodes), got.Nodes)
			}
			wantTypes := []string{"ss", "vmess", "vless", "trojan", "hysteria2", "tuic", "anytls"}
			for i, wt := range wantTypes {
				if got.Nodes[i].Type() != wt {
					t.Errorf("node[%d]: want type %q, got %q", i, wt, got.Nodes[i].Type())
				}
			}
			// 验证关键协议字段映射
			if got.Nodes[0]["plugin"] != "obfs" {
				t.Errorf("expected ss obfs plugin normalized to 'obfs', got %v", got.Nodes[0]["plugin"])
			}
			if wsOpts, ok := got.Nodes[1]["ws-opts"].(map[string]any); !ok || wsOpts["path"] != "/vm" {
				t.Errorf("expected vmess ws-opts path=/vm, got %#v", got.Nodes[1]["ws-opts"])
			}
			if ro, ok := got.Nodes[2]["reality-opts"].(map[string]any); !ok || ro["public-key"] != "pubkey123" || ro["short-id"] != "abcd" {
				t.Errorf("expected vless reality-opts, got %#v", got.Nodes[2]["reality-opts"])
			}
			if goOpts, ok := got.Nodes[3]["grpc-opts"].(map[string]any); !ok || goOpts["grpc-service-name"] != "tjgrpc" {
				t.Errorf("expected trojan grpc-opts, got %#v", got.Nodes[3]["grpc-opts"])
			}
			if got.Nodes[4]["obfs"] != "salamander" || got.Nodes[4]["obfs-password"] != "obfs-secret" {
				t.Errorf("expected hy2 obfs fields, got %#v", got.Nodes[4])
			}
			if got.Nodes[5]["congestion-controller"] != "bbr" || got.Nodes[5]["udp-relay-mode"] != "native" {
				t.Errorf("expected tuic fields, got %#v", got.Nodes[5])
			}
			if got.Nodes[6]["sni"] != "any.example.com" {
				t.Errorf("expected anytls sni, got %#v", got.Nodes[6])
			}
			if !strings.Contains(strings.Join(got.Warnings, ";"), "unknownproto") {
				t.Errorf("expected warning for unknown scheme, got %v", got.Warnings)
			}
		})
	}
}

func TestParseSubscriptionErrorsAndLimits(t *testing.T) {
	t.Parallel()
	// 1. 超过 10 MiB 拒绝，绝不截断后继续解析。
	oversized := append([]byte("proxies:\n  - {name: A, type: ss, server: 192.0.2.1, port: 443}\n# "), bytes.Repeat([]byte("a"), proxy.MaxSubscriptionBytes)...)
	if _, err := proxy.ParseSubscription(oversized); !errors.Is(err, proxy.ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got %v", err)
	}

	// 2. 无法识别的文本内容报错。
	for _, bad := range []string{
		"",
		"   \n\t ",
		"<html><body>502 Bad Gateway</body></html>",
		"proxies: [",
		"just random plain text without schemes",
	} {
		if _, err := proxy.ParseSubscription([]byte(bad)); !errors.Is(err, proxy.ErrUnsupportedFormat) {
			t.Errorf("expected ErrUnsupportedFormat for %q, got %v", bad, err)
		}
	}

	// 3. 含 YAML 锚点/别名的订阅被拒绝。
	anchorYAML := `
proxies:
  - &base
    name: A
    type: ss
    server: 192.0.2.1
    port: 443
    cipher: aes-256-gcm
    password: p
  - <<: *base
    name: B
`
	if _, err := proxy.ParseSubscription([]byte(anchorYAML)); !errors.Is(err, proxy.ErrUnsupportedFormat) {
		t.Fatalf("expected anchor YAML to fail with ErrUnsupportedFormat, got %v", err)
	}
}

func TestParseUserInfoHeader(t *testing.T) {
	t.Parallel()
	info := proxy.ParseUserInfoHeader("upload=1024; download=2048; total=1048576; expire=1893456000")
	if info == nil {
		t.Fatalf("expected parsed UserInfo")
	}
	if info.Upload != 1024 || info.Download != 2048 || info.Total != 1048576 || info.Expire != 1893456000 {
		t.Fatalf("unexpected UserInfo: %+v", info)
	}
	if proxy.ParseUserInfoHeader("") != nil {
		t.Fatalf("expected nil for empty header")
	}
	if proxy.ParseUserInfoHeader("garbage") != nil {
		t.Fatalf("expected nil for invalid header")
	}
}
