package proxy

import (
	"net/netip"
	"strings"
	"testing"
)

// 审阅探针：畸形 URI 不得 panic。
func FuzzZZReviewParseURI(f *testing.F) {
	seeds := []string{
		"ss://YWVzLTI1Ni1nY206cGFzcw@192.0.2.1:8388#a",
		"ss://YWVzLTI1Ni1nY206cGFzc0AxOTIuMC4yLjE6ODM4OA#b",
		"vmess://eyJ2IjoiMiIsInBzIjoiYSIsImFkZCI6IjE5Mi4wLjIuMSIsInBvcnQiOiI0NDMiLCJpZCI6IngifQ==",
		"vless://u@198.51.100.12:443?type=ws&security=reality&pbk=p&sid=a#V",
		"trojan://p@203.0.113.13:443?type=grpc&serviceName=x#T",
		"hysteria2://p@203.0.113.14:8443/?obfs=salamander#H",
		"hy2://p@[2001:db8::1]:443#H6",
		"tuic://u:p@192.0.2.15:443?alpn=h3#T",
		"anytls://p@198.51.100.16:443#A",
		"ss://", "vmess://", "vless://@:", "trojan://@", "tuic://:@:0", "ss://@#", "ss://Og==@:1",
		"vmess://e30=", "vmess://bnVsbA==", "vmess://W10=",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ParseSubscription([]byte(s))
		_, _ = ParseSubscription([]byte(s + "\n" + s))
	})
}

// 审阅探针：订阅节点禁用字段的大小写 / 下划线变体（含顶层与嵌套位置，B3）。
func TestZZReviewForbiddenKeyVariants(t *testing.T) {
	for _, k := range []string{"Interface-Name", "interface_name", "ROUTING-MARK", "dialer_proxy", "Dialer-Proxy"} {
		n := ProxyNode{
			"name": "n1", "type": "ss", "server": "203.0.113.1", "port": 1, "cipher": "aes-128-gcm", "password": "x",
			k: "eth0",
			"plugin-opts": map[string]any{
				"mode": "tls",
				k:      "eth1",
			},
			"smux": map[string]any{
				"enabled": true,
				k:         123,
			},
		}
		res, err := ProcessNodes([]ProxyNode{n}, ProcessOptions{IsSubscription: true})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Nodes) == 1 {
			if _, still := res.Nodes[0][k]; still {
				t.Errorf("variant key %q survived top-level subscription processing", k)
			}
			if po, ok := res.Nodes[0]["plugin-opts"].(map[string]any); ok {
				if _, still := po[k]; still {
					t.Errorf("variant key %q survived nested plugin-opts processing", k)
				}
			}
			if sm, ok := res.Nodes[0]["smux"].(map[string]any); ok {
				if _, still := sm[k]; still {
					t.Errorf("variant key %q survived nested smux processing", k)
				}
			}
		}
	}
	// 同步验证 override / raw_options / group options 的大小写与下划线变体拒绝（B3）。
	if err := ValidateProviderOverride(map[string]any{"Dialer_Proxy": "p1"}); err == nil {
		t.Errorf("expected ValidateProviderOverride to reject Dialer_Proxy")
	}
	if err := ValidateRawOptionsNoSecrets(map[string]any{"Auth_Str": "secret"}); err == nil {
		t.Errorf("expected ValidateRawOptionsNoSecrets to reject Auth_Str")
	}
	if err := ValidateGroupOptions(map[string]any{"Interface_Name": "eth0"}); err == nil {
		t.Errorf("expected ValidateGroupOptions to reject Interface_Name")
	}
}

// 审阅探针：SSRF 地址过滤表格（M7：去 zone、0.0.0.0/8、allow_private 严格边界）。
func TestZZReviewSSRFTable(t *testing.T) {
	deny := []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "169.254.1.1", "100.64.0.1",
		"198.18.0.1", "198.19.255.1", "0.0.0.0", "0.0.0.1", "0.1.2.3", "224.0.0.1", "255.255.255.255",
		"::1", "::", "fe80::1", "fe80::1%eth0", "fc00::1", "fec0::1", "fec0::1%eth0",
		"::ffff:127.0.0.1", "::127.0.0.1", "::127.0.0.1%eth0", "64:ff9b::7f00:1", "64:ff9b::7f00:1%eth0",
		"2002:7f00:1::1", "2002:7f00:1::1%eth0", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001::1%eth0",
		"fd00:ec2::254", "100::1%eth0",
	}
	for _, s := range deny {
		ip := netip.MustParseAddr(s)
		if err := ValidateSubscriptionTargetIP(ip, false); err == nil {
			t.Errorf("SSRF filter allowed %s", s)
		}
	}
	// allow_private=true 仍必须严格拒绝链路本地（含 169.254.170.2 ECS 元数据）、云元数据与 fake-ip（含 IPv6 默认段 fc00::/18）。
	for _, s := range []string{"169.254.169.254", "fd00:ec2::254", "198.18.0.1", "fc00::1", "169.254.170.2", "169.254.1.1", "fe80::1%eth0", "0.0.0.1"} {
		if err := ValidateSubscriptionTargetIP(netip.MustParseAddr(s), true); err == nil {
			t.Errorf("allow_private=true must still reject %s", s)
		}
	}
	// allow_private=true 放行 RFC 1918、RFC 4193 本地 ULA（fd00::/8）与回环。
	for _, s := range []string{"127.0.0.1", "::1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "fd00::1"} {
		if err := ValidateSubscriptionTargetIP(netip.MustParseAddr(s), true); err != nil {
			t.Errorf("allow_private=true should permit %s, got: %v", s, err)
		}
	}
	// B2 #3：确认脱敏标签采用带密钥的 HMAC（不同密钥输出不同哈希，且相同密钥确定一致）。
	k1 := make([]byte, 32)
	k2 := make([]byte, 32)
	k1[0] = 1
	k2[0] = 2
	t1a := RedactTokenWithKey(k1, "123456")
	t1b := RedactTokenWithKey(k1, "123456")
	t2 := RedactTokenWithKey(k2, "123456")
	if t1a != t1b || t1a == t2 {
		t.Errorf("B2 #3: expected keyed HMAC determinism and key isolation: t1a=%s t1b=%s t2=%s", t1a, t1b, t2)
	}
	if !strings.Contains("x", "x") {
		t.Fatal()
	}
}
