package proxy_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/proxy"
)

func TestIsPlaceholderServerHostTable(t *testing.T) {
	t.Parallel()
	// 只判断 IP 字面量与 localhost/*.local/*.localhost，放行 RFC 5737/3849 文档测试段与普通域名。
	cases := []struct {
		host string
		want bool
	}{
		{"", true},
		{"localhost", true},
		{"sub.localhost", true},
		{"printer.local", true},
		{"127.0.0.1", true},
		{"127.0.1.5", true},
		{"::1", true},
		{"[::1]", true},
		{"0.0.0.0", true},
		{"::", true},
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"192.168.1.1", true},
		{"fc00::1", true},
		{"fd12:3456::1", true},
		{"169.254.169.254", true},
		{"fe80::1%eth0", true},
		{"100.64.0.1", true},
		{"198.18.0.1", true},
		{"224.0.0.1", true},
		{"240.0.0.1", true},
		{"255.255.255.255", true},
		{"::ffff:127.0.0.1", true},
		// 放行 RFC 5737 / RFC 3849（测试与 arm 隔离 fixture 所需）
		{"192.0.2.1", false},
		{"198.51.100.42", false},
		{"203.0.113.20", false},
		{"2001:db8::1", false},
		{"[2001:db8::1]", false},
		// 放行公网示例域名（绝不做 DNS 解析）
		{"node1.example.com", false},
		{"hk.example.org", false},
	}
	for _, tc := range cases {
		if got := proxy.IsPlaceholderServerHost(tc.host); got != tc.want {
			t.Errorf("IsPlaceholderServerHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestProcessNodesWhitelistStripPlaceholderDedupAndRename(t *testing.T) {
	t.Parallel()
	longName := strings.Repeat("a", 129)
	raw := []proxy.ProxyNode{
		// 1. 合法节点且携带被禁字段 -> 剥离危险字段后保留
		{
			"name":           "HK-01",
			"type":           "ss",
			"server":         "192.0.2.10",
			"port":           443,
			"cipher":         "aes-256-gcm",
			"password":       "p1",
			"interface-name": "eth0",
			"routing-mark":   666,
			"dialer-proxy":   "OTHER",
		},
		// 2. 与上面完全同指纹的重复节点（不同名）-> 去重丢弃
		{
			"name":     "HK-01-dup",
			"type":     "ss",
			"server":   "192.0.2.10",
			"port":     443,
			"cipher":   "aes-256-gcm",
			"password": "p1",
		},
		// 3. 同名但不同端点 -> 改名为 HK-01 #2（加前缀后）并告警
		{
			"name":     "HK-01",
			"type":     "ss",
			"server":   "192.0.2.11",
			"port":     443,
			"cipher":   "aes-256-gcm",
			"password": "p2",
		},
		// 4. 不在白名单的协议类型 -> 丢弃并告警
		{
			"name":   "Evil-Direct",
			"type":   "direct",
			"server": "192.0.2.12",
			"port":   443,
		},
		// 5. 空名 / 超长名 -> 丢弃并告警
		{
			"name":   "",
			"type":   "trojan",
			"server": "192.0.2.13",
			"port":   443,
		},
		{
			"name":   longName,
			"type":   "trojan",
			"server": "192.0.2.14",
			"port":   443,
		},
		// 6. 占位节点（名称关键字 + 保留地址）-> 丢弃
		{
			"name":   "剩余流量：88 GB",
			"type":   "ss",
			"server": "192.0.2.15",
			"port":   443,
		},
		{
			"name":   "JP-Local",
			"type":   "ss",
			"server": "127.0.0.1",
			"port":   443,
		},
		// 7. 被 exclude_filter 排除
		{
			"name":   "HK-TestOnly",
			"type":   "ss",
			"server": "192.0.2.16",
			"port":   443,
		},
	}

	res, err := proxy.ProcessNodes(raw, proxy.ProcessOptions{
		IsSubscription: true,
		Filter:         `(?i)^HK`,
		ExcludeFilter:  `TestOnly`,
		RenameRules:    []proxy.RenameRule{{Pattern: `^HK-`, Replacement: "HongKong-"}},
		NamePrefix:     "[SubA] ",
		Deduplicate:    true,
	})
	if err != nil {
		t.Fatalf("ProcessNodes: %v", err)
	}
	if len(res.Nodes) != 2 {
		t.Fatalf("expected 2 surviving nodes, got %d: %+v", len(res.Nodes), res.Nodes)
	}
	if res.Nodes[0].Name() != "[SubA] HongKong-01" {
		t.Errorf("node[0] name = %q, want %q", res.Nodes[0].Name(), "[SubA] HongKong-01")
	}
	if res.Nodes[1].Name() != "[SubA] HongKong-01 #2" {
		t.Errorf("node[1] name = %q, want %q", res.Nodes[1].Name(), "[SubA] HongKong-01 #2")
	}
	for _, fk := range proxy.ForbiddenSubscriptionNodeKeys {
		if _, exists := res.Nodes[0][fk]; exists {
			t.Errorf("expected forbidden key %q stripped from subscription node", fk)
		}
	}
	if res.DedupedCount != 1 {
		t.Errorf("expected DedupedCount=1, got %d", res.DedupedCount)
	}
	joinedWarn := strings.Join(res.Warnings, "; ")
	for _, substr := range []string{"stripped forbidden fields", "disallowed type", "renamed duplicate"} {
		if !strings.Contains(joinedWarn, substr) {
			t.Errorf("expected warning containing %q, got: %v", substr, res.Warnings)
		}
	}
}

func TestRegionKeywordWordBoundary(t *testing.T) {
	t.Parallel()
	// 地域关键字匹配按词边界，Russia 和 Australia 绝不能被当成 US（neko-cube 已知缺陷）。
	cases := []struct {
		name   string
		region string
		want   bool
	}{
		{"Russia-01", "US", false},
		{"Australia-Sydney", "US", false},
		{"Austria-Vienna", "US", false},
		{"Belarus-Minsk", "US", false},
		{"US-01", "US", true},
		{"[Sub] US Los Angeles", "US", true},
		{"USA-West", "US", true},
		{"美国 硅谷 01", "US", true},
		{"Russia-01", "RU", true},
		{"Australia-Sydney", "AU", true},
		{"HongKong-01", "HK", true},
		{"HK-01", "HK", true},
		{"UK-London", "UK", true},
		{"Ukraine-Kyiv", "UK", false},
	}
	compiled := make(map[string]*regexp.Regexp, len(proxy.RegionPresets))
	for _, p := range proxy.RegionPresets {
		compiled[p.Code] = regexp.MustCompile(p.Regex)
	}
	for _, tc := range cases {
		re, ok := compiled[tc.region]
		if !ok {
			t.Fatalf("missing region preset %q", tc.region)
		}
		if got := re.MatchString(tc.name); got != tc.want {
			t.Errorf("RegionPresets[%q].MatchString(%q) = %v, want %v", tc.region, tc.name, got, tc.want)
		}
	}
}

func TestNodeFingerprintDeterministicAndCollisionResistant(t *testing.T) {
	t.Parallel()
	n1 := proxy.ProxyNode{
		"name":    "HK-Node-A",
		"type":    "vmess",
		"server":  "192.0.2.10",
		"port":    443,
		"uuid":    "11111111-1111-1111-1111-111111111111",
		"alterId": int64(0),
		"tls":     true,
		"network": "ws",
		"ws-opts": map[string]any{"path": "/ws", "headers": map[string]any{"Host": "ws.example.com", "X-A": "1"}},
		"alpn":    []string{"h2", "http/1.1"},
	}
	// 不同名称、不同整数/浮点数值类型、不同 map 构造顺序应产出完全一致的指纹。
	n2 := proxy.ProxyNode{
		"name":    "HK-Node-B-Renamed",
		"type":    "vmess",
		"server":  "192.0.2.10",
		"port":    float64(443),
		"uuid":    "11111111-1111-1111-1111-111111111111",
		"alterId": 0,
		"tls":     true,
		"network": "ws",
		"ws-opts": map[string]any{"headers": map[string]any{"X-A": "1", "Host": "ws.example.com"}, "path": "/ws"},
		"alpn":    []any{"h2", "http/1.1"},
	}
	fp1 := proxy.NodeFingerprint(n1)
	fp2 := proxy.NodeFingerprint(n2)
	if fp1 == "" || fp1 != fp2 {
		t.Fatalf("expected identical fingerprint for semantically equivalent nodes: %q vs %q", fp1, fp2)
	}

	// 字段边界拼接碰撞测试：server="ab"+password="c" 绝不能等于 server="a"+password="bc"。
	a := proxy.ProxyNode{"type": "ss", "server": "ab", "password": "c", "port": 443}
	b := proxy.ProxyNode{"type": "ss", "server": "a", "password": "bc", "port": 443}
	if proxy.NodeFingerprint(a) == proxy.NodeFingerprint(b) {
		t.Fatalf("fingerprint collision across field boundaries")
	}

	// dialer-proxy 必须区分。
	n3 := n1.Clone()
	n3["dialer-proxy"] = "RELAY"
	if proxy.NodeFingerprint(n3) == fp1 {
		t.Fatalf("expected distinct fingerprint when dialer-proxy differs")
	}
}
