package proxy_test

// 审阅方探针（M4b 后端预审）：多种常见 YAML 写法导入后，第一次预览必须为 noop。

import (
	"context"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/proxy"
)

func TestReviewNoopAfterImportVariousStyles(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"flow_and_comments": `mixed-port: 7890
# 节点
proxies:
  - {name: "SS-A", type: ss, server: 198.51.100.10, port: 8388, cipher: aes-128-gcm, password: "pw-a"}  # 行尾注释
  - name: 'SS-B'
    type: ss
    server: 198.51.100.11
    port: "8389"
    cipher: aes-128-gcm
    password: pw-b
proxy-groups:
  - {name: Proxy, type: select, proxies: [SS-A, SS-B, DIRECT]}
rules:
  # 注释
  - DOMAIN-SUFFIX,example.com,Proxy
  - "MATCH,DIRECT"
dns:
  enable: true
`,
		"anchors_merge": `proxies:
  - name: SS-A
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: pw-a
base: &base
  type: url-test
  url: http://example.com/204
  interval: 300
proxy-groups:
  - <<: *base
    name: Auto
    proxies: [SS-A]
  - name: Proxy
    type: select
    proxies:
      - Auto
      - DIRECT
rules:
  - MATCH,Proxy
`,
		"managed_keys_interleaved_and_nulls": `rules:
  - MATCH,Proxy
port: 7890
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - DIRECT
proxies:
rule-providers:
log-level: info
`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			h := newTestProxyHarness(t, raw)
			imp, err := h.svc.ImportInstanceConfig(ctx, "admin", "127.0.0.1", h.instanceID, proxy.ImportOptions{})
			if name == "anchors_merge" {
				// review-pre.md 裁定：含锚点的配置按 M4a 规则拒绝导入。
				if err == nil || !strings.Contains(strings.ToLower(err.Error()), "anchor") {
					t.Fatalf("expected anchors_merge rejected per M4a rule, got imp=%+v err=%v", imp, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("import: %v", err)
			}
			if !imp.RoundTripOK {
				t.Fatalf("round trip not ok: %+v", *imp.Report.RoundTrip)
			}
			if _, err := h.svc.SwitchProxyMode(ctx, "admin", "127.0.0.1", h.instanceID, proxy.ProxyModeFull); err != nil {
				t.Fatalf("switch: %v", err)
			}
			prev, err := h.svc.PreviewApply(ctx, h.instanceID)
			if err != nil {
				t.Fatalf("preview: %v", err)
			}
			if !prev.Noop || prev.RedactedConfigDiff != "" || len(prev.Summary.GroupsChanged) != 0 {
				t.Fatalf("FAIL noop=%v groups_changed=%v diff:\n%s", prev.Noop, prev.Summary.GroupsChanged, prev.RedactedConfigDiff)
			}
		})
	}
}
