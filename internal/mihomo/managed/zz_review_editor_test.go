package managed_test

import (
	"testing"

	"github.com/Derrors/ohmynet/internal/mihomo/managed"
)

// 审阅探针：编辑器边界输入。
func zzDesired() (map[string]string, map[string]bool) {
	d := map[string]string{
		"proxies":         "proxies:\n  - {name: N1, type: ss, server: 192.0.2.1, port: 443, cipher: aes-128-gcm, password: x}",
		"proxy-providers": "proxy-providers:\n  s1:\n    type: file\n    path: ./ohmynet-providers/s1.yaml",
		"proxy-groups":    "proxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - N1",
		"rule-providers":  "rule-providers: {}",
		"rules":           "rules:\n  - MATCH,PROXY",
	}
	p := map[string]bool{"proxies": true, "proxy-providers": true, "proxy-groups": true, "rule-providers": true, "rules": true}
	return d, p
}

func TestZZReviewEditorEdges(t *testing.T) {
	cases := map[string]string{
		"crlf":                       "mixed-port: 7890\r\nrules:\r\n  - MATCH,DIRECT\r\ndns:\r\n  enable: true\r\n",
		"bom":                        "\xEF\xBB\xBFmixed-port: 7890\nrules: []\n",
		"comment_between":            "dns:\n  enable: true\n# about rules\nrules:\n  - MATCH,DIRECT\n# about tun (after rules)\n  # indented comment after rules\ntun:\n  enable: false\n",
		"flow_rules":                 "rules: [MATCH,DIRECT]\ntun: {enable: false}\n",
		"quoted_key":                 "\"rules\":\n  - MATCH,DIRECT\n'proxies': []\nlog-level: info\n",
		"dup_rules":                  "rules:\n  - DOMAIN,old.example.com,DIRECT\ndns:\n  enable: true\nrules:\n  - MATCH,DIRECT\n",
		"eof_block_no_nl":            "dns:\n  enable: true\nscript:\n  code: |\n    def main():\n      return 1",
		"eof_empty_managed":          "dns:\n  enable: true\nrules:",
		"doc_header":                 "---\nmixed-port: 7890\nrules:\n  - MATCH,DIRECT\n",
		"doc_end_marker":             "mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n...\n",
		"doc_end_marker_miss":        "mixed-port: 7890\n...\n",
		"tab_in_value":               "log-level: \"in\tfo\"\nrules:\n  - MATCH,DIRECT\n",
		"nel":                        "log-level: info\u0085x\nrules:\n  - MATCH,DIRECT\n",
		"ls":                         "dns:\n  nameserver: [\"a b\"]\nrules:\n  - MATCH,DIRECT\n",
		"explicit_key":               "? rules\n: - MATCH,DIRECT\ndns:\n  enable: true\n",
		"middle_key_plain_multiline": "dns:\n  enable: true\nrules:\n  - DOMAIN,a.example.com,\n    DIRECT\nprofile:\n  store-selected: true\n",
		"rules_seq_same_indent":      "rules:\n- MATCH,DIRECT\n# c\ntun:\n  enable: false\n",
		"commented_out_tail":         "rules:\n  - MATCH,DIRECT\n#  - DOMAIN,x.example.com,DIRECT\nhosts:\n  a.example.com: 192.0.2.1\n",
		"merge_key_dns":              "dns: &d\n  enable: true\nrules:\n  - MATCH,DIRECT\n",
	}
	for name, raw := range cases {
		d, p := zzDesired()
		res, err := managed.ReplaceTopLevelSections([]byte(raw), d, p)
		if name == "dup_rules" {
			if err == nil {
				t.Errorf("[dup_rules] S1: expected duplicate top-level key rejected, got OK: %q", res.NewBytes)
			}
			continue
		}
		if name == "doc_end_marker_miss" {
			if err != nil {
				t.Errorf("[doc_end_marker_miss] S2: expected trailing '...' handled cleanly, got err=%v", err)
			}
			continue
		}
		if err != nil {
			t.Logf("[%s] ERR %v", name, err)
			continue
		}
		t.Logf("[%s] OK", name)
	}
}

// 空 section：sectionPresent=true 但文本为空 -> 是否删掉原键？
func TestZZReviewEditorEmptyDesired(t *testing.T) {
	raw := "dns:\n  enable: true\nrules:\n  - MATCH,DIRECT\nproxies:\n  - {name: a, type: ss, server: 192.0.2.1, port: 1}\n"
	d := map[string]string{"rules": "", "proxies": "proxies: []"}
	p := map[string]bool{"rules": true, "proxies": true}
	res, err := managed.ReplaceTopLevelSections([]byte(raw), d, p)
	if err != nil {
		t.Fatalf("err %v", err)
	}
	t.Logf("out=%q", res.NewBytes)
}
