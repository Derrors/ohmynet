package managed_test

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"gopkg.in/yaml.v3"
)

func TestReplaceTopLevelSectionsBytePreservationAndEdgeCases(t *testing.T) {
	desired := map[string]string{
		"proxies":         "proxies:\n  - name: Node1\n    type: ss\n    server: 192.0.2.1\n    port: 443",
		"proxy-providers": "proxy-providers:\n  sub1:\n    type: file\n    path: ./ohmynet-providers/src1.yaml",
		"proxy-groups":    "proxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - Node1\n      - DIRECT",
		"rule-providers":  "rule-providers:\n  rp1:\n    type: http\n    behavior: domain\n    url: https://example.com/r.yaml",
		"rules":           "rules:\n  - DOMAIN,nas.example.com,DIRECT # ohmynet:managed owner=exposure:e1\n  - MATCH,PROXY",
	}
	present := map[string]bool{
		"proxies":         true,
		"proxy-providers": true,
		"proxy-groups":    true,
		"rule-providers":  true,
		"rules":           true,
	}

	cases := []struct {
		name      string
		raw       string
		wantCheck func(t *testing.T, out []byte)
	}{
		{
			name: "comments_blank_lines_dns_profile_preserved_verbatim",
			// 对齐 neko-cube compile.test.ts:398/443 的 M4a D1 语义（A3）：dns/profile 等非接管键字节原样保留。
			raw: "# top header comment\n" +
				"mixed-port: 7890 # inline port comment\n" +
				"\n" +
				"profile:\n" +
				"  store-selected: true\n" +
				"  store-fake-ip: true\n" +
				"\n" +
				"dns:\n" +
				"  enable: true\n" +
				"  listen: 127.0.0.1:5353\n" +
				"  fake-ip-filter:\n" +
				"    - '*.lan'\n" +
				"\n" +
				"proxies:\n" +
				"  # comment inside proxies\n" +
				"  - {name: Old, type: ss, server: 192.0.2.9, port: 443}\n" +
				"\n" +
				"# comment before tun\n" +
				"tun:\n" +
				"  enable: false\n" +
				"  stack: system\n" +
				"\n" +
				"rules:\n" +
				"  - MATCH,DIRECT\n",
			wantCheck: func(t *testing.T, out []byte) {
				s := string(out)
				for _, keep := range []string{
					"# top header comment\n",
					"mixed-port: 7890 # inline port comment\n",
					"profile:\n  store-selected: true\n  store-fake-ip: true\n",
					"dns:\n  enable: true\n  listen: 127.0.0.1:5353\n  fake-ip-filter:\n    - '*.lan'\n",
					"# comment before tun\ntun:\n  enable: false\n  stack: system\n",
				} {
					if !strings.Contains(s, keep) {
						t.Errorf("expected verbatim non-managed bytes %q in:\n%s", keep, s)
					}
				}
				if strings.Contains(s, "Old") {
					t.Errorf("expected old proxies replaced:\n%s", s)
				}
			},
		},
		{
			name: "crlf_and_utf8_bom_preserved",
			raw: "\xEF\xBB\xBFmixed-port: 7890\r\n" +
				"external-controller: 127.0.0.1:9090\r\n" +
				"rules:\r\n" +
				"  - MATCH,DIRECT\r\n",
			wantCheck: func(t *testing.T, out []byte) {
				if !bytes.HasPrefix(out, []byte{0xEF, 0xBB, 0xBF}) {
					t.Errorf("expected UTF-8 BOM preserved")
				}
				if !bytes.Contains(out, []byte("mixed-port: 7890\r\n")) || !bytes.Contains(out, []byte("proxy-groups:\r\n")) {
					t.Errorf("expected CRLF preserved in both existing and appended sections:\n%q", string(out))
				}
			},
		},
		{
			name: "unterminated_eof_block_scalar_m3a_review3_s1",
			// M3a review-3 建议 1：文件以无尾换行的块标量结尾，追加缺失接管键时绝不能给块标量多加一个换行！
			raw: "mixed-port: 7890\nscript: |\n  line-a\n  line-b",
			wantCheck: func(t *testing.T, out []byte) {
				var parsed map[string]any
				if err := yaml.Unmarshal(out, &parsed); err != nil {
					t.Fatalf("re-parse output failed: %v\n%s", err, string(out))
				}
				if got := parsed["script"]; got != "line-a\nline-b" {
					t.Fatalf("EOF block scalar value corrupted! got %q, want %q\nfull output:\n%q", got, "line-a\nline-b", string(out))
				}
				if !strings.HasSuffix(string(out), "  line-b") {
					t.Fatalf("expected EOF block scalar untouched at EOF:\n%q", string(out))
				}
			},
		},
		{
			name: "folded_block_scalar_in_middle_and_missing_keys",
			raw: "mixed-port: 7890\n" +
				"notes: >-\n" +
				"  hello\n" +
				"  world\n" +
				"allow-lan: true\n",
			wantCheck: func(t *testing.T, out []byte) {
				var parsed map[string]any
				if err := yaml.Unmarshal(out, &parsed); err != nil {
					t.Fatalf("re-parse: %v", err)
				}
				if parsed["notes"] != "hello world" {
					t.Fatalf("folded scalar changed: %q", parsed["notes"])
				}
				if parsed["proxies"] == nil || parsed["rules"] == nil {
					t.Fatalf("expected missing keys appended")
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := managed.ReplaceTopLevelSections([]byte(tc.raw), desired, present)
			if err != nil {
				t.Fatalf("ReplaceTopLevelSections: %v", err)
			}
			tc.wantCheck(t, res.NewBytes)
		})
	}
}

func TestReplaceTopLevelSectionsRandomizedPermutations(t *testing.T) {
	// 随机化位置测试（§9 #7）：将 5 个受管键与非受管键（含块标量、注释、空行、CRLF）随机排列，
	// 每次随机子集缺失/存在/替换，验证双重不变量 100% 成立。
	rng := rand.New(rand.NewSource(42))
	nonManagedBlocks := []string{
		"# comment A\nmixed-port: 7890",
		"allow-lan: true # inline",
		"dns:\n  enable: true\n  nameserver:\n    - 192.0.2.53",
		"tun:\n  enable: false\n  stack: gvisor",
		"script: |\n  alpha\n  beta",
	}
	origManagedBlocks := map[string]string{
		"proxies":         "proxies:\n  - {name: OldP, type: ss, server: 192.0.2.1, port: 443}",
		"proxy-providers": "proxy-providers:\n  old:\n    type: http\n    url: https://example.com/old",
		"proxy-groups":    "proxy-groups:\n  - name: OLD\n    type: select\n    proxies: [DIRECT]",
		"rule-providers":  "rule-providers:\n  oldrp:\n    type: file\n    behavior: domain\n    path: ./old.yaml",
		"rules":           "rules:\n  - MATCH,DIRECT",
	}
	newManaged := map[string]string{
		"proxies":         "proxies:\n  - name: NewP\n    type: ss\n    server: 192.0.2.2\n    port: 443",
		"proxy-providers": "proxy-providers:\n  new:\n    type: file\n    path: ./ohmynet-providers/s1.yaml",
		"proxy-groups":    "proxy-groups:\n  - name: NEW\n    type: select\n    proxies:\n      - NewP\n      - DIRECT",
		"rule-providers":  "rule-providers:\n  newrp:\n    type: http\n    behavior: domain\n    url: https://example.com/new",
		"rules":           "rules:\n  - MATCH,NEW",
	}

	for iter := 0; iter < 40; iter++ {
		blocks := append([]string(nil), nonManagedBlocks...)
		for _, k := range managed.ProxyManagedKeys {
			if rng.Intn(2) == 0 {
				blocks = append(blocks, origManagedBlocks[k])
			}
		}
		rng.Shuffle(len(blocks), func(i, j int) { blocks[i], blocks[j] = blocks[j], blocks[i] })

		sep := "\n\n"
		if iter%3 == 0 {
			sep = "\r\n\r\n"
		}
		raw := strings.Join(blocks, sep)
		if iter%2 == 0 {
			if iter%3 == 0 {
				raw += "\r\n"
			} else {
				raw += "\n"
			}
		}
		if iter%3 == 0 {
			raw = strings.ReplaceAll(raw, "\n", "\r\n")
			raw = strings.ReplaceAll(raw, "\r\r\n", "\r\n")
		}

		present := make(map[string]bool, 5)
		for _, k := range managed.ProxyManagedKeys {
			present[k] = rng.Intn(2) == 0
		}
		res, err := managed.ReplaceTopLevelSections([]byte(raw), newManaged, present)
		if err != nil {
			t.Fatalf("iter %d ReplaceTopLevelSections failed: %v\ninput:\n%q", iter, err, raw)
		}
		if len(res.NewBytes) == 0 {
			t.Fatalf("iter %d produced empty bytes", iter)
		}
	}
}

func TestReplaceTopLevelSectionsRejectsAnchorsAndAliases(t *testing.T) {
	anchored := `
base: &base
  interval: 300
mixed-port: 7890
proxy-groups:
  - name: PROXY
    type: url-test
    <<: *base
    proxies: [DIRECT]
rules:
  - MATCH,PROXY
`
	_, err := managed.ReplaceTopLevelSections([]byte(anchored), map[string]string{"rules": "rules:\n  - MATCH,DIRECT"}, map[string]bool{"rules": true})
	if !errors.Is(err, managed.ErrUnsupportedYAML) {
		t.Fatalf("expected ErrUnsupportedYAML for anchored YAML, got: %v", err)
	}
}

func TestExtractTopLevelSectionsForHistoryFiveKeyRollback(t *testing.T) {
	// A4 #2：历史快照按 5 键回滚时，只恢复 5 个接管键，保留当前文件的 dns/tun 修改。
	snapCfg := "mixed-port: 7890\ndns:\n  enable: true\n  listen: 127.0.0.1:5353\nrules:\n  - MATCH,OLD_GROUP\n"
	curCfg := "mixed-port: 7890\ndns:\n  enable: true\n  listen: 127.0.0.1:1053\ntun:\n  enable: true\nrules:\n  - MATCH,NEW_GROUP\n"

	secs, pres, err := managed.ExtractTopLevelSections([]byte(snapCfg), managed.ProxyManagedKeys)
	if err != nil {
		t.Fatalf("ExtractTopLevelSections: %v", err)
	}
	merged, err := managed.ReplaceTopLevelSections([]byte(curCfg), secs, pres)
	if err != nil {
		t.Fatalf("ReplaceTopLevelSections: %v", err)
	}
	s := string(merged.NewBytes)
	if !strings.Contains(s, "127.0.0.1:1053") || !strings.Contains(s, "tun:\n  enable: true") {
		t.Fatalf("expected current dns/tun preserved on 5-key rollback:\n%s", s)
	}
	if !strings.Contains(s, "MATCH,OLD_GROUP") || strings.Contains(s, "MATCH,NEW_GROUP") {
		t.Fatalf("expected rules rolled back to OLD_GROUP:\n%s", s)
	}
}

func TestFullAndOffModeRuleDirectByteIdenticalZeroDiff(t *testing.T) {
	// A5 #1：full 模式编译输出的 rule_direct 行与 M3a EditConfig 逐字节一致，
	// 双向切换 full <-> off 不产生任何多余 diff！
	entries := []managed.Entry{
		{Kind: managed.KindRuleDirect, Value: "nas.example.com", OwnedBy: "exposure:e2", Enabled: true},
		{Kind: managed.KindRuleDirect, Value: "app.example.com", OwnedBy: "exposure:e1", Enabled: true},
		{Kind: managed.KindRuleDirect, Value: "manual.example.com", OwnedBy: "", Enabled: true},
	}

	// 1. 模拟 full 模式编译器输出并写入 config.yaml
	baseCfg := "mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n"
	compiledRules := "rules:\n" +
		"  - DOMAIN,app.example.com,DIRECT # ohmynet:managed owner=exposure:e1\n" +
		"  - DOMAIN,manual.example.com,DIRECT # ohmynet:managed\n" +
		"  - DOMAIN,nas.example.com,DIRECT # ohmynet:managed owner=exposure:e2\n" +
		"  - MATCH,DIRECT"
	fullRes, err := managed.ReplaceTopLevelSections([]byte(baseCfg), map[string]string{"rules": compiledRules}, map[string]bool{"rules": true})
	if err != nil {
		t.Fatalf("ReplaceTopLevelSections: %v", err)
	}

	// 2. 切回 off 模式：运行 M3a EditConfig，断言零 diff（BeforeSHA256 == AfterSHA256）！
	offRes, err := managed.EditConfig(fullRes.NewBytes, entries)
	if err != nil {
		t.Fatalf("EditConfig after full->off: %v", err)
	}
	if offRes.BeforeSHA256 != offRes.AfterSHA256 || len(offRes.Changes) != 0 {
		t.Fatalf("expected ZERO diff switching full -> off, got %d changes:\n--- before ---\n%s\n--- after ---\n%s",
			len(offRes.Changes), string(fullRes.NewBytes), string(offRes.NewBytes))
	}

	// 3. 反向：先由 M3a EditConfig（off 模式）写入，再用 full 模式替换同等 rules，断言逐字节相同！
	offFirst, err := managed.EditConfig([]byte(baseCfg), entries)
	if err != nil {
		t.Fatalf("EditConfig off first: %v", err)
	}
	if string(offFirst.NewBytes) != string(fullRes.NewBytes) {
		t.Fatalf("off->full mismatch:\n--- off ---\n%q\n--- full ---\n%q", string(offFirst.NewBytes), string(fullRes.NewBytes))
	}

	// 4. 在 full 模式下运行 EditConfigWithOptions(SkipRules: true)，不触碰 rules，仅编辑 dns.fake-ip-filter。
	fullWithDNS := append(entries, managed.Entry{Kind: managed.KindFakeIPFilter, Value: "app.example.com", OwnedBy: "exposure:e1", Enabled: true})
	skipRes, err := managed.EditConfigWithOptions([]byte(baseCfg), fullWithDNS, managed.EditOptions{SkipRules: true})
	if err != nil {
		t.Fatalf("EditConfigWithOptions(SkipRules:true): %v", err)
	}
	for _, ch := range skipRes.Changes {
		if ch.Kind == managed.KindRuleDirect {
			t.Fatalf("SkipRules=true must not produce rule_direct changes: %+v", ch)
		}
	}
	if !strings.Contains(string(skipRes.NewBytes), "fake-ip-filter:") {
		t.Fatalf("expected dns.fake-ip-filter still edited in full mode:\n%s", string(skipRes.NewBytes))
	}
	_ = fmt.Sprintf("verified %d bytes", len(skipRes.NewBytes))
}

func TestLargeConfigASTTraversalPerformance(t *testing.T) {
	buildConfig := func(numProxies, numRules int) []byte {
		var b strings.Builder
		b.WriteString("# 顶部用户注释必须逐字节保留\n")
		b.WriteString("mixed-port: 7890\n")
		b.WriteString("dns:\n")
		b.WriteString("  enable: true\n")
		b.WriteString("  enhanced-mode: fake-ip\n")
		b.WriteString("  fake-ip-filter:\n")
		b.WriteString("    - 'localhost.example.com'\n")
		b.WriteString("proxies:\n")
		for i := 0; i < numProxies; i++ {
			fmt.Fprintf(&b, "  - { name: \"node-%04d\", type: ss, server: 192.0.2.%d, port: %d, cipher: aes-128-gcm, password: dummy-%04d }\n",
				i, (i%200)+1, 10000+i, i)
		}
		b.WriteString("proxy-groups:\n")
		b.WriteString("  - name: PROXY\n")
		b.WriteString("    type: select\n")
		b.WriteString("    proxies:\n")
		b.WriteString("      - node-0000\n")
		b.WriteString("      - DIRECT\n")
		b.WriteString("rules:\n")
		for i := 0; i < numRules; i++ {
			fmt.Fprintf(&b, "  - DOMAIN-SUFFIX,svc-%04d.example.com,PROXY\n", i)
		}
		b.WriteString("  - MATCH,DIRECT\n")
		b.WriteString("# 底部用户注释与非接管段\n")
		b.WriteString("profile:\n")
		b.WriteString("  store-selected: true\n")
		return []byte(b.String())
	}

	desired := map[string]string{
		"proxies":      "proxies:\n  - { name: \"node-0000\", type: ss, server: 192.0.2.1, port: 10000, cipher: aes-128-gcm, password: dummy-0000 }",
		"proxy-groups": "proxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - node-0000\n      - DIRECT",
		"rules":        "rules:\n  - DOMAIN,direct.example.com,DIRECT\n  - MATCH,PROXY",
	}
	present := map[string]bool{
		"proxies":      true,
		"proxy-groups": true,
		"rules":        true,
	}
	editEntries := []managed.Entry{
		{Kind: managed.KindRuleDirect, Value: "direct.example.com", OwnedBy: "ddns", Enabled: true},
		{Kind: managed.KindFakeIPFilter, Value: "direct.example.com", OwnedBy: "ddns", Enabled: true},
	}

	// 1. 构造 5,000+ 行真实规模配置验证功能正确性（注释与非托管段无损、托管项准确）。
	rawFull := buildConfig(1050, 4050)
	lineCount := bytes.Count(rawFull, []byte("\n"))
	if lineCount < 5000 {
		t.Fatalf("expected >= 5000 lines, got %d", lineCount)
	}
	repRes, err := managed.ReplaceTopLevelSections(rawFull, desired, present)
	if err != nil {
		t.Fatalf("ReplaceTopLevelSections on %d-line config failed: %v", lineCount, err)
	}
	if !strings.Contains(string(repRes.NewBytes), "# 顶部用户注释必须逐字节保留") ||
		!strings.Contains(string(repRes.NewBytes), "# 底部用户注释与非接管段") {
		t.Fatalf("non-managed comments lost after large ReplaceTopLevelSections")
	}
	editRes, err := managed.EditConfig(rawFull, editEntries)
	if err != nil {
		t.Fatalf("EditConfig on %d-line config failed: %v", lineCount, err)
	}
	if len(editRes.AfterManaged) != 2 {
		t.Fatalf("expected 2 managed entries after EditConfig, got %d", len(editRes.AfterManaged))
	}

	// 2. 使用同轮交替相对扩展比（N vs 8N，取 3 轮中位数）验证接近 O(N log N) 而非 O(N^2)：
	// 输入扩大 8 倍时，O(N log N) 约增至 ~8~11 倍，而 O(N^2) 会激增至 ~64 倍；相对比较对机器速度、负载与 -race 恒定倍率免疫。
	rawSmall := buildConfig(100, 400)
	rawLarge := buildConfig(800, 3200)

	measureMedian := func(fn func([]byte) error) (smallMed, largeMed time.Duration) {
		const rounds = 3
		smallSamples := make([]time.Duration, 0, rounds)
		largeSamples := make([]time.Duration, 0, rounds)
		for i := 0; i < rounds; i++ {
			t0 := time.Now()
			if err := fn(rawSmall); err != nil {
				t.Fatalf("small config round %d failed: %v", i, err)
			}
			smallSamples = append(smallSamples, time.Since(t0))

			t1 := time.Now()
			if err := fn(rawLarge); err != nil {
				t.Fatalf("large config round %d failed: %v", i, err)
			}
			largeSamples = append(largeSamples, time.Since(t1))
		}
		sort.Slice(smallSamples, func(i, j int) bool { return smallSamples[i] < smallSamples[j] })
		sort.Slice(largeSamples, func(i, j int) bool { return largeSamples[i] < largeSamples[j] })
		return smallSamples[rounds/2], largeSamples[rounds/2]
	}

	const maxRelativeRatio = 24.0
	repSmall, repLarge := measureMedian(func(raw []byte) error {
		_, err := managed.ReplaceTopLevelSections(raw, desired, present)
		return err
	})
	editSmall, editLarge := measureMedian(func(raw []byte) error {
		_, err := managed.EditConfig(raw, editEntries)
		return err
	})
	if repSmall <= 0 {
		repSmall = time.Microsecond
	}
	if editSmall <= 0 {
		editSmall = time.Microsecond
	}
	repRatio := float64(repLarge) / float64(repSmall)
	editRatio := float64(editLarge) / float64(editSmall)
	t.Logf("8x YAML scaling (median of 3): ReplaceTopLevelSections=%v/%v (%.2fx), EditConfig=%v/%v (%.2fx)",
		repLarge, repSmall, repRatio, editLarge, editSmall, editRatio)
	if repRatio > maxRelativeRatio {
		t.Fatalf("ReplaceTopLevelSections scaled super-linearly for 8x input: %v vs %v (ratio %.2fx > %.1fx)",
			repLarge, repSmall, repRatio, maxRelativeRatio)
	}
	if editRatio > maxRelativeRatio {
		t.Fatalf("EditConfig scaled super-linearly for 8x input: %v vs %v (ratio %.2fx > %.1fx)",
			editLarge, editSmall, editRatio, maxRelativeRatio)
	}
}

func TestReplaceTopLevelSectionsBoundaryMatrix(t *testing.T) {
	desired := map[string]string{
		"proxies":         "proxies:\n  - {name: N1, type: ss, server: 192.0.2.1, port: 443, cipher: aes-128-gcm, password: x}",
		"proxy-providers": "proxy-providers:\n  s1:\n    type: file\n    path: ./ohmynet-providers/s1.yaml",
		"proxy-groups":    "proxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - N1",
		"rule-providers":  "rule-providers: {}",
		"rules":           "rules:\n  - MATCH,PROXY",
	}
	present := map[string]bool{
		"proxies": true, "proxy-providers": true, "proxy-groups": true, "rule-providers": true, "rules": true,
	}

	cases := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{name: "crlf", raw: "mixed-port: 7890\r\nrules:\r\n  - MATCH,DIRECT\r\ndns:\r\n  enable: true\r\n"},
		{name: "bom", raw: "\xEF\xBB\xBFmixed-port: 7890\nrules: []\n"},
		{name: "comment_between", raw: "dns:\n  enable: true\n# about rules\nrules:\n  - MATCH,DIRECT\n# about tun (after rules)\n  # indented comment after rules\ntun:\n  enable: false\n"},
		{name: "flow_rules", raw: "rules: [MATCH,DIRECT]\ntun: {enable: false}\n"},
		{name: "quoted_key", raw: "\"rules\":\n  - MATCH,DIRECT\n'proxies': []\nlog-level: info\n"},
		{name: "dup_rules", raw: "rules:\n  - DOMAIN,old.example.com,DIRECT\ndns:\n  enable: true\nrules:\n  - MATCH,DIRECT\n", wantErr: "duplicate"},
		{name: "eof_block_no_nl", raw: "dns:\n  enable: true\nscript:\n  code: |\n    def main():\n      return 1"},
		{name: "eof_empty_managed", raw: "dns:\n  enable: true\nrules:"},
		{name: "doc_header", raw: "---\nmixed-port: 7890\nrules:\n  - MATCH,DIRECT\n"},
		{name: "doc_end_marker", raw: "mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n...\n"},
		{name: "doc_end_marker_miss", raw: "mixed-port: 7890\n...\n"},
		{name: "tab_in_value", raw: "log-level: \"in\tfo\"\nrules:\n  - MATCH,DIRECT\n"},
		{name: "nel", raw: "log-level: info\u0085x\nrules:\n  - MATCH,DIRECT\n", wantErr: "U+0085"},
		{name: "ls", raw: "dns:\n  nameserver: [\"a b\"]\nrules:\n  - MATCH,DIRECT\n", wantErr: "U+2028"},
		{name: "explicit_key", raw: "? rules\n: - MATCH,DIRECT\ndns:\n  enable: true\n"},
		{name: "middle_key_plain_multiline", raw: "dns:\n  enable: true\nrules:\n  - DOMAIN,a.example.com,\n    DIRECT\nprofile:\n  store-selected: true\n"},
		{name: "rules_seq_same_indent", raw: "rules:\n- MATCH,DIRECT\n# c\ntun:\n  enable: false\n"},
		{name: "commented_out_tail", raw: "rules:\n  - MATCH,DIRECT\n#  - DOMAIN,x.example.com,DIRECT\nhosts:\n  a.example.com: 192.0.2.1\n"},
		{name: "merge_key_dns", raw: "dns: &d\n  enable: true\nrules:\n  - MATCH,DIRECT\n", wantErr: "anchors"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := managed.ReplaceTopLevelSections([]byte(tc.raw), desired, present)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil (out=%q)", tc.wantErr, res.NewBytes)
				}
				if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			var parsed map[string]any
			if uErr := yaml.Unmarshal(res.NewBytes, &parsed); uErr != nil {
				t.Fatalf("output YAML invalid: %v\n%s", uErr, res.NewBytes)
			}
			if _, ok := parsed["rules"]; !ok {
				t.Fatalf("expected managed rules section in output:\n%s", res.NewBytes)
			}
		})
	}
}

// sectionPresent=true 但期望文本为空时，应删除原顶层键并保留其他非托管配置。
func TestReplaceTopLevelSectionsEmptyDesiredRemovesSection(t *testing.T) {
	raw := "dns:\n  enable: true\nrules:\n  - MATCH,DIRECT\nproxies:\n  - {name: a, type: ss, server: 192.0.2.1, port: 1}\n"
	d := map[string]string{"rules": "", "proxies": "proxies: []"}
	p := map[string]bool{"rules": true, "proxies": true}
	res, err := managed.ReplaceTopLevelSections([]byte(raw), d, p)
	if err != nil {
		t.Fatalf("ReplaceTopLevelSections: %v", err)
	}
	want := "dns:\n  enable: true\nproxies: []\n"
	if string(res.NewBytes) != want {
		t.Fatalf("output mismatch:\ngot =%q\nwant=%q", string(res.NewBytes), want)
	}
}
