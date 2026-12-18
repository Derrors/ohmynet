package testutil_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var (
	stageTestFilePrefixRe = regexp.MustCompile(`^m[0-9]+[a-z0-9]*_`)
	reviewSegmentRe       = regexp.MustCompile(`^review[0-9]*$`)
)

// TestGoTestFilenameHygieneGuard 防止审阅探针或阶段编号命名的测试文件回潮入库：
//   - 禁止文件名以 zz_ 开头；
//   - 禁止文件名包含独立词段 review / review<n>（不误伤 preview 等正常业务词）；
//   - 禁止文件名匹配阶段前缀 ^m[0-9]+[a-z0-9]*_；
//   - 禁止文件名包含 probe（仅允许拥有真实生产 *probe*.go 领域代码的包目录，如 internal/netdiag/... 与 internal/agentd）。
func TestGoTestFilenameHygieneGuard(t *testing.T) {
	root := findRepoRoot(t)
	var violations []string

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".local", "node_modules", "vendor", "bin", "data", "pb_data", "dist", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, relErr := filepath.Rel(root, p)
		if relErr != nil {
			return relErr
		}
		relSlash := filepath.ToSlash(rel)
		if reason := checkGoTestFilename(root, relSlash); reason != "" {
			violations = append(violations, fmt.Sprintf("%s: %s", relSlash, reason))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}

	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("disallowed Go test filename(s) detected:\n%s", strings.Join(violations, "\n"))
	}
}

func checkGoTestFilename(repoRoot, relSlash string) string {
	dir := path.Dir(relSlash)
	base := strings.ToLower(path.Base(relSlash))
	if strings.HasPrefix(base, "zz_") {
		return "test filename must not start with zz_"
	}
	stem := strings.TrimSuffix(base, "_test.go")
	for _, seg := range strings.Split(stem, "_") {
		if reviewSegmentRe.MatchString(seg) {
			return "test filename must not contain review segment"
		}
	}
	if stageTestFilePrefixRe.MatchString(base) {
		return "test filename must not use stage prefix m<digit>*_"
	}
	if strings.Contains(base, "probe") {
		if !hasProductionProbeCode(repoRoot, dir) {
			return "test filename must not contain probe in packages without production probe domain code"
		}
	}
	return ""
}

func hasProductionProbeCode(repoRoot, dir string) bool {
	if dir == "internal/netdiag" || strings.HasPrefix(dir, "internal/netdiag/") {
		return true
	}
	absDir := filepath.Join(repoRoot, filepath.FromSlash(dir))
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") && strings.Contains(name, "probe") {
			return true
		}
	}
	return false
}

func TestGoTestFilenameHygieneGuardCases(t *testing.T) {
	root := findRepoRoot(t)
	cases := []struct {
		relPath string
		wantBad bool
	}{
		{"internal/acme/owned_test.go", false},
		{"internal/acme/plan_preview_test.go", false},
		{"internal/core/reconcile/preview_apply_test.go", false},
		{"internal/netdiag/probe_redact_test.go", false},
		{"internal/netdiag/linkprobe/prober_test.go", false},
		{"internal/agentd/probe_test.go", false},
		{"internal/proxy/compiler_edge_test.go", false},
		{"internal/acme/zz_probe_test.go", true},
		{"internal/proxy/zz_review_fetch_test.go", true},
		{"internal/device/m5_fixes_test.go", true},
		{"internal/core/server/m4b_console_test.go", true},
		{"internal/core/server/m10d2_regression_test.go", true},
		{"internal/device/review_ont_test.go", true},
		{"internal/device/m5_review1_test.go", true},
		{"internal/ddns/probe_test.go", true},
		{"internal/netdiag/zz_probe_test.go", true},
		{"internal/netdiag/review_probe_test.go", true},
		{"internal/agentd/zz_probe_test.go", true},
		{"internal/agentd/review_probe_test.go", true},
	}
	for _, tc := range cases {
		gotBad := checkGoTestFilename(root, tc.relPath) != ""
		if gotBad != tc.wantBad {
			t.Errorf("checkGoTestFilename(%q) bad=%v, want %v", tc.relPath, gotBad, tc.wantBad)
		}
	}
}

var (
	// 允许公开技术规范、公开设计文档章节号与硬件芯片型号，先剔除后再检测私有编号。
	publicRFCClauseRe    = regexp.MustCompile(`RFC\s+[0-9]+\s+§[0-9]+(?:\.[0-9]+)*(?:\s*/\s*§[0-9]+(?:\.[0-9]+)*)?`)
	publicDesignClauseRe = regexp.MustCompile(`(?:docs/design\.md|设计文档)\s*§[0-9]+(?:\.[0-9]+)*`)
	appleSiliconModelRe  = regexp.MustCompile(`(?i)\b(?:MacBook|iMac|Mac\s+mini|Mac\s+Studio|Mac\s+Pro|iPad)[^()\n]{0,30}\(M[1-9](?:\s+(?:Pro|Max|Ultra))?(?:/(?:Pro|Max|Ultra))?\)|\bM[1-9]\s+(?:Pro|Max|Ultra)\b`)

	privateCommentRules = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"local_doc_path", regexp.MustCompile(`\.local/[A-Za-z0-9_.-]+`)},
		{"private_doc_ref", regexp.MustCompile(`(?i)\b(?:qa|spec|report|resolution)\.md\b`)},
		{"review_round_ref", regexp.MustCompile(`(?i)\b(?:full-review|review-(?:[0-9]+|pre(?:-[0-9]+)?|after|ont-[0-9]+))\b`)},
		{"wave_ref", regexp.MustCompile(`(?i)\bWave\s+[1-9]\b`)},
		{"milestone_or_finding_m_id", regexp.MustCompile(`\bM[0-9]+[a-z0-9]*\b`)},
		{"private_issue_tag", regexp.MustCompile(`(?:^|[\s（\(；;,/])(?:S[1-9][0-9]?|B[1-9][0-9]?|D[1-9][0-9]?|A[1-9][0-9]?|C[3-9]|C[1-9][0-9]|W[1-9][0-9]?|Q[1-9][0-9]?|T[1-9][0-9]?|P[3-9]|P[1-9][0-9])(?:\([a-z]\))?(?:：|:|（|\s+#[0-9]+|\s+裁定|[）\)])|\b(?:S[3-9]|S[1-9][0-9]|B[3-9]|D[2-9]|D1[0-9]|C[4-9]|C1[0-9]|A[3-9]|Q[1-9])\b(?:\([a-z]\))?\s+(?:rate limit|redaction|defense|export defense|violated|fail-open|sentinel|secret boundary|deferred|auto-apply|expected|drift|LEAK|PRIVACY|violation|精确对账|未勾选|全部只读|窄只读|template status)`)},
		{"private_spec_clause", regexp.MustCompile(`§[0-9]+(?:\.[0-9]+)?`)},
	}

	// 诊断/断言/错误字符串中的私有编号前缀或括号标注（排除正常测试数据，如 "[S1] HK-01"、"frp A1"）。
	privateDiagnosticStringRules = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"local_doc_path", regexp.MustCompile(`\.local/[A-Za-z0-9_.-]+`)},
		{"private_doc_ref", regexp.MustCompile(`(?i)\b(?:qa|spec|report|resolution)\.md\b`)},
		{"review_round_ref", regexp.MustCompile(`(?i)\b(?:full-review|review-(?:[0-9]+|pre(?:-[0-9]+)?|after|ont-[0-9]+))\b`)},
		{"milestone_or_finding_m_id", regexp.MustCompile(`\bM[0-9]+[a-z0-9]*\b`)},
		{"private_issue_prefix", regexp.MustCompile(`^(?:[A-Z][0-9]+(?:\([a-z]\))?(?:/[A-Z][0-9]+)*)(?::|\s+(?:LEAK|PRIVACY|violation|violated|drift|defense|export defense|redaction|fail-open|sentinel|secret boundary|expected))\b|\((?:[SDABCMWQT][0-9]+(?:\s*#[0-9]+|\s+rate limit|\s*§[0-9]+)?|normal\s+D[0-9]+)\)|\b(?:M[0-9]+[a-z0-9]*\s+D[0-9]+|D[4-9]/D[4-9]|A[3-9]\s+template|S[4-9]\s+deferred|D[4-9]\s+auto-apply)\b`)},
		{"private_spec_clause", regexp.MustCompile(`§[0-9]+(?:\.[0-9]+)?`)},
	}
)

// TestNoPrivateStageOrLocalDocRefsInCommentsGuard 静态守卫全仓 Go 与 TS/TSX 源码注释以及 Go 诊断/测试断言字符串，
// 防止新增不入库文档路径、阶段里程碑号或内部评审/问题编号回潮。
func TestNoPrivateStageOrLocalDocRefsInCommentsGuard(t *testing.T) {
	root := findRepoRoot(t)
	var violations []string

	// 1. Go 源码注释与诊断/断言字符串（使用标准库 go/parser 精确提取，不误伤普通数据表）
	for _, sub := range []string{"cmd", "internal", "migrations", "tools"} {
		baseDir := filepath.Join(root, sub)
		if _, err := os.Stat(baseDir); err != nil {
			continue
		}
		err := filepath.WalkDir(baseDir, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() {
				switch d.Name() {
				case ".git", ".local", "testdata", "fixtures", "dist", "node_modules":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			rel, relErr := filepath.Rel(root, p)
			if relErr != nil {
				return relErr
			}
			relSlash := filepath.ToSlash(rel)
			if relSlash == "internal/testutil/hygiene_guard_test.go" {
				return nil
			}

			fset := token.NewFileSet()
			f, pErr := parser.ParseFile(fset, p, nil, parser.ParseComments)
			if pErr != nil {
				return fmt.Errorf("parse %s: %w", relSlash, pErr)
			}
			for _, cg := range f.Comments {
				for _, c := range cg.List {
					if rule, hit := checkCommentForPrivateRefs(c.Text); rule != "" {
						pos := fset.Position(c.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: [%s] matched %q in comment", relSlash, pos.Line, rule, hit))
					}
				}
			}
			// 扫描错误构造与测试断言消息字符串，防止私有编号残留在报错或断言前缀中。
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) == 0 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				checkArgIdx := -1
				switch sel.Sel.Name {
				case "Fatal", "Fatalf", "Error", "Errorf", "Run", "New":
					checkArgIdx = 0
				case "Sprintf":
					if relSlash == "internal/device/adapter/upnpigd/guard_test.go" {
						checkArgIdx = 0
					}
				}
				if checkArgIdx < 0 || checkArgIdx >= len(call.Args) {
					return true
				}
				lit, ok := call.Args[checkArgIdx].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				val, uErr := strconv.Unquote(lit.Value)
				if uErr != nil {
					return true
				}
				if rule, hit := checkDiagnosticStringForPrivateRefs(val); rule != "" {
					pos := fset.Position(lit.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: [%s] matched %q in diagnostic string", relSlash, pos.Line, rule, hit))
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk Go dir %s: %v", sub, err)
		}
	}

	// 2. 前端 TS / TSX 源码注释（web/src）
	webSrcDir := filepath.Join(root, "web", "src")
	if _, err := os.Stat(webSrcDir); err == nil {
		err = filepath.WalkDir(webSrcDir, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() {
				switch d.Name() {
				case "dist", "node_modules":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".ts") && !strings.HasSuffix(d.Name(), ".tsx") {
				return nil
			}
			rel, relErr := filepath.Rel(root, p)
			if relErr != nil {
				return relErr
			}
			relSlash := filepath.ToSlash(rel)
			raw, rErr := os.ReadFile(p)
			if rErr != nil {
				return rErr
			}
			for _, c := range extractTSComments(string(raw)) {
				if rule, hit := checkCommentForPrivateRefs(c.text); rule != "" {
					violations = append(violations, fmt.Sprintf("%s:%d: [%s] matched %q in comment", relSlash, c.line, rule, hit))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk web/src: %v", err)
		}
	}

	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("private stage/review/local-doc reference(s) found:\n%s", strings.Join(violations, "\n"))
	}
}

func stripAllowedPublicRefs(s string) string {
	cleaned := publicRFCClauseRe.ReplaceAllString(s, "")
	cleaned = publicDesignClauseRe.ReplaceAllString(cleaned, "")
	cleaned = appleSiliconModelRe.ReplaceAllString(cleaned, "")
	// 保留网络协议中的 mDNS 多后缀说明（如 .local/.lan），仅拦截 .local/<文件路径>。
	cleaned = strings.ReplaceAll(cleaned, ".local/.lan", "")
	return cleaned
}

func checkCommentForPrivateRefs(comment string) (ruleName, match string) {
	cleaned := stripAllowedPublicRefs(comment)
	for _, r := range privateCommentRules {
		if m := r.re.FindString(cleaned); m != "" {
			return r.name, m
		}
	}
	return "", ""
}

func checkDiagnosticStringForPrivateRefs(msg string) (ruleName, match string) {
	cleaned := stripAllowedPublicRefs(msg)
	for _, r := range privateDiagnosticStringRules {
		if m := r.re.FindString(cleaned); m != "" {
			return r.name, m
		}
	}
	return "", ""
}

type tsComment struct {
	line int
	text string
}

func extractTSComments(src string) []tsComment {
	var out []tsComment
	n := len(src)
	line := 1
	inSingle := false
	inDouble := false
	inTemplate := false

	for i := 0; i < n; i++ {
		ch := src[i]
		if ch == '\n' {
			line++
			inSingle = false
			inDouble = false
			continue
		}
		if inSingle {
			if ch == '\\' && i+1 < n {
				i++
				continue
			}
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < n {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inTemplate {
			if ch == '\\' && i+1 < n {
				if src[i+1] == '\n' {
					line++
				}
				i++
				continue
			}
			if ch == '`' {
				inTemplate = false
			}
			continue
		}

		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inTemplate = true
		case '/':
			if i+1 >= n {
				continue
			}
			if src[i+1] == '/' {
				// 跳过协议 URL（http://）及正则转义（\/）后的斜杠
				if i > 0 && (src[i-1] == ':' || src[i-1] == '\\') {
					continue
				}
				start := i
				startLine := line
				for i < n && src[i] != '\n' {
					i++
				}
				out = append(out, tsComment{line: startLine, text: src[start:i]})
				if i < n && src[i] == '\n' {
					line++
				}
			} else if src[i+1] == '*' {
				start := i
				startLine := line
				i += 2
				for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
					if src[i] == '\n' {
						line++
					}
					i++
				}
				if i+1 < n {
					i++
				}
				out = append(out, tsComment{line: startLine, text: src[start : i+1]})
			}
		}
	}
	return out
}

func TestNoPrivateStageOrLocalDocRefsInCommentsGuardCases(t *testing.T) {
	cases := []struct {
		name    string
		comment string
		wantBad bool
	}{
		{"mdns_local_domain_ok", "// 拦截 host.local、mihomo.local 等多标签 .local 域名与 .local/.lan 后缀", false},
		{"public_design_clause_ok", "// 遵循 docs/design.md §9 模块边界，不直接读写其他模块的表", false},
		{"public_rfc_clause_ok", "// 按 RFC 6762 §5.1 / §5.4 构造一次性 mDNS 查询报文", false},
		{"public_standards_ok", "// 支持 TLS 1.3、HTTP/1.1、DNS-01、P-256、SHA-256、P95 延迟与 RFC 5737 测试段", false},
		{"apple_silicon_model_ok", `// 示例设备型号：MacBook Pro 14" (M3 Pro) / Mac mini (M4)`, false},
		{"reject_qa_md", "// 参考 qa.md 规则顺序", true},
		{"reject_spec_md", "// 参见 spec.md 验收条款", true},
		{"reject_local_file_path", "// 详见 .local/stages/M10d2/spec.md", true},
		{"reject_review_round", "// review-1 修复并发锁顺序", true},
		{"reject_full_review", "// full-review 复审收敛", true},
		{"reject_wave", "// 供 Wave 3 server 装配", true},
		{"reject_milestone", "// M6a 链路诊断目标校验", true},
		{"reject_finding_m11", "// ApplyIssue 必须携带 plan_id（M11）", true},
		{"reject_finding_m12", "// 删除 DNS 服务商前检查跨模块引用（M12）", true},
		{"reject_finding_m14_and_s2", "// 覆盖 M14（本链路主机不得冒充他机 IP）与 S2（ctx 取消立刻返回）", true},
		{"reject_issue_b5", "// B5：zip 与内联 PEM 同等校验 CERTIFICATE 块", true},
		{"reject_issue_d3a", "// ToolAnnotations 对应 MCP 协议 ToolAnnotations（D3(a) 全部只读）", true},
		{"reject_private_clause", "// 覆盖 §7 #9 约束", true},
		{"reject_jsx_comment", "/* M4b 控制台日志 */", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule, hit := checkCommentForPrivateRefs(tc.comment)
			gotBad := rule != ""
			if gotBad != tc.wantBad {
				t.Errorf("checkCommentForPrivateRefs(%q) bad=%v (rule=%q hit=%q), want %v", tc.comment, gotBad, rule, hit, tc.wantBad)
			}
		})
	}

	diagCases := []struct {
		name    string
		msg     string
		wantBad bool
	}{
		{"normal_error_ok", "expected 400 for malformed JSON body on /apply, got %d %s", false},
		{"normal_entity_label_ok", "expected filtered inlined member [[S1] HK-01], got %#v", false},
		{"reject_m11_prefix", "M11: expected 400 for malformed JSON body on /apply, got %d %s", true},
		{"reject_m6b_d2", "upnp soap action is not in M6b D2 whitelist", true},
		{"reject_d4_d5", "D4/D5 violation in /sub/ output:\n%s", true},
		{"reject_s4_paren", "viewer GET discovery status expected 403 (S4), got %d %s", true},
	}
	for _, tc := range diagCases {
		t.Run(tc.name, func(t *testing.T) {
			rule, hit := checkDiagnosticStringForPrivateRefs(tc.msg)
			gotBad := rule != ""
			if gotBad != tc.wantBad {
				t.Errorf("checkDiagnosticStringForPrivateRefs(%q) bad=%v (rule=%q hit=%q), want %v", tc.msg, gotBad, rule, hit, tc.wantBad)
			}
		})
	}

	tsSrc := `
const url = "https://example.com/M4a/qa.md"; // clean comment
const model = 'MacBook Pro (M3 Pro)';
{/* M6b port mapping */}
/* review-2 note */
`
	comments := extractTSComments(tsSrc)
	var badHits []string
	for _, c := range comments {
		if rule, hit := checkCommentForPrivateRefs(c.text); rule != "" {
			badHits = append(badHits, fmt.Sprintf("L%d:%s:%s", c.line, rule, hit))
		}
	}
	if len(badHits) != 2 {
		t.Fatalf("expected exactly 2 bad TS comments (ignoring string literals), got %v", badHits)
	}
}
