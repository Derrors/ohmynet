package testutil_test

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var stageTestFilePrefixRe = regexp.MustCompile(`^m[0-9]+[a-z0-9]*_`)

// TestGoTestFilenameHygieneGuard 防止审阅探针或阶段编号命名的测试文件回潮入库：
//   - 禁止文件名以 zz_ 开头；
//   - 禁止文件名包含 review；
//   - 禁止文件名匹配阶段前缀 ^m[0-9]+[a-z0-9]*_；
//   - 禁止文件名包含 probe（仅允许 internal/netdiag 及其子包下网络链路探测领域测试，且仍不得触发前述规则）。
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
		if reason := checkGoTestFilename(relSlash); reason != "" {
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

func checkGoTestFilename(relSlash string) string {
	dir := path.Dir(relSlash)
	base := strings.ToLower(path.Base(relSlash))
	if strings.HasPrefix(base, "zz_") {
		return "test filename must not start with zz_"
	}
	if strings.Contains(base, "review") {
		return "test filename must not contain review"
	}
	if stageTestFilePrefixRe.MatchString(base) {
		return "test filename must not use stage prefix m<digit>*_"
	}
	if strings.Contains(base, "probe") {
		inNetdiag := dir == "internal/netdiag" || strings.HasPrefix(dir, "internal/netdiag/")
		if !inNetdiag {
			return "test filename must not contain probe outside internal/netdiag"
		}
	}
	return ""
}

func TestGoTestFilenameHygieneGuardCases(t *testing.T) {
	cases := []struct {
		relPath string
		wantBad bool
	}{
		{"internal/acme/owned_test.go", false},
		{"internal/netdiag/probe_redact_test.go", false},
		{"internal/netdiag/linkprobe/prober_test.go", false},
		{"internal/proxy/compiler_edge_test.go", false},
		{"internal/acme/zz_probe_test.go", true},
		{"internal/proxy/zz_review_fetch_test.go", true},
		{"internal/device/m5_fixes_test.go", true},
		{"internal/core/server/m4b_console_test.go", true},
		{"internal/core/server/m10d2_regression_test.go", true},
		{"internal/device/review_ont_test.go", true},
		{"internal/ddns/probe_test.go", true},
		{"internal/netdiag/zz_probe_test.go", true},
		{"internal/netdiag/review_probe_test.go", true},
	}
	for _, tc := range cases {
		gotBad := checkGoTestFilename(tc.relPath) != ""
		if gotBad != tc.wantBad {
			t.Errorf("checkGoTestFilename(%q) bad=%v, want %v", tc.relPath, gotBad, tc.wantBad)
		}
	}
}

var (
	// 允许公开技术规范与公开设计文档章节号，先剔除后再检测私有规格条款号。
	publicRFCClauseRe    = regexp.MustCompile(`RFC\s+[0-9]+\s+§[0-9]+(?:\.[0-9]+)*(?:\s*/\s*§[0-9]+(?:\.[0-9]+)*)?`)
	publicDesignClauseRe = regexp.MustCompile(`(?:docs/design\.md|设计文档)\s*§[0-9]+(?:\.[0-9]+)*`)

	privateCommentRules = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"local_doc_path", regexp.MustCompile(`\.local/[A-Za-z0-9_.-]+`)},
		{"private_doc_ref", regexp.MustCompile(`(?i)\b(?:qa|spec|report|resolution)\.md\b`)},
		{"review_round_ref", regexp.MustCompile(`(?i)\b(?:full-review|review-(?:[0-9]+|pre(?:-[0-9]+)?|after|ont-[0-9]+))\b`)},
		{"wave_ref", regexp.MustCompile(`(?i)\bWave\s+[1-9]\b`)},
		{"milestone_id", regexp.MustCompile(`\bM(?:0|1|2[a-z]?|3[a-z]?|4[a-z]?|5|6[a-z]?|7|8|9|10[a-z0-9]*)\b`)},
		{"private_spec_clause", regexp.MustCompile(`§[0-9]+(?:\.[0-9]+)?`)},
	}
)

// TestNoPrivateStageOrLocalDocRefsInCommentsGuard 静态守卫全仓 Go 与 TS/TSX 源码注释，
// 防止新增不入库文档路径、阶段里程碑号或内部评审轮次编号回潮。
func TestNoPrivateStageOrLocalDocRefsInCommentsGuard(t *testing.T) {
	root := findRepoRoot(t)
	var violations []string

	// 1. Go 源码注释（使用标准库 go/parser 精确提取注释节点）
	fset := token.NewFileSet()
	for _, topDir := range []string{"cmd", "internal", "migrations", "tools"} {
		base := filepath.Join(root, topDir)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		walkErr := filepath.WalkDir(base, func(p string, d fs.DirEntry, wErr error) error {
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
			if !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			rel, relErr := filepath.Rel(root, p)
			if relErr != nil {
				return relErr
			}
			relSlash := filepath.ToSlash(rel)
			if relSlash == "internal/device/oui/table.go" || relSlash == "internal/testutil/hygiene_guard_test.go" {
				return nil
			}
			f, pErr := parser.ParseFile(fset, p, nil, parser.ParseComments)
			if pErr != nil {
				return fmt.Errorf("parse %s: %w", relSlash, pErr)
			}
			for _, cg := range f.Comments {
				for _, c := range cg.List {
					if reason, hit := checkCommentForPrivateRefs(c.Text); reason != "" {
						pos := fset.Position(c.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: [%s] matched %q in comment", relSlash, pos.Line, reason, hit))
					}
				}
			}
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk %s: %v", topDir, walkErr)
		}
	}

	// 2. 前端 TS/TSX 源码注释
	webSrc := filepath.Join(root, "web", "src")
	if _, err := os.Stat(webSrc); err == nil {
		walkErr := filepath.WalkDir(webSrc, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() {
				if d.Name() == "dist" || d.Name() == "node_modules" {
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
				if reason, hit := checkCommentForPrivateRefs(c.text); reason != "" {
					violations = append(violations, fmt.Sprintf("%s:%d: [%s] matched %q in comment", relSlash, c.line, reason, hit))
				}
			}
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk web/src: %v", walkErr)
		}
	}

	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("private stage/review/local-doc reference(s) found in source comments:\n%s", strings.Join(violations, "\n"))
	}
}

func checkCommentForPrivateRefs(comment string) (ruleName, match string) {
	cleaned := publicRFCClauseRe.ReplaceAllString(comment, "")
	cleaned = publicDesignClauseRe.ReplaceAllString(cleaned, "")
	// 保留网络协议中的 mDNS 多后缀说明（如 .local/.lan），仅拦截 .local/<文件路径>。
	cleaned = strings.ReplaceAll(cleaned, ".local/.lan", "")
	for _, r := range privateCommentRules {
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
		{"public_standards_ok", "// 支持 TLS 1.3、HTTP/1.1、DNS-01、P-256、SHA-256 与 RFC 5737 测试段", false},
		{"reject_qa_md", "// 参考 qa.md 规则顺序", true},
		{"reject_spec_md", "// 参见 spec.md 验收条款", true},
		{"reject_local_file_path", "// 详见 .local/stages/M10d2/spec.md", true},
		{"reject_review_round", "// review-1 修复并发锁顺序", true},
		{"reject_full_review", "// full-review 复审收敛", true},
		{"reject_wave", "// 供 Wave 3 server 装配", true},
		{"reject_milestone", "// M6a 链路诊断目标校验", true},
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
