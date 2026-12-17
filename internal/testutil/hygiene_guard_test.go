package testutil_test

import (
	"fmt"
	"io/fs"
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
