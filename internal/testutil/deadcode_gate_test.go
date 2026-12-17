package testutil_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var deadcodeLinePosRe = regexp.MustCompile(`^([^:]+):[0-9]+:[0-9]+:`)

var allowedProdDeadcodePrefixes = []string{
	"internal/testutil/igdmock/",
	"internal/testutil/netxguard/",
	"internal/testutil/pbtest/",
}

var allowedProdDeadcodeSymbols = map[string]bool{
	"internal/agentd/state.go: unreachable func: StateStore.RotateFRPSCACertForTest": true,
	"internal/netx/dial_guard.go: unreachable func: SetOutboundDialGuardForTest":     true,
	"internal/traffic/importer/importer.go: unreachable func: SetStageHooksForTest":  true,
}

func filterUnexpectedProdDeadcode(raw string) []string {
	var unexpected []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		norm := deadcodeLinePosRe.ReplaceAllString(line, "$1:")
		skip := false
		for _, pfx := range allowedProdDeadcodePrefixes {
			if strings.HasPrefix(norm, pfx) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		if strings.HasSuffix(norm, "ForTest") && allowedProdDeadcodeSymbols[norm] {
			continue
		}
		unexpected = append(unexpected, line)
	}
	return unexpected
}

// TestProductionDeadcodeGateCatchesOrphanedWholePackageAndToolErrors 验证生产 deadcode 门禁：
//   - Makefile 使用完整模块装载（deadcode ./...）而非仅入口子集，能够捕获「整包只被自身测试引用」的孤立生产包；
//   - deadcode 工具自身执行失败时必须传播非 0 退出码，不得静默通过；
//   - 仅放行明确登记的 3 个测试基础设施子包与 3 个跨包 *ForTest 符号，其余任何内部包或未登记符号均报错。
func TestProductionDeadcodeGateCatchesOrphanedWholePackageAndToolErrors(t *testing.T) {
	root := findRepoRoot(t)
	lintMod := filepath.Join(root, "tools", "lint", "go.mod")

	// 核对 Makefile 门禁配置确实装载 ./... 并启用错误传播。
	makeRaw, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	makeText := string(makeRaw)
	if !strings.Contains(makeText, "deadcode ./...") {
		t.Fatalf("Makefile must run 'deadcode ./...' to catch orphaned whole packages")
	}
	if !strings.Contains(makeText, "if ! dead_prod=") || !strings.Contains(makeText, "if ! dead=") {
		t.Fatalf("Makefile deadcode gates must explicitly propagate non-zero tool exit status")
	}

	runDeadcode := func(dir string, extraArgs ...string) (string, error) {
		args := append([]string{"tool", "-modfile=" + lintMod, "deadcode"}, extraArgs...)
		cmd := exec.Command("go", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	// 1. 孤立整包负例：internal/unused 的 Count 仅被 internal/unused/count_test.go 调用，无任何产品入口引用。
	t.Run("orphaned_package_only_referenced_by_own_test", func(t *testing.T) {
		modDir := t.TempDir()
		writeFile := func(rel, body string) {
			t.Helper()
			p := filepath.Join(modDir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		writeFile("go.mod", "module example.com/deadtest\n\ngo 1.24\n")
		writeFile("cmd/app/main.go", "package main\n\nfunc main() {}\n")
		writeFile("internal/unused/count.go", "package unused\n\nfunc Count() int { return 1 }\n")
		writeFile("internal/unused/count_test.go", "package unused\n\nimport \"testing\"\n\nfunc TestCount(t *testing.T) {\n\tif Count() != 1 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n")

		// -test ./... 会把测试视为根，因而不报错；仅靠 -test 或仅传 ./cmd/... 都会漏掉此孤立包。
		testOut, testErr := runDeadcode(modDir, "-test", "./...")
		if testErr != nil {
			t.Fatalf("deadcode -test ./... failed unexpectedly: %v\n%s", testErr, testOut)
		}
		if strings.TrimSpace(testOut) != "" {
			t.Fatalf("expected deadcode -test ./... empty for self-tested orphan package, got:\n%s", testOut)
		}

		// 完整模块 deadcode ./... 必须精确检出 internal/unused/count.go 的 Count。
		prodOut, prodErr := runDeadcode(modDir, "./...")
		if prodErr != nil {
			t.Fatalf("deadcode ./... failed unexpectedly: %v\n%s", prodErr, prodOut)
		}
		unexpected := filterUnexpectedProdDeadcode(prodOut)
		if len(unexpected) != 1 || !strings.Contains(unexpected[0], "internal/unused/count.go:") || !strings.Contains(unexpected[0], "unreachable func: Count") {
			t.Fatalf("expected production deadcode ./... to catch orphaned internal/unused.Count, got:\nraw=%s\nunexpected=%v", prodOut, unexpected)
		}
	})

	// 2. 工具自身报错必须向上传播（不得被管道或过滤吞掉）。
	t.Run("tool_failure_propagates_nonzero", func(t *testing.T) {
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/brokentest\n\ngo 1.24\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(modDir, "broken.go"), []byte("package broken\nfunc (\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := runDeadcode(modDir, "-test", "./..."); err == nil {
			t.Fatalf("expected deadcode -test ./... to fail on broken syntax, got exit 0:\n%s", out)
		}
		if out, err := runDeadcode(modDir, "./..."); err == nil {
			t.Fatalf("expected deadcode ./... to fail on broken syntax, got exit 0:\n%s", out)
		}
	})

	// 3. 过滤白名单精确校验：只放行 3 个测试基础设施子包与 3 个精确符号。
	t.Run("allowlist_precision", func(t *testing.T) {
		sample := strings.Join([]string{
			"internal/testutil/igdmock/igdmock.go:91:6: unreachable func: New",
			"internal/testutil/netxguard/netxguard.go:37:6: unreachable func: InstallLoopbackOnlyDialGuardForTest",
			"internal/testutil/pbtest/pbtest.go:112:6: unreachable func: NewApp",
			"internal/agentd/state.go:522:22: unreachable func: StateStore.RotateFRPSCACertForTest",
			"internal/netx/dial_guard.go:24:6: unreachable func: SetOutboundDialGuardForTest",
			"internal/traffic/importer/importer.go:45:6: unreachable func: SetStageHooksForTest",
			"internal/other/helper.go:10:6: unreachable func: UnlistedHelperForTest",
			"internal/unused/count.go:3:6: unreachable func: Count",
		}, "\n")
		unexpected := filterUnexpectedProdDeadcode(sample)
		if len(unexpected) != 2 {
			t.Fatalf("expected exactly 2 unexpected entries (unlisted ForTest + orphaned internal/unused), got %d: %v", len(unexpected), unexpected)
		}
	})
}
