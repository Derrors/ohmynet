package testutil_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestProductionDeadcodeGateCatchesOrphanedWholePackageAndToolErrors 直接执行真实 Makefile 的 lint-deadcode 目标：
//   - 验证 make lint 确实调用 lint-deadcode 共享规则；
//   - 在离线临时模块上直接运行真实 Make 配方（GOPROXY=off，stdout/stderr 分离），覆盖：
//     1) 整包只被自身测试引用的孤立生产包必须失败；
//     2) deadcode 工具自身报错（如语法错误）必须向上传播非 0 退出码；
//     3) 未登记的 *ForTest 符号必须失败；
//     4) 已放行测试辅助包下的未登记嵌套子包必须失败；
//     5) 仅包含已登记 3 个测试辅助包与 3 个精确 *ForTest 符号时必须通过。
func TestProductionDeadcodeGateCatchesOrphanedWholePackageAndToolErrors(t *testing.T) {
	root := findRepoRoot(t)
	makefilePath := filepath.Join(root, "Makefile")
	lintMod := filepath.Join(root, "tools", "lint", "go.mod")

	// 核对 make lint 干跑计划直接包含 lint-deadcode，确保测试验证的正是 make lint 所用的共享规则。
	dryCmd := exec.Command("make", "-n", "-f", makefilePath, "lint")
	dryCmd.Dir = root
	var dryOut, dryErr bytes.Buffer
	dryCmd.Stdout = &dryOut
	dryCmd.Stderr = &dryErr
	if err := dryCmd.Run(); err != nil {
		t.Fatalf("make -n lint failed: %v\nstdout:\n%s\nstderr:\n%s", err, dryOut.String(), dryErr.String())
	}
	if !strings.Contains(dryOut.String(), "lint-deadcode") {
		t.Fatalf("make lint must invoke shared lint-deadcode target, dry-run output:\n%s", dryOut.String())
	}

	writeModuleFiles := func(t *testing.T, modDir string, files map[string]string) {
		t.Helper()
		for rel, body := range files {
			p := filepath.Join(modDir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	runLintDeadcodeWithPath := func(modDir, prependPath string) (stdoutStr, stderrStr string, err error) {
		cmd := exec.Command("make", "--no-print-directory",
			"-f", makefilePath,
			"LINT_MODFILE="+lintMod,
			"DEADCODE_DIR="+modDir,
			"lint-deadcode",
		)
		cmd.Dir = root
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		// 隔离测试内禁止任何网络下载，并保持 stdout / stderr 分离检查。
		env := make([]string, 0, len(os.Environ())+3)
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "GOPROXY=") || strings.HasPrefix(kv, "CGO_ENABLED=") {
				continue
			}
			if prependPath != "" && strings.HasPrefix(kv, "PATH=") {
				continue
			}
			env = append(env, kv)
		}
		if prependPath != "" {
			env = append(env, "PATH="+prependPath+string(os.PathListSeparator)+os.Getenv("PATH"))
		}
		env = append(env, "CGO_ENABLED=0", "GOPROXY=off")
		cmd.Env = env
		runErr := cmd.Run()
		return outBuf.String(), errBuf.String(), runErr
	}
	runLintDeadcode := func(modDir string) (string, string, error) {
		return runLintDeadcodeWithPath(modDir, "")
	}

	// 1. 孤立整包负例：internal/unused 的 Count 仅被自身测试调用，无任何产品入口引用。
	// 同时包含 cmd/ 与 tools/ 可执行入口，确保回退为 ./cmd/... ./tools/... 时因漏检孤立包而直接变红。
	t.Run("orphaned_package_only_referenced_by_own_test", func(t *testing.T) {
		modDir := t.TempDir()
		writeModuleFiles(t, modDir, map[string]string{
			"go.mod":                        "module example.com/deadtest\n\ngo 1.24\n",
			"cmd/app/main.go":               "package main\n\nfunc main() {}\n",
			"tools/noop/main.go":            "package main\n\nfunc main() {}\n",
			"internal/unused/count.go":      "package unused\n\nfunc Count() int { return 1 }\n",
			"internal/unused/count_test.go": "package unused\n\nimport \"testing\"\n\nfunc TestCount(t *testing.T) {\n\tif Count() != 1 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n",
		})
		stdout, stderr, err := runLintDeadcode(modDir)
		if err == nil {
			t.Fatalf("expected lint-deadcode to fail on orphaned package internal/unused, got exit 0\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
		}
		if !strings.Contains(stdout, "internal/unused/count.go:") || !strings.Contains(stdout, "unreachable func: Count") {
			t.Fatalf("expected orphaned Count diagnostic on stdout, got:\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
		}
	})

	// 2. 工具自身失败（语法错误）必须返回非 0，不得被静默吞掉。
	t.Run("tool_failure_propagates_nonzero", func(t *testing.T) {
		modDir := t.TempDir()
		writeModuleFiles(t, modDir, map[string]string{
			"go.mod":    "module example.com/brokentest\n\ngo 1.24\n",
			"broken.go": "package broken\nfunc (\n",
		})
		stdout, stderr, err := runLintDeadcode(modDir)
		if err == nil {
			t.Fatalf("expected lint-deadcode to fail on syntax error, got exit 0\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
		}
		if strings.TrimSpace(stderr) == "" {
			t.Fatalf("expected compiler/tool error on stderr, got empty stderr (stdout=%q)", stdout)
		}
	})

	// 2b. 第二条生产 deadcode 命令独立失败负例：受控 go 替身令第一条 `deadcode -test ./...` 成功，
	// 令第二条 `deadcode ./...` 以非 0 退出且 stdout 为空，验证真实 lint-deadcode 目标不会吞掉第二条命令失败。
	t.Run("prod_deadcode_tool_failure_propagates_nonzero", func(t *testing.T) {
		modDir := t.TempDir()
		stubDir := t.TempDir()
		callLog := filepath.Join(stubDir, "go-calls.log")
		stubScript := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
printf 'CALL:%%s\n' "$*" >> %q
if [[ "$*" == *"deadcode -test ./..."* ]]; then
  exit 0
fi
if [[ "$*" == *"deadcode ./..."* ]]; then
  echo "simulated production deadcode failure" >&2
  exit 2
fi
echo "unexpected go invocation in stub: $*" >&2
exit 99
`, callLog)
		if err := os.WriteFile(filepath.Join(stubDir, "go"), []byte(stubScript), 0o755); err != nil {
			t.Fatalf("write go stub: %v", err)
		}

		stdout, stderr, err := runLintDeadcodeWithPath(modDir, stubDir)
		rawCalls, readErr := os.ReadFile(callLog)
		if readErr != nil {
			t.Fatalf("read go stub call log: %v", readErr)
		}
		callsText := string(rawCalls)
		if !strings.Contains(callsText, "deadcode -test ./...") || !strings.Contains(callsText, "deadcode ./...") {
			t.Fatalf("expected both deadcode -test ./... and production deadcode ./... invoked via real Make target, got:\n%s", callsText)
		}
		if err == nil {
			t.Fatalf("expected lint-deadcode to fail when second production deadcode command exits non-zero (with empty stdout), got exit 0\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
		}
		if strings.TrimSpace(stdout) != "" {
			t.Fatalf("expected empty stdout on simulated tool failure, got:\n%s", stdout)
		}
		if !strings.Contains(stderr, "simulated production deadcode failure") {
			t.Fatalf("expected simulated failure on stderr, got:\n%s", stderr)
		}
	})

	// 3. 未登记的 *ForTest 符号必须失败。
	t.Run("unlisted_fortest_symbol_rejected", func(t *testing.T) {
		modDir := t.TempDir()
		writeModuleFiles(t, modDir, map[string]string{
			"go.mod":                        "module example.com/fortestcheck\n\ngo 1.24\n",
			"cmd/app/main.go":               "package main\n\nfunc main() {}\n",
			"tools/noop/main.go":            "package main\n\nfunc main() {}\n",
			"internal/other/helper.go":      "package other\n\nfunc UnlistedHelperForTest() int { return 1 }\n",
			"internal/other/helper_test.go": "package other\n\nimport \"testing\"\n\nfunc TestHelper(t *testing.T) {\n\tif UnlistedHelperForTest() != 1 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n",
		})
		stdout, stderr, err := runLintDeadcode(modDir)
		if err == nil {
			t.Fatalf("expected lint-deadcode to reject unlisted *ForTest symbol, got exit 0\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
		}
		if !strings.Contains(stdout, "internal/other/helper.go:") || !strings.Contains(stdout, "UnlistedHelperForTest") {
			t.Fatalf("expected UnlistedHelperForTest diagnostic on stdout, got:\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
		}
	})

	// 4. 已放行测试基础设施包下的未登记嵌套子包必须失败（不得按前缀通配放行下级目录）。
	t.Run("unlisted_nested_testutil_subpackage_rejected", func(t *testing.T) {
		modDir := t.TempDir()
		writeModuleFiles(t, modDir, map[string]string{
			"go.mod":             "module example.com/nestedcheck\n\ngo 1.24\n",
			"cmd/app/main.go":    "package main\n\nfunc main() {}\n",
			"tools/noop/main.go": "package main\n\nfunc main() {}\n",
			"internal/testutil/igdmock/nested/leak.go":      "package nested\n\nfunc NestedUnused() int { return 1 }\n",
			"internal/testutil/igdmock/nested/leak_test.go": "package nested\n\nimport \"testing\"\n\nfunc TestNested(t *testing.T) {\n\tif NestedUnused() != 1 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n",
		})
		stdout, stderr, err := runLintDeadcode(modDir)
		if err == nil {
			t.Fatalf("expected lint-deadcode to reject nested subpackage under internal/testutil/igdmock/nested, got exit 0\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
		}
		if !strings.Contains(stdout, "internal/testutil/igdmock/nested/leak.go:") || !strings.Contains(stdout, "NestedUnused") {
			t.Fatalf("expected nested subpackage diagnostic on stdout, got:\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
		}
	})

	// 5. 仅含已约定的 3 个精确测试辅助包与 3 个精确 *ForTest 符号时，真实 Make 规则必须放行通过。
	t.Run("allowed_testutil_packages_and_exact_fortest_symbols_pass", func(t *testing.T) {
		modDir := t.TempDir()
		writeModuleFiles(t, modDir, map[string]string{
			"go.mod":                                     "module example.com/allowedcheck\n\ngo 1.24\n",
			"cmd/app/main.go":                            "package main\n\nfunc main() {}\n",
			"tools/noop/main.go":                         "package main\n\nfunc main() {}\n",
			"internal/testutil/igdmock/mock.go":          "package igdmock\n\nfunc NewMock() int { return 1 }\n",
			"internal/testutil/igdmock/mock_test.go":     "package igdmock\n\nimport \"testing\"\n\nfunc TestMock(t *testing.T) { _ = NewMock() }\n",
			"internal/testutil/netxguard/guard.go":       "package netxguard\n\nfunc Install() int { return 1 }\n",
			"internal/testutil/netxguard/guard_test.go":  "package netxguard\n\nimport \"testing\"\n\nfunc TestGuard(t *testing.T) { _ = Install() }\n",
			"internal/testutil/pbtest/app.go":            "package pbtest\n\nfunc NewApp() int { return 1 }\n",
			"internal/testutil/pbtest/app_test.go":       "package pbtest\n\nimport \"testing\"\n\nfunc TestApp(t *testing.T) { _ = NewApp() }\n",
			"internal/agentd/state.go":                   "package agentd\n\ntype StateStore struct{}\n\nfunc (*StateStore) RotateFRPSCACertForTest() {}\n",
			"internal/agentd/state_test.go":              "package agentd\n\nimport \"testing\"\n\nfunc TestRotate(t *testing.T) { (&StateStore{}).RotateFRPSCACertForTest() }\n",
			"internal/netx/dial_guard.go":                "package netx\n\nfunc SetOutboundDialGuardForTest() {}\n",
			"internal/netx/dial_guard_test.go":           "package netx\n\nimport \"testing\"\n\nfunc TestDialGuard(t *testing.T) { SetOutboundDialGuardForTest() }\n",
			"internal/traffic/importer/importer.go":      "package importer\n\nfunc SetStageHooksForTest() {}\n",
			"internal/traffic/importer/importer_test.go": "package importer\n\nimport \"testing\"\n\nfunc TestHooks(t *testing.T) { SetStageHooksForTest() }\n",
		})
		stdout, stderr, err := runLintDeadcode(modDir)
		if err != nil {
			t.Fatalf("expected lint-deadcode to pass for exact allowed testutil packages and *ForTest symbols, got err=%v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if strings.TrimSpace(stdout) != "" {
			t.Fatalf("expected empty stdout on passing lint-deadcode, got:\n%s", stdout)
		}
	})
}
