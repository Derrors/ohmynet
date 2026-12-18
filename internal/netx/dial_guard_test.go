package netx_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/netxguard"
)

func TestLoopbackDialGuardInterceptsSystemDNSAndMulticastSockets(t *testing.T) {
	stats, restore := netxguard.InstallLoopbackOnlyDialGuardForTest()
	defer restore()

	ctx := context.Background()
	mgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		OverrideSourceV6: netip.MustParseAddr("::1"),
		DNSUpstreams:     []string{"127.0.0.1:1"},
	})

	// 1. ResolveHost 单标签本地解析（非 localhost）必须被守卫拦截。
	if _, err := mgr.ResolveHost(ctx, "router-local", netx.FamilyAny, time.Second); err == nil || !strings.Contains(err.Error(), "blocked by test guard") {
		t.Fatalf("expected ResolveHost single-label non-localhost blocked by guard, got err=%v", err)
	}
	if stats.Count() != 1 {
		t.Fatalf("expected guard count=1 after ResolveHost block, got %d (%v)", stats.Count(), stats.BlockedAddrs())
	}

	// localhost 系统解析不外发真实网络包，应放行且不增加拦截计数。
	if ips, err := mgr.ResolveHost(ctx, "localhost", netx.FamilyAny, time.Second); err != nil || len(ips) == 0 {
		t.Fatalf("expected localhost ResolveHost allowed, got ips=%v err=%v", ips, err)
	}
	if stats.Count() != 1 {
		t.Fatalf("expected guard count to stay 1 for localhost, got %d (%v)", stats.Count(), stats.BlockedAddrs())
	}

	// 2. HTTP 客户端拨号路径中单标签主机名走系统解析器必须被守卫拦截。
	cli := mgr.NewHTTPClient(netx.HTTPClientOptions{Timeout: time.Second})
	if resp, err := cli.Get("http://container-svc:8080/health"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected HTTP single-label non-localhost request blocked by guard")
	} else if !strings.Contains(err.Error(), "blocked by test guard") {
		t.Fatalf("expected guard block error on HTTP single-label request, got %v", err)
	}
	if stats.Count() != 2 {
		t.Fatalf("expected guard count=2 after HTTP system-dns block, got %d (%v)", stats.Count(), stats.BlockedAddrs())
	}

	// 3. ProbeSystemDNS 必须被守卫拦截。
	if _, _, err := netx.ProbeSystemDNS(ctx, "example.com"); err == nil || !strings.Contains(err.Error(), "blocked by test guard") {
		t.Fatalf("expected ProbeSystemDNS blocked by guard, got err=%v", err)
	}
	if stats.Count() != 3 {
		t.Fatalf("expected guard count=3 after ProbeSystemDNS block, got %d (%v)", stats.Count(), stats.BlockedAddrs())
	}

	// 4. ListenMulticastUDP4WithTTL 必须被守卫拦截（即使源地址为回环也不允许开启组播 socket）。
	if conn, err := mgr.ListenMulticastUDP4WithTTL(netip.MustParseAddr("127.0.0.1"), 2); err == nil {
		_ = conn.Close()
		t.Fatal("expected ListenMulticastUDP4WithTTL blocked by guard")
	} else if !strings.Contains(err.Error(), "blocked by test guard") {
		t.Fatalf("expected guard block error on ListenMulticastUDP4WithTTL, got %v", err)
	}
	if stats.Count() != 4 {
		t.Fatalf("expected guard count=4 after multicast udp4 block, got %d (%v)", stats.Count(), stats.BlockedAddrs())
	}

	// 5. ListenMulticastUDP6 必须被守卫拦截。
	if conn, err := mgr.ListenMulticastUDP6(netip.MustParseAddr("::1"), "", 0, 1); err == nil {
		_ = conn.Close()
		t.Fatal("expected ListenMulticastUDP6 blocked by guard")
	} else if !strings.Contains(err.Error(), "blocked by test guard") {
		t.Fatalf("expected guard block error on ListenMulticastUDP6, got %v", err)
	}
	if stats.Count() != 5 {
		t.Fatalf("expected guard count=5 after multicast udp6 block, got %d (%v)", stats.Count(), stats.BlockedAddrs())
	}
}

func TestNoForTestFunctionCallsInNonTestCodeASTGuard(t *testing.T) {
	root, err := findRepoRootFromNetx()
	if err != nil {
		t.Fatalf("find repo root: %v", err)
	}
	fset := token.NewFileSet()
	var violations []string
	for _, topDir := range []string{"cmd", "internal", "migrations", "tools"} {
		base := filepath.Join(root, topDir)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		walkErr := filepath.WalkDir(base, func(path string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "dist" || name == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			f, pErr := parser.ParseFile(fset, path, nil, 0)
			if pErr != nil {
				return pErr
			}
			rel, _ := filepath.Rel(root, path)
			relSlash := filepath.ToSlash(rel)
			relDir := filepath.ToSlash(filepath.Dir(relSlash))
			allowInForTestFunc := relDir == "internal/testutil" || strings.HasPrefix(relDir, "internal/testutil/")
			violations = append(violations, inspectNoForTestCalls(fset, relSlash, f, allowInForTestFunc)...)
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk %s: %v", topDir, walkErr)
		}
	}
	if len(violations) > 0 {
		t.Fatalf("non-test code must not call or reference *ForTest helpers:\n%s", strings.Join(violations, "\n"))
	}
}

func TestNoForTestASTGuardNegativeCases(t *testing.T) {
	badCases := []struct {
		name string
		src  string
	}{
		{
			name: "direct_call_to_fortest_func",
			src: `package p
func prod() { SetOutboundDialGuardForTest(nil) }`,
		},
		{
			name: "qualified_call_to_fortest_func",
			src: `package p
import "netxguard"
func prod() { netxguard.InstallLoopbackOnlyDialGuardForTest() }`,
		},
		{
			name: "method_call_to_fortest_hook",
			src: `package p
func prod(s *S) { s.SetBeforeSaveDeployedHookForTest(nil) }`,
		},
		{
			name: "exported_fortest_func_value_reference",
			src: `package p
import "netx"
func prod() any { return netx.SetOutboundDialGuardForTest }`,
		},
		{
			name: "package_var_init_calling_fortest",
			src: `package p
var _ = SetOutboundDialGuardForTest(nil)`,
		},
		{
			name: "prod_fortest_calling_another_fortest_rejected_outside_testutil",
			src: `package p
func WrapperForTest() { SetOutboundDialGuardForTest(nil) }`,
		},
	}

	for _, tc := range badCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, tc.name+".go", tc.src, 0)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			vs := inspectNoForTestCalls(fset, tc.name+".go", f, false)
			if len(vs) == 0 {
				t.Fatalf("expected AST guard violation for %s, got none", tc.name)
			}
		})
	}

	okProdSrc := `package p
type cfg struct { allowLoopbackForTest bool }
func prod(c cfg) bool { return c.allowLoopbackForTest }
func SetHookForTest(fn func()) { _ = fn }
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "ok.go", okProdSrc, 0)
	if err != nil {
		t.Fatalf("parse ok: %v", err)
	}
	if vs := inspectNoForTestCalls(fset, "ok.go", f, false); len(vs) != 0 {
		t.Fatalf("unexpected violations on allowed prod code: %v", vs)
	}

	okTestutilSrc := `package netxguard
func InstallLoopbackOnlyDialGuardForTest() { SetOutboundDialGuardForTest(nil) }
`
	f2, err := parser.ParseFile(fset, "netxguard.go", okTestutilSrc, 0)
	if err != nil {
		t.Fatalf("parse ok testutil: %v", err)
	}
	if vs := inspectNoForTestCalls(fset, "internal/testutil/netxguard/netxguard.go", f2, true); len(vs) != 0 {
		t.Fatalf("unexpected violations on allowed testutil code: %v", vs)
	}
}

func findRepoRootFromNetx() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", os.ErrNotExist
		}
		dir = parent
	}
}

func inspectNoForTestCalls(fset *token.FileSet, relPath string, f *ast.File, allowInForTestFunc bool) []string {
	var violations []string
	var checkNode func(node ast.Node, inForTestFunc bool)
	checkNode = func(node ast.Node, inForTestFunc bool) {
		if node == nil {
			return
		}
		switch n := node.(type) {
		case *ast.FuncDecl:
			childInForTest := allowInForTestFunc && n.Name != nil && strings.HasSuffix(n.Name.Name, "ForTest")
			if n.Body != nil {
				checkNode(n.Body, childInForTest)
			}
			return
		case *ast.CallExpr:
			if !inForTestFunc {
				if calleeName := extractForTestCalleeName(n.Fun); calleeName != "" {
					pos := fset.Position(n.Pos())
					violations = append(violations, relPath+":"+itoaPos(pos.Line)+": calls *ForTest function "+calleeName)
				}
			}
			// 继续检查参数表达式（可能嵌套调用或传递 *ForTest 函数值）。
			for _, arg := range n.Args {
				checkNode(arg, inForTestFunc)
			}
			if _, isIdent := n.Fun.(*ast.Ident); !isIdent {
				if sel, isSel := n.Fun.(*ast.SelectorExpr); isSel {
					checkNode(sel.X, inForTestFunc)
				} else {
					checkNode(n.Fun, inForTestFunc)
				}
			}
			return
		case *ast.SelectorExpr:
			if !inForTestFunc && isExportedForTestName(n.Sel.Name) {
				pos := fset.Position(n.Pos())
				violations = append(violations, relPath+":"+itoaPos(pos.Line)+": references exported *ForTest symbol "+n.Sel.Name)
			}
			checkNode(n.X, inForTestFunc)
			return
		case *ast.Ident:
			if !inForTestFunc && isExportedForTestName(n.Name) {
				pos := fset.Position(n.Pos())
				violations = append(violations, relPath+":"+itoaPos(pos.Line)+": references exported *ForTest symbol "+n.Name)
			}
			return
		}

		ast.Inspect(node, func(child ast.Node) bool {
			if child == nil || child == node {
				return true
			}
			switch child.(type) {
			case *ast.FuncDecl, *ast.CallExpr, *ast.SelectorExpr, *ast.Ident:
				checkNode(child, inForTestFunc)
				return false
			}
			return true
		})
	}

	for _, decl := range f.Decls {
		checkNode(decl, false)
	}
	return violations
}

func extractForTestCalleeName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		if strings.HasSuffix(e.Name, "ForTest") {
			return e.Name
		}
	case *ast.SelectorExpr:
		if strings.HasSuffix(e.Sel.Name, "ForTest") {
			return e.Sel.Name
		}
	case *ast.ParenExpr:
		return extractForTestCalleeName(e.X)
	}
	return ""
}

func isExportedForTestName(name string) bool {
	if !strings.HasSuffix(name, "ForTest") || len(name) == 0 {
		return false
	}
	for _, r := range name {
		return unicode.IsUpper(r)
	}
	return false
}

func itoaPos(n int) string {
	if n <= 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

type forbiddenSysNet struct {
	t *testing.T
}

func (f forbiddenSysNet) Links() ([]netx.LinkInfo, error) {
	f.t.Helper()
	f.t.Errorf("unexpected SysNet.Links() call during loopback dial")
	return nil, nil
}
func (f forbiddenSysNet) Addrs(string) ([]netx.IPAddrInfo, error) {
	f.t.Helper()
	f.t.Errorf("unexpected SysNet.Addrs() call during loopback dial")
	return nil, nil
}
func (f forbiddenSysNet) Routes(int, int) ([]netx.RouteInfo, error) {
	f.t.Helper()
	f.t.Errorf("unexpected SysNet.Routes() call during loopback dial")
	return nil, nil
}
func (f forbiddenSysNet) Rules(int) ([]netx.RuleInfo, error) {
	f.t.Helper()
	f.t.Errorf("unexpected SysNet.Rules() call during loopback dial")
	return nil, nil
}
func (f forbiddenSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	f.t.Helper()
	f.t.Errorf("unexpected SysNet.RouteGet() call during loopback dial")
	return netx.RouteLookupResult{}, nil
}
func (f forbiddenSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) {
	f.t.Helper()
	f.t.Errorf("unexpected SysNet.Neighbors() call during loopback dial")
	return nil, nil
}

func TestLoopbackDialDoesNotQueryHostSysNet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	mgr := netx.NewManager(netx.Config{Sys: forbiddenSysNet{t: t}})
	cli := mgr.NewHTTPClient(netx.HTTPClientOptions{Timeout: 2 * time.Second})
	resp, err := cli.Get(srv.URL)
	if err != nil {
		t.Fatalf("loopback GET failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

type testRunnerFunc func() int

func (f testRunnerFunc) Run() int { return f() }

func TestRunWithLoopbackDialGuardForTestPublicAPI(t *testing.T) {
	// 验证统一入口通过公开 API 正确串联：安装守卫 → m.Run() → 拦截外发时强制返回非 0 → 返回后恢复既有守卫。
	var sentinelHits int
	restoreOuter := netx.SetOutboundDialGuardForTest(func(network, addr string) error {
		sentinelHits++
		return fmt.Errorf("outer-sentinel: %s %s", network, addr)
	})
	defer restoreOuter()

	// 1) 无外发拨号且 m.Run 返回 0 → 返回 0，且返回后恢复外层守卫。
	code := netxguard.RunWithLoopbackDialGuardForTest(testRunnerFunc(func() int {
		if ips, err := netx.NewManager(netx.Config{
			OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
			DNSUpstreams:     []string{"127.0.0.1:1"},
		}).ResolveHost(context.Background(), "localhost", netx.FamilyAny, time.Second); err != nil || len(ips) == 0 {
			t.Errorf("localhost resolve should succeed inside RunWithLoopbackDialGuardForTest, got ips=%v err=%v", ips, err)
		}
		return 0
	}), "internal/netx")
	if code != 0 {
		t.Fatalf("expected 0 when no outbound dials attempted, got %d", code)
	}
	if _, _, err := netx.ProbeSystemDNS(context.Background(), "example.com"); err == nil || !strings.Contains(err.Error(), "outer-sentinel") {
		t.Fatalf("expected outer guard restored after RunWithLoopbackDialGuardForTest, got err=%v", err)
	}
	if sentinelHits != 1 {
		t.Fatalf("expected sentinelHits=1 after restore, got %d", sentinelHits)
	}

	// 2) m.Run 内部发起非回环 DNS 拨号（即使 m.Run 返回 0）→ 必须被拦截并返回非 0。
	codeBlocked := netxguard.RunWithLoopbackDialGuardForTest(testRunnerFunc(func() int {
		r := netx.NewResolver([]string{"203.0.113.53:53"}, netip.MustParseAddr("192.168.1.10"), netip.Addr{}, time.Second, nil)
		_, err := r.LookupIP(context.Background(), "example.com", netx.FamilyV4)
		if err == nil || !strings.Contains(err.Error(), "blocked by test guard") {
			t.Errorf("expected resolver lookup blocked inside guard, got err=%v", err)
		}
		return 0
	}), "synthetic/dial-guard-self-test")
	if codeBlocked == 0 {
		t.Fatal("expected non-zero exit code when non-loopback dial was attempted")
	}

	// 3) 无外发拨号但 m.Run 返回非 0 → 原样透传失败退出码。
	if got := netxguard.RunWithLoopbackDialGuardForTest(testRunnerFunc(func() int { return 7 }), "synthetic/dial-guard-self-test"); got != 7 {
		t.Fatalf("expected exit code 7 propagated, got %d", got)
	}
}

// TestAllNetxLinkedTestPackagesInstallLoopbackDialGuard 通过 `go list -mod=readonly -test -json ./...`
// 校验全仓库所有直接或传递链接 `internal/netx` 的测试二进制（不枚举具体构造函数入口，覆盖
// NewManager、NewResolver、NewSystemHTTPClient 及任意间接默认回退路径），确保每个受测包都包含
// 无构建标签约束的唯一 TestMain，且函数体严格为单行统一入口：
//
//	os.Exit(netxguard.RunWithLoopbackDialGuardForTest(m, "<pkg>"))
//
// 前提与防护边界说明：
//   - `go list` 默认不附加 `-tags`，因此仅在特定自定义构建标签（如 `//go:build integration`）下
//     参与编译的独立测试文件不在默认扫描集合中；目前仓库中唯一的此类文件（internal/acme/pebble_integration_test.go）
//     所在包已安装无构建标签约束的 TestMain，因此在启用对应标签时同样受守卫保护。
//   - 本守卫与 TestNoDialGuardOverrideOutsideNetxASTGuard 的防护目标是防止测试无意中访问外网；
//     init() 或包级变量初始化在 TestMain 安装守卫前执行，连同测试代码故意绕过守卫（直接调用系统调用等）
//     均不在机制防护范围内，由代码审阅与隔离网络命名空间门禁（ns-run.sh 零外发包计数）兜底。
func TestAllNetxLinkedTestPackagesInstallLoopbackDialGuard(t *testing.T) {
	root, err := findRepoRootFromNetx()
	if err != nil {
		t.Fatalf("find repo root: %v", err)
	}

	cmd := exec.Command("go", "list", "-mod=readonly", "-test", "-json", "./...")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOPROXY=off")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list -mod=readonly -test -json ./... failed: %v\nstderr:\n%s", err, stderr.String())
	}

	pkgs, err := decodeGoListPackages(&stdout)
	if err != nil {
		t.Fatalf("decode go list output: %v", err)
	}

	targets := selectNetxLinkedTestPackages(pkgs)
	if len(targets) == 0 {
		t.Fatal("dependency guard found zero netx-linked test binaries; go list filter misconfigured")
	}

	fset := token.NewFileSet()
	var violations []string
	for _, target := range targets {
		relDir, relErr := filepath.Rel(root, target.Dir)
		if relErr != nil {
			relDir = target.Dir
		}
		relDir = filepath.ToSlash(relDir)

		parsed := make(map[string]*ast.File, len(target.TestFiles))
		for _, name := range target.TestFiles {
			fullPath := filepath.Join(target.Dir, name)
			af, pErr := parser.ParseFile(fset, fullPath, nil, parser.ParseComments)
			if pErr != nil {
				t.Fatalf("parse %s: %v", fullPath, pErr)
			}
			parsed[name] = af
		}
		if valid, reason := inspectTestFilesLoopbackGuard(parsed, relDir); !valid {
			violations = append(violations, relDir+": "+reason)
		}
	}
	if len(violations) > 0 {
		t.Fatalf("all test binaries linking %s (direct or transitive) must call os.Exit(netxguard.RunWithLoopbackDialGuardForTest(m, \"<pkg>\")) in TestMain:\n%s",
			netxImportPath, strings.Join(violations, "\n"))
	}
}

func TestNetxLinkedTestMainGuardNegativeCases(t *testing.T) {
	t.Run("testmain_validation", func(t *testing.T) {
		cases := []struct {
			name        string
			expectedPkg string
			files       map[string]string
			wantValid   bool
		}{
			{
				name:        "missing_testmain",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"foo_test.go": `package foo_test
import "testing"
func TestSmoke(t *testing.T) {}
`,
				},
				wantValid: false,
			},
			{
				name:        "testmain_without_guard_call",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"foo_test.go": `package foo_test
import (
	"os"
	"testing"
)
func TestMain(m *testing.M) { os.Exit(m.Run()) }
`,
				},
				wantValid: false,
			},
			{
				name:        "testmain_handwritten_without_count_check_rejected",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"foo_test.go": `package foo_test
import (
	"os"
	"testing"
	"github.com/Derrors/ohmynet/internal/netx"
)
func TestMain(m *testing.M) {
	_, restore := netx.InstallLoopbackOnlyDialGuardForTest()
	code := m.Run()
	restore()
	os.Exit(code)
}
`,
				},
				wantValid: false,
			},
			{
				name:        "testmain_handwritten_with_zero_exit_on_count_rejected",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"foo_test.go": `package foo_test
import (
	"os"
	"testing"
	"github.com/Derrors/ohmynet/internal/netx"
)
func TestMain(m *testing.M) {
	stats, restore := netx.InstallLoopbackOnlyDialGuardForTest()
	code := m.Run()
	restore()
	if stats.Count() != 0 {
		os.Exit(0)
	}
	os.Exit(code)
}
`,
				},
				wantValid: false,
			},
			{
				name:        "testmain_run_before_install_rejected",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"foo_test.go": `package foo_test
import (
	"os"
	"testing"
	"github.com/Derrors/ohmynet/internal/netx"
)
func TestMain(m *testing.M) {
	code := m.Run()
	stats, restore := netx.InstallLoopbackOnlyDialGuardForTest()
	restore()
	if stats.Count() != 0 {
		os.Exit(1)
	}
	os.Exit(code)
}
`,
				},
				wantValid: false,
			},
			{
				name:        "testmain_count_branch_exits_code_rejected",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"foo_test.go": `package foo_test
import (
	"os"
	"testing"
	"github.com/Derrors/ohmynet/internal/netx"
)
func TestMain(m *testing.M) {
	stats, restore := netx.InstallLoopbackOnlyDialGuardForTest()
	code := m.Run()
	restore()
	if stats.Count() != 0 {
		os.Exit(code)
	}
	os.Exit(code)
}
`,
				},
				wantValid: false,
			},
			{
				name:        "testmain_restore_before_run_rejected",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"foo_test.go": `package foo_test
import (
	"os"
	"testing"
	"github.com/Derrors/ohmynet/internal/netx"
)
func TestMain(m *testing.M) {
	stats, restore := netx.InstallLoopbackOnlyDialGuardForTest()
	restore()
	code := m.Run()
	if stats.Count() != 0 {
		os.Exit(1)
	}
	os.Exit(code)
}
`,
				},
				wantValid: false,
			},
			{
				name:        "testmain_handwritten_multiline_valid_looking_rejected_in_favor_of_unified_helper",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"foo_test.go": `package foo_test
import (
	"os"
	"testing"
	"github.com/Derrors/ohmynet/internal/netx"
)
func TestMain(m *testing.M) {
	stats, restore := netx.InstallLoopbackOnlyDialGuardForTest()
	code := m.Run()
	restore()
	if stats.Count() != 0 {
		os.Exit(1)
	}
	os.Exit(code)
}
`,
				},
				wantValid: false,
			},
			{
				name:        "testmain_extra_statement_before_unified_helper_rejected",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"loopback_guard_test.go": `package foo_test
import (
	"os"
	"testing"
	"github.com/Derrors/ohmynet/internal/testutil/netxguard"
)
func TestMain(m *testing.M) {
	_ = m.Run()
	os.Exit(netxguard.RunWithLoopbackDialGuardForTest(m, "internal/foo"))
}
`,
				},
				wantValid: false,
			},
			{
				name:        "testmain_missing_os_exit_wrapper_rejected",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"loopback_guard_test.go": `package foo_test
import (
	"testing"
	"github.com/Derrors/ohmynet/internal/testutil/netxguard"
)
func TestMain(m *testing.M) {
	_ = netxguard.RunWithLoopbackDialGuardForTest(m, "internal/foo")
}
`,
				},
				wantValid: false,
			},
			{
				name:        "testmain_nil_runner_arg_rejected",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"loopback_guard_test.go": `package foo_test
import (
	"os"
	"testing"
	"github.com/Derrors/ohmynet/internal/testutil/netxguard"
)
func TestMain(m *testing.M) {
	os.Exit(netxguard.RunWithLoopbackDialGuardForTest(nil, "internal/foo"))
}
`,
				},
				wantValid: false,
			},
			{
				name:        "testmain_wrong_pkg_label_rejected",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"loopback_guard_test.go": `package foo_test
import (
	"os"
	"testing"
	"github.com/Derrors/ohmynet/internal/testutil/netxguard"
)
func TestMain(m *testing.M) {
	os.Exit(netxguard.RunWithLoopbackDialGuardForTest(m, "internal/bar"))
}
`,
				},
				wantValid: false,
			},
			{
				name:        "testmain_with_go_build_tag_rejected",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"loopback_guard_test.go": `//go:build integration

package foo_test
import (
	"os"
	"testing"
	"github.com/Derrors/ohmynet/internal/testutil/netxguard"
)
func TestMain(m *testing.M) {
	os.Exit(netxguard.RunWithLoopbackDialGuardForTest(m, "internal/foo"))
}
`,
				},
				wantValid: false,
			},
			{
				name:        "testmain_with_plus_build_tag_rejected",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"loopback_guard_test.go": `// +build linux

package foo_test
import (
	"os"
	"testing"
	"github.com/Derrors/ohmynet/internal/testutil/netxguard"
)
func TestMain(m *testing.M) {
	os.Exit(netxguard.RunWithLoopbackDialGuardForTest(m, "internal/foo"))
}
`,
				},
				wantValid: false,
			},
			{
				name:        "valid_testmain_with_renamed_imports",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"loopback_guard_test.go": `package foo_test
import (
	sysos "os"
	"testing"
	ng "github.com/Derrors/ohmynet/internal/testutil/netxguard"
)
func TestMain(runner *testing.M) {
	sysos.Exit(ng.RunWithLoopbackDialGuardForTest(runner, "internal/foo"))
}
`,
				},
				wantValid: true,
			},
			{
				name:        "valid_testmain_in_same_netxguard_package",
				expectedPkg: "internal/testutil/netxguard",
				files: map[string]string{
					"loopback_guard_test.go": `package netxguard
import (
	"os"
	"testing"
)
func TestMain(m *testing.M) {
	os.Exit(RunWithLoopbackDialGuardForTest(m, "internal/testutil/netxguard"))
}
`,
				},
				wantValid: true,
			},
			{
				name:        "valid_testmain_standard_single_line",
				expectedPkg: "internal/foo",
				files: map[string]string{
					"loopback_guard_test.go": `package foo_test
import (
	"os"
	"testing"
	"github.com/Derrors/ohmynet/internal/testutil/netxguard"
)
func TestMain(m *testing.M) {
	os.Exit(netxguard.RunWithLoopbackDialGuardForTest(m, "internal/foo"))
}
`,
				},
				wantValid: true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fset := token.NewFileSet()
				parsed := make(map[string]*ast.File, len(tc.files))
				for name, src := range tc.files {
					af, err := parser.ParseFile(fset, name, src, parser.ParseComments)
					if err != nil {
						t.Fatalf("parse %s: %v", name, err)
					}
					parsed[name] = af
				}
				gotValid, reason := inspectTestFilesLoopbackGuard(parsed, tc.expectedPkg)
				if gotValid != tc.wantValid {
					t.Fatalf("got (valid=%v, reason=%q), want valid=%v", gotValid, reason, tc.wantValid)
				}
			})
		}
	})

	t.Run("dependency_graph_selection", func(t *testing.T) {
		pkgs := []goListPackage{
			// 无测试文件的普通包不应入选。
			{
				ImportPath: "github.com/Derrors/ohmynet/cmd/ohmynet",
				Name:       "main",
				Dir:        "/repo/cmd/ohmynet",
				Deps:       []string{netxImportPath},
			},
			// 直接使用 netx（如 NewResolver）的测试包必须入选。
			{
				ImportPath:  "github.com/Derrors/ohmynet/internal/upnp",
				Name:        "upnp",
				Dir:         "/repo/internal/upnp",
				TestGoFiles: []string{"soap_security_test.go"},
			},
			{
				ImportPath: "github.com/Derrors/ohmynet/internal/upnp.test",
				Name:       "main",
				Dir:        "/repo/internal/upnp",
				Deps:       []string{"github.com/Derrors/ohmynet/internal/upnp [github.com/Derrors/ohmynet/internal/upnp.test]", netxImportPath},
			},
			// 仅传递链接 netx 的测试包也必须入选。
			{
				ImportPath:   "github.com/Derrors/ohmynet/internal/traffic/writer",
				Name:         "writer",
				Dir:          "/repo/internal/traffic/writer",
				XTestGoFiles: []string{"writer_test.go"},
			},
			{
				ImportPath: "github.com/Derrors/ohmynet/internal/traffic/writer.test",
				Name:       "main",
				Dir:        "/repo/internal/traffic/writer",
				Deps:       []string{"github.com/Derrors/ohmynet/internal/traffic", netxImportPath},
			},
			// netx 自身测试二进制（Deps 中为 netx [netx.test] 形态）必须入选。
			{
				ImportPath:   netxImportPath,
				Name:         "netx",
				Dir:          "/repo/internal/netx",
				XTestGoFiles: []string{"loopback_guard_test.go", "netx_test.go"},
			},
			{
				ImportPath: netxImportPath + ".test",
				Name:       "main",
				Dir:        "/repo/internal/netx",
				Deps:       []string{netxImportPath + " [" + netxImportPath + ".test]"},
			},
			// 不依赖 netx 的纯工具测试包不应入选。
			{
				ImportPath:  "github.com/Derrors/ohmynet/internal/core/redact",
				Name:        "redact",
				Dir:         "/repo/internal/core/redact",
				TestGoFiles: []string{"redact_test.go"},
			},
			{
				ImportPath: "github.com/Derrors/ohmynet/internal/core/redact.test",
				Name:       "main",
				Dir:        "/repo/internal/core/redact",
				Deps:       []string{"github.com/Derrors/ohmynet/internal/core/redact [github.com/Derrors/ohmynet/internal/core/redact.test]"},
			},
		}

		targets := selectNetxLinkedTestPackages(pkgs)
		got := make([]string, 0, len(targets))
		for _, tgt := range targets {
			got = append(got, tgt.ImportPath)
		}
		want := []string{
			"github.com/Derrors/ohmynet/internal/netx",
			"github.com/Derrors/ohmynet/internal/traffic/writer",
			"github.com/Derrors/ohmynet/internal/upnp",
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("selectNetxLinkedTestPackages got %v, want %v", got, want)
		}
	})
}

const (
	netxImportPath      = "github.com/Derrors/ohmynet/internal/netx"
	netxguardImportPath = "github.com/Derrors/ohmynet/internal/testutil/netxguard"
)

type goListPackage struct {
	ImportPath   string   `json:"ImportPath"`
	Name         string   `json:"Name"`
	Dir          string   `json:"Dir"`
	Deps         []string `json:"Deps"`
	TestGoFiles  []string `json:"TestGoFiles"`
	XTestGoFiles []string `json:"XTestGoFiles"`
}

type netxLinkedTestPackage struct {
	ImportPath string
	Dir        string
	TestFiles  []string
}

func decodeGoListPackages(r io.Reader) ([]goListPackage, error) {
	dec := json.NewDecoder(r)
	var pkgs []goListPackage
	for {
		var p goListPackage
		err := dec.Decode(&p)
		if err == io.EOF {
			return pkgs, nil
		}
		if err != nil {
			return nil, err
		}
		pkgs = append(pkgs, p)
	}
}

func depsLinkNetx(deps []string) bool {
	prefix := netxImportPath + " ["
	for _, dep := range deps {
		if dep == netxImportPath || strings.HasPrefix(dep, prefix) {
			return true
		}
	}
	return false
}

func selectNetxLinkedTestPackages(pkgs []goListPackage) []netxLinkedTestPackage {
	baseByImport := make(map[string]goListPackage, len(pkgs))
	for _, p := range pkgs {
		if strings.HasSuffix(p.ImportPath, ".test") || strings.Contains(p.ImportPath, " [") {
			continue
		}
		baseByImport[p.ImportPath] = p
	}

	var out []netxLinkedTestPackage
	seen := make(map[string]bool)
	for _, p := range pkgs {
		if p.Name != "main" || !strings.HasSuffix(p.ImportPath, ".test") {
			continue
		}
		if !depsLinkNetx(p.Deps) {
			continue
		}
		baseImport := strings.TrimSuffix(p.ImportPath, ".test")
		if seen[baseImport] {
			continue
		}
		seen[baseImport] = true

		dir := p.Dir
		var testFiles []string
		if base, ok := baseByImport[baseImport]; ok {
			if base.Dir != "" {
				dir = base.Dir
			}
			testFiles = append(testFiles, base.TestGoFiles...)
			testFiles = append(testFiles, base.XTestGoFiles...)
		}
		sort.Strings(testFiles)
		out = append(out, netxLinkedTestPackage{
			ImportPath: baseImport,
			Dir:        dir,
			TestFiles:  testFiles,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ImportPath < out[j].ImportPath
	})
	return out
}

func inspectTestFilesLoopbackGuard(files map[string]*ast.File, expectedPkg string) (hasValidTestMain bool, reason string) {
	testMainCount := 0
	var valid bool
	var lastReason string
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		if !strings.HasSuffix(name, "_test.go") {
			continue
		}
		f := files[name]
		guardAliases, isGuardPkg := netxguardAliasesForFile(f)
		osAliases := packageAliasesForFile(f, "os", "os")
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Name == nil || fn.Name.Name != "TestMain" || fn.Body == nil {
				continue
			}
			testMainCount++
			if fileHasBuildConstraint(f) {
				lastReason = name + ": TestMain file must not carry build constraints"
				continue
			}
			if okReason := validateLoopbackGuardTestMain(fn, expectedPkg, guardAliases, osAliases, isGuardPkg); okReason == "" {
				valid = true
			} else {
				lastReason = name + ": " + okReason
			}
		}
	}
	if testMainCount == 0 {
		return false, "missing TestMain calling os.Exit(netxguard.RunWithLoopbackDialGuardForTest(m, \"<pkg>\"))"
	}
	if testMainCount > 1 {
		return false, fmt.Sprintf("found %d TestMain declarations; expected exactly one", testMainCount)
	}
	if valid {
		return true, ""
	}
	return false, lastReason
}

func fileHasBuildConstraint(f *ast.File) bool {
	if f == nil {
		return false
	}
	for _, cg := range f.Comments {
		if cg.Pos() >= f.Package {
			continue
		}
		for _, c := range cg.List {
			if constraint.IsGoBuild(c.Text) || constraint.IsPlusBuild(c.Text) {
				return true
			}
		}
	}
	return false
}

func packageAliasesForFile(f *ast.File, importPath, defaultAlias string) map[string]bool {
	aliases := make(map[string]bool)
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) != importPath {
			continue
		}
		if imp.Name != nil {
			if imp.Name.Name == "_" || imp.Name.Name == "." {
				continue
			}
			aliases[imp.Name.Name] = true
		} else {
			aliases[defaultAlias] = true
		}
	}
	return aliases
}

func netxAliasesForFile(f *ast.File) (aliases map[string]bool, isNetxPkg bool) {
	if f.Name != nil && f.Name.Name == "netx" {
		isNetxPkg = true
	}
	aliases = make(map[string]bool)
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) != netxImportPath {
			continue
		}
		if imp.Name != nil {
			if imp.Name.Name == "_" {
				continue
			}
			if imp.Name.Name == "." {
				isNetxPkg = true
				continue
			}
			aliases[imp.Name.Name] = true
		} else {
			aliases["netx"] = true
		}
	}
	return aliases, isNetxPkg
}

func netxguardAliasesForFile(f *ast.File) (aliases map[string]bool, isGuardPkg bool) {
	if f.Name != nil && f.Name.Name == "netxguard" {
		isGuardPkg = true
	}
	aliases = make(map[string]bool)
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) != netxguardImportPath {
			continue
		}
		if imp.Name != nil {
			if imp.Name.Name == "_" {
				continue
			}
			if imp.Name.Name == "." {
				isGuardPkg = true
				continue
			}
			aliases[imp.Name.Name] = true
		} else {
			aliases["netxguard"] = true
		}
	}
	return aliases, isGuardPkg
}

func validateLoopbackGuardTestMain(fn *ast.FuncDecl, expectedPkg string, guardAliases map[string]bool, osAliases map[string]bool, isGuardPkg bool) string {
	const expectedForm = `os.Exit(netxguard.RunWithLoopbackDialGuardForTest(m, "<pkg>"))`
	if fn.Type == nil || fn.Type.Params == nil || len(fn.Type.Params.List) != 1 || len(fn.Type.Params.List[0].Names) != 1 {
		return "TestMain must accept a single named *testing.M parameter"
	}
	paramName := fn.Type.Params.List[0].Names[0].Name
	if paramName == "" || paramName == "_" {
		return "TestMain parameter must be named (not blank)"
	}
	if fn.Type.Results != nil && len(fn.Type.Results.List) != 0 {
		return "TestMain must not declare return values"
	}
	if fn.Body == nil || len(fn.Body.List) != 1 {
		return "TestMain body must contain exactly one statement: " + expectedForm
	}

	exprStmt, ok := fn.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return "TestMain single statement must be an expression call: " + expectedForm
	}
	exitCall, ok := exprStmt.X.(*ast.CallExpr)
	if !ok || exitCall.Ellipsis.IsValid() || len(exitCall.Args) != 1 {
		return "TestMain must call " + expectedForm
	}
	exitSel, ok := exitCall.Fun.(*ast.SelectorExpr)
	if !ok || exitSel.Sel == nil || exitSel.Sel.Name != "Exit" {
		return "TestMain outer call must be os.Exit(...)"
	}
	exitPkgIdent, ok := exitSel.X.(*ast.Ident)
	if !ok || !osAliases[exitPkgIdent.Name] {
		return "TestMain outer call must reference imported os.Exit"
	}

	runCall, ok := exitCall.Args[0].(*ast.CallExpr)
	if !ok || runCall.Ellipsis.IsValid() || len(runCall.Args) != 2 {
		return "os.Exit argument must be netxguard.RunWithLoopbackDialGuardForTest(m, \"<pkg>\")"
	}
	validHelperCallee := false
	switch callee := runCall.Fun.(type) {
	case *ast.Ident:
		validHelperCallee = isGuardPkg && callee.Name == "RunWithLoopbackDialGuardForTest"
	case *ast.SelectorExpr:
		if callee.Sel != nil && callee.Sel.Name == "RunWithLoopbackDialGuardForTest" {
			if pkgIdent, ok := callee.X.(*ast.Ident); ok && guardAliases[pkgIdent.Name] {
				validHelperCallee = true
			}
		}
	}
	if !validHelperCallee {
		return "os.Exit argument must call netxguard.RunWithLoopbackDialGuardForTest"
	}

	runnerArg, ok := runCall.Args[0].(*ast.Ident)
	if !ok || runnerArg.Name != paramName {
		return fmt.Sprintf("RunWithLoopbackDialGuardForTest first argument must be TestMain parameter %q", paramName)
	}
	pkgLit, ok := runCall.Args[1].(*ast.BasicLit)
	if !ok || pkgLit.Kind != token.STRING {
		return "RunWithLoopbackDialGuardForTest second argument must be a string literal package path"
	}
	pkgVal, err := strconv.Unquote(pkgLit.Value)
	if err != nil || strings.TrimSpace(pkgVal) == "" {
		return "RunWithLoopbackDialGuardForTest package path literal must be non-empty"
	}
	if expectedPkg != "" && pkgVal != expectedPkg {
		return fmt.Sprintf("RunWithLoopbackDialGuardForTest pkg argument %q does not match package directory %q", pkgVal, expectedPkg)
	}
	return ""
}

// allowedNestedLoopbackGuardTestFiles 显式列出 internal/netx 之外允许嵌套调用
// netx.InstallLoopbackOnlyDialGuardForTest 的测试文件白名单。
// 这些测试仅在已有 TestMain 外层回环守卫基础上读取局部拦截计数，严禁调用 SetOutboundDialGuardForTest。
var allowedNestedLoopbackGuardTestFiles = map[string]bool{
	"internal/agent/system_secret_cleanup_test.go": true,
}

// TestNoDialGuardOverrideOutsideNetxASTGuard 禁止 internal/netx 以外的任何测试文件引用
// netx.SetOutboundDialGuardForTest（避免外部测试误关全局回环守卫），并要求所有嵌套调用
// netx.InstallLoopbackOnlyDialGuardForTest 的包外测试文件显式登记于白名单。
func TestNoDialGuardOverrideOutsideNetxASTGuard(t *testing.T) {
	root, err := findRepoRootFromNetx()
	if err != nil {
		t.Fatalf("find repo root: %v", err)
	}
	fset := token.NewFileSet()
	var violations []string
	seenAllowlist := make(map[string]bool, len(allowedNestedLoopbackGuardTestFiles))

	for _, topDir := range []string{"cmd", "internal", "migrations", "tools"} {
		base := filepath.Join(root, topDir)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		walkErr := filepath.WalkDir(base, func(path string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "vendor" || name == "node_modules" || name == "dist" || name == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			rel, relErr := filepath.Rel(root, path)
			if relErr != nil {
				return relErr
			}
			rel = filepath.ToSlash(rel)
			relDir := filepath.ToSlash(filepath.Dir(rel))
			if relDir == "internal/netx" || relDir == "internal/testutil/netxguard" {
				return nil
			}
			f, pErr := parser.ParseFile(fset, path, nil, 0)
			if pErr != nil {
				return pErr
			}
			allowNested := allowedNestedLoopbackGuardTestFiles[rel]
			vs, sawNested := inspectDialGuardOverrideInTestFile(fset, rel, f, allowNested)
			violations = append(violations, vs...)
			if allowNested && sawNested {
				seenAllowlist[rel] = true
			}
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk %s: %v", topDir, walkErr)
		}
	}

	for allowed := range allowedNestedLoopbackGuardTestFiles {
		if !seenAllowlist[allowed] {
			violations = append(violations, allowed+": stale entry in allowedNestedLoopbackGuardTestFiles (file missing or no longer references InstallLoopbackOnlyDialGuardForTest)")
		}
	}
	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("non-netx test files violated dial guard override AST policy:\n%s", strings.Join(violations, "\n"))
	}
}

func TestNoDialGuardOverrideOutsideNetxASTGuardNegativeCases(t *testing.T) {
	cases := []struct {
		name               string
		relPath            string
		allowNestedInstall bool
		src                string
		wantViolations     bool
	}{
		{
			name:    "reject_direct_set_outbound_guard_nil",
			relPath: "internal/upnp/evil_test.go",
			src: `package upnp
import "github.com/Derrors/ohmynet/internal/netx"
func TestDisable() {
	restore := netx.SetOutboundDialGuardForTest(nil)
	defer restore()
}
`,
			wantViolations: true,
		},
		{
			name:    "reject_aliased_set_outbound_guard",
			relPath: "internal/upnp/evil_alias_test.go",
			src: `package upnp
import nx "github.com/Derrors/ohmynet/internal/netx"
func TestDisable() { _ = nx.SetOutboundDialGuardForTest(nil) }
`,
			wantViolations: true,
		},
		{
			name:    "reject_dot_import_set_outbound_guard",
			relPath: "internal/upnp/evil_dot_test.go",
			src: `package upnp
import . "github.com/Derrors/ohmynet/internal/netx"
func TestDisable() { _ = SetOutboundDialGuardForTest(nil) }
`,
			wantViolations: true,
		},
		{
			name:    "reject_func_value_reference_to_set_outbound_guard",
			relPath: "internal/upnp/evil_ref_test.go",
			src: `package upnp
import "github.com/Derrors/ohmynet/internal/netx"
func TestDisable() {
	fn := netx.SetOutboundDialGuardForTest
	fn(nil)
}
`,
			wantViolations: true,
		},
		{
			name:               "reject_set_outbound_guard_even_in_nested_allowlisted_file",
			relPath:            "internal/agent/system_secret_cleanup_test.go",
			allowNestedInstall: true,
			src: `package agent_test
import "github.com/Derrors/ohmynet/internal/netx"
func TestDisable() { _ = netx.SetOutboundDialGuardForTest(nil) }
`,
			wantViolations: true,
		},
		{
			name:               "reject_unallowlisted_nested_install_loopback_guard",
			relPath:            "internal/upnp/nested_test.go",
			allowNestedInstall: false,
			src: `package upnp
import "github.com/Derrors/ohmynet/internal/testutil/netxguard"
func TestNested() {
	_, restore := netxguard.InstallLoopbackOnlyDialGuardForTest()
	defer restore()
}
`,
			wantViolations: true,
		},
		{
			name:               "allow_allowlisted_nested_install_loopback_guard",
			relPath:            "internal/agent/system_secret_cleanup_test.go",
			allowNestedInstall: true,
			src: `package agent_test
import "github.com/Derrors/ohmynet/internal/testutil/netxguard"
func TestNested() {
	_, restore := netxguard.InstallLoopbackOnlyDialGuardForTest()
	defer restore()
}
`,
			wantViolations: false,
		},
		{
			name:    "allow_unified_run_with_loopback_guard_in_testmain",
			relPath: "internal/upnp/loopback_guard_test.go",
			src: `package upnp
import (
	"os"
	"testing"
	"github.com/Derrors/ohmynet/internal/testutil/netxguard"
)
func TestMain(m *testing.M) {
	os.Exit(netxguard.RunWithLoopbackDialGuardForTest(m, "internal/upnp"))
}
`,
			wantViolations: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, tc.relPath, tc.src, 0)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			vs, _ := inspectDialGuardOverrideInTestFile(fset, tc.relPath, f, tc.allowNestedInstall)
			if gotViolations := len(vs) > 0; gotViolations != tc.wantViolations {
				t.Fatalf("got violations=%v (wantViolations=%v)", vs, tc.wantViolations)
			}
		})
	}
}

func inspectDialGuardOverrideInTestFile(fset *token.FileSet, relPath string, f *ast.File, allowNestedInstall bool) (violations []string, sawNestedInstall bool) {
	netxAliases, isDotOrNetx := netxAliasesForFile(f)
	guardAliases, isDotOrGuard := netxguardAliasesForFile(f)
	if !isDotOrNetx && len(netxAliases) == 0 && !isDotOrGuard && len(guardAliases) == 0 {
		return nil, false
	}

	ast.Inspect(f, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			if node.Sel == nil {
				return true
			}
			pkgIdent, ok := node.X.(*ast.Ident)
			if !ok {
				return true
			}
			if netxAliases[pkgIdent.Name] && node.Sel.Name == "SetOutboundDialGuardForTest" {
				pos := fset.Position(node.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: non-netx test must not reference netx.SetOutboundDialGuardForTest", relPath, pos.Line))
				return false
			}
			if guardAliases[pkgIdent.Name] && node.Sel.Name == "InstallLoopbackOnlyDialGuardForTest" {
				sawNestedInstall = true
				if !allowNestedInstall {
					pos := fset.Position(node.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: non-netx test must not reference netxguard.InstallLoopbackOnlyDialGuardForTest outside allowlist", relPath, pos.Line))
				}
				return false
			}
		case *ast.Ident:
			if isDotOrNetx && node.Name == "SetOutboundDialGuardForTest" {
				pos := fset.Position(node.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: non-netx test must not reference SetOutboundDialGuardForTest", relPath, pos.Line))
			}
			if isDotOrGuard && node.Name == "InstallLoopbackOnlyDialGuardForTest" {
				sawNestedInstall = true
				if !allowNestedInstall {
					pos := fset.Position(node.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: non-netx test must not reference InstallLoopbackOnlyDialGuardForTest outside allowlist", relPath, pos.Line))
				}
			}
		}
		return true
	})
	return violations, sawNestedInstall
}
