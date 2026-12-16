package netx_test

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/Derrors/ohmynet/internal/netx"
)

func TestLoopbackDialGuardInterceptsSystemDNSAndMulticastSockets(t *testing.T) {
	stats, restore := netx.InstallLoopbackOnlyDialGuardForTest()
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
			violations = append(violations, inspectNoForTestCalls(fset, rel, f)...)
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
import "netx"
func prod() { netx.InstallLoopbackOnlyDialGuardForTest() }`,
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
	}

	for _, tc := range badCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, tc.name+".go", tc.src, 0)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			vs := inspectNoForTestCalls(fset, tc.name+".go", f)
			if len(vs) == 0 {
				t.Fatalf("expected AST guard violation for %s, got none", tc.name)
			}
		})
	}

	okSrc := `package p
type cfg struct { allowLoopbackForTest bool }
func prod(c cfg) bool { return c.allowLoopbackForTest }
func InstallLoopbackOnlyDialGuardForTest() { SetOutboundDialGuardForTest(nil) }
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "ok.go", okSrc, 0)
	if err != nil {
		t.Fatalf("parse ok: %v", err)
	}
	if vs := inspectNoForTestCalls(fset, "ok.go", f); len(vs) != 0 {
		t.Fatalf("unexpected violations on allowed code: %v", vs)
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

func inspectNoForTestCalls(fset *token.FileSet, relPath string, f *ast.File) []string {
	var violations []string
	var checkNode func(node ast.Node, inForTestFunc bool)
	checkNode = func(node ast.Node, inForTestFunc bool) {
		if node == nil {
			return
		}
		switch n := node.(type) {
		case *ast.FuncDecl:
			childInForTest := n.Name != nil && strings.HasSuffix(n.Name.Name, "ForTest")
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

// TestAllNetxManagerTestPackagesInstallLoopbackDialGuard 以 AST 守卫确保全仓库中凡是调用
// netx.NewManager（或 netx.NewSystemHTTPClient）且包含测试文件的包，均在其测试目录中定义
// TestMain 并安装 InstallLoopbackOnlyDialGuardForTest，避免新测试悄悄向公网发起外发连接。
func TestAllNetxManagerTestPackagesInstallLoopbackDialGuard(t *testing.T) {
	root, err := findRepoRootFromNetx()
	if err != nil {
		t.Fatalf("find repo root: %v", err)
	}

	dirFiles := make(map[string]map[string]*ast.File)
	fset := token.NewFileSet()
	for _, topDir := range []string{"cmd", "internal", "migrations", "tools"} {
		walkRoot := filepath.Join(root, topDir)
		walkErr := filepath.WalkDir(walkRoot, func(path string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "vendor" || name == "node_modules" || name == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			f, pErr := parser.ParseFile(fset, path, nil, 0)
			if pErr != nil {
				return pErr
			}
			relDir, _ := filepath.Rel(root, filepath.Dir(path))
			relDir = filepath.ToSlash(relDir)
			if dirFiles[relDir] == nil {
				dirFiles[relDir] = make(map[string]*ast.File)
			}
			dirFiles[relDir][d.Name()] = f
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk %s: %v", topDir, walkErr)
		}
	}

	dirs := make([]string, 0, len(dirFiles))
	for dir := range dirFiles {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)

	var violations []string
	guardedCount := 0
	for _, dir := range dirs {
		needsGuard, hasValidTestMain, reason := inspectPackageNetxLoopbackGuard(dirFiles[dir])
		if !needsGuard {
			continue
		}
		if !hasValidTestMain {
			violations = append(violations, dir+": "+reason)
			continue
		}
		guardedCount++
	}
	if guardedCount == 0 {
		t.Fatal("AST guard found zero netx.Manager test packages; walker misconfigured")
	}
	if len(violations) > 0 {
		t.Fatalf("test packages constructing netx.Manager/NewSystemHTTPClient must install TestMain loopback dial guard:\n%s", strings.Join(violations, "\n"))
	}
}

func TestNetxManagerTestMainASTGuardNegativeCases(t *testing.T) {
	cases := []struct {
		name      string
		files     map[string]string
		wantNeeds bool
		wantValid bool
	}{
		{
			name: "missing_testmain_in_test_pkg_calling_newmanager",
			files: map[string]string{
				"foo_test.go": `package foo_test
import "github.com/Derrors/ohmynet/internal/netx"
func f() { _ = netx.NewManager(netx.Config{}) }
`,
			},
			wantNeeds: true,
			wantValid: false,
		},
		{
			name: "testmain_without_guard_call",
			files: map[string]string{
				"foo_test.go": `package foo_test
import (
	"os"
	"testing"
	"github.com/Derrors/ohmynet/internal/netx"
)
func TestMain(m *testing.M) { os.Exit(m.Run()) }
func f() { _ = netx.NewManager(netx.Config{}) }
`,
			},
			wantNeeds: true,
			wantValid: false,
		},
		{
			name: "testmain_without_count_check",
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
func f() { _ = netx.NewManager(netx.Config{}) }
`,
			},
			wantNeeds: true,
			wantValid: false,
		},
		{
			name: "prod_file_calls_newmanager_and_test_dir_missing_testmain",
			files: map[string]string{
				"svc.go": `package svc
import "github.com/Derrors/ohmynet/internal/netx"
func makeMgr() *netx.Manager { return netx.NewManager(netx.Config{}) }
`,
				"svc_test.go": `package svc_test
import "testing"
func TestSmoke(t *testing.T) {}
`,
			},
			wantNeeds: true,
			wantValid: false,
		},
		{
			name: "renamed_netx_import_without_testmain",
			files: map[string]string{
				"foo_test.go": `package foo_test
import nx "github.com/Derrors/ohmynet/internal/netx"
func f() { _ = nx.NewManager(nx.Config{}) }
`,
			},
			wantNeeds: true,
			wantValid: false,
		},
		{
			name: "valid_testmain_with_guard_and_count_exit",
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
func f() { _ = netx.NewManager(netx.Config{}) }
`,
			},
			wantNeeds: true,
			wantValid: true,
		},
		{
			name: "prod_only_dir_without_tests_not_flagged",
			files: map[string]string{
				"main.go": `package main
import "github.com/Derrors/ohmynet/internal/netx"
func main() { _ = netx.NewManager(netx.Config{}) }
`,
			},
			wantNeeds: false,
			wantValid: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			parsed := make(map[string]*ast.File, len(tc.files))
			for name, src := range tc.files {
				af, err := parser.ParseFile(fset, name, src, 0)
				if err != nil {
					t.Fatalf("parse %s: %v", name, err)
				}
				parsed[name] = af
			}
			gotNeeds, gotValid, reason := inspectPackageNetxLoopbackGuard(parsed)
			if gotNeeds != tc.wantNeeds || gotValid != tc.wantValid {
				t.Fatalf("got (needs=%v, valid=%v, reason=%q), want (needs=%v, valid=%v)",
					gotNeeds, gotValid, reason, tc.wantNeeds, tc.wantValid)
			}
		})
	}
}

const netxImportPath = "github.com/Derrors/ohmynet/internal/netx"

func inspectPackageNetxLoopbackGuard(files map[string]*ast.File) (needsGuard bool, hasValidTestMain bool, reason string) {
	hasTests := false
	for name := range files {
		if strings.HasSuffix(name, "_test.go") {
			hasTests = true
			break
		}
	}
	if !hasTests {
		return false, false, ""
	}

	for _, f := range files {
		aliases, isNetxPkg := netxAliasesForFile(f)
		if !isNetxPkg && len(aliases) == 0 {
			continue
		}
		if fileConstructsNetxClient(f, aliases, isNetxPkg) {
			needsGuard = true
			break
		}
	}
	if !needsGuard {
		return false, false, ""
	}

	foundTestMain := false
	for name, f := range files {
		if !strings.HasSuffix(name, "_test.go") {
			continue
		}
		aliases, isNetxPkg := netxAliasesForFile(f)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Name == nil || fn.Name.Name != "TestMain" || fn.Body == nil {
				continue
			}
			foundTestMain = true
			if okReason := validateLoopbackGuardTestMain(fn.Body, aliases, isNetxPkg); okReason == "" {
				return true, true, ""
			} else {
				reason = name + ": " + okReason
			}
		}
	}
	if !foundTestMain {
		return true, false, "missing TestMain installing netx.InstallLoopbackOnlyDialGuardForTest()"
	}
	return true, false, reason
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

func fileConstructsNetxClient(f *ast.File, aliases map[string]bool, isNetxPkg bool) bool {
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			if isNetxPkg && fn.Name == "NewManager" {
				found = true
				return false
			}
		case *ast.SelectorExpr:
			if fn.Sel == nil {
				return true
			}
			if fn.Sel.Name == "NewManager" {
				if id, ok := fn.X.(*ast.Ident); ok && aliases[id.Name] {
					found = true
					return false
				}
			}
			if fn.Sel.Name == "NewSystemHTTPClient" {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func validateLoopbackGuardTestMain(body *ast.BlockStmt, aliases map[string]bool, isNetxPkg bool) string {
	hasInstall := false
	hasRun := false
	hasCountExit := false

	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			switch fn := node.Fun.(type) {
			case *ast.Ident:
				if isNetxPkg && fn.Name == "InstallLoopbackOnlyDialGuardForTest" {
					hasInstall = true
				}
			case *ast.SelectorExpr:
				if fn.Sel == nil {
					return true
				}
				if fn.Sel.Name == "InstallLoopbackOnlyDialGuardForTest" {
					if id, ok := fn.X.(*ast.Ident); ok && aliases[id.Name] {
						hasInstall = true
					}
				}
				if fn.Sel.Name == "Run" {
					hasRun = true
				}
			}
		case *ast.IfStmt:
			if exprCallsMethod(node.Cond, "Count") && blockCallsNonZeroExit(node.Body) {
				hasCountExit = true
			}
		}
		return true
	})

	if !hasInstall {
		return "TestMain does not call netx.InstallLoopbackOnlyDialGuardForTest()"
	}
	if !hasRun {
		return "TestMain does not run m.Run()"
	}
	if !hasCountExit {
		return "TestMain does not exit non-zero when stats.Count() != 0"
	}
	return ""
}

func exprCallsMethod(expr ast.Expr, methodName string) bool {
	if expr == nil {
		return false
	}
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel != nil && sel.Sel.Name == methodName {
			found = true
			return false
		}
		return true
	})
	return found
}

func blockCallsNonZeroExit(body *ast.BlockStmt) bool {
	if body == nil {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil || sel.Sel.Name != "Exit" {
			return true
		}
		if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.INT && lit.Value == "0" {
			return true
		}
		found = true
		return false
	})
	return found
}
