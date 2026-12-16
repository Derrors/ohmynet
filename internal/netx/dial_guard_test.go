package netx_test

import (
	"bytes"
	"context"
	"encoding/json"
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

// TestAllNetxLinkedTestPackagesInstallLoopbackDialGuard 通过 `go list -mod=readonly -test -json ./...`
// 校验全仓库所有直接或传递链接 `internal/netx` 的测试二进制（不再枚举具体构造函数入口，覆盖
// NewManager、NewResolver、NewSystemHTTPClient 及任意间接默认回退路径），确保每个受测包都包含
// 无构建标签约束的 TestMain，并安装 InstallLoopbackOnlyDialGuardForTest 且在 stats.Count() != 0 时非零退出。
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
		if valid, reason := inspectTestFilesLoopbackGuard(parsed); !valid {
			violations = append(violations, relDir+": "+reason)
		}
	}
	if len(violations) > 0 {
		t.Fatalf("all test binaries linking %s (direct or transitive) must install TestMain loopback dial guard:\n%s",
			netxImportPath, strings.Join(violations, "\n"))
	}
}

func TestNetxLinkedTestMainGuardNegativeCases(t *testing.T) {
	t.Run("testmain_validation", func(t *testing.T) {
		cases := []struct {
			name      string
			files     map[string]string
			wantValid bool
		}{
			{
				name: "missing_testmain",
				files: map[string]string{
					"foo_test.go": `package foo_test
import "testing"
func TestSmoke(t *testing.T) {}
`,
				},
				wantValid: false,
			},
			{
				name: "testmain_without_guard_call",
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
`,
				},
				wantValid: false,
			},
			{
				name: "testmain_with_zero_exit_on_count_rejected",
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
				name: "testmain_with_go_build_tag_rejected",
				files: map[string]string{
					"loopback_guard_test.go": `//go:build integration

package foo_test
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
				name: "testmain_with_plus_build_tag_rejected",
				files: map[string]string{
					"loopback_guard_test.go": `// +build linux

package foo_test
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
				name: "valid_testmain_with_renamed_netx_import",
				files: map[string]string{
					"loopback_guard_test.go": `package foo_test
import (
	"os"
	"testing"
	nx "github.com/Derrors/ohmynet/internal/netx"
)
func TestMain(m *testing.M) {
	stats, restore := nx.InstallLoopbackOnlyDialGuardForTest()
	code := m.Run()
	restore()
	if stats.Count() != 0 {
		os.Exit(1)
	}
	os.Exit(code)
}
`,
				},
				wantValid: true,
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
				gotValid, reason := inspectTestFilesLoopbackGuard(parsed)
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

const netxImportPath = "github.com/Derrors/ohmynet/internal/netx"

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

func inspectTestFilesLoopbackGuard(files map[string]*ast.File) (hasValidTestMain bool, reason string) {
	foundTestMain := false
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
		aliases, isNetxPkg := netxAliasesForFile(f)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Name == nil || fn.Name.Name != "TestMain" || fn.Body == nil {
				continue
			}
			foundTestMain = true
			if fileHasBuildConstraint(f) {
				reason = name + ": TestMain file must not carry build constraints"
				continue
			}
			if okReason := validateLoopbackGuardTestMain(fn.Body, aliases, isNetxPkg); okReason == "" {
				return true, ""
			} else {
				reason = name + ": " + okReason
			}
		}
	}
	if !foundTestMain {
		return false, "missing TestMain installing netx.InstallLoopbackOnlyDialGuardForTest()"
	}
	return false, reason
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
