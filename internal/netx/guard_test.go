package netx_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestOutboundNetworkASTGuard 使用 go/ast 静态校验：
//   - internal/netdiag、internal/ddns、internal/mihomo、internal/traffic、internal/geoip
//     以及所有非测试生产代码（cmd/、internal/ 中除 internal/netx 外）严禁直接绕过 netx 使用
//     http.DefaultClient、http.Get/Post/Head、net.Dial*、net.DefaultResolver、net.Lookup*；
//   - 所有非测试生产代码（及严格业务包）调用 github.com/coder/websocket.Dial 时，
//     必须显式在 DialOptions 中传入非 nil 的 HTTPClient（走 netx），否则拒绝；
//   - 全仓库源码（除本测试的禁用清单常量本身外）严禁出现任何 UPnP 写动作名称。
func TestOutboundNetworkASTGuard(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate guard_test.go")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	thisAbs, _ := filepath.Abs(thisFile)

	// 1. AST 禁止清单：所有业务模块不得绕过 netx 直接发起网络出站或系统 DNS 解析。
	forbiddenSelectors := map[string]map[string]bool{
		"net/http": {
			"DefaultClient": true,
			"Get":           true,
			"Post":          true,
			"PostForm":      true,
			"Head":          true,
		},
		"net": {
			"Dial":            true,
			"DialTimeout":     true,
			"DialIP":          true,
			"DialTCP":         true,
			"DialUDP":         true,
			"DialUnix":        true,
			"DefaultResolver": true,
			"LookupHost":      true,
			"LookupIP":        true,
			"LookupAddr":      true,
			"LookupCNAME":     true,
			"LookupNS":        true,
			"LookupTXT":       true,
			"LookupSRV":       true,
			"LookupMX":        true,
		},
	}

	checkedDirs := []string{
		filepath.Join(repoRoot, "cmd"),
		filepath.Join(repoRoot, "internal"),
	}
	netxDir := filepath.Join(repoRoot, "internal", "netx")
	strictPkgs := []string{
		filepath.Join(repoRoot, "internal", "netdiag"),
		filepath.Join(repoRoot, "internal", "ddns"),
		filepath.Join(repoRoot, "internal", "mihomo"),
		filepath.Join(repoRoot, "internal", "traffic"),
		filepath.Join(repoRoot, "internal", "geoip"),
	}

	fset := token.NewFileSet()
	for _, dir := range checkedDirs {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path == netxDir {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") {
				return nil
			}
			isTest := strings.HasSuffix(path, "_test.go")
			inStrictPkg := false
			for _, p := range strictPkgs {
				if strings.HasPrefix(path, p) {
					inStrictPkg = true
					break
				}
			}
			// 非严格包的测试允许使用本地 HTTP/WS 客户端做端到端测试；
			// 全部生产代码（!isTest）与严格业务包测试（对直连 net/http 禁止清单）受守卫保护。
			if isTest && !inStrictPkg {
				return nil
			}
			fileAST, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				t.Errorf("parse %s: %v", path, parseErr)
				return nil
			}

			aliasToPkg := make(map[string]string)
			wsAliases := make(map[string]bool)
			for _, imp := range fileAST.Imports {
				pkgPath := strings.Trim(imp.Path.Value, `"`)
				alias := filepath.Base(pkgPath)
				if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "." && imp.Name.Name != "_" {
					alias = imp.Name.Name
				}
				if _, watched := forbiddenSelectors[pkgPath]; watched {
					aliasToPkg[alias] = pkgPath
				}
				if pkgPath == "github.com/coder/websocket" {
					wsAliases[alias] = true
				}
			}

			if len(aliasToPkg) > 0 {
				ast.Inspect(fileAST, func(n ast.Node) bool {
					sel, ok := n.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					ident, ok := sel.X.(*ast.Ident)
					if !ok {
						return true
					}
					pkgPath, watched := aliasToPkg[ident.Name]
					if !watched {
						return true
					}
					if forbiddenSelectors[pkgPath][sel.Sel.Name] {
						pos := fset.Position(sel.Pos())
						rel, _ := filepath.Rel(repoRoot, pos.Filename)
						t.Errorf("forbidden direct network/DNS call %s.%s at %s:%d (must go through internal/netx)", pkgPath, sel.Sel.Name, rel, pos.Line)
					}
					return true
				})
			}

			// 对所有生产代码强制校验 coder/websocket.Dial 必须传入带非 nil HTTPClient 的 DialOptions。
			if !isTest && len(wsAliases) > 0 {
				for _, msg := range inspectWebsocketDials(fset, fileAST, wsAliases) {
					rel, _ := filepath.Rel(repoRoot, path)
					t.Errorf("%s: %s", rel, msg)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}

	// 2. 全仓库禁用 UPnP 写动作字符串扫描（排除本测试文件本身与 .git/.local/node_modules/bin）。
	forbiddenUPnPWrites := []string{
		"AddPortMapping",
		"DeletePortMapping",
		"AddAnyPortMapping",
		"DeletePortMappingRange",
		"SetConnectionType",
		"ForceTermination",
		"RequestConnection",
	}

	skipDirs := map[string]bool{
		".git":         true,
		".local":       true,
		"node_modules": true,
		"bin":          true,
		"dist":         true,
	}

	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		abs, _ := filepath.Abs(path)
		if abs == thisAbs {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".go" && ext != ".ts" && ext != ".tsx" && ext != ".js" {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		content := string(raw)
		for _, forbidden := range forbiddenUPnPWrites {
			if strings.Contains(content, forbidden) {
				rel, _ := filepath.Rel(repoRoot, path)
				t.Errorf("forbidden UPnP write action string %q found in %s", forbidden, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo root for UPnP write check: %v", err)
	}
}

// inspectWebsocketDials 检查文件内所有 github.com/coder/websocket.Dial 调用，
// 确保第 3 个参数 DialOptions 显式配置了非 nil 的 HTTPClient（走 netx）。
func inspectWebsocketDials(fset *token.FileSet, fileAST *ast.File, wsAliases map[string]bool) []string {
	var violations []string
	var inspectBlock func(node ast.Node, varsWithHTTPClient map[string]bool)
	inspectBlock = func(node ast.Node, varsWithHTTPClient map[string]bool) {
		ast.Inspect(node, func(n ast.Node) bool {
			// 记录局部声明或赋值中设置了非 nil HTTPClient 的 DialOptions 变量。
			switch stmt := n.(type) {
			case *ast.AssignStmt:
				for i, lhs := range stmt.Lhs {
					if i < len(stmt.Rhs) {
						if id, ok := lhs.(*ast.Ident); ok {
							if exprHasNonNilHTTPClient(stmt.Rhs[i]) {
								varsWithHTTPClient[id.Name] = true
							}
						}
						if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "HTTPClient" {
							if id, ok := sel.X.(*ast.Ident); ok && !isNilIdent(stmt.Rhs[i]) {
								varsWithHTTPClient[id.Name] = true
							}
						}
					}
				}
			case *ast.ValueSpec:
				for i, name := range stmt.Names {
					if i < len(stmt.Values) && exprHasNonNilHTTPClient(stmt.Values[i]) {
						varsWithHTTPClient[name.Name] = true
					}
				}
			case *ast.CallExpr:
				sel, ok := stmt.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkgID, ok := sel.X.(*ast.Ident)
				if !ok || !wsAliases[pkgID.Name] || sel.Sel.Name != "Dial" {
					return true
				}
				pos := fset.Position(stmt.Pos())
				if len(stmt.Args) < 3 {
					violations = append(violations, fmt.Sprintf("line %d: websocket.Dial missing DialOptions with netx HTTPClient", pos.Line))
					return true
				}
				optArg := stmt.Args[2]
				if isNilIdent(optArg) {
					violations = append(violations, fmt.Sprintf("line %d: websocket.Dial called with nil DialOptions (must pass netx HTTPClient)", pos.Line))
					return true
				}
				if exprHasNonNilHTTPClient(optArg) {
					return true
				}
				// 支持传递变量 `opts` 或 `&opts`
				if id := unwrapIdentOrAddr(optArg); id != "" && varsWithHTTPClient[id] {
					return true
				}
				violations = append(violations, fmt.Sprintf("line %d: websocket.Dial DialOptions does not set non-nil HTTPClient (must pass netx HTTPClient)", pos.Line))
			}
			return true
		})
	}

	for _, decl := range fileAST.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
			inspectBlock(fn.Body, make(map[string]bool))
		}
	}
	return violations
}

func isNilIdent(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "nil"
}

func unwrapIdentOrAddr(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			if id, ok := e.X.(*ast.Ident); ok {
				return id.Name
			}
		}
	}
	return ""
}

func exprHasNonNilHTTPClient(expr ast.Expr) bool {
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = u.X
	}
	lit, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "HTTPClient" && !isNilIdent(kv.Value) {
			return true
		}
	}
	return false
}

// TestWebsocketDialASTGuardDetectsMissingHTTPClient 验证 websocket.Dial 守卫规则自身有效。
func TestWebsocketDialASTGuardDetectsMissingHTTPClient(t *testing.T) {
	src := `package sample
import (
	"context"
	"net/http"
	"github.com/coder/websocket"
)
func badNil(ctx context.Context) {
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", nil)
}
func badEmptyOpts(ctx context.Context) {
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", &websocket.DialOptions{})
}
func badNilClient(ctx context.Context) {
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", &websocket.DialOptions{HTTPClient: nil})
}
func goodLiteral(ctx context.Context, c *http.Client) {
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", &websocket.DialOptions{HTTPClient: c})
}
func goodVar(ctx context.Context, c *http.Client) {
	opts := &websocket.DialOptions{HTTPClient: c}
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", opts)
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "sample.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	violations := inspectWebsocketDials(fset, f, map[string]bool{"websocket": true})
	if len(violations) != 3 {
		t.Fatalf("expected exactly 3 violations (badNil, badEmptyOpts, badNilClient), got %d: %v", len(violations), violations)
	}
}
