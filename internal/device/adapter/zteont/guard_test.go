package zteont_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestZTEONTWhitelistedClientASTGuard 覆盖光猫白名单 HTTP 客户端封装 AST 守卫：
//  1. 包内守卫（internal/device/adapter/zteont 非测试源码）：
//     - 禁止使用 net/http 便捷函数（http.Get/Post/Head/PostForm/DefaultClient/DefaultTransport）与直接构造 http.Client{}；
//     - NewHTTPClient 只能出现在 newWhitelistedClient 中；
//     - *http.Client 的 Do/Get/Post/Head/PostForm 只能出现在 whitelistedClient.do 中；
//     - 禁止直接调用 net.Dial / net.DialTimeout / net.DialContext / net.Dialer。
//  2. 包外守卫（cmd/ 与 internal/ 其余目录）：
//     - 禁止引用底层客户端构造器或私有客户端类型。
func TestZTEONTWhitelistedClientASTGuard(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate guard_test.go")
	}
	zteDir := filepath.Dir(thisFile)
	repoRoot := filepath.Clean(filepath.Join(zteDir, "..", "..", "..", ".."))

	// 1. 包内守卫：扫描 zteont 目录下全部生产源码
	inFset := token.NewFileSet()
	var zteFiles []*ast.File
	entries, err := filepath.Glob(filepath.Join(zteDir, "*.go"))
	if err != nil {
		t.Fatalf("glob zteont files: %v", err)
	}
	for _, path := range entries {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, pErr := parser.ParseFile(inFset, path, nil, 0)
		if pErr != nil {
			t.Fatalf("parse %s: %v", path, pErr)
		}
		zteFiles = append(zteFiles, f)
	}
	if len(zteFiles) == 0 {
		t.Fatal("expected non-empty zteont production source files")
	}
	if violations := checkZTEONTPackageAST(inFset, zteFiles); len(violations) > 0 {
		for _, v := range violations {
			t.Errorf("zteont internal HTTP whitelist AST guard violation: %s", v)
		}
	}

	// 2. 包外守卫：扫描 cmd/ 与 internal/ 下除 zteont 外的全部代码
	outFset := token.NewFileSet()
	for _, root := range []string{filepath.Join(repoRoot, "cmd"), filepath.Join(repoRoot, "internal")} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path == zteDir {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") {
				return nil
			}
			f, pErr := parser.ParseFile(outFset, path, nil, 0)
			if pErr != nil {
				return pErr
			}

			aliases := map[string]bool{}
			for _, imp := range f.Imports {
				impPath := strings.Trim(imp.Path.Value, `"`)
				if impPath == "github.com/Derrors/ohmynet/internal/device/adapter/zteont" {
					alias := "zteont"
					if imp.Name != nil && imp.Name.Name != "" {
						alias = imp.Name.Name
					}
					aliases[alias] = true
				}
			}
			if len(aliases) == 0 {
				return nil
			}

			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				ident, ok := sel.X.(*ast.Ident)
				if !ok || !aliases[ident.Name] {
					return true
				}
				switch sel.Sel.Name {
				case "NewClient", "Client", "whitelistedClient", "newWhitelistedClient":
					pos := outFset.Position(sel.Pos())
					t.Errorf("zteont encapsulation AST guard violation at %s: external package referenced zteont.%s", pos, sel.Sel.Name)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
}

// TestZTEONTWhitelistedClientASTGuardDetectsViolations 覆盖 AST 守卫反向测试：
// 构造各类违规写法源码并交由同一守卫检查，证明守卫能稳定检出每一种绕过路径。
func TestZTEONTWhitelistedClientASTGuardDetectsViolations(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "http_Get_convenience",
			src: `package zteont
import "net/http"
func bad() { _, _ = http.Get("http://192.168.1.1/") }`,
			want: "http.Get",
		},
		{
			name: "http_Post_convenience",
			src: `package zteont
import "net/http"
func bad() { _, _ = http.Post("http://192.168.1.1/", "", nil) }`,
			want: "http.Post",
		},
		{
			name: "http_Head_convenience",
			src: `package zteont
import "net/http"
func bad() { _, _ = http.Head("http://192.168.1.1/") }`,
			want: "http.Head",
		},
		{
			name: "http_PostForm_convenience",
			src: `package zteont
import (
	"net/http"
	"net/url"
)
func bad() { _, _ = http.PostForm("http://192.168.1.1/", url.Values{}) }`,
			want: "http.PostForm",
		},
		{
			name: "http_DefaultClient",
			src: `package zteont
import "net/http"
func bad(req *http.Request) { _, _ = http.DefaultClient.Do(req) }`,
			want: "DefaultClient",
		},
		{
			name: "direct_http_Client_literal",
			src: `package zteont
import "net/http"
func bad() { _ = &http.Client{} }`,
			want: "http.Client",
		},
		{
			name: "NewHTTPClient_outside_newWhitelistedClient",
			src: `package zteont
type mgr interface{ NewHTTPClient(any) any }
func bad(m mgr) { _ = m.NewHTTPClient(nil) }`,
			want: "NewHTTPClient",
		},
		{
			name: "client_Do_outside_whitelistedClient_do",
			src: `package zteont
import "net/http"
type whitelistedClient struct{ httpClient *http.Client }
func (c *whitelistedClient) bypass(req *http.Request) { _, _ = c.httpClient.Do(req) }`,
			want: ".Do",
		},
		{
			name: "client_Get_outside_whitelistedClient_do",
			src: `package zteont
import "net/http"
func bad(cli *http.Client) { _, _ = cli.Get("http://192.168.1.1/") }`,
			want: ".Get",
		},
		{
			name: "client_Post_outside_whitelistedClient_do",
			src: `package zteont
import "net/http"
func bad(cli *http.Client) { _, _ = cli.Post("http://192.168.1.1/", "", nil) }`,
			want: ".Post",
		},
		{
			name: "dot_import_net_http",
			src: `package zteont
import . "net/http"
func bad() { _, _ = Get("http://192.168.1.1/") }`,
			want: "dot-import",
		},
		{
			name: "direct_net_Dial",
			src: `package zteont
import "net"
func bad() { _, _ = net.Dial("tcp", "192.168.1.1:80") }`,
			want: "net.Dial",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, tc.name+".go", tc.src, 0)
			if err != nil {
				t.Fatalf("parse snippet: %v", err)
			}
			violations := checkZTEONTPackageAST(fset, []*ast.File{f})
			if len(violations) == 0 {
				t.Fatalf("expected zteont HTTP whitelist AST guard to reject %s, got 0 violations", tc.name)
			}
			joined := strings.Join(violations, "\n")
			if !strings.Contains(joined, tc.want) {
				t.Fatalf("expected violation mentioning %q, got:\n%s", tc.want, joined)
			}
		})
	}
}

func checkZTEONTPackageAST(fset *token.FileSet, files []*ast.File) []string {
	var violations []string
	for _, f := range files {
		httpAliases := map[string]bool{}
		netAliases := map[string]bool{}
		urlAliases := map[string]bool{}
		for _, imp := range f.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			switch impPath {
			case "net/http":
				if imp.Name != nil && imp.Name.Name == "." {
					violations = append(violations, fmt.Sprintf("%s: dot-import of net/http is forbidden", fset.Position(imp.Pos())))
					continue
				}
				alias := "http"
				if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "_" {
					alias = imp.Name.Name
				}
				httpAliases[alias] = true
			case "net":
				alias := "net"
				if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "_" {
					alias = imp.Name.Name
				}
				netAliases[alias] = true
			case "net/url":
				alias := "url"
				if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "_" {
					alias = imp.Name.Name
				}
				urlAliases[alias] = true
			}
		}

		checkNode := func(node ast.Node, fnName string, safeGetVars map[string]bool) {
			ast.Inspect(node, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CompositeLit:
					if sel, ok := x.Type.(*ast.SelectorExpr); ok {
						if id, ok := sel.X.(*ast.Ident); ok && httpAliases[id.Name] && sel.Sel.Name == "Client" {
							violations = append(violations, fmt.Sprintf("%s: direct http.Client literal is forbidden", fset.Position(x.Pos())))
						}
						if id, ok := sel.X.(*ast.Ident); ok && netAliases[id.Name] && sel.Sel.Name == "Dialer" {
							violations = append(violations, fmt.Sprintf("%s: direct net.Dialer literal is forbidden", fset.Position(x.Pos())))
						}
					}
				case *ast.SelectorExpr:
					if id, ok := x.X.(*ast.Ident); ok {
						if httpAliases[id.Name] {
							switch x.Sel.Name {
							case "Get", "Post", "Head", "PostForm", "DefaultClient", "DefaultTransport":
								violations = append(violations, fmt.Sprintf("%s: net/http convenience symbol http.%s is forbidden", fset.Position(x.Pos()), x.Sel.Name))
							}
						}
						if netAliases[id.Name] {
							switch x.Sel.Name {
							case "Dial", "DialTimeout", "DialContext":
								violations = append(violations, fmt.Sprintf("%s: direct net.%s is forbidden", fset.Position(x.Pos()), x.Sel.Name))
							}
						}
					}
				case *ast.CallExpr:
					sel, ok := x.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					method := sel.Sel.Name
					// 跳过包级 http.X 调用（上方 SelectorExpr 分支已统一拦截并报告）
					if id, ok := sel.X.(*ast.Ident); ok && (httpAliases[id.Name] || netAliases[id.Name]) {
						return true
					}
					switch method {
					case "NewHTTPClient":
						if fnName != "newWhitelistedClient" {
							violations = append(violations, fmt.Sprintf("%s: NewHTTPClient only allowed in newWhitelistedClient (found in %s)", fset.Position(x.Pos()), fnName))
						}
					case "Do", "Post", "Head", "PostForm":
						if fnName != "whitelistedClient.do" {
							violations = append(violations, fmt.Sprintf("%s: .%s only allowed in whitelistedClient.do (found in %s)", fset.Position(x.Pos()), method, fnName))
						}
					case "Get":
						if fnName == "whitelistedClient.do" {
							// 在 whitelistedClient.do 中允许 Header.Get，但不允许对 httpClient 调用 .Get
							if innerSel, ok := sel.X.(*ast.SelectorExpr); ok && innerSel.Sel.Name == "httpClient" {
								violations = append(violations, fmt.Sprintf("%s: httpClient.Get is forbidden even in whitelistedClient.do (use Do)", fset.Position(x.Pos())))
							}
							return true
						}
						if !isSafeNonHTTPClientGet(sel.X, safeGetVars) {
							violations = append(violations, fmt.Sprintf("%s: .Get on non-Values/Header receiver only allowed in whitelistedClient.do (found in %s)", fset.Position(x.Pos()), fnName))
						}
					}
				}
				return true
			})
		}

		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				fnName := d.Name.Name
				if d.Recv != nil && len(d.Recv.List) > 0 {
					if recvType := exprBaseTypeName(d.Recv.List[0].Type); recvType != "" {
						fnName = recvType + "." + d.Name.Name
					}
				}
				safeVars := collectSafeGetVars(d, urlAliases, httpAliases)
				checkNode(d.Body, fnName, safeVars)
			case *ast.GenDecl:
				checkNode(d, "<package-level>", nil)
			}
		}
	}
	return violations
}

func exprBaseTypeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return exprBaseTypeName(t.X)
	default:
		return ""
	}
}

func collectSafeGetVars(fn *ast.FuncDecl, urlAliases, httpAliases map[string]bool) map[string]bool {
	safe := map[string]bool{}
	if fn == nil {
		return safe
	}
	// 函数参数中声明为 url.Values / http.Header 的变量
	if fn.Type != nil && fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			if sel, ok := field.Type.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok {
					if (urlAliases[id.Name] && sel.Sel.Name == "Values") || (httpAliases[id.Name] && sel.Sel.Name == "Header") {
						for _, name := range field.Names {
							safe[name.Name] = true
						}
					}
				}
			}
		}
	}
	if fn.Body == nil {
		return safe
	}
	// 函数体内由 url.ParseQuery(...) / *.Query() / url.Values{} / http.Header{} 初始化的局部变量
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) == 0 || len(assign.Rhs) != 1 {
			return true
		}
		lhsIdent, ok := assign.Lhs[0].(*ast.Ident)
		if !ok {
			return true
		}
		switch rhs := assign.Rhs[0].(type) {
		case *ast.CallExpr:
			if sel, ok := rhs.Fun.(*ast.SelectorExpr); ok {
				if sel.Sel.Name == "Query" || sel.Sel.Name == "ParseQuery" {
					safe[lhsIdent.Name] = true
				}
			}
		case *ast.CompositeLit:
			if sel, ok := rhs.Type.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok {
					if (urlAliases[id.Name] && sel.Sel.Name == "Values") || (httpAliases[id.Name] && sel.Sel.Name == "Header") {
						safe[lhsIdent.Name] = true
					}
				}
			}
		}
		return true
	})
	return safe
}

func isSafeNonHTTPClientGet(recv ast.Expr, safeVars map[string]bool) bool {
	switch r := recv.(type) {
	case *ast.Ident:
		return safeVars[r.Name]
	case *ast.SelectorExpr:
		// 允许 resp.Header.Get(...) / req.Header.Get(...)
		return r.Sel.Name == "Header"
	case *ast.CallExpr:
		// 允许 u.Query().Get(...)
		if sel, ok := r.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Query" {
			return true
		}
	}
	return false
}
