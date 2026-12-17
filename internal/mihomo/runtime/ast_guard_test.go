package runtime_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
)

// TestRuntimeClientIsolationASTGuard 静态守卫：
//  1. 只有 internal/mihomo/runtime 包能直接构造 runtime.Client 结构体（Client{} / new(Client)）；
//  2. 仅允许 internal/mihomo/runtime 本身、组合根 internal/core/server 及代理桥接子包 internal/proxy/bridge
//     导入 internal/mihomo/runtime，internal/proxy 核心业务包及其他业务模块禁止导入，只能通过注入接口调用。
func TestRuntimeClientIsolationASTGuard(t *testing.T) {
	_, thisFile, _, ok := goruntime.Caller(0)
	if !ok {
		t.Fatal("failed to locate ast_guard_test.go")
	}
	runtimeDir := filepath.Dir(thisFile)
	repoRoot := filepath.Clean(filepath.Join(runtimeDir, "..", "..", ".."))
	serverDir := filepath.Join(repoRoot, "internal", "core", "server")
	proxyBridgeDir := filepath.Join(repoRoot, "internal", "proxy", "bridge")

	fset := token.NewFileSet()
	for _, root := range []string{filepath.Join(repoRoot, "cmd"), filepath.Join(repoRoot, "internal")} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			dir := filepath.Dir(path)
			if dir == runtimeDir {
				return nil
			}

			fileAST, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				t.Fatalf("parse %s: %v", path, parseErr)
			}

			var runtimeAliases []string
			for _, imp := range fileAST.Imports {
				impPath := strings.Trim(imp.Path.Value, `"`)
				if impPath == "github.com/Derrors/ohmynet/internal/mihomo/runtime" {
					if dir != serverDir && dir != proxyBridgeDir {
						rel, _ := filepath.Rel(repoRoot, path)
						t.Errorf("%s: forbidden import of internal/mihomo/runtime outside composition root or proxy/bridge", rel)
					}
					alias := "runtime"
					if imp.Name != nil && imp.Name.Name != "" {
						alias = imp.Name.Name
					}
					runtimeAliases = append(runtimeAliases, alias)
				}
			}

			if len(runtimeAliases) == 0 {
				return nil
			}
			aliasSet := make(map[string]bool, len(runtimeAliases))
			for _, a := range runtimeAliases {
				aliasSet[a] = true
			}

			// 即使在组合根 internal/core/server 中，也禁止直接字面量构造 runtime.Client{} 或 new(runtime.Client)（必须经由 NewClient）
			ast.Inspect(fileAST, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.CompositeLit:
					if sel, ok := node.Type.(*ast.SelectorExpr); ok {
						if id, ok := sel.X.(*ast.Ident); ok && aliasSet[id.Name] && sel.Sel.Name == "Client" {
							pos := fset.Position(node.Pos())
							t.Errorf("%s:%d: forbidden direct struct construction of runtime.Client outside runtime package", pos.Filename, pos.Line)
						}
					}
				case *ast.CallExpr:
					if id, ok := node.Fun.(*ast.Ident); ok && id.Name == "new" && len(node.Args) == 1 {
						if sel, ok := node.Args[0].(*ast.SelectorExpr); ok {
							if pkgID, ok := sel.X.(*ast.Ident); ok && aliasSet[pkgID.Name] && sel.Sel.Name == "Client" {
								pos := fset.Position(node.Pos())
								t.Errorf("%s:%d: forbidden new(runtime.Client) outside runtime package", pos.Filename, pos.Line)
							}
						}
					}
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
