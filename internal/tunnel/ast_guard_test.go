package tunnel_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestClientCommonConfigSingleConstructorASTGuard 实现 frp ClientCommonConfig 单一构造入口 AST 守卫：
//  1. 扫描 internal/tunnel（含 internal/tunnel/frpengine）全部非测试源码，
//     断言 v1.ClientCommonConfig 仅允许在 internal/tunnel/frpengine/common.go 的
//     BuildClientCommonConfig 函数内部构造（禁止在其他任何位置出现字面量构造、new(...) 或值声明）；
//  2. 断言 BuildClientCommonConfig 明确设置所有强制安全字段：
//     ServerAddr、Transport.ConnectServerLocalIP、Transport.TLS.ServerName、DNSServer、Transport.ProxyURL；
//  3. 断言 internal/tunnel 不直接访问 mihomo_managed_entries 表（遵守 docs/design.md §9 模块边界）。
func TestClientCommonConfigSingleConstructorASTGuard(t *testing.T) {
	t.Parallel()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve ast_guard_test.go path")
	}
	tunnelDir := filepath.Dir(thisFile)
	expectedFile := filepath.Clean(filepath.Join(tunnelDir, "frpengine", "common.go"))

	fset := token.NewFileSet()
	constructorCount := 0
	var buildFuncDecl *ast.FuncDecl

	err := filepath.WalkDir(tunnelDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}

		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}

		// 检查是否导入了 frp/pkg/config/v1，以及别名是什么
		v1Aliases := map[string]bool{}
		for _, imp := range f.Imports {
			importPath := strings.Trim(imp.Path.Value, `"`)
			if importPath == "github.com/fatedier/frp/pkg/config/v1" {
				if imp.Name != nil {
					v1Aliases[imp.Name.Name] = true
				} else {
					v1Aliases["v1"] = true
				}
			}
		}

		cleanPath := filepath.Clean(path)
		rel, _ := filepath.Rel(tunnelDir, cleanPath)

		// 模块边界检查：internal/tunnel 生产代码不得直接引用 CollectionMihomoManagedEntries 或 "mihomo_managed_entries"
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if x.Sel.Name == "CollectionMihomoManagedEntries" {
					t.Errorf("%s:%d: tunnel must not access CollectionMihomoManagedEntries directly (use managed.OwnerSync)",
						rel, fset.Position(x.Pos()).Line)
				}
			case *ast.BasicLit:
				if x.Kind == token.STRING && strings.Trim(x.Value, "\"`") == "mihomo_managed_entries" {
					t.Errorf("%s:%d: tunnel must not reference mihomo_managed_entries table directly (use managed.OwnerSync)",
						rel, fset.Position(x.Pos()).Line)
				}
			}
			return true
		})

		if len(v1Aliases) == 0 {
			return nil
		}

		// 逐顶层声明检查 v1.ClientCommonConfig 构造点
		for _, decl := range f.Decls {
			funcName := ""
			if fd, ok := decl.(*ast.FuncDecl); ok {
				funcName = fd.Name.Name
				if cleanPath == expectedFile && funcName == "BuildClientCommonConfig" {
					buildFuncDecl = fd
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.CompositeLit:
					if isClientCommonConfigType(node.Type, v1Aliases) {
						if cleanPath != expectedFile || funcName != "BuildClientCommonConfig" {
							t.Errorf("%s:%d: v1.ClientCommonConfig may ONLY be constructed in frpengine/common.go:BuildClientCommonConfig (found in %q)",
								rel, fset.Position(node.Pos()).Line, funcName)
						} else {
							constructorCount++
						}
					}
				case *ast.CallExpr:
					if ident, ok := node.Fun.(*ast.Ident); ok && ident.Name == "new" && len(node.Args) == 1 {
						if isClientCommonConfigType(node.Args[0], v1Aliases) {
							if cleanPath != expectedFile || funcName != "BuildClientCommonConfig" {
								t.Errorf("%s:%d: new(v1.ClientCommonConfig) may ONLY be called in BuildClientCommonConfig",
									rel, fset.Position(node.Pos()).Line)
							} else {
								constructorCount++
							}
						}
					}
				case *ast.ValueSpec:
					if isClientCommonConfigType(node.Type, v1Aliases) {
						if cleanPath != expectedFile || funcName != "BuildClientCommonConfig" {
							t.Errorf("%s:%d: value declaration of v1.ClientCommonConfig is only allowed in BuildClientCommonConfig",
								rel, fset.Position(node.Pos()).Line)
						} else {
							constructorCount++
						}
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", tunnelDir, err)
	}

	if buildFuncDecl == nil {
		t.Fatalf("BuildClientCommonConfig not found in %s", expectedFile)
	}
	if constructorCount != 1 {
		t.Fatalf("expected exactly 1 v1.ClientCommonConfig construction in BuildClientCommonConfig, got %d", constructorCount)
	}

	// 验证 BuildClientCommonConfig 显式设置了所有必填安全字段
	requiredAssigned := map[string]bool{
		"ServerAddr":                     false,
		"DNSServer":                      false,
		"Transport.ConnectServerLocalIP": false,
		"Transport.ProxyURL":             false,
		"Transport.TLS.ServerName":       false,
	}

	ast.Inspect(buildFuncDecl.Body, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.KeyValueExpr:
			if ident, ok := stmt.Key.(*ast.Ident); ok {
				if _, tracked := requiredAssigned[ident.Name]; tracked {
					requiredAssigned[ident.Name] = true
				}
			}
		case *ast.AssignStmt:
			for _, lhs := range stmt.Lhs {
				chain := selectorChain(lhs)
				for req := range requiredAssigned {
					if chain == req || strings.HasSuffix(chain, "."+req) {
						requiredAssigned[req] = true
					}
				}
			}
		}
		return true
	})

	for field, assigned := range requiredAssigned {
		if !assigned {
			t.Errorf("BuildClientCommonConfig must explicitly assign %s", field)
		}
	}
}

func isClientCommonConfigType(expr ast.Expr, v1Aliases map[string]bool) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "ClientCommonConfig" {
		return false
	}
	ident, ok := sel.X.(*ast.Ident)
	return ok && v1Aliases[ident.Name]
}

func selectorChain(expr ast.Expr) string {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		left := selectorChain(x.X)
		if left == "" {
			return x.Sel.Name
		}
		return left + "." + x.Sel.Name
	default:
		return ""
	}
}
