package netdiag_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestNetdiagDoesNotDirectlyAccessFRPServersTable 验证 M6a §6 模块边界：
// internal/netdiag 生产代码绝不导入 internal/tunnel，也绝不通过 CollectionFRPServers 或字符串字面量直接查询 frp_servers 表。
func TestNetdiagDoesNotDirectlyAccessFRPServersTable(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve current file path")
	}
	netdiagDir := filepath.Dir(thisFile)
	fset := token.NewFileSet()

	err := filepath.WalkDir(netdiagDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		fileAST, pErr := parser.ParseFile(fset, path, nil, 0)
		if pErr != nil {
			t.Errorf("parse %s: %v", path, pErr)
			return nil
		}
		for _, imp := range fileAST.Imports {
			pkg := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(pkg, "/internal/tunnel") {
				t.Errorf("%s: netdiag production code must not import %q (M6a §6)", path, pkg)
			}
		}

		// 检查 AST 中是否引用 CollectionFRPServers 或在非结构体标签字符串中直接引用 frp_servers 表名。
		ast.Inspect(fileAST, func(n ast.Node) bool {
			if _, isField := n.(*ast.Field); isField {
				// 跳过结构体字段定义（包括 JSON tag `json:"frp_servers"`）
				return false
			}
			switch node := n.(type) {
			case *ast.Ident:
				if node.Name == "CollectionFRPServers" {
					pos := fset.Position(node.Pos())
					t.Errorf("%s:%d: netdiag must not reference CollectionFRPServers directly; use FrpStatusReader (M6a §6)", path, pos.Line)
				}
			case *ast.BasicLit:
				if node.Kind == token.STRING {
					if unq, uErr := strconv.Unquote(node.Value); uErr == nil {
						if unq == "frp_servers" || strings.Contains(strings.ToLower(unq), "from frp_servers") || strings.Contains(strings.ToLower(unq), "into frp_servers") || strings.Contains(strings.ToLower(unq), "update frp_servers") {
							pos := fset.Position(node.Pos())
							t.Errorf("%s:%d: netdiag must not query frp_servers table directly; use FrpStatusReader (M6a §6)", path, pos.Line)
						}
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk netdiag dir: %v", err)
	}
}
