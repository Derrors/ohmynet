package exposure_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestModuleBoundaryASTGuard 静态守卫 exposure 模块跨包依赖与凭据边界：
//  1. internal/exposure 绝不能直接引用外部模块的 PocketBase 集合名（字符串字面量或 collections.Collection* 常量），
//     只能读写 services / exposures / exposure_jobs 三张自有表，所有跨模块操作一律经由依赖接口；
//  2. internal/exposure 绝不能调用任何密钥 Resolve(...) 读取明文（仅持有 secret ID 与只读元数据）。
func TestModuleBoundaryASTGuard(t *testing.T) {
	t.Parallel()
	forbiddenCollectionLiterals := map[string]bool{
		"dns_records":              true,
		"dns_providers":            true,
		"ip_sources":               true,
		"certificates":             true,
		"acme_accounts":            true,
		"ingress_routes":           true,
		"frp_proxies":              true,
		"frp_servers":              true,
		"frp_visitors":             true,
		"agents":                   true,
		"agent_frps_configs":       true,
		"mihomo_managed_entries":   true,
		"mihomo_instances":         true,
		"netdiag_reports":          true,
		"secrets":                  true,
		"devices":                  true,
		"port_mappings":            true,
		"ohmynet.ingress.settings": true,
	}

	allowedMigrationCollections := map[string]bool{
		"CollectionServices":     true,
		"CollectionExposures":    true,
		"CollectionExposureJobs": true,
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read internal/exposure dir: %v", err)
	}

	fset := token.NewFileSet()
	checkedFiles := 0
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
			continue
		}
		checkedFiles++
		path := filepath.Join(".", ent.Name())
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}

		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.BasicLit:
				if node.Kind == token.STRING {
					val, unqErr := strconv.Unquote(node.Value)
					if unqErr == nil && forbiddenCollectionLiterals[val] {
						pos := fset.Position(node.Pos())
						t.Errorf("C2 boundary violation at %s:%d: forbidden external collection literal %q", pos.Filename, pos.Line, val)
					}
				}

			case *ast.SelectorExpr:
				if id, ok := node.X.(*ast.Ident); ok && id.Name == "migrations" && strings.HasPrefix(node.Sel.Name, "Collection") {
					if !allowedMigrationCollections[node.Sel.Name] {
						pos := fset.Position(node.Pos())
						t.Errorf("C2 boundary violation at %s:%d: forbidden external collection constant migrations.%s", pos.Filename, pos.Line, node.Sel.Name)
					}
				}

			case *ast.CallExpr:
				if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Resolve" {
					pos := fset.Position(node.Pos())
					t.Errorf("secret boundary violation at %s:%d: exposure must never call Resolve() to read secret plaintext", pos.Filename, pos.Line)
				}
			}
			return true
		})
	}
	if checkedFiles < 8 {
		t.Fatalf("expected at least 8 production files checked in internal/exposure, got %d", checkedFiles)
	}
}
