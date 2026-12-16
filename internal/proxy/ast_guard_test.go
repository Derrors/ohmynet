package proxy_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestProxyModuleBoundaryASTGuard 静态守卫（M4a §9 #11、D2、A4 #3）：
//  1. internal/proxy 生产代码禁止导入 internal/mihomo/managed（所有写盘/重载/快照操作必须经由 MihomoConfigBridge）；
//  2. internal/proxy 生产代码禁止直接引用其他业务模块或核心安全模块的集合表名（包括 mihomo_managed_entries、secrets、snapshots 等），
//     仅允许访问自身 7 张 proxy_* 表及只读/模式字段所属的 mihomo_instances。
func TestProxyModuleBoundaryASTGuard(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to locate ast_guard_test.go")
	}
	pkgDir := filepath.Dir(thisFile)
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		t.Fatalf("read internal/proxy dir: %v", err)
	}

	forbiddenTables := map[string]bool{
		"mihomo_instances":       true,
		"mihomo_managed_entries": true,
		"secrets":                true,
		"snapshots":              true,
		"audit_logs":             true,
		"dns_records":            true,
		"dns_providers":          true,
		"ip_sources":             true,
		"certificates":           true,
		"acme_accounts":          true,
		"ingress_routes":         true,
		"frp_proxies":            true,
		"frp_servers":            true,
		"frp_visitors":           true,
		"agents":                 true,
		"agent_frps_configs":     true,
		"services":               true,
		"exposures":              true,
		"exposure_jobs":          true,
		"netdiag_reports":        true,
		"devices":                true,
		"users":                  true,
	}

	allowedMigrationConsts := map[string]bool{
		"CollectionProxySources":             true,
		"CollectionProxySnapshots":           true,
		"CollectionProxyNodesManual":         true,
		"CollectionProxyGroups":              true,
		"CollectionProxyRuleProviders":       true,
		"CollectionProxyRules":               true,
		"CollectionProxyImports":             true,
		"CollectionProxyDeviceSubscriptions": true,
		"CollectionProxyInstanceSettings":    true,
	}

	fset := token.NewFileSet()
	checkedFiles := 0

	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		checkedFiles++
		fullPath := filepath.Join(pkgDir, name)
		fileAST, err := parser.ParseFile(fset, fullPath, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		// 1. 禁止导入 internal/mihomo/managed 与 internal/mihomo/runtime（D2）
		for _, imp := range fileAST.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(impPath, "internal/mihomo/managed") {
				t.Errorf("%s: forbidden import of %q in internal/proxy (must use MihomoConfigBridge)", name, impPath)
			}
			if strings.Contains(impPath, "internal/mihomo/runtime") {
				t.Errorf("%s: forbidden import of %q in internal/proxy (must use injected RuntimeConsoleBridge)", name, impPath)
			}
		}

		// 2. 禁止引用外部表常量或字符串字面量（允许的 collections.Collection* 仅限 proxy_* 与 mihomo_instances）
		ast.Inspect(fileAST, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				if id, ok := node.X.(*ast.Ident); ok && id.Name == "collections" {
					if strings.HasPrefix(node.Sel.Name, "Collection") && !allowedMigrationConsts[node.Sel.Name] {
						pos := fset.Position(node.Pos())
						t.Errorf("%s:%d: forbidden external table constant collections.%s in internal/proxy", name, pos.Line, node.Sel.Name)
					}
				}
			case *ast.BasicLit:
				if node.Kind == token.STRING {
					val, err := strconv.Unquote(node.Value)
					if err != nil {
						return true
					}
					if forbiddenTables[val] {
						pos := fset.Position(node.Pos())
						t.Errorf("%s:%d: forbidden external collection literal %q in internal/proxy", name, pos.Line, val)
					}
				}
			}
			return true
		})
	}

	if checkedFiles == 0 {
		t.Fatal("expected at least one production .go file in internal/proxy")
	}
}
