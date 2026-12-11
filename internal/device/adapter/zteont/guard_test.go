package zteont_test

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

// TestZTEONTWhitelistedClientASTGuard 覆盖 M5 D7 / §7 #7 AST 守卫：
// 只有 internal/device/adapter/zteont 包本身可以构造或直接调用底层白名单客户端，
// 仓库其余任何代码严禁绕过适配器包访问光猫 HTTP 客户端或直接构造私有客户端类型。
func TestZTEONTWhitelistedClientASTGuard(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate guard_test.go")
	}
	zteDir := filepath.Dir(thisFile)
	repoRoot := filepath.Clean(filepath.Join(zteDir, "..", "..", "..", ".."))

	fset := token.NewFileSet()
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
			f, pErr := parser.ParseFile(fset, path, nil, 0)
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
				// 仅允许外部包通过适配器工厂、常量与校验函数交互，绝不允许引用底层客户端构造器。
				switch sel.Sel.Name {
				case "NewClient", "Client", "whitelistedClient", "newWhitelistedClient":
					pos := fset.Position(sel.Pos())
					t.Errorf("M5 D7 AST guard violation at %s: external package referenced zteont.%s", pos, sel.Sel.Name)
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
