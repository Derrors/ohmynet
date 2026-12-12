package linkprobe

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

var forbiddenProdTestHookFields = map[string]bool{
	"testTargetIPCheck": true,
	"testHTTPSRootCAs":  true,
	"testTimeouts":      true,
}

// TestCheckTargetIPBypassNeverInProdCode 通过 AST 守卫验证：
// 整个仓库的非测试生产代码中，绝不向 NetxProber 的任何测试专用字段（如跳过 CheckTargetIP）赋值或初始化（M6a §7 #1）。
func TestCheckTargetIPBypassNeverInProdCode(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve current file path")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", ".."))
	fset := token.NewFileSet()

	skipDirs := map[string]bool{
		".git":         true,
		".local":       true,
		"node_modules": true,
		"bin":          true,
		"dist":         true,
		"vendor":       true,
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
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		fileAST, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			t.Errorf("parse %s: %v", path, parseErr)
			return nil
		}
		rel, _ := filepath.Rel(repoRoot, path)
		for _, v := range inspectProdFileForTestHooks(fset, fileAST) {
			t.Errorf("%s: %s", rel, v)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo root: %v", err)
	}
}

// TestCheckTargetIPBypassGuardCatchesViolations 是 AST 守卫的反向用例，确保非法绕过写法必被拦截。
func TestCheckTargetIPBypassGuardCatchesViolations(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{
			name: "assign_testTargetIPCheck",
			src: `package linkprobe
import "net/netip"
func bad(p *NetxProber) { p.testTargetIPCheck = func(netip.Addr) error { return nil } }
`,
		},
		{
			name: "literal_testTargetIPCheck",
			src: `package linkprobe
import "net/netip"
func bad() *NetxProber { return &NetxProber{testTargetIPCheck: func(netip.Addr) error { return nil }} }
`,
		},
		{
			name: "assign_testHTTPSRootCAs",
			src: `package linkprobe
func bad(p *NetxProber) { p.testHTTPSRootCAs = nil }
`,
		},
	}

	fset := token.NewFileSet()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := parser.ParseFile(fset, tc.name+".go", tc.src, 0)
			if err != nil {
				t.Fatalf("parse fixture: %v", err)
			}
			vs := inspectProdFileForTestHooks(fset, f)
			if len(vs) == 0 {
				t.Fatalf("expected AST guard violation for %s, got none", tc.name)
			}
		})
	}

	// 同时确保真实生产文件 prober.go 在独立解析检查下无违规。
	_, thisFile, _, _ := runtime.Caller(0)
	proberPath := filepath.Join(filepath.Dir(thisFile), "prober.go")
	raw, err := os.ReadFile(proberPath)
	if err != nil {
		t.Fatal(err)
	}
	f, err := parser.ParseFile(fset, proberPath, raw, 0)
	if err != nil {
		t.Fatal(err)
	}
	if vs := inspectProdFileForTestHooks(fset, f); len(vs) != 0 {
		t.Fatalf("unexpected violation in prober.go: %v", vs)
	}
}

func inspectProdFileForTestHooks(fset *token.FileSet, fileAST *ast.File) []string {
	var violations []string
	ast.Inspect(fileAST, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok && forbiddenProdTestHookFields[sel.Sel.Name] {
					pos := fset.Position(sel.Pos())
					violations = append(violations, fmt.Sprintf("line %d: production code must not assign test-only field %q", pos.Line, sel.Sel.Name))
				}
			}
		case *ast.KeyValueExpr:
			if ident, ok := node.Key.(*ast.Ident); ok && forbiddenProdTestHookFields[ident.Name] {
				pos := fset.Position(ident.Pos())
				violations = append(violations, fmt.Sprintf("line %d: production code must not initialize test-only field %q", pos.Line, ident.Name))
			}
		}
		return true
	})
	return violations
}
