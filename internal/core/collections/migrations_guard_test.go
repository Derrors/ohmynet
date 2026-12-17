package collections_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const (
	migrationsImportPath = "github.com/Derrors/ohmynet/migrations"
	pbtestImportPath     = "github.com/Derrors/ohmynet/internal/testutil/pbtest"
)

// allowedMigrationsImporters 允许在非测试代码中导入 migrations 的唯二目录：
//   - cmd/ohmynet：控制面主程序入口，负责注册并运行 PocketBase 迁移；
//   - internal/testutil/pbtest：仅限测试使用的预迁移模板库引导工具包（下方同步禁止任何非测试代码导入 pbtest）。
var allowedMigrationsImporters = map[string]bool{
	"cmd/ohmynet":              true,
	"internal/testutil/pbtest": true,
}

func findRepoRootFromCollections(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("go.mod not found above %s", dir)
		}
		dir = parent
	}
}

// TestCollectionsPackageIsPureZeroDepConstants 验证 internal/core/collections 仅包含集合名常量，
// 不导入任何包，也不定义 init 或其他函数/变量/类型。
func TestCollectionsPackageIsPureZeroDepConstants(t *testing.T) {
	root := findRepoRootFromCollections(t)
	colDir := filepath.Join(root, "internal", "core", "collections")
	entries, err := os.ReadDir(colDir)
	if err != nil {
		t.Fatalf("read %s: %v", colDir, err)
	}
	fset := token.NewFileSet()
	constCount := 0
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
			continue
		}
		f, pErr := parser.ParseFile(fset, filepath.Join(colDir, ent.Name()), nil, 0)
		if pErr != nil {
			t.Fatalf("parse %s: %v", ent.Name(), pErr)
		}
		vs, n := inspectCollectionsPurity(fset, ent.Name(), f)
		if len(vs) > 0 {
			t.Fatalf("internal/core/collections purity violation:\n%s", strings.Join(vs, "\n"))
		}
		constCount += n
	}
	if constCount == 0 {
		t.Fatal("expected at least one collection constant in internal/core/collections")
	}
}

// TestNoNonTestCodeImportsMigrationsOutsideEntrypoints 强制执行非测试代码中只有迁移注册入口可以导入 migrations，
// 且任何非测试代码都不得导入测试辅助包 internal/testutil/pbtest。
func TestNoNonTestCodeImportsMigrationsOutsideEntrypoints(t *testing.T) {
	root := findRepoRootFromCollections(t)
	fset := token.NewFileSet()
	var violations []string
	seenAllowed := make(map[string]bool)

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
				if name == ".git" || name == "vendor" || name == "node_modules" || name == "dist" || name == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			f, pErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if pErr != nil {
				return pErr
			}
			rel, relErr := filepath.Rel(root, path)
			if relErr != nil {
				return relErr
			}
			rel = filepath.ToSlash(rel)
			relDir := filepath.ToSlash(filepath.Dir(rel))

			vs, usedMig := inspectMigrationsImports(fset, rel, relDir, f)
			violations = append(violations, vs...)
			if usedMig && allowedMigrationsImporters[relDir] {
				seenAllowed[relDir] = true
			}
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk %s: %v", topDir, walkErr)
		}
	}

	for allowed := range allowedMigrationsImporters {
		if !seenAllowed[allowed] {
			violations = append(violations, allowed+": stale entry in allowedMigrationsImporters (does not import migrations)")
		}
	}

	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("non-test migrations import policy violated:\n%s", strings.Join(violations, "\n"))
	}
}

func TestMigrationsImportGuardNegativeCases(t *testing.T) {
	t.Run("reject_business_pkg_importing_migrations", func(t *testing.T) {
		fset := token.NewFileSet()
		src := `package acme
import "github.com/Derrors/ohmynet/migrations"
var _ = migrations.CollectionUsers
`
		f, err := parser.ParseFile(fset, "service.go", src, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		vs, _ := inspectMigrationsImports(fset, "internal/acme/service.go", "internal/acme", f)
		if len(vs) == 0 {
			t.Fatal("expected violation for business package importing migrations")
		}
	})

	t.Run("reject_core_server_blank_importing_migrations", func(t *testing.T) {
		fset := token.NewFileSet()
		src := `package server
import _ "github.com/Derrors/ohmynet/migrations"
`
		f, err := parser.ParseFile(fset, "server.go", src, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		vs, _ := inspectMigrationsImports(fset, "internal/core/server/server.go", "internal/core/server", f)
		if len(vs) == 0 {
			t.Fatal("expected violation for internal/core/server importing migrations")
		}
	})

	t.Run("reject_non_test_code_importing_pbtest", func(t *testing.T) {
		fset := token.NewFileSet()
		src := `package server
import "github.com/Derrors/ohmynet/internal/testutil/pbtest"
var _ = pbtest.NewTestApp
`
		f, err := parser.ParseFile(fset, "server.go", src, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		vs, _ := inspectMigrationsImports(fset, "internal/core/server/server.go", "internal/core/server", f)
		if len(vs) == 0 {
			t.Fatal("expected violation for non-test file importing pbtest")
		}
	})

	t.Run("allow_cmd_ohmynet_importing_migrations", func(t *testing.T) {
		fset := token.NewFileSet()
		src := `package main
import _ "github.com/Derrors/ohmynet/migrations"
`
		f, err := parser.ParseFile(fset, "main.go", src, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		vs, used := inspectMigrationsImports(fset, "cmd/ohmynet/main.go", "cmd/ohmynet", f)
		if len(vs) != 0 || !used {
			t.Fatalf("expected cmd/ohmynet allowed, got vs=%v used=%v", vs, used)
		}
	})

	t.Run("reject_collections_with_import_or_init", func(t *testing.T) {
		fset := token.NewFileSet()
		src := `package collections
import "fmt"
func init() { fmt.Println("bad") }
const CollectionFoo = "foo"
`
		f, err := parser.ParseFile(fset, "collections.go", src, 0)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		vs, _ := inspectCollectionsPurity(fset, "collections.go", f)
		if len(vs) < 2 {
			t.Fatalf("expected violations for import and init(), got %v", vs)
		}
	})
}

func inspectMigrationsImports(fset *token.FileSet, relPath, relDir string, f *ast.File) (violations []string, importedMigrations bool) {
	for _, imp := range f.Imports {
		pathVal := strings.Trim(imp.Path.Value, `"`)
		pos := fset.Position(imp.Pos())
		switch pathVal {
		case migrationsImportPath:
			importedMigrations = true
			if !allowedMigrationsImporters[relDir] {
				violations = append(violations, fmt.Sprintf("%s:%d: non-test code outside allowed migration entrypoints must not import %s (use internal/core/collections for collection names)", relPath, pos.Line, migrationsImportPath))
			}
		case pbtestImportPath:
			if relDir != "internal/testutil/pbtest" {
				violations = append(violations, fmt.Sprintf("%s:%d: non-test code must not import %s", relPath, pos.Line, pbtestImportPath))
			}
		}
	}
	return violations, importedMigrations
}

func inspectCollectionsPurity(fset *token.FileSet, name string, f *ast.File) (violations []string, constCount int) {
	for _, imp := range f.Imports {
		pos := fset.Position(imp.Pos())
		violations = append(violations, fmt.Sprintf("%s:%d: internal/core/collections must not import %s", name, pos.Line, imp.Path.Value))
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			if d.Tok == token.IMPORT {
				continue
			}
			if d.Tok != token.CONST {
				pos := fset.Position(d.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: internal/core/collections may only contain const declarations (got %s)", name, pos.Line, d.Tok))
				continue
			}
			for _, spec := range d.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					constCount += len(vs.Names)
				}
			}
		default:
			pos := fset.Position(d.Pos())
			violations = append(violations, fmt.Sprintf("%s:%d: internal/core/collections must not declare functions or methods", name, pos.Line))
		}
	}
	return violations, constCount
}
