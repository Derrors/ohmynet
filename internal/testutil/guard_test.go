package testutil_test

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

const testutilImportPrefix = "github.com/Derrors/ohmynet/internal/testutil"

func findRepoRoot(t *testing.T) string {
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

// TestNoNonTestCodeImportsTestutilASTGuard 禁止任何非 *_test.go 文件（除 internal/testutil 内部互相复用外）
// 导入 internal/testutil 或其任意子包（pbtest、igdmock、netxguard 等）。
func TestNoNonTestCodeImportsTestutilASTGuard(t *testing.T) {
	root := findRepoRoot(t)
	fset := token.NewFileSet()
	var violations []string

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
			rel, relErr := filepath.Rel(root, path)
			if relErr != nil {
				return relErr
			}
			rel = filepath.ToSlash(rel)
			relDir := filepath.ToSlash(filepath.Dir(rel))
			if relDir == "internal/testutil" || strings.HasPrefix(relDir, "internal/testutil/") {
				return nil
			}
			f, pErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if pErr != nil {
				return pErr
			}
			violations = append(violations, inspectNoTestutilImports(fset, rel, f)...)
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk %s: %v", topDir, walkErr)
		}
	}

	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("non-test code must not import internal/testutil packages:\n%s", strings.Join(violations, "\n"))
	}
}

func TestNoNonTestCodeImportsTestutilASTGuardNegativeCases(t *testing.T) {
	badCases := []struct {
		name    string
		relPath string
		src     string
	}{
		{
			name:    "reject_igdmock_in_prod",
			relPath: "internal/device/service.go",
			src: `package device
import "github.com/Derrors/ohmynet/internal/testutil/igdmock"
var _ = igdmock.New
`,
		},
		{
			name:    "reject_pbtest_in_prod",
			relPath: "internal/core/server/server.go",
			src: `package server
import _ "github.com/Derrors/ohmynet/internal/testutil/pbtest"
`,
		},
		{
			name:    "reject_netxguard_in_prod",
			relPath: "internal/netx/client.go",
			src: `package netx
import ng "github.com/Derrors/ohmynet/internal/testutil/netxguard"
var _ = ng.InstallLoopbackOnlyDialGuardForTest
`,
		},
		{
			name:    "reject_root_testutil_in_prod",
			relPath: "cmd/ohmynet/main.go",
			src: `package main
import _ "github.com/Derrors/ohmynet/internal/testutil"
`,
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, tc.relPath, tc.src, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if vs := inspectNoTestutilImports(fset, tc.relPath, f); len(vs) == 0 {
				t.Fatalf("expected violation for %s, got none", tc.name)
			}
		})
	}
}

func inspectNoTestutilImports(fset *token.FileSet, relPath string, f *ast.File) []string {
	var violations []string
	for _, imp := range f.Imports {
		pathVal := strings.Trim(imp.Path.Value, `"`)
		if pathVal == testutilImportPrefix || strings.HasPrefix(pathVal, testutilImportPrefix+"/") {
			pos := fset.Position(imp.Pos())
			violations = append(violations, fmt.Sprintf("%s:%d: non-test code must not import test-only package %s", relPath, pos.Line, pathVal))
		}
	}
	return violations
}
