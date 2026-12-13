package device_test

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

// TestDeviceModuleDoesNotImportTrafficPackage 覆盖 M5 D10 / §7 #8 模块边界守卫：
// internal/device 及其全部子包严禁 import internal/traffic 或其存储/查询子包，
// 仅允许通过最小只读接口接收源 IP 列表。
func TestDeviceModuleDoesNotImportTrafficPackage(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate boundary_test.go")
	}
	deviceDir := filepath.Dir(thisFile)
	fset := token.NewFileSet()

	err := filepath.WalkDir(deviceDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, pErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if pErr != nil {
			return pErr
		}
		for _, imp := range f.Imports {
			importPath := strings.Trim(imp.Path.Value, `"`)
			if importPath == "github.com/Derrors/ohmynet/internal/traffic" ||
				strings.HasPrefix(importPath, "github.com/Derrors/ohmynet/internal/traffic/") {
				t.Errorf("M5 D10 violation: %s imports forbidden traffic package %q", path, importPath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk device dir: %v", err)
	}
}

// TestDeviceModuleDoesNotReadNetdiagTablesDirectly 覆盖 M6b §6 / M9 模块边界守卫：
// internal/device 及其全部子包（含 adapter/upnpigd）严禁直接读取 netdiag_reports 等 netdiag 数据库集合，
// 也严禁直接 import internal/netdiag（只读 SSDP/UPnP 能力统一通过 internal/upnp 复用）。
func TestDeviceModuleDoesNotReadNetdiagTablesDirectly(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate boundary_test.go")
	}
	deviceDir := filepath.Dir(thisFile)
	fset := token.NewFileSet()

	forbiddenTokens := []string{
		"netdiag_reports",
		"CollectionNetdiagReports",
		"link_probe_targets",
		"link_probe_samples",
		"link_probe_hourly",
	}

	err := filepath.WalkDir(deviceDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, _ := filepath.Rel(deviceDir, path)
		relSlash := filepath.ToSlash(rel)
		isTestFile := strings.HasSuffix(path, "_test.go")

		parseMode := parser.Mode(0)
		if isTestFile {
			parseMode = parser.ImportsOnly
		}
		f, pErr := parser.ParseFile(fset, path, nil, parseMode)
		if pErr != nil {
			return pErr
		}
		for _, imp := range f.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			if impPath == "github.com/Derrors/ohmynet/internal/netdiag" ||
				strings.HasPrefix(impPath, "github.com/Derrors/ohmynet/internal/netdiag/") {
				t.Errorf("M9 boundary violation: %s must not import %q directly (use internal/upnp or NetdiagTopologyProvider)", relSlash, impPath)
			}
		}
		if isTestFile {
			return nil
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.BasicLit:
				if node.Kind == token.STRING {
					val, uErr := strconv.Unquote(node.Value)
					if uErr != nil {
						val = node.Value
					}
					for _, tok := range forbiddenTokens {
						if strings.Contains(val, tok) {
							pos := fset.Position(node.Pos())
							t.Errorf("M6b §6 violation: %s:%d references forbidden netdiag collection %q", relSlash, pos.Line, tok)
						}
					}
				}
			case *ast.SelectorExpr:
				for _, tok := range forbiddenTokens {
					if node.Sel.Name == tok {
						pos := fset.Position(node.Pos())
						t.Errorf("M6b §6 violation: %s:%d references forbidden netdiag symbol %q", relSlash, pos.Line, tok)
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk device dir: %v", err)
	}
}
