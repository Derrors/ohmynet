package device_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"runtime"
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
