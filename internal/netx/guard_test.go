package netx_test

import (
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

// TestOutboundNetworkASTGuard 使用 go/ast 静态校验：
//   - internal/netdiag 与 internal/ddns（含服务商与 IP 来源子包）严禁直接绕过 netx 使用
//     http.DefaultClient、http.Get/Post/Head、net.Dial*、net.DefaultResolver、net.Lookup*；
//   - 全仓库源码（除本测试的禁用清单常量本身外）严禁出现任何 UPnP 写动作名称。
func TestOutboundNetworkASTGuard(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate guard_test.go")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	thisAbs, _ := filepath.Abs(thisFile)

	// 1. AST 禁止清单：netdiag 与 ddns（及全部业务模块）不得绕过 netx 直接发起网络出站或系统 DNS 解析。
	forbiddenSelectors := map[string]map[string]bool{
		"net/http": {
			"DefaultClient": true,
			"Get":           true,
			"Post":          true,
			"PostForm":      true,
			"Head":          true,
		},
		"net": {
			"Dial":            true,
			"DialTimeout":     true,
			"DialIP":          true,
			"DialTCP":         true,
			"DialUDP":         true,
			"DialUnix":        true,
			"DefaultResolver": true,
			"LookupHost":      true,
			"LookupIP":        true,
			"LookupAddr":      true,
			"LookupCNAME":     true,
			"LookupNS":        true,
			"LookupTXT":       true,
			"LookupSRV":       true,
			"LookupMX":        true,
		},
	}

	checkedDirs := []string{
		filepath.Join(repoRoot, "cmd"),
		filepath.Join(repoRoot, "internal"),
	}
	netxDir := filepath.Join(repoRoot, "internal", "netx")

	fset := token.NewFileSet()
	for _, dir := range checkedDirs {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path == netxDir {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") {
				return nil
			}
			// 仅允许非 netdiag/ddns 包的 _test.go 使用 net.Dial/http.Get 做端到端测试；
			// internal/netdiag 与 internal/ddns（含测试）及全部非测试生产代码严格禁用直连。
			inStrictPkg := strings.HasPrefix(path, filepath.Join(repoRoot, "internal", "netdiag")) ||
				strings.HasPrefix(path, filepath.Join(repoRoot, "internal", "ddns"))
			if strings.HasSuffix(path, "_test.go") && !inStrictPkg {
				return nil
			}
			fileAST, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				t.Errorf("parse %s: %v", path, parseErr)
				return nil
			}
			aliasToPkg := make(map[string]string)
			for _, imp := range fileAST.Imports {
				pkgPath := strings.Trim(imp.Path.Value, `"`)
				if _, watched := forbiddenSelectors[pkgPath]; !watched {
					continue
				}
				alias := filepath.Base(pkgPath)
				if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "." && imp.Name.Name != "_" {
					alias = imp.Name.Name
				}
				aliasToPkg[alias] = pkgPath
			}
			if len(aliasToPkg) == 0 {
				return nil
			}

			ast.Inspect(fileAST, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				ident, ok := sel.X.(*ast.Ident)
				if !ok {
					return true
				}
				pkgPath, watched := aliasToPkg[ident.Name]
				if !watched {
					return true
				}
				if forbiddenSelectors[pkgPath][sel.Sel.Name] {
					pos := fset.Position(sel.Pos())
					rel, _ := filepath.Rel(repoRoot, pos.Filename)
					t.Errorf("forbidden direct network/DNS call %s.%s at %s:%d (must go through internal/netx)", pkgPath, sel.Sel.Name, rel, pos.Line)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}

	// 2. 全仓库禁用 UPnP 写动作字符串扫描（排除本测试文件本身与 .git/.local/node_modules/bin）。
	forbiddenUPnPWrites := []string{
		"AddPortMapping",
		"DeletePortMapping",
		"AddAnyPortMapping",
		"DeletePortMappingRange",
		"SetConnectionType",
		"ForceTermination",
		"RequestConnection",
	}

	skipDirs := map[string]bool{
		".git":         true,
		".local":       true,
		"node_modules": true,
		"bin":          true,
		"dist":         true,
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
		abs, _ := filepath.Abs(path)
		if abs == thisAbs {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".go" && ext != ".ts" && ext != ".tsx" && ext != ".js" {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		content := string(raw)
		for _, forbidden := range forbiddenUPnPWrites {
			if strings.Contains(content, forbidden) {
				rel, _ := filepath.Rel(repoRoot, path)
				t.Errorf("forbidden UPnP write action string %q found in %s", forbidden, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo root for UPnP write check: %v", err)
	}
}
