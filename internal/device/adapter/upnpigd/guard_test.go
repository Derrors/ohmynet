package upnpigd_test

import (
	"fmt"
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

// TestSingleProductionIGDLocatorASTGuard 验证 IGD 定位逻辑单一来源守卫：
//  1. 生产代码（cmd/、internal/ 中除 *_test.go 与 igdmock 外）中仅 NetdiagIGDLocator 实现 IGDLocator；
//  2. NewNetdiagIGDLocator / NetdiagIGDLocator 仅允许在 internal/core/server/ 中构造，且全生产代码至多一处；
//  3. 严禁在生产配置/设置结构体中暴露用户手工填写 IGD 地址或 controlURL 的 JSON 字段。
func TestSingleProductionIGDLocatorASTGuard(t *testing.T) {
	repoRoot := findRepoRoot(t)
	var locatorConstructs []string

	for _, root := range []string{filepath.Join(repoRoot, "cmd"), filepath.Join(repoRoot, "internal")} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				rel, _ := filepath.Rel(repoRoot, path)
				if filepath.ToSlash(rel) == "internal/testutil/igdmock" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}

			fset := token.NewFileSet()
			fileAST, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				t.Errorf("parse %s: %v", path, parseErr)
				return nil
			}
			rel, _ := filepath.Rel(repoRoot, path)
			relSlash := filepath.ToSlash(rel)

			for _, v := range inspectIGDLocatorFile(fset, fileAST, relSlash, &locatorConstructs) {
				t.Error(v)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}

	if len(locatorConstructs) != 1 {
		t.Errorf("production code must construct IGDLocator in strictly 1 place (server.go), found %d: %v", len(locatorConstructs), locatorConstructs)
	}
}

func inspectIGDLocatorFile(fset *token.FileSet, fileAST *ast.File, relSlash string, constructs *[]string) []string {
	var violations []string
	isLocatorDef := relSlash == "internal/device/adapter/upnpigd/locator.go"
	isServerPkg := strings.HasPrefix(relSlash, "internal/core/server/")

	ast.Inspect(fileAST, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncDecl:
			// 禁止生产代码中在 upnpigd/locator.go 之外定义其他实现了 Locate(...) (*GatewayEndpoint, error) 的类型。
			if !isLocatorDef && node.Recv != nil && node.Name.Name == "Locate" && node.Type.Results != nil {
				if returnsGatewayEndpoint(node.Type.Results) {
					pos := fset.Position(node.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: alternative production IGDLocator implementation is forbidden (M6b §3 #2)", relSlash, pos.Line))
				}
			}
		case *ast.CallExpr:
			if !isLocatorDef {
				if isIdentOrSel(node.Fun, "NewNetdiagIGDLocator") || isIdentOrSel(node.Fun, "NewUPnPIGDLocator") {
					pos := fset.Position(node.Pos())
					loc := fmt.Sprintf("%s:%d", relSlash, pos.Line)
					*constructs = append(*constructs, loc)
					if !isServerPkg {
						violations = append(violations, fmt.Sprintf("%s: IGDLocator constructor must only be called in internal/core/server/ (M6b §3 #2)", loc))
					}
				}
			}
		case *ast.CompositeLit:
			if !isLocatorDef {
				if isIdentOrSel(node.Type, "NetdiagIGDLocator") {
					pos := fset.Position(node.Pos())
					loc := fmt.Sprintf("%s:%d", relSlash, pos.Line)
					*constructs = append(*constructs, loc)
					if !isServerPkg {
						violations = append(violations, fmt.Sprintf("%s: NetdiagIGDLocator composite literal must only be constructed in internal/core/server/ (M6b §3 #2)", loc))
					}
				}
			}
		case *ast.StructType:
			// 禁止在设备/暴露设置中暴露手工填写 IGD 地址或 control URL 的配置字段（仅 netdiag 报告展示只读字段除外）。
			if strings.HasPrefix(relSlash, "internal/device/") && !strings.HasPrefix(relSlash, "internal/device/adapter/upnpigd/") ||
				strings.HasPrefix(relSlash, "internal/exposure/") {
				for _, f := range node.Fields.List {
					if f.Tag == nil {
						continue
					}
					tag, err := strconv.Unquote(f.Tag.Value)
					if err != nil {
						continue
					}
					for _, badKey := range []string{`json:"control_url`, `json:"igd_url`, `json:"igd_control_url`, `json:"igd_location_url`} {
						if strings.Contains(tag, badKey) {
							pos := fset.Position(f.Pos())
							violations = append(violations, fmt.Sprintf("%s:%d: manual IGD URL/control_url field %s is forbidden (M6b §3 #2)", relSlash, pos.Line, badKey))
						}
					}
				}
			}
		}
		return true
	})
	return violations
}

func returnsGatewayEndpoint(results *ast.FieldList) bool {
	for _, f := range results.List {
		t := f.Type
		if star, ok := t.(*ast.StarExpr); ok {
			t = star.X
		}
		if isIdentOrSel(t, "GatewayEndpoint") {
			return true
		}
	}
	return false
}

func isIdentOrSel(expr ast.Expr, name string) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name == name
	case *ast.SelectorExpr:
		return e.Sel.Name == name
	}
	return false
}

// TestNoDirectSOAPConstructionOutsideUPnPIGDGuard 验证 UPnP SOAP 写动作隔离守卫：
// upnpigd 之外的生产代码（排除只读 internal/upnp/upnp.go 与 internal/netdiag/upnp.go）不得直接构造 SOAP 写请求或端口映射 SOAP 头/信封；
// 且只读 UPnP 文件本身也不得包含任何端口映射写动作名称。
func TestNoDirectSOAPConstructionOutsideUPnPIGDGuard(t *testing.T) {
	repoRoot := findRepoRoot(t)

	for _, root := range []string{filepath.Join(repoRoot, "cmd"), filepath.Join(repoRoot, "internal")} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				rel, _ := filepath.Rel(repoRoot, path)
				relSlash := filepath.ToSlash(rel)
				if relSlash == "internal/device/adapter/upnpigd" || relSlash == "internal/testutil/igdmock" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}

			fset := token.NewFileSet()
			fileAST, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				t.Errorf("parse %s: %v", path, parseErr)
				return nil
			}
			rel, _ := filepath.Rel(repoRoot, path)
			relSlash := filepath.ToSlash(rel)

			for _, v := range inspectForDirectSOAPConstruction(fset, fileAST, relSlash) {
				t.Error(v)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
}

func inspectForDirectSOAPConstruction(fset *token.FileSet, fileAST *ast.File, relSlash string) []string {
	isReadOnlyUPnP := relSlash == "internal/netdiag/upnp.go" || relSlash == "internal/upnp/upnp.go"
	portMapLiterals := []string{
		"AddPortMapping",
		"DeletePortMapping",
		"GetSpecificPortMappingEntry",
		"GetGenericPortMappingEntry",
	}
	soapConstructionLiterals := []string{
		"SOAPAction",
		"http://schemas.xmlsoap.org/soap/envelope/",
		"urn:schemas-upnp-org:service:WANIPConnection",
		"urn:schemas-upnp-org:service:WANPPPConnection",
	}

	var violations []string
	ast.Inspect(fileAST, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		val, err := strconv.Unquote(lit.Value)
		if err != nil {
			val = lit.Value
		}
		pos := fset.Position(lit.Pos())
		for _, tok := range portMapLiterals {
			if strings.Contains(val, tok) {
				violations = append(violations, fmt.Sprintf("%s:%d: port-mapping SOAP literal %q is forbidden outside internal/device/adapter/upnpigd (M6b §3 #6)", relSlash, pos.Line, tok))
			}
		}
		if !isReadOnlyUPnP {
			for _, tok := range soapConstructionLiterals {
				if strings.Contains(val, tok) {
					violations = append(violations, fmt.Sprintf("%s:%d: direct UPnP SOAP construction literal %q is forbidden outside internal/device/adapter/upnpigd (M6b §3 #6)", relSlash, pos.Line, tok))
				}
			}
		}
		return true
	})
	return violations
}

// TestGuardsCatchViolations 反向验证：若有人在 upnpigd 之外构造 SOAP 或新增第二个 IGDLocator，守卫必然拦截。
func TestGuardsCatchViolations(t *testing.T) {
	fset := token.NewFileSet()
	badSOAP := `package evil
import "net/http"
func f(req *http.Request) {
	req.Header.Set("SOAPAction", "\"urn:schemas-upnp-org:service:WANIPConnection:1#GetSpecificPortMappingEntry\"")
}`
	f1, err := parser.ParseFile(fset, "evil.go", badSOAP, 0)
	if err != nil {
		t.Fatal(err)
	}
	if v := inspectForDirectSOAPConstruction(fset, f1, "internal/device/evil.go"); len(v) == 0 {
		t.Fatal("expected SOAP guard to reject direct SOAP construction outside upnpigd")
	}

	badLoc := `package evil
import (
	"context"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"
)
type fakeLoc struct{}
func (*fakeLoc) Locate(context.Context) (*upnpigd.GatewayEndpoint, error) { return nil, nil }
var _ = upnpigd.NewNetdiagIGDLocator(nil)
`
	f2, err := parser.ParseFile(fset, "evil_loc.go", badLoc, 0)
	if err != nil {
		t.Fatal(err)
	}
	var constructs []string
	if v := inspectIGDLocatorFile(fset, f2, "internal/device/evil_loc.go", &constructs); len(v) < 2 {
		t.Fatalf("expected locator guard to catch both custom Locate and NewNetdiagIGDLocator outside server, got: %v", v)
	}
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to resolve test file path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", "..", ".."))
}
