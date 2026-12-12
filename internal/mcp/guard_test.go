package mcp_test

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

var forbiddenBusinessPackages = []string{
	"github.com/Derrors/ohmynet/internal/exposure",
	"github.com/Derrors/ohmynet/internal/device",
	"github.com/Derrors/ohmynet/internal/ddns",
	"github.com/Derrors/ohmynet/internal/tunnel",
	"github.com/Derrors/ohmynet/internal/proxy",
	"github.com/Derrors/ohmynet/internal/mihomo",
	"github.com/Derrors/ohmynet/internal/netdiag",
	"github.com/Derrors/ohmynet/internal/traffic",
	"github.com/Derrors/ohmynet/internal/ingress",
	"github.com/Derrors/ohmynet/internal/acme",
	"github.com/Derrors/ohmynet/internal/agent",
	"github.com/Derrors/ohmynet/internal/agentd",
	"github.com/Derrors/ohmynet/internal/core/secret",
	"github.com/Derrors/ohmynet/internal/core/reconcile",
}

var forbiddenWritePrefixes = []string{
	"Apply",
	"Plan",
	"Create",
	"Update",
	"Delete",
	"Set",
	"Run",
	"Rotate",
	"Refresh",
	"Scan",
	"Observe",
}

// TestMCPReadOnlyASTGuard 静态守卫 M6c D3(b) 与 §6 模块边界：
//  1. internal/mcp 生产代码禁止导入任何业务模块写路径包（exposure/device/ddns/tunnel/proxy/mihomo/netdiag/traffic/ingress/acme/agent/secret/reconcile）；
//  2. internal/mcp 中所有 *Reader 接口的方法名必须以 Get/List/Query 开头，且严禁出现 Apply/Plan/Create/Update/Delete/Set/Run/Rotate/Refresh/Scan/Observe 前缀；
//  3. internal/mcp/tools.go 等工具执行路径严禁调用上述写前缀方法；
//  4. internal/mcp/stdio 子包（如存在）禁止导入 PocketBase、dbx 或任何业务包。
func TestMCPReadOnlyASTGuard(t *testing.T) {
	pkgDir, err := filepath.Abs(".")
	if err != nil {
		t.Fatalf("resolve package dir: %v", err)
	}

	if violations := inspectMCPDir(t, pkgDir); len(violations) > 0 {
		t.Fatalf("M6c D3(b) AST guard violations:\n- %s", strings.Join(violations, "\n- "))
	}

	// 若存在 internal/mcp/stdio 子包，额外检查其禁止导入 PocketBase/dbx 及全部业务包（§6）。
	stdioDir := filepath.Join(pkgDir, "stdio")
	if info, statErr := os.Stat(stdioDir); statErr == nil && info.IsDir() {
		if violations := inspectStdioDir(t, stdioDir); len(violations) > 0 {
			t.Fatalf("M6c §6 stdio boundary AST guard violations:\n- %s", strings.Join(violations, "\n- "))
		}
	}
}

func inspectMCPDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	fset := token.NewFileSet()
	var violations []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		fullPath := filepath.Join(dir, entry.Name())
		f, parseErr := parser.ParseFile(fset, fullPath, nil, 0)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", fullPath, parseErr)
		}
		violations = append(violations, inspectMCPFileAST(fset, f, entry.Name())...)
	}
	return violations
}

func inspectMCPFileAST(fset *token.FileSet, f *ast.File, fileName string) []string {
	var violations []string

	// 1. 禁止导入业务模块包
	for _, imp := range f.Imports {
		pathVal, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		for _, bad := range forbiddenBusinessPackages {
			if pathVal == bad || strings.HasPrefix(pathVal, bad+"/") {
				pos := fset.Position(imp.Pos())
				violations = append(violations, pos.String()+": forbidden business package import "+pathVal)
			}
		}
	}

	// 2. 校验 *Reader 接口仅暴露 Get/List/Query 方法，绝不包含写前缀方法
	ast.Inspect(f, func(n ast.Node) bool {
		ts, ok := n.(*ast.TypeSpec)
		if !ok {
			return true
		}
		iface, ok := ts.Type.(*ast.InterfaceType)
		if !ok || !strings.HasSuffix(ts.Name.Name, "Reader") {
			return true
		}
		if iface.Methods == nil {
			return true
		}
		for _, field := range iface.Methods.List {
			for _, name := range field.Names {
				m := name.Name
				if hasForbiddenWritePrefix(m) {
					pos := fset.Position(name.Pos())
					violations = append(violations, pos.String()+": Reader interface "+ts.Name.Name+" has forbidden write-prefixed method "+m)
				}
				if !strings.HasPrefix(m, "Get") && !strings.HasPrefix(m, "List") && !strings.HasPrefix(m, "Query") {
					pos := fset.Position(name.Pos())
					violations = append(violations, pos.String()+": Reader interface "+ts.Name.Name+" method "+m+" must start with Get/List/Query")
				}
			}
		}
		return true
	})

	// 3. 在工具执行文件（tools.go）中，禁止任何表达式调用写前缀方法（s.readers.* 或其他外部接收者）
	if fileName == "tools.go" {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if hasForbiddenWritePrefix(sel.Sel.Name) {
				pos := fset.Position(sel.Sel.Pos())
				violations = append(violations, pos.String()+": tools.go calls forbidden write-prefixed method "+sel.Sel.Name)
			}
			return true
		})
	}

	return violations
}

func inspectStdioDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read stdio dir %s: %v", dir, err)
	}
	fset := token.NewFileSet()
	var violations []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		fullPath := filepath.Join(dir, entry.Name())
		f, parseErr := parser.ParseFile(fset, fullPath, nil, 0)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", fullPath, parseErr)
		}
		violations = append(violations, inspectStdioFileAST(fset, f)...)
	}
	return violations
}

func inspectStdioFileAST(fset *token.FileSet, f *ast.File) []string {
	var violations []string
	for _, imp := range f.Imports {
		pathVal, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if strings.Contains(pathVal, "pocketbase") || strings.Contains(pathVal, "/dbx") || strings.HasPrefix(pathVal, "github.com/Derrors/ohmynet/migrations") {
			pos := fset.Position(imp.Pos())
			violations = append(violations, pos.String()+": stdio subpackage must not import database/PocketBase package "+pathVal)
		}
		for _, bad := range forbiddenBusinessPackages {
			if pathVal == bad || strings.HasPrefix(pathVal, bad+"/") {
				pos := fset.Position(imp.Pos())
				violations = append(violations, pos.String()+": stdio subpackage must not import business package "+pathVal)
			}
		}
	}
	return violations
}

func hasForbiddenWritePrefix(methodName string) bool {
	for _, p := range forbiddenWritePrefixes {
		if strings.HasPrefix(methodName, p) {
			return true
		}
	}
	return false
}

// TestMCPASTGuardCatchesViolations 反例自检：确保 D3(b) 与 §6 守卫能准确捕获违规导入与写方法调用。
func TestMCPASTGuardCatchesViolations(t *testing.T) {
	fset := token.NewFileSet()

	badMCP := `package mcp
import "github.com/Derrors/ohmynet/internal/exposure"
type BadReader interface {
	ApplyPlan() error
	ObserveState() error
}
func execBad(r BadReader) {
	_ = r.ApplyPlan()
	_ = exposure.StrategyAuto
}
`
	f, err := parser.ParseFile(fset, "tools.go", badMCP, 0)
	if err != nil {
		t.Fatal(err)
	}
	v := inspectMCPFileAST(fset, f, "tools.go")
	if len(v) < 4 {
		t.Fatalf("expected >=4 violations on bad MCP code, got %d: %v", len(v), v)
	}

	badStdio := `package stdio
import (
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/Derrors/ohmynet/internal/device"
)
var _ core.App
var _ device.Service
`
	f2, err := parser.ParseFile(fset, "bridge.go", badStdio, 0)
	if err != nil {
		t.Fatal(err)
	}
	v2 := inspectStdioFileAST(fset, f2)
	if len(v2) != 2 {
		t.Fatalf("expected 2 violations on bad stdio code, got %d: %v", len(v2), v2)
	}
}
