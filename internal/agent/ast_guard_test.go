package agent_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestAgentOutboundHTTPClientSingleConstructorASTGuard 守卫 Agent 出站 HTTP 客户端唯一构造约束：
// internal/agent 中严禁直接构造 http.Client / http.Transport / net.Dialer / tls.Dialer，
// 且全包仅有唯一一处调用 netx.Manager.NewHTTPClient（internal/agent/client.go:newPinnedHTTPClient），
// 确保所有 ohmynet -> agent 出站均绑定物理网卡、拒绝 fake-ip 并执行 SPKI 公钥固定。
func TestAgentOutboundHTTPClientSingleConstructorASTGuard(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	agentDir := filepath.Dir(thisFile)
	entries, err := os.ReadDir(agentDir)
	if err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	newHTTPClientCalls := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(agentDir, entry.Name())
		f, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", path, parseErr)
		}

		ast.Inspect(f, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CompositeLit:
				if sel, ok := node.Type.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok {
						if (id.Name == "http" && (sel.Sel.Name == "Client" || sel.Sel.Name == "Transport")) ||
							(id.Name == "net" && (sel.Sel.Name == "Dialer" || sel.Sel.Name == "Resolver")) ||
							(id.Name == "tls" && sel.Sel.Name == "Dialer") {
							t.Errorf("%s:%d: direct construction of %s.%s is forbidden; use client.go:newPinnedHTTPClient",
								entry.Name(), fset.Position(node.Pos()).Line, id.Name, sel.Sel.Name)
						}
					}
				}
			case *ast.CallExpr:
				if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "NewHTTPClient" {
					newHTTPClientCalls++
					if entry.Name() != "client.go" {
						t.Errorf("%s:%d: NewHTTPClient must only be called in client.go:newPinnedHTTPClient",
							entry.Name(), fset.Position(node.Pos()).Line)
					}
				}
			}
			return true
		})
	}
	if newHTTPClientCalls != 1 {
		t.Fatalf("expected exactly 1 netx NewHTTPClient constructor call in internal/agent/client.go, found %d", newHTTPClientCalls)
	}
}
