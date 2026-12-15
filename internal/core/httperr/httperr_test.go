package httperr_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/httperr"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestWriteInternalHidesUnderlyingErrorAndLogsRedactedDetail(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/example", nil)
	e := &core.RequestEvent{}
	e.Request = req
	e.Response = rec

	rawErr := errors.New("sqlite busy: /var/lib/ohmynet/data.db https://user:SECRET_PW_999@sub.example.com/sub?token=TOK_888")
	if err := httperr.WriteInternal(e, logger, rawErr); err != nil {
		t.Fatalf("WriteInternal: %v", err)
	}

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected status 500, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, leaked := range []string{"sqlite busy", "/var/lib/ohmynet", "SECRET_PW_999", "TOK_888", "sub.example.com"} {
		if strings.Contains(body, leaked) {
			t.Fatalf("500 response body leaked %q: %s", leaked, body)
		}
	}

	var parsed map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal 500 body: %v", err)
	}
	if parsed["code"] != httperr.CodeInternalError {
		t.Fatalf("expected code=%q, got %#v", httperr.CodeInternalError, parsed["code"])
	}
	if parsed["message"] != "internal server error" || parsed["error"] != "internal server error" {
		t.Fatalf("unexpected generic message fields: %#v", parsed)
	}

	logOut := logBuf.String()
	if !strings.Contains(logOut, "sqlite busy") {
		t.Fatalf("expected server log to include non-secret diagnostic context, got: %s", logOut)
	}
	for _, secretVal := range []string{"SECRET_PW_999", "TOK_888"} {
		if strings.Contains(logOut, secretVal) {
			t.Fatalf("server log must redact secret %q, got: %s", secretVal, logOut)
		}
	}
}

func TestWrite5xxPreservesControlledExtraFieldsAndOverridesCoreFields(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/agent/demo/apply", nil)
	e := &core.RequestEvent{}
	e.Request = req
	e.Response = rec

	if err := httperr.Write5xx(
		e,
		logger,
		http.StatusBadGateway,
		"unreachable",
		"agent unreachable",
		errors.New("dial tcp 192.0.2.99:9443: i/o timeout"),
		map[string]any{
			"error_code": "agent_dial_timeout",
			"message":    "must be overridden",
		},
	); err != nil {
		t.Fatalf("Write5xx: %v", err)
	}

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected status 502, got %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "192.0.2.99") || strings.Contains(body, "i/o timeout") {
		t.Fatalf("502 response leaked raw dial error: %s", body)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal 502 body: %v", err)
	}
	if parsed["code"] != "unreachable" || parsed["message"] != "agent unreachable" || parsed["error_code"] != "agent_dial_timeout" {
		t.Fatalf("unexpected 502 body: %#v", parsed)
	}
}

// TestNo5xxRawErrorResponseGuard 静态扫描全部非测试 Go 文件，防止在 5xx HTTP 响应中
// 直接把 err.Error() 返回给客户端。
func TestNo5xxRawErrorResponseGuard(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	fset := token.NewFileSet()
	var violations []string

	for _, rootDir := range []string{"cmd", "internal"} {
		base := filepath.Join(repoRoot, rootDir)
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			// 跳过 httperr 包自身（仅记日志）与模拟测试桩
			if strings.Contains(filepath.ToSlash(path), "internal/core/httperr/") {
				return nil
			}
			file, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				return parseErr
			}

			rel, _ := filepath.Rel(repoRoot, path)
			ast.Inspect(file, func(n ast.Node) bool {
				if cc, ok := n.(*ast.CaseClause); ok {
					has5xxCase := false
					for _, expr := range cc.List {
						if is5xxStatusExpr(expr) {
							has5xxCase = true
							break
						}
					}
					if has5xxCase && containsJSONResponseCall(cc.Body) && containsErrorMethodCallInStmts(cc.Body) {
						pos := fset.Position(cc.Pos())
						violations = append(violations, rel+":"+strconv.Itoa(pos.Line)+": 5xx switch case calls .Error() while writing JSON response (use httperr.Write5xx)")
					}
					return true
				}
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				// 1. e.InternalServerError(arg0, ...) 不得在 arg0 中调用 .Error()
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "InternalServerError" && len(call.Args) >= 1 {
					if containsErrorMethodCall(call.Args[0]) {
						pos := fset.Position(call.Pos())
						violations = append(violations, rel+":"+strconv.Itoa(pos.Line)+": InternalServerError passes .Error() directly to client (use httperr.WriteInternal)")
					}
					return true
				}
				// 2. e.JSON(status, body) 当 status 为 5xx 常量/字面量时，body 不得包含 .Error()
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "JSON" && len(call.Args) >= 2 {
					if is5xxStatusExpr(call.Args[0]) && containsErrorMethodCall(call.Args[1]) {
						pos := fset.Position(call.Pos())
						violations = append(violations, rel+":"+strconv.Itoa(pos.Line)+": 5xx JSON response passes .Error() to client (use httperr.Write5xx)")
					}
					return true
				}
				// 3. writeJSON(w, status, body) 当 status 为 5xx 时，body 不得包含 .Error()
				if ident, ok := call.Fun.(*ast.Ident); ok && ident.Name == "writeJSON" && len(call.Args) >= 3 {
					if is5xxStatusExpr(call.Args[1]) && containsErrorMethodCall(call.Args[2]) {
						pos := fset.Position(call.Pos())
						violations = append(violations, rel+":"+strconv.Itoa(pos.Line)+": 5xx writeJSON passes .Error() to client")
					}
					return true
				}
				// 4. http.Error(w, msg, status) 当 status 为 5xx 时，msg 不得包含 .Error()
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Error" && len(call.Args) == 3 {
					if pkgIdent, ok := sel.X.(*ast.Ident); ok && pkgIdent.Name == "http" {
						if is5xxStatusExpr(call.Args[2]) && containsErrorMethodCall(call.Args[1]) {
							pos := fset.Position(call.Pos())
							violations = append(violations, rel+":"+strconv.Itoa(pos.Line)+": 5xx http.Error passes .Error() to client")
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", base, err)
		}
	}

	if len(violations) > 0 {
		t.Fatalf("5xx error hygiene guard found %d violation(s):\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

func is5xxStatusExpr(expr ast.Expr) bool {
	switch v := expr.(type) {
	case *ast.SelectorExpr:
		switch v.Sel.Name {
		case "StatusInternalServerError",
			"StatusNotImplemented",
			"StatusBadGateway",
			"StatusServiceUnavailable",
			"StatusGatewayTimeout":
			return true
		}
	case *ast.BasicLit:
		if v.Kind == token.INT {
			if code, err := strconv.Atoi(v.Value); err == nil && code >= 500 && code <= 599 {
				return true
			}
		}
	}
	return false
}

func containsErrorMethodCall(node ast.Node) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 0 {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Error" {
			found = true
			return false
		}
		return true
	})
	return found
}

func containsJSONResponseCall(stmts []ast.Stmt) bool {
	found := false
	for _, st := range stmts {
		ast.Inspect(st, func(n ast.Node) bool {
			if found {
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "JSON" && len(call.Args) >= 2 {
				found = true
				return false
			}
			return true
		})
	}
	return found
}

func containsErrorMethodCallInStmts(stmts []ast.Stmt) bool {
	for _, st := range stmts {
		if containsErrorMethodCall(st) {
			return true
		}
	}
	return false
}
