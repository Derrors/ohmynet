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

// TestNo5xxRawErrorResponseGuard 静态扫描全部非测试 Go 文件，防止在 5xx 或非常量状态码 HTTP 响应中
// 直接把 err.Error()/fmt.Sprint(err)/%v 格式化错误返回给客户端，并禁止绕过 httperr 使用 e.InternalServerError。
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
			// 跳过 httperr 包自身（仅记日志并写入统一通用响应）
			if strings.Contains(filepath.ToSlash(path), "internal/core/httperr/") {
				return nil
			}
			file, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				return parseErr
			}

			rel, _ := filepath.Rel(repoRoot, path)
			violations = append(violations, check5xxFile(fset, file, rel)...)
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

func TestNo5xxGuardCatchesBypassPatterns(t *testing.T) {
	const src = `package demo

import (
	"fmt"
	"net/http"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func bad(e *core.RequestEvent, w http.ResponseWriter, status int, err error) error {
	_ = e.InternalServerError("boom", err)
	_ = e.Error(http.StatusInternalServerError, err.Error(), nil)
	_ = e.String(http.StatusBadGateway, err.Error())
	_ = e.JSON(status, map[string]any{"message": err.Error()})
	_ = e.JSON(status, map[string]any{"message": fmt.Sprint(err)})
	_ = e.String(status, fmt.Sprintf("failed: %v", err))
	http.Error(w, fmt.Sprintf("err=%v", err), status)
	return nil
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "bad.go", src, 0)
	if err != nil {
		t.Fatalf("parse snippet: %v", err)
	}
	got := check5xxFile(fset, file, "bad.go")
	if len(got) < 7 {
		t.Fatalf("expected at least 7 violations, got %d:\n%s", len(got), strings.Join(got, "\n"))
	}
}

func check5xxFile(fset *token.FileSet, file *ast.File, rel string) []string {
	var violations []string
	ast.Inspect(file, func(n ast.Node) bool {
		if cc, ok := n.(*ast.CaseClause); ok {
			has5xxCase := false
			for _, expr := range cc.List {
				if is5xxStatusExpr(expr) {
					has5xxCase = true
					break
				}
			}
			if has5xxCase && containsHTTPResponseCall(cc.Body) && containsErrorTextExprInStmts(cc.Body) {
				pos := fset.Position(cc.Pos())
				violations = append(violations, rel+":"+strconv.Itoa(pos.Line)+": 5xx switch case formats raw error while writing HTTP response (use httperr.Write5xx)")
			}
			return true
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		// 1. 禁止绕过 httperr 调用 e.InternalServerError(...)（会把未脱敏 err 写入 PocketBase _logs）
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "InternalServerError" && len(call.Args) >= 1 {
			pos := fset.Position(call.Pos())
			violations = append(violations, rel+":"+strconv.Itoa(pos.Line)+": InternalServerError bypasses httperr redaction (use httperr.WriteInternal or httperr.Write5xx)")
			return true
		}
		// 2. PocketBase e.Error(status, msg, ...)
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Error" && len(call.Args) >= 2 {
			if pkgIdent, isHTTP := sel.X.(*ast.Ident); !isHTTP || pkgIdent.Name != "http" {
				if is5xxStatusExpr(call.Args[0]) || (!isKnownNon5xxStatusExpr(call.Args[0]) && containsErrorTextExpr(call.Args[1])) {
					pos := fset.Position(call.Pos())
					violations = append(violations, rel+":"+strconv.Itoa(pos.Line)+": 5xx or dynamic-status e.Error passes error to client (use httperr.Write5xx)")
				}
				return true
			}
		}
		// 3. e.String(status, body)
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "String" && len(call.Args) == 2 {
			if (is5xxStatusExpr(call.Args[0]) || !isKnownNon5xxStatusExpr(call.Args[0])) && containsErrorTextExpr(call.Args[1]) {
				pos := fset.Position(call.Pos())
				violations = append(violations, rel+":"+strconv.Itoa(pos.Line)+": 5xx or dynamic-status String response passes raw error text (use httperr.Write5xx)")
			}
			return true
		}
		// 4. e.JSON(status, body)
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "JSON" && len(call.Args) >= 2 {
			if (is5xxStatusExpr(call.Args[0]) || !isKnownNon5xxStatusExpr(call.Args[0])) && containsErrorTextExpr(call.Args[1]) {
				pos := fset.Position(call.Pos())
				violations = append(violations, rel+":"+strconv.Itoa(pos.Line)+": 5xx or dynamic-status JSON response passes raw error text (use httperr.Write5xx)")
			}
			return true
		}
		// 5. writeJSON(w, status, body)
		if ident, ok := call.Fun.(*ast.Ident); ok && ident.Name == "writeJSON" && len(call.Args) >= 3 {
			if (is5xxStatusExpr(call.Args[1]) || !isKnownNon5xxStatusExpr(call.Args[1])) && containsErrorTextExpr(call.Args[2]) {
				pos := fset.Position(call.Pos())
				violations = append(violations, rel+":"+strconv.Itoa(pos.Line)+": 5xx or dynamic-status writeJSON passes raw error text")
			}
			return true
		}
		// 6. http.Error(w, msg, status)
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Error" && len(call.Args) == 3 {
			if pkgIdent, ok := sel.X.(*ast.Ident); ok && pkgIdent.Name == "http" {
				if (is5xxStatusExpr(call.Args[2]) || !isKnownNon5xxStatusExpr(call.Args[2])) && containsErrorTextExpr(call.Args[1]) {
					pos := fset.Position(call.Pos())
					violations = append(violations, rel+":"+strconv.Itoa(pos.Line)+": 5xx or dynamic-status http.Error passes raw error text")
				}
			}
		}
		return true
	})
	return violations
}

func is5xxStatusExpr(expr ast.Expr) bool {
	switch v := expr.(type) {
	case *ast.SelectorExpr:
		switch v.Sel.Name {
		case "StatusInternalServerError",
			"StatusNotImplemented",
			"StatusBadGateway",
			"StatusServiceUnavailable",
			"StatusGatewayTimeout",
			"StatusHTTPVersionNotSupported",
			"StatusVariantAlsoNegotiates",
			"StatusInsufficientStorage",
			"StatusLoopDetected",
			"StatusNotExtended",
			"StatusNetworkAuthenticationRequired":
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

func isKnownNon5xxStatusExpr(expr ast.Expr) bool {
	if is5xxStatusExpr(expr) {
		return false
	}
	switch v := expr.(type) {
	case *ast.SelectorExpr:
		if pkg, ok := v.X.(*ast.Ident); ok && pkg.Name == "http" && strings.HasPrefix(v.Sel.Name, "Status") {
			return true
		}
	case *ast.BasicLit:
		if v.Kind == token.INT {
			if code, err := strconv.Atoi(v.Value); err == nil && code >= 100 && code < 500 {
				return true
			}
		}
	}
	return false
}

func containsErrorTextExpr(node ast.Node) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		// err.Error()
		if len(call.Args) == 0 && sel.Sel.Name == "Error" {
			found = true
			return false
		}
		// fmt.Sprint(err) / fmt.Sprintln(err) / fmt.Sprintf("...%v...", err)
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "fmt" {
			switch sel.Sel.Name {
			case "Sprint", "Sprintln":
				for _, arg := range call.Args {
					if looksLikeErrorExpr(arg) {
						found = true
						return false
					}
				}
			case "Sprintf":
				if len(call.Args) >= 2 {
					if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING &&
						(strings.Contains(lit.Value, "%v") || strings.Contains(lit.Value, "%+v") || strings.Contains(lit.Value, "%#v") || strings.Contains(lit.Value, "%s") || strings.Contains(lit.Value, "%q") || strings.Contains(lit.Value, "%w")) {
						for _, arg := range call.Args[1:] {
							if looksLikeErrorExpr(arg) {
								found = true
								return false
							}
						}
					}
				}
			}
		}
		return true
	})
	return found
}

func looksLikeErrorExpr(expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	switch v := expr.(type) {
	case *ast.Ident:
		name := strings.ToLower(v.Name)
		return name == "err" || strings.HasSuffix(name, "err") || strings.HasSuffix(name, "error") || strings.HasPrefix(name, "err")
	case *ast.SelectorExpr:
		name := strings.ToLower(v.Sel.Name)
		return name == "err" || strings.HasSuffix(name, "err") || strings.HasSuffix(name, "error")
	case *ast.CallExpr:
		if sel, ok := v.Fun.(*ast.SelectorExpr); ok && len(v.Args) == 0 && sel.Sel.Name == "Error" {
			return true
		}
	}
	return false
}

func containsHTTPResponseCall(stmts []ast.Stmt) bool {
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
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				switch sel.Sel.Name {
				case "JSON", "String", "Error":
					if len(call.Args) >= 2 {
						found = true
						return false
					}
				}
			}
			return true
		})
	}
	return found
}

func containsErrorTextExprInStmts(stmts []ast.Stmt) bool {
	for _, st := range stmts {
		if containsErrorTextExpr(st) {
			return true
		}
	}
	return false
}
