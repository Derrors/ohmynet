package httperr_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/httperr"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

var errorInterfaceType = types.Universe.Lookup("error").Type().Underlying().(*types.Interface)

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
// 直接或经函数内局部变量把错误文本返回给客户端，并禁止绕过 httperr 使用 InternalServerError/NewApiError。
func TestNo5xxRawErrorResponseGuard(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	dirFiles := make(map[string][]string)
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
			dir := filepath.Dir(path)
			dirFiles[dir] = append(dirFiles[dir], path)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", base, err)
		}
	}

	dirs := make([]string, 0, len(dirFiles))
	for d := range dirFiles {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	sharedImp := importer.Default()
	var violations []string
	for _, dir := range dirs {
		paths := dirFiles[dir]
		sort.Strings(paths)
		fset := token.NewFileSet()
		parsed := make([]*ast.File, 0, len(paths))
		rels := make([]string, 0, len(paths))
		for _, p := range paths {
			file, parseErr := parser.ParseFile(fset, p, nil, 0)
			if parseErr != nil {
				t.Fatalf("parse %s: %v", p, parseErr)
			}
			rel, _ := filepath.Rel(repoRoot, p)
			parsed = append(parsed, file)
			rels = append(rels, rel)
		}

		info := typeCheckFiles(fset, parsed, sharedImp)
		for i, file := range parsed {
			violations = append(violations, check5xxFile(fset, file, rels[i], info)...)
		}
	}

	if len(violations) > 0 {
		t.Fatalf("5xx error hygiene guard found %d violation(s):\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

func TestNo5xxGuardCatchesBypassPatterns(t *testing.T) {
	const src = `package demo

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
)

type customFailure struct{}

func (customFailure) Error() string { return "boom" }

type errBody struct {
	Msg string
}

type fakeEvent interface {
	InternalServerError(string, any) error
	Error(int, string, any) error
	String(int, string) error
	HTML(int, string) error
	Blob(int, string, []byte) error
	JSON(int, any) error
}

type fakeRouter struct{}

func (fakeRouter) NewApiError(int, string, any) error { return nil }

func bad(e fakeEvent, router fakeRouter, w http.ResponseWriter, status int, cond bool, cause error, custom customFailure) error {
	_ = e.InternalServerError("boom", cause)                                   // 1
	_ = e.Error(http.StatusInternalServerError, "generic", cause)              // 2
	_ = e.Error(status, "generic", cause)                                      // 3
	_ = router.NewApiError(http.StatusInternalServerError, "generic", cause)   // 4
	_ = router.NewApiError(status, "generic", cause)                           // 5
	_ = e.String(http.StatusBadGateway, cause.Error())                         // 6
	_ = e.HTML(http.StatusInternalServerError, fmt.Sprintf("<p>%v</p>", cause)) // 7
	_ = e.Blob(http.StatusInternalServerError, "text/plain", []byte(cause.Error())) // 8
	_ = e.JSON(status, map[string]any{"message": cause.Error()})               // 9
	_ = e.JSON(status, map[string]any{"message": fmt.Sprint(custom)})          // 10
	_ = e.String(status, fmt.Sprintf("failed: %v", cause))                     // 11
	http.Error(w, fmt.Sprintf("cause=%v", cause), status)                      // 12

	// 函数内局部变量传播（标识符、结构体字段赋值、map 下标赋值）
	msg := cause.Error()
	payload := map[string]any{"error": msg}
	_ = e.JSON(http.StatusInternalServerError, payload) // 13

	var b errBody
	b.Msg = cause.Error()
	_ = e.JSON(http.StatusInternalServerError, b) // 14

	body := map[string]any{}
	body["message"] = cause.Error()
	_ = e.JSON(http.StatusInternalServerError, body) // 15

	// 先 WriteHeader(500) 再 Write / WriteString / Fprintf / 拆分变量 json.Encoder.Encode
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(cause.Error()))     // 16
	_, _ = io.WriteString(w, msg)             // 17
	_, _ = fmt.Fprintf(w, "fail: %v", custom) // 18
	enc := json.NewEncoder(w)
	_ = enc.Encode(map[string]any{"error": cause.Error()}) // 19
	return nil
}

func badWriteHeaderInIfBranch(w http.ResponseWriter, cond bool, cause error) {
	if cond {
		w.WriteHeader(http.StatusInternalServerError)
	}
	_, _ = w.Write([]byte(cause.Error())) // 20
}

func badWriteHeaderInLoopAndSelect(w http.ResponseWriter, items []int, ch <-chan struct{}, cause error) {
	for i := 0; i < 1; i++ {
		w.WriteHeader(http.StatusInternalServerError)
	}
	_, _ = w.Write([]byte(cause.Error())) // 21

	w.WriteHeader(http.StatusOK)
	for range items {
		w.WriteHeader(http.StatusBadGateway)
	}
	_, _ = w.Write([]byte(cause.Error())) // 22

	w.WriteHeader(http.StatusOK)
	select {
	case <-ch:
		w.WriteHeader(http.StatusServiceUnavailable)
	default:
	}
	_, _ = w.Write([]byte(cause.Error())) // 23
}

func okHandler(e fakeEvent, logger *slog.Logger, w http.ResponseWriter, cond bool, cause error) error {
	logger.Error("internal failure", "error", cause.Error())
	_ = e.JSON(http.StatusBadRequest, map[string]any{"error": cause.Error()})
	if cond {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal server error"))
		return nil
	}
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write([]byte(cause.Error()))
	enc := json.NewEncoder(w)
	_ = enc.Encode(map[string]any{"error": cause.Error()})
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte("internal server error"))
	return nil
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "bad.go", src, 0)
	if err != nil {
		t.Fatalf("parse snippet: %v", err)
	}
	info := typeCheckFiles(fset, []*ast.File{file}, importer.Default())
	got := check5xxFile(fset, file, "bad.go", info)
	if len(got) != 23 {
		t.Fatalf("expected exactly 23 violations (23 bad patterns, 0 false positives in okHandler), got %d:\n%s", len(got), strings.Join(got, "\n"))
	}
}

// typeCheckFiles 使用标准库 importer.Default() 做单包类型检查（可精确解析标准库与同包自定义类型；
// 跨 internal/ 或第三方包的 error 类型由 collectLocalErrVars 的 AST 规则兜底识别）。
func typeCheckFiles(fset *token.FileSet, files []*ast.File, imp types.Importer) *types.Info {
	info := &types.Info{
		Types: make(map[ast.Expr]types.TypeAndValue),
		Defs:  make(map[*ast.Ident]types.Object),
		Uses:  make(map[*ast.Ident]types.Object),
	}
	if len(files) == 0 {
		return info
	}
	if imp == nil {
		imp = importer.Default()
	}
	conf := types.Config{
		Importer:                 imp,
		Error:                    func(error) {},
		DisableUnusedImportCheck: true,
	}
	_, _ = conf.Check(files[0].Name.Name, fset, files, info)
	return info
}

type funcScope struct {
	fset            *token.FileSet
	rel             string
	info            *types.Info
	errVars         map[string]bool
	taintedVars     map[string]bool
	jsonEncoderVars map[string]bool
	violations      *[]string
}

func check5xxFile(fset *token.FileSet, file *ast.File, rel string, info *types.Info) []string {
	var violations []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		checkFuncBody(fset, rel, info, fn.Type, fn.Body, nil, nil, nil, &violations)
	}
	return violations
}

func checkFuncBody(
	fset *token.FileSet,
	rel string,
	info *types.Info,
	funcType *ast.FuncType,
	body *ast.BlockStmt,
	parentErrVars map[string]bool,
	parentTainted map[string]bool,
	parentEncoders map[string]bool,
	violations *[]string,
) {
	errVars := cloneBoolMap(parentErrVars)
	taintedVars := cloneBoolMap(parentTainted)
	jsonEncoderVars := cloneBoolMap(parentEncoders)

	collectLocalErrVars(funcType, body, info, errVars)
	collectTaintedVars(body, info, errVars, taintedVars)
	collectJSONEncoderVars(body, info, jsonEncoderVars)

	sc := &funcScope{
		fset:            fset,
		rel:             rel,
		info:            info,
		errVars:         errVars,
		taintedVars:     taintedVars,
		jsonEncoderVars: jsonEncoderVars,
		violations:      violations,
	}
	sc.inspectStmts(body.List, false)
}

func cloneBoolMap(src map[string]bool) map[string]bool {
	out := make(map[string]bool, len(src))
	for k, v := range src {
		if v {
			out[k] = true
		}
	}
	return out
}

func collectLocalErrVars(funcType *ast.FuncType, body *ast.BlockStmt, info *types.Info, errVars map[string]bool) {
	markFieldList := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			if isASTErrorType(field.Type) {
				for _, name := range field.Names {
					if name.Name != "_" {
						errVars[name.Name] = true
					}
				}
			}
		}
	}
	if funcType != nil {
		markFieldList(funcType.Params)
		markFieldList(funcType.Results)
	}

	inspectNonNested(body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.ValueSpec:
			if isASTErrorType(v.Type) {
				for _, name := range v.Names {
					if name.Name != "_" {
						errVars[name.Name] = true
					}
				}
			}
			for i, name := range v.Names {
				if name.Name != "_" && i < len(v.Values) && isErrorConstructorExpr(v.Values[i]) {
					errVars[name.Name] = true
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range v.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name == "_" {
					continue
				}
				if i < len(v.Rhs) && isErrorConstructorExpr(v.Rhs[i]) {
					errVars[id.Name] = true
				}
			}
		case *ast.CallExpr:
			if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
				// x.Error() 说明 x 实现了 error 接口
				if len(v.Args) == 0 && sel.Sel.Name == "Error" {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name != "_" {
						errVars[id.Name] = true
					}
				}
				// errors.Is(x, ...) / errors.As(x, ...) / errors.Unwrap(x)
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "errors" && len(v.Args) >= 1 {
					if sel.Sel.Name == "Is" || sel.Sel.Name == "As" || sel.Sel.Name == "Unwrap" {
						if id, ok := v.Args[0].(*ast.Ident); ok && id.Name != "_" {
							errVars[id.Name] = true
						}
					}
				}
			}
		case *ast.Ident:
			if v.Name != "_" && isTypeInfoError(v, info) {
				errVars[v.Name] = true
			}
		}
		return true
	})
}

func rootAssignIdent(expr ast.Expr) string {
	for expr != nil {
		switch v := expr.(type) {
		case *ast.Ident:
			if v.Name == "_" {
				return ""
			}
			return v.Name
		case *ast.SelectorExpr:
			expr = v.X
		case *ast.IndexExpr:
			expr = v.X
		case *ast.StarExpr:
			expr = v.X
		case *ast.ParenExpr:
			expr = v.X
		default:
			return ""
		}
	}
	return ""
}

func collectJSONEncoderVars(body *ast.BlockStmt, info *types.Info, encoders map[string]bool) {
	inspectNonNested(body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range v.Lhs {
				name := rootAssignIdent(lhs)
				if name == "" {
					continue
				}
				if i < len(v.Rhs) && isJSONEncoderExpr(v.Rhs[i], info, encoders) {
					encoders[name] = true
				}
			}
		case *ast.ValueSpec:
			for i, name := range v.Names {
				if name.Name == "_" {
					continue
				}
				if i < len(v.Values) && isJSONEncoderExpr(v.Values[i], info, encoders) {
					encoders[name.Name] = true
				}
			}
		}
		return true
	})
}

func isJSONEncoderExpr(expr ast.Expr, info *types.Info, encoders map[string]bool) bool {
	if expr == nil {
		return false
	}
	if id, ok := expr.(*ast.Ident); ok && encoders[id.Name] {
		return true
	}
	if info != nil {
		if t := info.TypeOf(expr); t != nil && strings.Contains(t.String(), "encoding/json.Encoder") {
			return true
		}
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "NewEncoder" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "json"
}

func collectTaintedVars(body *ast.BlockStmt, info *types.Info, errVars, taintedVars map[string]bool) {
	for {
		changed := false
		inspectNonNested(body, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.AssignStmt:
				for i, lhs := range v.Lhs {
					rootName := rootAssignIdent(lhs)
					if rootName == "" || taintedVars[rootName] {
						continue
					}
					var rhs ast.Expr
					if i < len(v.Rhs) {
						rhs = v.Rhs[i]
					} else if len(v.Rhs) == 1 {
						rhs = v.Rhs[0]
					}
					if rhs != nil && containsErrorTextExpr(rhs, info, errVars, taintedVars) {
						taintedVars[rootName] = true
						changed = true
					}
				}
			case *ast.ValueSpec:
				for i, name := range v.Names {
					if name.Name == "_" || taintedVars[name.Name] {
						continue
					}
					if i < len(v.Values) && containsErrorTextExpr(v.Values[i], info, errVars, taintedVars) {
						taintedVars[name.Name] = true
						changed = true
					}
				}
			case *ast.CallExpr:
				// buf.WriteString(err.Error()) / fmt.Fprintf(&buf, "%v", err)
				if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
					switch sel.Sel.Name {
					case "WriteString", "Write":
						if rootName := rootAssignIdent(sel.X); rootName != "" && !taintedVars[rootName] && len(v.Args) >= 1 {
							if containsErrorTextExpr(v.Args[0], info, errVars, taintedVars) {
								taintedVars[rootName] = true
								changed = true
							}
						}
					case "Fprintf", "Fprint", "Fprintln":
						if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "fmt" && len(v.Args) >= 2 {
							if dst := unwrapAddrIdent(v.Args[0]); dst != "" && !taintedVars[dst] {
								if callFormatsError(sel.Sel.Name, v.Args[1:], info, errVars, taintedVars) {
									taintedVars[dst] = true
									changed = true
								}
							}
						}
					}
				}
			}
			return true
		})
		if !changed {
			break
		}
	}
}

func unwrapAddrIdent(expr ast.Expr) string {
	switch v := expr.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.UnaryExpr:
		if v.Op == token.AND {
			if id, ok := v.X.(*ast.Ident); ok {
				return id.Name
			}
		}
	}
	return ""
}

func inspectNonNested(root ast.Node, fn func(ast.Node) bool) {
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if _, isLit := n.(*ast.FuncLit); isLit && n != root {
			return false
		}
		return fn(n)
	})
}

func (sc *funcScope) addViolation(pos token.Pos, msg string) {
	p := sc.fset.Position(pos)
	*sc.violations = append(*sc.violations, sc.rel+":"+strconv.Itoa(p.Line)+": "+msg)
}

func (sc *funcScope) inspectStmts(stmts []ast.Stmt, headerRisky bool) bool {
	risky := headerRisky
	for _, st := range stmts {
		risky = sc.inspectStmt(st, risky)
	}
	return risky
}

func (sc *funcScope) inspectStmt(st ast.Stmt, headerRisky bool) bool {
	if st == nil {
		return headerRisky
	}
	switch s := st.(type) {
	case *ast.BlockStmt:
		return sc.inspectStmts(s.List, headerRisky)
	case *ast.IfStmt:
		if s.Init != nil {
			sc.inspectStmt(s.Init, headerRisky)
		}
		sc.inspectExpr(s.Cond, headerRisky)
		bodyRisky := sc.inspectStmts(s.Body.List, headerRisky)
		if s.Else != nil {
			elseRisky := sc.inspectStmt(s.Else, headerRisky)
			return bodyRisky || elseRisky
		}
		return headerRisky || bodyRisky
	case *ast.SwitchStmt:
		if s.Init != nil {
			sc.inspectStmt(s.Init, headerRisky)
		}
		sc.inspectExpr(s.Tag, headerRisky)
		hasDefault := false
		anyRisky := false
		for _, clause := range s.Body.List {
			cc := clause.(*ast.CaseClause)
			if len(cc.List) == 0 {
				hasDefault = true
			}
			if sc.inspectCaseClause(cc, headerRisky) {
				anyRisky = true
			}
		}
		if hasDefault {
			return anyRisky
		}
		return headerRisky || anyRisky
	case *ast.TypeSwitchStmt:
		if s.Init != nil {
			sc.inspectStmt(s.Init, headerRisky)
		}
		sc.inspectStmt(s.Assign, headerRisky)
		hasDefault := false
		anyRisky := false
		for _, clause := range s.Body.List {
			cc := clause.(*ast.CaseClause)
			if len(cc.List) == 0 {
				hasDefault = true
			}
			if sc.inspectCaseClause(cc, headerRisky) {
				anyRisky = true
			}
		}
		if hasDefault {
			return anyRisky
		}
		return headerRisky || anyRisky
	case *ast.SelectStmt:
		hasDefault := false
		anyRisky := false
		for _, clause := range s.Body.List {
			cc := clause.(*ast.CommClause)
			if cc.Comm == nil {
				hasDefault = true
			} else {
				sc.inspectStmt(cc.Comm, headerRisky)
			}
			if sc.inspectStmts(cc.Body, headerRisky) {
				anyRisky = true
			}
		}
		if hasDefault {
			return anyRisky
		}
		return headerRisky || anyRisky
	case *ast.ForStmt:
		if s.Init != nil {
			sc.inspectStmt(s.Init, headerRisky)
		}
		sc.inspectExpr(s.Cond, headerRisky)
		if s.Post != nil {
			sc.inspectStmt(s.Post, headerRisky)
		}
		bodyRisky := sc.inspectStmts(s.Body.List, headerRisky)
		return headerRisky || bodyRisky
	case *ast.RangeStmt:
		sc.inspectExpr(s.X, headerRisky)
		bodyRisky := sc.inspectStmts(s.Body.List, headerRisky)
		return headerRisky || bodyRisky
	case *ast.DeferStmt:
		sc.inspectExpr(s.Call, headerRisky)
		return headerRisky
	case *ast.GoStmt:
		sc.inspectExpr(s.Call, headerRisky)
		return headerRisky
	case *ast.ReturnStmt:
		for _, expr := range s.Results {
			sc.inspectExpr(expr, headerRisky)
		}
		return false
	case *ast.ExprStmt:
		if nextRisky, changed := sc.checkWriteHeader(s.X); changed {
			sc.inspectExpr(s.X, headerRisky)
			return nextRisky
		}
		sc.inspectExpr(s.X, headerRisky)
		return headerRisky
	case *ast.AssignStmt:
		for _, expr := range s.Rhs {
			sc.inspectExpr(expr, headerRisky)
		}
		return headerRisky
	case *ast.DeclStmt:
		if gd, ok := s.Decl.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, expr := range vs.Values {
						sc.inspectExpr(expr, headerRisky)
					}
				}
			}
		}
		return headerRisky
	case *ast.LabeledStmt:
		return sc.inspectStmt(s.Stmt, headerRisky)
	default:
		inspectNonNested(st, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				sc.checkCall(call, headerRisky)
			} else if lit, ok := n.(*ast.FuncLit); ok {
				checkFuncBody(sc.fset, sc.rel, sc.info, lit.Type, lit.Body, sc.errVars, sc.taintedVars, sc.jsonEncoderVars, sc.violations)
			}
			return true
		})
		return headerRisky
	}
}

func (sc *funcScope) inspectCaseClause(cc *ast.CaseClause, headerRisky bool) bool {
	has5xxCase := false
	for _, expr := range cc.List {
		sc.inspectExpr(expr, headerRisky)
		if is5xxStatusExpr(expr) {
			has5xxCase = true
		}
	}
	if has5xxCase && containsHTTPResponseCall(cc.Body) && sc.stmtsContainErrorText(cc.Body) {
		sc.addViolation(cc.Pos(), "5xx switch case formats raw error while writing HTTP response (use httperr.Write5xx)")
	}
	return sc.inspectStmts(cc.Body, headerRisky)
}

func (sc *funcScope) checkWriteHeader(expr ast.Expr) (nextRisky bool, changed bool) {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false, false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "WriteHeader" {
		return false, false
	}
	statusExpr := call.Args[0]
	if isKnownNon5xxStatusExpr(statusExpr) {
		return false, true
	}
	return true, true
}

func (sc *funcScope) inspectExpr(expr ast.Expr, headerRisky bool) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if lit, ok := n.(*ast.FuncLit); ok {
			checkFuncBody(sc.fset, sc.rel, sc.info, lit.Type, lit.Body, sc.errVars, sc.taintedVars, sc.jsonEncoderVars, sc.violations)
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			sc.checkCall(call, headerRisky)
		}
		return true
	})
}

func (sc *funcScope) checkCall(call *ast.CallExpr, headerRisky bool) {
	// 1. 禁止绕过 httperr 调用 InternalServerError / NewInternalServerError
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if (sel.Sel.Name == "InternalServerError" || sel.Sel.Name == "NewInternalServerError") && len(call.Args) >= 1 {
			sc.addViolation(call.Pos(), sel.Sel.Name+" bypasses httperr redaction (use httperr.WriteInternal or httperr.Write5xx)")
			return
		}
	}

	// 2. PocketBase e.Error(status, msg, errData...) 与 router.NewApiError(status, msg, errData...)
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Error" || sel.Sel.Name == "NewApiError") && len(call.Args) >= 2 {
		pkgIdent, isPkg := sel.X.(*ast.Ident)
		if !(sel.Sel.Name == "Error" && isPkg && pkgIdent.Name == "http") && !isLoggerErrorCall(sel, call.Args[0], sc.info) {
			statusArg := call.Args[0]
			if is5xxStatusExpr(statusArg) {
				sc.addViolation(call.Pos(), "5xx "+sel.Sel.Name+" bypasses httperr redaction (use httperr.Write5xx)")
				return
			}
			if !isKnownNon5xxStatusExpr(statusArg) {
				msgLeaks := containsErrorTextExpr(call.Args[1], sc.info, sc.errVars, sc.taintedVars)
				errArgLeaks := len(call.Args) >= 3 && !isNilIdent(call.Args[2]) &&
					(isErrorExpr(call.Args[2], sc.info, sc.errVars) || containsErrorTextExpr(call.Args[2], sc.info, sc.errVars, sc.taintedVars))
				if msgLeaks || errArgLeaks {
					sc.addViolation(call.Pos(), "dynamic-status "+sel.Sel.Name+" passes error to client/logs (use httperr.Write5xx)")
					return
				}
			}
			return
		}
	}

	// 3. e.String(status, body) / e.HTML(status, html) / e.JSON(status, body)
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && len(call.Args) >= 2 {
		switch sel.Sel.Name {
		case "String", "HTML", "JSON":
			if (is5xxStatusExpr(call.Args[0]) || !isKnownNon5xxStatusExpr(call.Args[0])) &&
				containsErrorTextExpr(call.Args[1], sc.info, sc.errVars, sc.taintedVars) {
				sc.addViolation(call.Pos(), "5xx or dynamic-status "+sel.Sel.Name+" response passes raw error text (use httperr.Write5xx)")
				return
			}
		case "Blob":
			if len(call.Args) >= 3 &&
				(is5xxStatusExpr(call.Args[0]) || !isKnownNon5xxStatusExpr(call.Args[0])) &&
				containsErrorTextExpr(call.Args[2], sc.info, sc.errVars, sc.taintedVars) {
				sc.addViolation(call.Pos(), "5xx or dynamic-status Blob response passes raw error text (use httperr.Write5xx)")
				return
			}
		}
	}

	// 4. writeJSON(w, status, body)
	if ident, ok := call.Fun.(*ast.Ident); ok && ident.Name == "writeJSON" && len(call.Args) >= 3 {
		if (is5xxStatusExpr(call.Args[1]) || !isKnownNon5xxStatusExpr(call.Args[1])) &&
			containsErrorTextExpr(call.Args[2], sc.info, sc.errVars, sc.taintedVars) {
			sc.addViolation(call.Pos(), "5xx or dynamic-status writeJSON passes raw error text")
			return
		}
	}

	// 5. http.Error(w, msg, status)
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Error" && len(call.Args) == 3 {
		if pkgIdent, ok := sel.X.(*ast.Ident); ok && pkgIdent.Name == "http" {
			if (is5xxStatusExpr(call.Args[2]) || !isKnownNon5xxStatusExpr(call.Args[2])) &&
				containsErrorTextExpr(call.Args[1], sc.info, sc.errVars, sc.taintedVars) {
				sc.addViolation(call.Pos(), "5xx or dynamic-status http.Error passes raw error text")
				return
			}
		}
	}

	// 6. WriteHeader(5xx/dynamic) 之后直接向 ResponseWriter 写入错误文本
	if headerRisky {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			switch sel.Sel.Name {
			case "Write":
				if len(call.Args) == 1 && containsErrorTextExpr(call.Args[0], sc.info, sc.errVars, sc.taintedVars) {
					sc.addViolation(call.Pos(), "5xx or dynamic-status WriteHeader followed by Write with raw error text")
					return
				}
			case "WriteString":
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "io" && len(call.Args) == 2 &&
					containsErrorTextExpr(call.Args[1], sc.info, sc.errVars, sc.taintedVars) {
					sc.addViolation(call.Pos(), "5xx or dynamic-status WriteHeader followed by io.WriteString with raw error text")
					return
				}
			case "Fprint", "Fprintln", "Fprintf":
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "fmt" && len(call.Args) >= 2 &&
					callFormatsError(sel.Sel.Name, call.Args[1:], sc.info, sc.errVars, sc.taintedVars) {
					sc.addViolation(call.Pos(), "5xx or dynamic-status WriteHeader followed by fmt."+sel.Sel.Name+" with raw error text")
					return
				}
			case "Encode":
				if len(call.Args) == 1 && isJSONEncoderExpr(sel.X, sc.info, sc.jsonEncoderVars) &&
					containsErrorTextExpr(call.Args[0], sc.info, sc.errVars, sc.taintedVars) {
					sc.addViolation(call.Pos(), "5xx or dynamic-status WriteHeader followed by json.Encoder.Encode with raw error text")
					return
				}
			}
		}
	}
}

func (sc *funcScope) stmtsContainErrorText(stmts []ast.Stmt) bool {
	for _, st := range stmts {
		if containsErrorTextExpr(st, sc.info, sc.errVars, sc.taintedVars) {
			return true
		}
	}
	return false
}

func isNilIdent(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "nil"
}

func isLoggerErrorCall(sel *ast.SelectorExpr, firstArg ast.Expr, info *types.Info) bool {
	if sel.Sel.Name != "Error" {
		return false
	}
	// slog.Logger.Error(msg string, args ...any) 首参是字符串，而 e.Error(status int, msg string, errData any) 首参是状态码整数。
	if lit, ok := firstArg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		return true
	}
	if info != nil {
		if t := info.TypeOf(firstArg); t != nil {
			if basic, ok := t.Underlying().(*types.Basic); ok && (basic.Info()&types.IsString) != 0 {
				return true
			}
		}
		if rt := info.TypeOf(sel.X); rt != nil && strings.Contains(rt.String(), "slog.Logger") {
			return true
		}
	}
	return false
}

func isASTErrorType(expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "error"
}

func isErrorConstructorExpr(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	return (pkg.Name == "errors" && (sel.Sel.Name == "New" || sel.Sel.Name == "Join")) ||
		(pkg.Name == "fmt" && sel.Sel.Name == "Errorf")
}

func isTypeInfoError(expr ast.Expr, info *types.Info) bool {
	if info == nil || expr == nil {
		return false
	}
	t := info.TypeOf(expr)
	if t == nil {
		return false
	}
	if basic, ok := t.(*types.Basic); ok && basic.Kind() == types.Invalid {
		return false
	}
	if t == types.Typ[types.UntypedNil] {
		return false
	}
	return types.Implements(t, errorInterfaceType) || types.Implements(types.NewPointer(t), errorInterfaceType)
}

func hasKnownNonErrorType(expr ast.Expr, info *types.Info) bool {
	if info == nil || expr == nil {
		return false
	}
	t := info.TypeOf(expr)
	if t == nil {
		return false
	}
	if basic, ok := t.(*types.Basic); ok && basic.Kind() == types.Invalid {
		return false
	}
	return !types.Implements(t, errorInterfaceType) && !types.Implements(types.NewPointer(t), errorInterfaceType)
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

func containsErrorTextExpr(node ast.Node, info *types.Info, errVars, taintedVars map[string]bool) bool {
	if node == nil {
		return false
	}
	found := false
	inspectNonNested(node, func(n ast.Node) bool {
		if found {
			return false
		}
		if id, ok := n.(*ast.Ident); ok && taintedVars[id.Name] {
			found = true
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
			case "Sprint", "Sprintln", "Sprintf":
				if callFormatsError(sel.Sel.Name, call.Args, info, errVars, taintedVars) {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func callFormatsError(fnName string, args []ast.Expr, info *types.Info, errVars, taintedVars map[string]bool) bool {
	switch fnName {
	case "Sprint", "Sprintln", "Fprint", "Fprintln":
		for _, arg := range args {
			if isErrorExpr(arg, info, errVars) || containsErrorTextExpr(arg, info, errVars, taintedVars) {
				return true
			}
		}
	case "Sprintf", "Fprintf":
		if len(args) >= 2 {
			if lit, ok := args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING &&
				(strings.Contains(lit.Value, "%v") || strings.Contains(lit.Value, "%+v") || strings.Contains(lit.Value, "%#v") || strings.Contains(lit.Value, "%s") || strings.Contains(lit.Value, "%q") || strings.Contains(lit.Value, "%w")) {
				for _, arg := range args[1:] {
					if isErrorExpr(arg, info, errVars) || containsErrorTextExpr(arg, info, errVars, taintedVars) {
						return true
					}
				}
			}
		}
	}
	return false
}

func isErrorExpr(expr ast.Expr, info *types.Info, errVars map[string]bool) bool {
	if expr == nil {
		return false
	}
	if isTypeInfoError(expr, info) {
		return true
	}
	if hasKnownNonErrorType(expr, info) {
		return false
	}
	switch v := expr.(type) {
	case *ast.Ident:
		if errVars[v.Name] {
			return true
		}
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
		inspectNonNested(st, func(n ast.Node) bool {
			if found {
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				switch sel.Sel.Name {
				case "JSON", "String", "HTML", "Blob", "Error", "NewApiError", "Write", "WriteString":
					if len(call.Args) >= 1 {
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
