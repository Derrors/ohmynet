package audit_test

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
)

type failingRecorder struct {
	err error
}

func (f failingRecorder) Record(context.Context, audit.Event) error {
	return f.err
}

func TestRecordOrWarnLogsRedactedWarnWithoutDetailPlaintext(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	rec := failingRecorder{
		err: errors.New("save failed: https://user:SUPER_SECRET_PASS@sub.example.com/path?token=RAW_TOKEN_999"),
	}
	audit.RecordOrWarn(context.Background(), rec, logger, audit.Event{
		Actor:  "admin",
		Action: "secret.create",
		Target: "sec-1",
		Result: audit.ResultOK,
		Detail: map[string]any{
			"sensitive_field": "DETAIL_PLAINTEXT_SENTINEL_12345",
		},
	})

	out := buf.String()
	if !strings.Contains(out, "level=WARN") {
		t.Fatalf("expected WARN log entry, got: %s", out)
	}
	if !strings.Contains(out, "action=secret.create") || !strings.Contains(out, "actor=admin") {
		t.Fatalf("expected action and actor in WARN log, got: %s", out)
	}
	for _, forbidden := range []string{
		"DETAIL_PLAINTEXT_SENTINEL_12345",
		"SUPER_SECRET_PASS",
		"RAW_TOKEN_999",
	} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("WARN log must not leak %q: %s", forbidden, out)
		}
	}
}

func TestRecordOrWarnNilRecorderNoOp(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	audit.RecordOrWarn(context.Background(), nil, logger, audit.Event{
		Actor:  "admin",
		Action: "noop.test",
		Result: audit.ResultOK,
	})
	var typedNil *audit.Service
	audit.RecordOrWarn(context.Background(), typedNil, logger, audit.Event{
		Actor:  "admin",
		Action: "noop.typed_nil",
		Result: audit.ResultOK,
	})
	if buf.Len() != 0 {
		t.Fatalf("expected no log output when recorder is nil, got: %s", buf.String())
	}
}

func TestRecordMissingCollectionReturnsContextualErrorAndWarns(t *testing.T) {
	app := pbtest.NewApp(t)
	col, err := app.FindCollectionByNameOrId(collections.CollectionAuditLogs)
	if err != nil {
		t.Fatalf("find audit_logs: %v", err)
	}
	if err := app.Delete(col); err != nil {
		t.Fatalf("delete audit_logs collection: %v", err)
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	svc := audit.NewService(app, logger)

	err = svc.Record(context.Background(), audit.Event{
		Actor:  "admin",
		Action: "test.missing_col",
		Result: audit.ResultOK,
		Detail: map[string]any{"secret": "DO_NOT_LOG_DETAIL"},
	})
	if err == nil || !strings.Contains(err.Error(), "find audit_logs collection") || !strings.Contains(err.Error(), "test.missing_col") {
		t.Fatalf("expected contextual collection-lookup error, got: %v", err)
	}

	audit.RecordOrWarn(context.Background(), svc, logger, audit.Event{
		Actor:  "admin",
		Action: "test.missing_col",
		Result: audit.ResultOK,
		Detail: map[string]any{"secret": "DO_NOT_LOG_DETAIL"},
	})
	out := buf.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "test.missing_col") {
		t.Fatalf("expected WARN with action in log, got: %s", out)
	}
	if strings.Contains(out, "DO_NOT_LOG_DETAIL") {
		t.Fatalf("WARN log must not leak event detail: %s", out)
	}
}

func TestNoIgnoredAuditRecordOrDuplicateHelpersGuard(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	const auditImportPath = `"github.com/Derrors/ohmynet/internal/core/audit"`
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
			file, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				return parseErr
			}

			importsAudit := file.Name.Name == "audit"
			for _, imp := range file.Imports {
				if imp.Path.Value == auditImportPath {
					importsAudit = true
					break
				}
			}
			if !importsAudit {
				return nil
			}

			rel, _ := filepath.Rel(repoRoot, path)
			violations = append(violations, checkAuditFile(fset, file, rel)...)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", base, err)
		}
	}

	if len(violations) > 0 {
		t.Fatalf("audit error-handling guard found %d violation(s):\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

func TestAuditGuardCatchesDeferGoAndMethodValueForms(t *testing.T) {
	const src = `package demo

import (
	"context"
	"github.com/Derrors/ohmynet/internal/core/audit"
)

func bad(ctx context.Context, rec audit.Recorder, svc *audit.Service, ev audit.Event, run func(func(context.Context, audit.Event) error)) {
	rec.Record(ctx, ev)
	_ = rec.Record(ctx, ev)
	defer rec.Record(ctx, ev)
	go rec.Record(ctx, ev)
	fn := rec.Record
	_ = fn(ctx, ev)
	run(svc.Record)
	mexpr := (*audit.Service).Record
	_ = mexpr(svc, ctx, ev)
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "bad.go", src, 0)
	if err != nil {
		t.Fatalf("parse snippet: %v", err)
	}
	got := checkAuditFile(fset, file, "bad.go")
	joined := strings.Join(got, "\n")
	for _, wantSubstr := range []string{
		"ignored return value",
		"blank-discarded return value",
		"deferred audit Record call",
		"goroutine audit Record call",
		"method value/expression",
	} {
		if !strings.Contains(joined, wantSubstr) {
			t.Fatalf("expected guard to report %q, got:\n%s", wantSubstr, joined)
		}
	}
	if len(got) < 7 {
		t.Fatalf("expected at least 7 violations for snippet, got %d:\n%s", len(got), joined)
	}
}

func checkAuditFile(fset *token.FileSet, file *ast.File, rel string) []string {
	var violations []string

	// 记录作为 CallExpr.Fun 直接调用的 SelectorExpr，便于识别未直接调用的方法值/方法表达式。
	calledSelectors := make(map[*ast.SelectorExpr]bool)
	ast.Inspect(file, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := unwrapParens(call.Fun).(*ast.SelectorExpr); ok {
				calledSelectors[sel] = true
			}
		}
		return true
	})

	// 收集函数/方法参数中类型为 PocketBase *core.RecordEvent / *core.RecordRequestEvent 的标识符，
	// 避免把合法的 e.Record（PocketBase 事件字段）误判为 audit.Recorder.Record 方法值。
	pbEventIdents := collectPBRecordEventIdents(file)

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncDecl:
			if node.Name.Name == "recordAudit" {
				pos := fset.Position(node.Pos())
				violations = append(violations, rel+":"+itoa(pos.Line)+": duplicate helper func recordAudit (use audit.RecordOrWarn)")
			}
		case *ast.ExprStmt:
			if isAuditRecordCall(node.X) {
				pos := fset.Position(node.Pos())
				violations = append(violations, rel+":"+itoa(pos.Line)+": ignored return value from audit Record call")
			}
		case *ast.DeferStmt:
			if isAuditRecordCall(node.Call) {
				pos := fset.Position(node.Pos())
				violations = append(violations, rel+":"+itoa(pos.Line)+": deferred audit Record call discards return error (use audit.RecordOrWarn)")
			}
		case *ast.GoStmt:
			if isAuditRecordCall(node.Call) {
				pos := fset.Position(node.Pos())
				violations = append(violations, rel+":"+itoa(pos.Line)+": goroutine audit Record call discards return error (use audit.RecordOrWarn)")
			}
		case *ast.AssignStmt:
			if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
				if ident, ok := node.Lhs[0].(*ast.Ident); ok && ident.Name == "_" && isAuditRecordCall(node.Rhs[0]) {
					pos := fset.Position(node.Pos())
					violations = append(violations, rel+":"+itoa(pos.Line)+": blank-discarded return value from audit Record call")
				}
			}
		case *ast.SelectorExpr:
			if node.Sel.Name != "Record" || calledSelectors[node] {
				return true
			}
			if isAllowedNonCallRecordSelector(node, pbEventIdents) {
				return true
			}
			pos := fset.Position(node.Pos())
			violations = append(violations, rel+":"+itoa(pos.Line)+": audit Record method value/expression is forbidden (call audit.RecordOrWarn directly)")
		}
		return true
	})
	return violations
}

func unwrapParens(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

func isAuditRecordCall(expr ast.Expr) bool {
	call, ok := unwrapParens(expr).(*ast.CallExpr)
	if !ok || (len(call.Args) != 2 && len(call.Args) != 3) {
		return false
	}
	sel, ok := unwrapParens(call.Fun).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Record" {
		return false
	}
	// 3 参数仅限方法表达式 (*audit.Service).Record(svc, ctx, ev) / audit.Recorder.Record(rec, ctx, ev)
	if len(call.Args) == 3 {
		return isAuditMethodExprReceiver(sel.X)
	}
	return true
}

func isAuditMethodExprReceiver(x ast.Expr) bool {
	switch v := unwrapParens(x).(type) {
	case *ast.StarExpr:
		return isAuditMethodExprReceiver(v.X)
	case *ast.SelectorExpr:
		return v.Sel.Name == "Service" || v.Sel.Name == "Recorder"
	case *ast.Ident:
		return v.Name == "Service" || v.Name == "Recorder"
	default:
		return false
	}
}

func collectPBRecordEventIdents(file *ast.File) map[string]bool {
	out := make(map[string]bool)
	addFields := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			if isPBRecordEventType(f.Type) {
				for _, name := range f.Names {
					out[name.Name] = true
				}
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch fn := n.(type) {
		case *ast.FuncDecl:
			addFields(fn.Type.Params)
		case *ast.FuncLit:
			addFields(fn.Type.Params)
		}
		return true
	})
	return out
}

func isPBRecordEventType(expr ast.Expr) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	return strings.HasSuffix(sel.Sel.Name, "RecordEvent") || strings.HasSuffix(sel.Sel.Name, "RecordRequestEvent")
}

func isAllowedNonCallRecordSelector(sel *ast.SelectorExpr, pbEventIdents map[string]bool) bool {
	switch x := unwrapParens(sel.X).(type) {
	case *ast.Ident:
		// 包级类型引用：core.Record / provider.Record
		if x.Name == "core" || x.Name == "provider" {
			return true
		}
		// PocketBase 事件对象的 Record 字段：e.Record
		if pbEventIdents[x.Name] {
			return true
		}
	case *ast.SelectorExpr:
		// 外部 API 结构体字段，例如 resp.DomainRecords.Record
		if x.Sel.Name == "DomainRecords" {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}
