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
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/migrations"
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
	col, err := app.FindCollectionByNameOrId(migrations.CollectionAuditLogs)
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
				case *ast.AssignStmt:
					if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
						if ident, ok := node.Lhs[0].(*ast.Ident); ok && ident.Name == "_" && isAuditRecordCall(node.Rhs[0]) {
							pos := fset.Position(node.Pos())
							violations = append(violations, rel+":"+itoa(pos.Line)+": blank-discarded return value from audit Record call")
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
		t.Fatalf("audit error-handling guard found %d violation(s):\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

func isAuditRecordCall(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Record" {
		return false
	}
	return true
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
