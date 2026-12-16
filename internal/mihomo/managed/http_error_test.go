package managed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/httperr"
	"github.com/Derrors/ohmynet/internal/core/reconcile"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestWriteManagedErrorHides500InternalDetails(t *testing.T) {
	var logBuf bytes.Buffer
	svc := &Service{
		logger: slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}

	const sentinel = "RAW_MANAGED_INTERNAL_SENTINEL_6666"
	rec := httptest.NewRecorder()
	e := &core.RequestEvent{}
	e.Request = httptest.NewRequest(http.MethodGet, "/api/mihomo/managed/status", nil)
	e.Response = rec

	if err := svc.writeError(e, errors.New(sentinel)); err != nil {
		t.Fatalf("writeError: %v", err)
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), sentinel) {
		t.Fatalf("500 response leaked internal error: %s", rec.Body.String())
	}
	if !strings.Contains(logBuf.String(), sentinel) {
		t.Fatalf("expected server log to record error, got: %s", logBuf.String())
	}
}

type failingManagedReconcileModule struct {
	applyErr  error
	revertErr error
}

func (f failingManagedReconcileModule) Name() string { return "managed_diag_test" }
func (f failingManagedReconcileModule) ApplyChange(context.Context, reconcile.Change) error {
	return f.applyErr
}
func (f failingManagedReconcileModule) RevertChange(context.Context, reconcile.Change) error {
	return f.revertErr
}

func TestManaged5xxExtraDiagnosticFieldsRedacted(t *testing.T) {
	const (
		credPass  = "MANAGED_CRED_PASS_9001"
		credToken = "MANAGED_CRED_TOK_9002"
	)
	rawErr := reconcile.WrapCodedError(
		fmt.Errorf("%w: controller https://admin:%s@192.0.2.10:9090/configs?token=%s rejected", ErrVerifyFailed, credPass, credToken),
		ErrCodeManualRollbackReadFailed,
		map[string]any{
			"snapshot_id": "snap-1",
			"error":       fmt.Sprintf("read failed https://admin:%s@192.0.2.10:9090/file?secret=%s", credPass, credToken),
		},
	)
	rbErr := reconcile.WrapCodedError(
		fmt.Errorf("%w: revert https://u:%s@192.0.2.10:9090/revert?token=%s failed", ErrManualRollbackRequired, credPass, credToken),
		ErrCodeManualRollbackReadFailed,
		map[string]any{
			"snapshot_id": "snap-1",
			"error":       fmt.Sprintf("revert err https://u:%s@192.0.2.10:9090/?token=%s", credPass, credToken),
		},
	)

	exec := reconcile.NewExecutor(nil)
	if err := exec.Register(failingManagedReconcileModule{applyErr: rawErr, revertErr: rbErr}); err != nil {
		t.Fatal(err)
	}
	res, err := exec.Execute(context.Background(), "admin", &reconcile.Plan{
		ID:     "plan-managed-5xx",
		Source: "mihomo_managed",
		Changes: []reconcile.Change{
			{Module: "managed_diag_test", Target: "inst-1", Op: reconcile.OpUpdate, Reversible: true},
		},
	})
	if err == nil || res == nil {
		t.Fatalf("expected reconcile failure with result, got res=%+v err=%v", res, err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	extra := map[string]any{"result": res}
	if code, params, ok := reconcile.ExtractCodedError(err); ok {
		extra["error_code"] = code
		if len(params) > 0 {
			extra["error_params"] = params
		}
	}

	rec := httptest.NewRecorder()
	e := &core.RequestEvent{}
	e.Request = httptest.NewRequest(http.MethodPost, "/api/mihomo/instances/i1/managed/apply", nil)
	e.Response = rec

	if wErr := httperr.Write5xx(e, logger, http.StatusBadGateway, httperr.CodeBadGateway, "mihomo configuration verification failed", err, extra); wErr != nil {
		t.Fatalf("Write5xx: %v", wErr)
	}
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, secretVal := range []string{credPass, credToken} {
		if strings.Contains(body, secretVal) {
			t.Fatalf("managed 5xx extra response leaked credential %q: %s", secretVal, body)
		}
	}

	var parsed map[string]any
	if uErr := json.Unmarshal(rec.Body.Bytes(), &parsed); uErr != nil {
		t.Fatalf("unmarshal 502 body: %v", uErr)
	}
	if parsed["message"] != "mihomo configuration verification failed" || parsed["error"] != "mihomo configuration verification failed" {
		t.Fatalf("expected generic top-level message, got %#v", parsed)
	}
	if parsed["error_code"] != ErrCodeManualRollbackReadFailed {
		t.Fatalf("expected structured error_code preserved, got %#v", parsed["error_code"])
	}
	if len(res.Steps) != 1 || res.Steps[0].Error == "" || res.Steps[0].RollbackError == "" || len(res.ManualActions) != 1 || res.ManualActions[0].Reason == "" {
		t.Fatalf("expected structured diagnostic fields preserved, got %+v", res)
	}
}
