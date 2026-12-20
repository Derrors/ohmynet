package exposure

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
	"github.com/Derrors/ohmynet/internal/mihomo/managedspec"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestWriteExposureErrorHides500InternalDetails(t *testing.T) {
	t.Parallel()
	var logBuf bytes.Buffer
	svc := &Service{
		logger: slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}

	const sentinel = "RAW_EXPOSURE_INTERNAL_SENTINEL_9999"
	rec := httptest.NewRecorder()
	e := &core.RequestEvent{}
	e.Request = httptest.NewRequest(http.MethodPost, "/api/exposures", nil)
	e.Response = rec

	if err := svc.writeExposureError(e, errors.New(sentinel)); err != nil {
		t.Fatalf("writeExposureError: %v", err)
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

type failingExposureOrphanApplier struct {
	applyErr  error
	revertErr error
}

func (f failingExposureOrphanApplier) Name() string { return "exposure_diag_test" }
func (f failingExposureOrphanApplier) ApplyChange(context.Context, reconcile.Change) error {
	return f.applyErr
}
func (f failingExposureOrphanApplier) RevertChange(context.Context, reconcile.Change) error {
	return f.revertErr
}

func TestExposure5xxExtraDiagnosticFieldsRedacted(t *testing.T) {
	t.Parallel()
	const (
		credPass  = "EXPOSURE_CRED_PASS_8801"
		credToken = "EXPOSURE_CRED_TOK_8802"
	)

	// 1. mihomo 同步错误写入 ExposureDTO.StatusDetail.MihomoSyncError 前自动脱敏
	syncErr := extractMihomoSyncError(&managedspec.OwnerSyncResult{
		Instances: []managedspec.OwnerSyncInstanceResult{{
			InstanceName: "main-mihomo",
			ApplyError:   fmt.Sprintf("reload https://admin:%s@192.0.2.30:9090/configs?token=%s failed", credPass, credToken),
		}},
	}, nil)
	for _, secretVal := range []string{credPass, credToken} {
		if strings.Contains(syncErr, secretVal) {
			t.Fatalf("extractMihomoSyncError leaked credential %q: %s", secretVal, syncErr)
		}
	}
	if !strings.Contains(syncErr, "main-mihomo") {
		t.Fatalf("expected instance diagnostic context preserved, got: %s", syncErr)
	}

	// 2. 孤儿清理 / Reconcile 5xx extra.result 中步骤错误、回滚错误与 ManualAction 原因均已脱敏且顶层保持通用文案
	exec := reconcile.NewExecutor(nil)
	if err := exec.Register(failingExposureOrphanApplier{
		applyErr:  fmt.Errorf("delete https://u:%s@192.0.2.31/api?token=%s failed", credPass, credToken),
		revertErr: fmt.Errorf("revert https://u:%s@192.0.2.31/api?secret=%s failed", credPass, credToken),
	}); err != nil {
		t.Fatal(err)
	}
	res, err := exec.Execute(context.Background(), "admin", &reconcile.Plan{
		ID:     "plan-orphan-5xx",
		Source: "exposure:orphan",
		Changes: []reconcile.Change{
			{Module: "exposure_diag_test", Target: "dns:example.com", Op: reconcile.OpDelete, Reversible: true},
		},
	})
	if err == nil || res == nil {
		t.Fatalf("expected reconcile error with result, got res=%+v err=%v", res, err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	rec := httptest.NewRecorder()
	e := &core.RequestEvent{}
	e.Request = httptest.NewRequest(http.MethodPost, "/api/exposures/orphans/plan-1/apply", nil)
	e.Response = rec

	if wErr := httperr.Write5xx(e, logger, http.StatusInternalServerError, httperr.CodeInternalError, "orphan cleanup failed", err, map[string]any{
		"result": res,
	}); wErr != nil {
		t.Fatalf("Write5xx: %v", wErr)
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, secretVal := range []string{credPass, credToken} {
		if strings.Contains(body, secretVal) {
			t.Fatalf("exposure 5xx extra response leaked credential %q: %s", secretVal, body)
		}
	}
	var parsed map[string]any
	if uErr := json.Unmarshal(rec.Body.Bytes(), &parsed); uErr != nil {
		t.Fatalf("unmarshal 500 body: %v", uErr)
	}
	if parsed["message"] != "orphan cleanup failed" || parsed["error"] != "orphan cleanup failed" {
		t.Fatalf("expected generic top-level message, got %#v", parsed)
	}
	if len(res.Steps) != 1 || res.Steps[0].Error == "" || res.Steps[0].RollbackError == "" || len(res.ManualActions) != 1 {
		t.Fatalf("expected diagnostic fields preserved, got %+v", res)
	}
}
