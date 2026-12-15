package managed

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
