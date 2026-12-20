package traffic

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

func TestHTTP5xxResponsesHideInternalErrors(t *testing.T) {
	t.Parallel()
	var logBuf bytes.Buffer
	svc := &Service{
		logger: slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}

	const sentinel = "RAW_SQLITE_INTERNAL_SENTINEL_12345"
	rec := httptest.NewRecorder()
	e := &core.RequestEvent{}
	e.Request = httptest.NewRequest(http.MethodGet, "/api/traffic/inbound/summary", nil)
	e.Response = rec

	if err := svc.writeInboundQueryError(e, errors.New(sentinel+" token=SECRET_TOK")); err != nil {
		t.Fatalf("writeInboundQueryError: %v", err)
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), sentinel) || strings.Contains(rec.Body.String(), "SECRET_TOK") {
		t.Fatalf("500 response leaked internal error: %s", rec.Body.String())
	}
	if !strings.Contains(logBuf.String(), sentinel) {
		t.Fatalf("expected server log to record diagnostic message, got: %s", logBuf.String())
	}
	if strings.Contains(logBuf.String(), "SECRET_TOK") {
		t.Fatalf("server log must redact secret token: %s", logBuf.String())
	}
}
