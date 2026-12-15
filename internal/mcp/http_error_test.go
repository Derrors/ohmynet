package mcp

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestWriteMCPErrorHides5xxInternalDetails(t *testing.T) {
	var logBuf bytes.Buffer
	svc := &Service{
		logger: slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}

	const sentinel = "RAW_MCP_INTERNAL_SENTINEL_1010"
	for _, tc := range []struct {
		name       string
		err        error
		wantStatus int
	}{
		{"internal_500", errors.New(sentinel), http.StatusInternalServerError},
		{"unavailable_503", fmt.Errorf("%w: %s", ErrReaderUnavailable, sentinel), http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			e := &core.RequestEvent{}
			e.Request = httptest.NewRequest(http.MethodPost, "/api/mcp/tools", nil)
			e.Response = rec

			if err := svc.writeMCPError(e, tc.err); err != nil {
				t.Fatalf("writeMCPError: %v", err)
			}
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if strings.Contains(rec.Body.String(), sentinel) {
				t.Fatalf("5xx response leaked internal error: %s", rec.Body.String())
			}
		})
	}
}
