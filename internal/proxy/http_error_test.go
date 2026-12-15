package proxy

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

func TestWriteProxyErrorHides5xxInternalDetails(t *testing.T) {
	var logBuf bytes.Buffer
	svc := &Service{
		logger: slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}

	const sentinel = "RAW_PROXY_INTERNAL_SENTINEL_4444"
	cases := []struct {
		name       string
		err        error
		wantStatus int
	}{
		{"internal_500", errors.New(sentinel), http.StatusInternalServerError},
		{"upstream_502", fmt.Errorf("%w: %s", ErrUpstream, sentinel), http.StatusBadGateway},
		{"console_503", fmt.Errorf("%w: %s", ErrConsoleUnavailable, sentinel), http.StatusServiceUnavailable},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			e := &core.RequestEvent{}
			e.Request = httptest.NewRequest(http.MethodGet, "/api/proxy/instances/i1/sources", nil)
			e.Response = rec

			if err := svc.writeError(e, tc.err); err != nil {
				t.Fatalf("writeError: %v", err)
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
