package mihomo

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

func TestWriteMihomoErrorHides5xxInternalDetails(t *testing.T) {
	t.Parallel()
	var logBuf bytes.Buffer
	svc := &Service{
		logger: slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}

	const sentinel = "RAW_MIHOMO_INTERNAL_SENTINEL_5555"
	for _, tc := range []struct {
		name       string
		err        error
		wantStatus int
	}{
		{"internal_500", errors.New(sentinel), http.StatusInternalServerError},
		{"gateway_502", fmt.Errorf("%w: %s", ErrGatewayUpstream, sentinel), http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			e := &core.RequestEvent{}
			e.Request = httptest.NewRequest(http.MethodGet, "/api/mihomo/instances", nil)
			e.Response = rec

			if err := svc.writeMihomoError(e, tc.err); err != nil {
				t.Fatalf("writeMihomoError: %v", err)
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
