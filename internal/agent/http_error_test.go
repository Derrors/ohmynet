package agent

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

func TestMapAgentHTTPErrorHides5xxInternalDetails(t *testing.T) {
	var logBuf bytes.Buffer
	svc := &Service{
		logger: slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}

	const sentinel = "RAW_AGENT_INTERNAL_SENTINEL_9876"
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{
			name:       "auth_failed_502",
			err:        fmt.Errorf("%w: %s", ErrAuthFailed, sentinel),
			wantStatus: http.StatusBadGateway,
			wantCode:   "auth_failed",
		},
		{
			name:       "unreachable_502",
			err:        fmt.Errorf("%w: %s", ErrUnreachable, sentinel),
			wantStatus: http.StatusBadGateway,
			wantCode:   "unreachable",
		},
		{
			name:       "internal_500",
			err:        errors.New(sentinel),
			wantStatus: http.StatusInternalServerError,
			wantCode:   "internal_error",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			e := &core.RequestEvent{}
			e.Request = httptest.NewRequest(http.MethodPost, "/api/agents/test/poll", nil)
			e.Response = rec

			if err := svc.mapAgentHTTPError(e, tc.err); err != nil {
				t.Fatalf("mapAgentHTTPError: %v", err)
			}
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			body := rec.Body.String()
			if strings.Contains(body, sentinel) {
				t.Fatalf("response body leaked internal error: %s", body)
			}
			if !strings.Contains(body, tc.wantCode) {
				t.Fatalf("expected code %q in body: %s", tc.wantCode, body)
			}
		})
	}
}
