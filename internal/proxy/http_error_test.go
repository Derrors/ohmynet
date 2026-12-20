package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/reconcile"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestWriteProxyErrorHides5xxInternalDetails(t *testing.T) {
	t.Parallel()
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

func TestWriteProxy5xxExtraDiagnosticParamsRedacted(t *testing.T) {
	t.Parallel()
	var logBuf bytes.Buffer
	svc := &Service{
		logger: slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}

	const (
		credPass  = "PROXY_CRED_PASS_7701"
		credToken = "PROXY_CRED_TOK_7702"
	)
	codedErr := reconcile.WrapCodedError(
		fmt.Errorf("%w: reload https://u:%s@192.0.2.20:9090/configs?token=%s failed", ErrVerifyFailed, credPass, credToken),
		"mihomo.verify_failed",
		map[string]any{
			"error": fmt.Sprintf("GET https://u:%s@192.0.2.20:9090/rules?secret=%s failed", credPass, credToken),
		},
	)

	rec := httptest.NewRecorder()
	e := &core.RequestEvent{}
	e.Request = httptest.NewRequest(http.MethodPost, "/api/proxy/instances/i1/apply", nil)
	e.Response = rec

	if err := svc.writeError(e, codedErr); err != nil {
		t.Fatalf("writeError: %v", err)
	}
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, secretVal := range []string{credPass, credToken} {
		if strings.Contains(body, secretVal) {
			t.Fatalf("proxy 502 extra error_params leaked credential %q: %s", secretVal, body)
		}
	}

	var parsed map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal 502 body: %v", err)
	}
	if parsed["message"] != "upstream proxy operation failed" {
		t.Fatalf("expected generic top-level message, got %#v", parsed["message"])
	}
	if parsed["error_code"] != "mihomo.verify_failed" {
		t.Fatalf("expected structured error_code preserved, got %#v", parsed["error_code"])
	}
	params, _ := parsed["error_params"].(map[string]any)
	if params == nil || params["error"] == "" {
		t.Fatalf("expected redacted structured error_params preserved, got %#v", parsed["error_params"])
	}
}
