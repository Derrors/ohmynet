package proxy

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/redact"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestExtractCanonicalSubToken(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		path       string
		rawPath    string
		requestURI string
		wantTok    string
		wantOK     bool
	}{
		{"valid_canonical", "/sub/tok123abc", "", "/sub/tok123abc", "tok123abc", true},
		{"valid_with_query", "/sub/tok123abc", "", "/sub/tok123abc?format=clash", "tok123abc", true},
		{"reject_uppercase", "/SUB/tok123abc", "", "/SUB/tok123abc", "", false},
		{"reject_raw_path", "/sub/tok123abc", "/%73ub/tok123abc", "/%73ub/tok123abc", "", false},
		{"reject_trailing_slash", "/sub/tok123abc/", "", "/sub/tok123abc/", "", false},
		{"reject_extra_segment", "/sub/tok123abc/extra", "", "/sub/tok123abc/extra", "", false},
		{"reject_encoded_slash", "/sub/tok123abc", "", "/sub/tok123%2Fabc", "", false},
		{"reject_encoded_backslash", "/sub/tok123abc", "", "/sub/tok123%5cabc", "", false},
		{"reject_empty_token", "/sub/", "", "/sub/", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := &http.Request{
				URL: &url.URL{
					Path:    tc.path,
					RawPath: tc.rawPath,
				},
				RequestURI: tc.requestURI,
			}
			tok, ok := extractCanonicalSubToken(req)
			if ok != tc.wantOK || tok != tc.wantTok {
				t.Fatalf("extractCanonicalSubToken() = (%q, %v), want (%q, %v)", tok, ok, tc.wantTok, tc.wantOK)
			}
		})
	}
}

func TestWrapSubHTTPHandlerPassThroughNilSvcAndPanicRedaction(t *testing.T) {
	t.Parallel()
	// 1. 非 /sub 请求透传到 next。
	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusTeapot)
	})
	h := WrapSubHTTPHandler(next, nil, nil)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if !nextCalled || rec.Code != http.StatusTeapot {
		t.Fatalf("non-/sub request should reach next: nextCalled=%v code=%d", nextCalled, rec.Code)
	}

	// 2. /sub/* 请求即使 svc 为 nil 也必须被拦截，绝不进入 next，并返回 404 + no-store。
	nextCalled = false
	recSub := httptest.NewRecorder()
	h.ServeHTTP(recSub, httptest.NewRequest(http.MethodGet, "/SUB/secret-device-token-xyz", nil))
	if nextCalled || recSub.Code != http.StatusNotFound {
		t.Fatalf("/sub variant with nil svc must not call next: nextCalled=%v code=%d", nextCalled, recSub.Code)
	}
	if gotCC := recSub.Header().Get("Cache-Control"); gotCC != "no-store" {
		t.Fatalf("expected Cache-Control=no-store, got %q", gotCC)
	}

	// 3. 发生 panic 时返回 500 且日志与响应体中绝不泄露 token 或 panic 载荷。
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	panicSvc := &Service{}
	panicSvc.SetSubPanicHookForTest(func() {
		panic("boom secret-device-token-xyz")
	})
	hPanic := WrapSubHTTPHandler(next, panicSvc, logger)
	recPanic := httptest.NewRecorder()
	hPanic.ServeHTTP(recPanic, httptest.NewRequest(http.MethodGet, "/sub/secret-device-token-xyz", nil))
	if recPanic.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on panic, got %d", recPanic.Code)
	}
	if strings.Contains(recPanic.Body.String(), "secret-device-token-xyz") || strings.Contains(logBuf.String(), "secret-device-token-xyz") {
		t.Fatalf("panic handler leaked subscription token: body=%q log=%q", recPanic.Body.String(), logBuf.String())
	}
	if !strings.Contains(logBuf.String(), redact.SubRedactedPath) {
		t.Fatalf("expected redacted path %q in panic log, got %q", redact.SubRedactedPath, logBuf.String())
	}
}

func TestSubLogsScrubMiddleware(t *testing.T) {
	t.Parallel()
	mw := SubLogsScrubMiddleware()
	if mw == nil || mw.Id != "ohmynetSubLogsScrub" {
		t.Fatalf("unexpected middleware metadata: %+v", mw)
	}

	req := httptest.NewRequest(http.MethodGet, "/sub/secret-token-999?ticket=tk-123&token=jwt-456", nil)
	req.RequestURI = "/sub/secret-token-999?ticket=tk-123&token=jwt-456"
	req.Header.Set("Referer", "https://example.com/sub/secret-token-999")

	ev := &core.RequestEvent{}
	ev.Request = req
	if err := mw.Func(ev); err != nil {
		t.Fatalf("middleware returned error: %v", err)
	}

	if strings.Contains(req.Header.Get("Referer"), "secret-token-999") {
		t.Fatalf("Referer leaked sub token: %q", req.Header.Get("Referer"))
	}
	if strings.Contains(req.URL.Path, "secret-token-999") || strings.Contains(req.RequestURI, "secret-token-999") {
		t.Fatalf("sub request path/URI not scrubbed: path=%q uri=%q", req.URL.Path, req.RequestURI)
	}
	if strings.Contains(req.URL.RawQuery, "tk-123") || strings.Contains(req.URL.RawQuery, "jwt-456") {
		t.Fatalf("sensitive query params not scrubbed: query=%q", req.URL.RawQuery)
	}
}
