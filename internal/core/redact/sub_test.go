package redact

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestSanitizeSubRequestPathAndError(t *testing.T) {
	const tok = "secret-sub-token-xyz123"

	subTargets := []string{
		"/sub/" + tok,
		"/SUB/" + tok,
		"/%73ub/" + tok,
		"/%252573ub/" + tok,
		"/sub%2F" + tok,
		"/sub;param=1/" + tok,
		"/a/../sub/" + tok,
	}
	for _, target := range subTargets {
		u, err := url.Parse("https://example.com" + target)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", target, err)
		}
		req := &http.Request{Method: http.MethodGet, URL: u, RequestURI: target}
		if got := SanitizeSubRequestPath(req); got != SubRedactedPath {
			t.Fatalf("SanitizeSubRequestPath(%q) = %q, want %q", target, got, SubRedactedPath)
		}

		urlErr := &url.Error{
			Op:  "Get",
			URL: "http://127.0.0.1:8787" + target,
			Err: errors.New("connection refused"),
		}
		gotErr := SanitizeSubErrorWithBase(nil, req, urlErr)
		if strings.Contains(gotErr, tok) {
			t.Fatalf("SanitizeSubErrorWithBase(%q) leaked token: %q", target, gotErr)
		}
		if !strings.Contains(gotErr, SubRedactedPath) {
			t.Fatalf("SanitizeSubErrorWithBase(%q) missing %q: %q", target, SubRedactedPath, gotErr)
		}
	}

	// 普通非 /sub 路径不受影响
	normalReq := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Path: "/submissions/42"},
	}
	if got := SanitizeSubRequestPath(normalReq); got != "/submissions/42" {
		t.Fatalf("expected non-/sub path preserved, got %q", got)
	}
	if got := SanitizeSubRequestPath(nil); got != "" {
		t.Fatalf("expected empty path for nil request, got %q", got)
	}

	// 上游基础路径为 /sub 或其变体时，拼接后的 /<token> 也必须脱敏；非 /sub 前缀不受影响。
	for _, baseRaw := range []string{"http://127.0.0.1:8787/sub", "http://127.0.0.1:8787/SUB/", "http://127.0.0.1:8787/%73ub"} {
		base, err := url.Parse(baseRaw)
		if err != nil {
			t.Fatal(err)
		}
		req := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/" + tok}, RequestURI: "/" + tok}
		if got := SanitizeSubRequestPathWithBase(base, req); got != SubRedactedPath {
			t.Fatalf("SanitizeSubRequestPathWithBase(%q, /<tok>) = %q, want %q", baseRaw, got, SubRedactedPath)
		}
		gotErr := SanitizeSubErrorWithBase(base, req, &url.Error{
			Op:  "Get",
			URL: baseRaw + "/" + tok,
			Err: errors.New("dial failed on /" + tok),
		})
		if strings.Contains(gotErr, tok) || !strings.Contains(gotErr, SubRedactedPath) {
			t.Fatalf("SanitizeSubErrorWithBase(%q) did not redact token: %q", baseRaw, gotErr)
		}
	}
	nonSubBase, _ := url.Parse("http://127.0.0.1:8787/api")
	if got := SanitizeSubRequestPathWithBase(nonSubBase, &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/submissions/42"}}); got != "/submissions/42" {
		t.Fatalf("expected non-/sub base path preserved, got %q", got)
	}

	// 非 /sub 路由的反向代理错误若包含 ?ticket= 等敏感查询参数也必须脱敏。
	const sseTicket = "secret-sse-ticket-998877"
	sseReq := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Path: "/api/tunnel/servers/srv1/logs/stream", RawQuery: "ticket=" + sseTicket},
	}
	sseErr := SanitizeSubErrorWithBase(nil, sseReq, &url.Error{
		Op:  "Get",
		URL: "http://127.0.0.1:8787/api/tunnel/servers/srv1/logs/stream?ticket=" + sseTicket,
		Err: errors.New("bad gateway"),
	})
	if strings.Contains(sseErr, sseTicket) {
		t.Fatalf("SanitizeSubErrorWithBase leaked SSE ticket in proxy error: %q", sseErr)
	}
}
