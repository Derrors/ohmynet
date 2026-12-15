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
		gotErr := SanitizeSubError(req, urlErr)
		if strings.Contains(gotErr, tok) {
			t.Fatalf("SanitizeSubError(%q) leaked token: %q", target, gotErr)
		}
		if !strings.Contains(gotErr, SubRedactedPath) {
			t.Fatalf("SanitizeSubError(%q) missing %q: %q", target, SubRedactedPath, gotErr)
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
}
