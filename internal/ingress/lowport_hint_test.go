package ingress

import (
	"fmt"
	"strings"
	"syscall"
	"testing"
)

func TestLowPortBindHint(t *testing.T) {
	t.Parallel()
	eacces := fmt.Errorf("listen tcp 127.0.0.1:443: bind: %w", syscall.EACCES)
	hint := lowPortBindHint("127.0.0.1:443", eacces)
	if !strings.Contains(hint, "CAP_NET_BIND_SERVICE") || !strings.Contains(hint, "ENTRYPOINT") || !strings.Contains(hint, "docs/deploy.md") {
		t.Fatalf("expected actionable EACCES hint for port 443, got %q", hint)
	}
	if h80 := lowPortBindHint("[::]:80", eacces); h80 == "" {
		t.Fatal("expected hint for port 80")
	}
	if hHigh := lowPortBindHint("127.0.0.1:8443", eacces); hHigh != "" {
		t.Fatalf("did not expect low-port hint for port 8443, got %q", hHigh)
	}
	if hOther := lowPortBindHint("127.0.0.1:443", syscall.EADDRINUSE); hOther != "" {
		t.Fatalf("did not expect low-port hint for EADDRINUSE, got %q", hOther)
	}
}
