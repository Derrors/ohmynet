package acme

import (
	"strings"
	"testing"
)

func TestTruncateErrorRedactsCredentialsBeforeTruncating(t *testing.T) {
	const (
		probePass  = "ACME_ERR_PW_13579"
		probeToken = "ACME_ERR_TOK_24680"
	)
	raw := "acme dns challenge failed: https://dns:" + probePass + "@api.example.com/v1?token=" + probeToken + " " + strings.Repeat("x", 2200)
	got := truncateError(raw, 2048)
	if !strings.Contains(got, "«redacted:") {
		t.Fatalf("expected redacted marker in truncated error, got: %s", got)
	}
	for _, s := range []string{probePass, probeToken} {
		if strings.Contains(got, s) {
			t.Fatalf("truncateError leaked %q: %s", s, got)
		}
	}
}
