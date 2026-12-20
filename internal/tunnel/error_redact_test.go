package tunnel

import (
	"strings"
	"testing"
)

func TestTruncateErrRedactsCredentials(t *testing.T) {
	t.Parallel()
	const (
		probePass   = "TUNNEL_ERR_PW_33333"
		probeToken  = "TUNNEL_ERR_TOK_44444"
		probeBearer = "TUNNEL_BEARER_SECRET_55555"
	)
	raw := "connect failed https://u:" + probePass + "@frp.example.com/ws?token=" + probeToken + "\nBearer " + probeBearer
	got := truncateErr(raw)
	if !strings.Contains(got, "«redacted:") {
		t.Fatalf("expected redacted marker, got: %s", got)
	}
	for _, s := range []string{probePass, probeToken, probeBearer} {
		if strings.Contains(got, s) {
			t.Fatalf("truncateErr leaked %q: %s", s, got)
		}
	}
}
