package agent

import (
	"errors"
	"strings"
	"testing"
)

func TestSanitizeErrorRedactsCredentials(t *testing.T) {
	const (
		probePass   = "AGENT_ERR_PW_11111"
		probeBearer = "AGENT_BEARER_SECRET_22222"
	)
	err := errors.New("agent call failed https://root:" + probePass + "@agent.example.com/apply Authorization: Bearer " + probeBearer)
	got := sanitizeError(err)
	if !strings.Contains(got, "«redacted:") {
		t.Fatalf("expected redacted marker, got: %s", got)
	}
	for _, s := range []string{probePass, probeBearer} {
		if strings.Contains(got, s) {
			t.Fatalf("sanitizeError leaked %q: %s", s, got)
		}
	}
}
