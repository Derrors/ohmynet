package mihomo

import (
	"strings"
	"testing"
)

func TestInstanceRunnerSetStateRedactsCredentials(t *testing.T) {
	t.Parallel()
	const (
		probePass   = "MIHOMO_ERR_PW_66666"
		probeBearer = "MIHOMO_BEARER_SECRET_77777"
	)
	r := &instanceRunner{}
	r.setState(false, ErrorCodeConnectFailed,
		"dial https://ctrl:"+probePass+"@192.0.2.1:9090/connections failed: Bearer "+probeBearer)

	if !strings.Contains(r.lastError, "«redacted:") {
		t.Fatalf("expected redacted marker in lastError, got: %s", r.lastError)
	}
	for _, s := range []string{probePass, probeBearer} {
		if strings.Contains(r.lastError, s) {
			t.Fatalf("instanceRunner.lastError leaked %q: %s", s, r.lastError)
		}
	}
}
