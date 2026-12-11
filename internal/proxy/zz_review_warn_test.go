package proxy

import (
	"strings"
	"testing"
)

// 探针：无效 URI 的告警是否把凭据（userinfo、query）带进 parse_warnings（会落库并经 API 返回）。
func TestZZReviewParseWarningLeak(t *testing.T) {
	lines := []string{
		"trojan://ZZPW1@[203.0.113.1:443#t",
		"vless://ZZPW2@203.0.113.1:443%zz?pbk=x#v",
		"ss://ZZPW3@[::1:80#s",
		"hysteria2://ZZPW4@203.0.113.1:99999#h",
		"tuic://u:ZZPW5@203.0.113.1:ab#t",
		"anytls://ZZPW6@203.0.113.1:%#a",
		"vmess://ZZPW7notbase64!!",
		"trojan://ok@203.0.113.2:443#fine",
	}
	res, err := ParseSubscription([]byte(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "ZZPW") {
			t.Errorf("warning leaks credential: %s", w)
		}
	}
}
