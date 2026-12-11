package redact_test

import (
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/redact"
)

func TestStringURLsAndUpstreamErrorRedaction(t *testing.T) {
	key := redact.DeriveHMACKey([]byte("0123456789abcdef0123456789abcdef"), redact.DomainProxyPreview)

	cases := []struct {
		name      string
		raw       string
		sentinels []string
		wantSub   string
	}{
		{
			name:      "mihomo_provider_eof_json",
			raw:       `{"message":"Get \"http://198.51.100.11:8080/sub/http-prov?token=SENTINEL_TOK_1\": EOF"}`,
			sentinels: []string{"SENTINEL_TOK_1", "sub/http-prov"},
			wantSub:   `Get "http://198.51.100.11:8080/«redacted:`,
		},
		{
			name:      "plain_json_body_fallback",
			raw:       `{"err":"Get \"http://sub.example.com/s?token=SENTINEL_TOK_2\": EOF"}`,
			sentinels: []string{"SENTINEL_TOK_2"},
			wantSub:   `http://sub.example.com/«redacted:`,
		},
		{
			name:      "spaced_userinfo_and_escaped_slashes",
			raw:       `{"message":"dial failed https:\/\/user:pa ss@sub.example.com\/path?secret=SENTINEL_TOK_3"}`,
			sentinels: []string{"SENTINEL_TOK_3", "pa ss"},
			wantSub:   `https://«redacted:`,
		},
		{
			name:      "bare_sensitive_param_and_userinfo",
			raw:       `{"message":"auth failed user:SENTINEL_PASS@host token=SENTINEL_TOK_4"}`,
			sentinels: []string{"SENTINEL_PASS", "SENTINEL_TOK_4"},
			wantSub:   `token=«redacted:`,
		},
		{
			name:      "url_near_truncation_boundary_redacted_before_truncate",
			raw:       `{"message":"` + strings.Repeat("x", 210) + ` http://sub.example.com/s?token=SENTINEL_TAIL_SECRET_555_LONG_SUFFIX"}`,
			sentinels: []string{"SENTINEL_TAIL_SECRET_555", "SENTINEL_TAIL", "LONG_SUFFIX"},
			wantSub:   `http://sub.example.com/«redacted:`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redact.UpstreamErrorMessageWithKey(key, []byte(tc.raw), true, 256)
			if got == "" {
				t.Fatalf("expected non-empty redacted message")
			}
			for _, s := range tc.sentinels {
				if strings.Contains(got, s) {
					t.Errorf("sentinel %q leaked in %q", s, got)
				}
			}
			if !strings.Contains(got, tc.wantSub) {
				t.Errorf("expected %q to contain %q", got, tc.wantSub)
			}
		})
	}
}

func TestDeriveHMACKeyDeterministicPerInstallation(t *testing.T) {
	k1 := redact.DeriveHMACKey([]byte("master-key-a-32bytes-placeholder"), redact.DomainProxyPreview)
	k2 := redact.DeriveHMACKey([]byte("master-key-a-32bytes-placeholder"), redact.DomainProxyPreview)
	k3 := redact.DeriveHMACKey([]byte("master-key-b-32bytes-placeholder"), redact.DomainProxyPreview)

	t1 := redact.TokenWithKey(k1, "same-secret")
	t2 := redact.TokenWithKey(k2, "same-secret")
	t3 := redact.TokenWithKey(k3, "same-secret")
	if t1 != t2 {
		t.Fatalf("same installation key must produce deterministic tag: %q != %q", t1, t2)
	}
	if t1 == t3 {
		t.Fatalf("different installation keys must produce distinct tags: %q == %q", t1, t3)
	}
}

func TestSanitizeDisplayStringStripsControlCharsAndCapsLength(t *testing.T) {
	in := "  \x00\x1b[2Jevil\nhost\x7f\u0085\u009bOK  "
	got := redact.SanitizeDisplayString(in, 64)
	if got != "[2JevilhostOK" {
		t.Fatalf("unexpected sanitized string: %q", got)
	}
	long := strings.Repeat("中", 100)
	capped := redact.SanitizeDisplayString(long, 64)
	if len([]rune(capped)) != 64 {
		t.Fatalf("expected 64 runes, got %d", len([]rune(capped)))
	}
}
