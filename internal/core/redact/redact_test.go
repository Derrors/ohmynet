package redact_test

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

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

func TestAuditDetailWithKeyHandlesUnserializableValuesWithoutLeakingPlaintext(t *testing.T) {
	key := redact.DeriveHMACKey([]byte("0123456789abcdef0123456789abcdef"), redact.DomainProxyPreview)

	type badStruct struct {
		Ratio    float64 `json:"ratio"`
		Password string  `json:"password"`
	}

	t.Run("nan_inf_chan_func_and_bad_struct_do_not_leak_sibling_secrets", func(t *testing.T) {
		detail := map[string]any{
			"loss_ratio": math.NaN(),
			"provider": map[string]any{
				"name":     "example-provider",
				"password": "hunter2-plain",
			},
			"nested": map[string]any{
				"inf":    math.Inf(1),
				"secret": "SENTINEL_NESTED_SECRET_302",
				"items": []any{
					map[string]any{"token": "SENTINEL_SLICE_TOKEN_303"},
					make(chan int),
				},
			},
			"bad_struct": badStruct{
				Ratio:    math.NaN(),
				Password: "SENTINEL_STRUCT_SECRET_304",
			},
			"fn": func() {},
		}

		got := redact.AuditDetailWithKey(key, detail)
		raw, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("sanitized detail must be JSON-marshalable: %v", err)
		}
		encoded := string(raw)

		for _, sentinel := range []string{
			"hunter2-plain",
			"SENTINEL_NESTED_SECRET_302",
			"SENTINEL_SLICE_TOKEN_303",
			"SENTINEL_STRUCT_SECRET_304",
		} {
			if strings.Contains(encoded, sentinel) {
				t.Errorf("sentinel %q leaked in sanitized audit detail: %s", sentinel, encoded)
			}
		}

		prov, ok := got["provider"].(map[string]any)
		if !ok {
			t.Fatalf("expected provider to remain a structured map, got %T (%v)", got["provider"], got["provider"])
		}
		if prov["name"] != "example-provider" {
			t.Fatalf("expected provider.name preserved, got %v", prov["name"])
		}
		if pw, _ := prov["password"].(string); !strings.HasPrefix(pw, "«redacted:") {
			t.Fatalf("expected provider.password to be HMAC redacted, got %v", prov["password"])
		}
	})

	t.Run("cyclic_map_does_not_stack_overflow_or_leak_secrets", func(t *testing.T) {
		cyclic := map[string]any{"password": "SENTINEL_CYCLE_PASS_301"}
		cyclic["self"] = cyclic

		got := redact.AuditDetailWithKey(key, map[string]any{
			"cyclic": cyclic,
			"ok":     "kept",
		})
		raw, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("sanitized detail must be JSON-marshalable: %v", err)
		}
		if strings.Contains(string(raw), "SENTINEL_CYCLE_PASS_301") {
			t.Fatalf("cyclic secret leaked: %s", string(raw))
		}
		if got["ok"] != "kept" {
			t.Fatalf("expected sibling field preserved, got %v", got["ok"])
		}
	})
}

func TestAuditDetailWithKeyHandlesBranchingCycleWithoutHanging(t *testing.T) {
	key := redact.DeriveHMACKey([]byte("0123456789abcdef0123456789abcdef"), redact.DomainProxyPreview)

	// 分叉为 2 的循环 map + 循环 slice + 非循环共享子 map（DAG）。
	branching := map[string]any{
		"password": "SENTINEL_BRANCH_CYCLE_PASS",
		"label":    "keep-me",
	}
	branching["a"] = branching
	branching["b"] = branching

	cyclicSlice := make([]any, 2)
	cyclicSlice[0] = cyclicSlice
	cyclicSlice[1] = cyclicSlice

	shared := map[string]any{
		"password": "SENTINEL_SHARED_DAG_PASS",
		"name":     "shared-node",
	}

	detail := map[string]any{
		"branching": branching,
		"slice":     cyclicSlice,
		"dag_left":  shared,
		"dag_right": shared,
		"ok":        "preserved",
	}

	done := make(chan map[string]any, 1)
	go func() {
		done <- redact.AuditDetailWithKey(key, detail)
	}()

	var got map[string]any
	select {
	case got = <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("AuditDetailWithKey hung on branching cyclic map (> 1s)")
	}

	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("sanitized detail must be JSON-marshalable: %v", err)
	}
	encoded := string(raw)
	for _, sentinel := range []string{"SENTINEL_BRANCH_CYCLE_PASS", "SENTINEL_SHARED_DAG_PASS"} {
		if strings.Contains(encoded, sentinel) {
			t.Fatalf("sentinel %q leaked: %s", sentinel, encoded)
		}
	}
	if got["ok"] != "preserved" {
		t.Fatalf("expected ok=preserved, got %v", got["ok"])
	}
	bm, ok := got["branching"].(map[string]any)
	if !ok {
		t.Fatalf("expected branching map, got %T (%v)", got["branching"], got["branching"])
	}
	if bm["label"] != "keep-me" || bm["a"] != "[unserializable]" || bm["b"] != "[unserializable]" {
		t.Fatalf("unexpected sanitized branching map: %+v", bm)
	}
	if pw, _ := bm["password"].(string); !strings.HasPrefix(pw, "«redacted:") {
		t.Fatalf("expected branching password redacted, got %v", bm["password"])
	}
	// 非循环共享 DAG 两侧均应保留结构与脱敏，不得被误判为循环。
	for _, side := range []string{"dag_left", "dag_right"} {
		sub, ok := got[side].(map[string]any)
		if !ok || sub["name"] != "shared-node" {
			t.Fatalf("shared DAG %s should be preserved, got %#v", side, got[side])
		}
		if pw, _ := sub["password"].(string); !strings.HasPrefix(pw, "«redacted:") {
			t.Fatalf("shared DAG %s password not redacted: %v", side, sub["password"])
		}
	}
}
