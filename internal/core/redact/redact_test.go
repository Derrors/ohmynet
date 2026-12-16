package redact_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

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

	// 验证 Unicode Cf 过滤口径：
	//   - SanitizeDisplayString 用于展示主机名/型号/厂商，保留 ZWJ (U+200D，组合 emoji) 与 ZWNJ (U+200C，波斯文等正常连字)，
	//     同时严格剔除 Bidi 欺骗控制符（U+202E）及 ZWSP/BOM 等其他不可见格式字符；
	//   - SanitizeAndRedactDisplayString 用于错误文本，严格删除全部 Cf 字符（含 ZWJ 与 ZWNJ），防止利用其截断或走私凭据。
	familyEmoji := "👨" + string(rune(0x200D)) + "👩" + string(rune(0x200D)) + "👧"
	persianZWNJ := "می" + string(rune(0x200C)) + "خواهم"
	bidiInput := familyEmoji + " " + persianZWNJ + " " + string(rune(0x202E)) + "bidi" + string(rune(0x200B)) + "clean"
	wantDisplay := familyEmoji + " " + persianZWNJ + " bidiclean"
	wantRedactedErr := "👨👩👧 میخواهم bidiclean"

	if gotDisplay := redact.SanitizeDisplayString(bidiInput, 128); gotDisplay != wantDisplay {
		t.Fatalf("SanitizeDisplayString = %q, want %q (must preserve ZWJ/ZWNJ and strip U+202E/U+200B)", gotDisplay, wantDisplay)
	}
	if gotRedacted := redact.SanitizeAndRedactDisplayString(nil, bidiInput, 128); gotRedacted != wantRedactedErr {
		t.Fatalf("SanitizeAndRedactDisplayString = %q, want %q (must strip all Cf including ZWJ/ZWNJ/U+202E/U+200B)", gotRedacted, wantRedactedErr)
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

type maskedValMarshaler struct {
	Inner string
}

func (maskedValMarshaler) MarshalJSON() ([]byte, error) {
	return []byte(`"***"`), nil
}

type maskedPtrMarshaler struct {
	Inner string
}

func (*maskedPtrMarshaler) MarshalJSON() ([]byte, error) {
	return []byte(`"***"`), nil
}

type outerWithPtrField struct {
	Cfg maskedPtrMarshaler `json:"cfg"`
}

type failingJSONMarshaler struct {
	Secret string
}

func (failingJSONMarshaler) MarshalJSON() ([]byte, error) {
	return nil, errors.New("marshal failed")
}

type textOnlyMarshaler struct {
	Value string
}

func (t textOnlyMarshaler) MarshalText() ([]byte, error) {
	return []byte("token=" + t.Value), nil
}

func TestAuditDetailWithKeyRespectsJSONMarshalerAndRawMessageWithAndWithoutNaN(t *testing.T) {
	key := redact.DeriveHMACKey([]byte("0123456789abcdef0123456789abcdef"), redact.DomainProxyPreview)

	// 分别在无 NaN（走顶层 JSON 归一快路径，或单个非法字段触发降级）与有 NaN（强制走反射降级路径）下逐一覆盖。
	for _, withNaN := range []bool{false, true} {
		mode := "without_nan"
		if withNaN {
			mode = "with_nan"
		}

		t.Run("valid_marshalers_and_raw_json_"+mode, func(t *testing.T) {
			detail := map[string]any{
				"val_marshaler":  maskedValMarshaler{Inner: "SENT_VAL_MASK"},
				"ptr_marshaler":  &maskedPtrMarshaler{Inner: "SENT_PTR_MASK"},
				"addr_field":     &outerWithPtrField{Cfg: maskedPtrMarshaler{Inner: "SENT_ADDR_MASK"}},
				"raw_valid":      json.RawMessage(`{"password":"SENT_RAW_JSON_PASS","ok":"kept"}`),
				"text_marshaler": textOnlyMarshaler{Value: "SENT_TEXT_TOKEN"},
			}
			if withNaN {
				detail["nan"] = math.NaN()
			}

			got := redact.AuditDetailWithKey(key, detail)
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("sanitized detail must marshal to JSON: %v", err)
			}
			encoded := string(raw)
			for _, forbidden := range []string{
				"SENT_VAL_MASK",
				"SENT_PTR_MASK",
				"SENT_ADDR_MASK",
				"SENT_RAW_JSON_PASS",
				"SENT_TEXT_TOKEN",
			} {
				if strings.Contains(encoded, forbidden) {
					t.Fatalf("forbidden secret %q leaked in output: %s", forbidden, encoded)
				}
			}
			if got["val_marshaler"] != "***" {
				t.Fatalf("val_marshaler = %#v, want \"***\"", got["val_marshaler"])
			}
			if got["ptr_marshaler"] != "***" {
				t.Fatalf("ptr_marshaler = %#v, want \"***\"", got["ptr_marshaler"])
			}
			outer, ok := got["addr_field"].(map[string]any)
			if !ok || outer["cfg"] != "***" {
				t.Fatalf("addr_field = %#v, want map[cfg:***] (pointer-receiver MarshalJSON on addressable field)", got["addr_field"])
			}
			rawValid, ok := got["raw_valid"].(map[string]any)
			if !ok || rawValid["ok"] != "kept" {
				t.Fatalf("raw_valid = %#v, want decoded map with ok=kept", got["raw_valid"])
			}
			if pw, _ := rawValid["password"].(string); !strings.HasPrefix(pw, "«redacted:") {
				t.Fatalf("raw_valid.password = %#v, want redacted token", rawValid["password"])
			}
			if txt, _ := got["text_marshaler"].(string); !strings.Contains(txt, "«redacted:") {
				t.Fatalf("text_marshaler = %#v, want redacted text", got["text_marshaler"])
			}
		})

		t.Run("invalid_raw_and_failing_marshaler_"+mode, func(t *testing.T) {
			detail := map[string]any{
				"raw_invalid":     json.RawMessage("password=SENT_RAW_INVALID"),
				"failing_marshal": failingJSONMarshaler{Secret: "SENT_FAIL_SECRET"},
				"sibling":         "kept",
			}
			if withNaN {
				detail["nan"] = math.NaN()
			}

			got := redact.AuditDetailWithKey(key, detail)
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("sanitized detail must marshal to JSON: %v", err)
			}
			encoded := string(raw)
			for _, forbidden := range []string{
				"SENT_RAW_INVALID",
				"SENT_FAIL_SECRET",
				"cGFzc3dvcmQ9U0VOVF9SQVdfSU5WQUxJRA==",
			} {
				if strings.Contains(encoded, forbidden) {
					t.Fatalf("forbidden secret/base64 %q leaked in output: %s", forbidden, encoded)
				}
			}
			if got["raw_invalid"] != "[unserializable]" {
				t.Fatalf("raw_invalid = %#v, want [unserializable]", got["raw_invalid"])
			}
			if got["failing_marshal"] != "[unserializable]" {
				t.Fatalf("failing_marshal = %#v, want [unserializable]", got["failing_marshal"])
			}
			if got["sibling"] != "kept" {
				t.Fatalf("sibling = %#v, want kept", got["sibling"])
			}
		})
	}
}

type panickingJSONMarshaler struct{}

func (panickingJSONMarshaler) MarshalJSON() ([]byte, error) {
	panic("SENT_PANIC_SECRET_DO_NOT_LEAK")
}

type panickingTextMarshaler struct{}

func (panickingTextMarshaler) MarshalText() ([]byte, error) {
	panic("SENT_PANIC_TEXT_SECRET_DO_NOT_LEAK")
}

type ptrTextOnlyMarshaler struct {
	Inner string
}

func (p *ptrTextOnlyMarshaler) MarshalText() ([]byte, error) {
	return []byte("token=" + p.Inner), nil
}

func TestAuditDetailWithKeyRecoversPanickingMarshaler(t *testing.T) {
	key := redact.DeriveHMACKey([]byte("0123456789abcdef0123456789abcdef"), redact.DomainProxyPreview)

	for _, tc := range []struct {
		name   string
		detail map[string]any
	}{
		{
			name:   "json_marshaler_panic_fast_path",
			detail: map[string]any{"boom": panickingJSONMarshaler{}},
		},
		{
			name:   "json_marshaler_panic_fallback_path",
			detail: map[string]any{"nan": math.NaN(), "boom": panickingJSONMarshaler{}},
		},
		{
			name:   "text_marshaler_panic_fallback_path",
			detail: map[string]any{"nan": math.NaN(), "boom": panickingTextMarshaler{}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := redact.AuditDetailWithKey(key, tc.detail)
			if flag, _ := got["audit_detail_unserializable"].(bool); !flag {
				t.Fatalf("%s: expected audit_detail_unserializable=true, got %#v", tc.name, got)
			}
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("recovered detail must marshal cleanly: %v", err)
			}
			if strings.Contains(string(raw), "SENT_PANIC_") {
				t.Fatalf("panic payload leaked into recovered audit detail: %s", string(raw))
			}
		})
	}
}

func TestAuditDetailWithKeyHonorsNonAddressablePointerMarshaler(t *testing.T) {
	key := redact.DeriveHMACKey([]byte("0123456789abcdef0123456789abcdef"), redact.DomainProxyPreview)

	for _, withNaN := range []bool{false, true} {
		mode := "without_nan"
		if withNaN {
			mode = "with_nan"
		}
		t.Run(mode, func(t *testing.T) {
			detail := map[string]any{
				"nonaddr_ptr_json": maskedPtrMarshaler{Inner: "SENT_NONADDR_JSON"},
				"nonaddr_outer":    outerWithPtrField{Cfg: maskedPtrMarshaler{Inner: "SENT_NONADDR_FIELD"}},
				"nonaddr_ptr_text": ptrTextOnlyMarshaler{Inner: "SENT_NONADDR_TEXT"},
			}
			if withNaN {
				detail["nan"] = math.NaN()
			}
			got := redact.AuditDetailWithKey(key, detail)
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("marshal sanitized detail: %v", err)
			}
			encoded := string(raw)
			for _, forbidden := range []string{"SENT_NONADDR_JSON", "SENT_NONADDR_FIELD", "SENT_NONADDR_TEXT"} {
				if strings.Contains(encoded, forbidden) {
					t.Fatalf("non-addressable pointer marshaler leaked %q: %s", forbidden, encoded)
				}
			}
			if got["nonaddr_ptr_json"] != "***" {
				t.Fatalf("nonaddr_ptr_json = %#v, want \"***\"", got["nonaddr_ptr_json"])
			}
			outer, ok := got["nonaddr_outer"].(map[string]any)
			if !ok || outer["cfg"] != "***" {
				t.Fatalf("nonaddr_outer = %#v, want map[cfg:***]", got["nonaddr_outer"])
			}
			if txt, _ := got["nonaddr_ptr_text"].(string); !strings.Contains(txt, "«redacted:") {
				t.Fatalf("nonaddr_ptr_text = %#v, want redacted text", got["nonaddr_ptr_text"])
			}
		})
	}
}

type lockedPtrJSONMarshaler struct {
	mu     sync.Mutex
	Secret string
}

func (m *lockedPtrJSONMarshaler) MarshalJSON() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return []byte(`"***"`), nil
}

type testNoCopyMarker struct{}

func (*testNoCopyMarker) Lock() {}

type noCopyPtrTextMarshaler struct {
	_      testNoCopyMarker
	Secret string
}

func (m *noCopyPtrTextMarshaler) MarshalText() ([]byte, error) {
	return []byte("masked-text"), nil
}

type nestedArrayMutexMarshaler struct {
	locks  [1]sync.Mutex
	Secret string
}

func (m *nestedArrayMutexMarshaler) MarshalJSON() ([]byte, error) {
	m.locks[0].Lock()
	defer m.locks[0].Unlock()
	return []byte(`"***"`), nil
}

func TestAuditDetailWithKeySkipsCopyingLockerAndNoCopyTypes(t *testing.T) {
	key := redact.DeriveHMACKey([]byte("0123456789abcdef0123456789abcdef"), redact.DomainProxyPreview)

	for _, withNaN := range []bool{false, true} {
		mode := "without_nan"
		if withNaN {
			mode = "with_nan"
		}
		t.Run(mode, func(t *testing.T) {
			locked := &lockedPtrJSONMarshaler{Secret: "SENT_LOCKED_MUTEX_SECRET"}
			locked.mu.Lock()
			defer locked.mu.Unlock()

			arrLocked := &nestedArrayMutexMarshaler{Secret: "SENT_ARRAY_MUTEX_SECRET"}
			arrLocked.locks[0].Lock()
			defer arrLocked.locks[0].Unlock()

			noCopyVal := &noCopyPtrTextMarshaler{Secret: "SENT_NOCOPY_SECRET"}

			// 已解锁指针值本身可寻址、无需复制，应正常调用 Marshaler。
			unlockedPtr := &lockedPtrJSONMarshaler{Secret: "SENT_UNLOCKED_PTR_SECRET"}

			// 通过反射构造不可取址的值拷贝，模拟外部调用方按值装箱进 map[string]any 的场景，同时避免触发静态 copylocks 检查。
			detail := map[string]any{
				"locked_mutex": reflect.ValueOf(locked).Elem().Interface(),
				"array_mutex":  reflect.ValueOf(arrLocked).Elem().Interface(),
				"nocopy_text":  reflect.ValueOf(noCopyVal).Elem().Interface(),
				"unlocked_ptr": unlockedPtr,
			}
			if withNaN {
				detail["nan"] = math.NaN()
			}

			done := make(chan map[string]any, 1)
			go func() {
				done <- redact.AuditDetailWithKey(key, detail)
			}()

			var got map[string]any
			select {
			case got = <-done:
			case <-time.After(1 * time.Second):
				t.Fatalf("AuditDetailWithKey hung on non-addressable locked sync.Mutex value (copied lock and deadlocked)")
			}

			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("marshal sanitized detail: %v", err)
			}
			encoded := string(raw)
			for _, forbidden := range []string{"SENT_LOCKED_MUTEX_SECRET", "SENT_ARRAY_MUTEX_SECRET", "SENT_NOCOPY_SECRET", "SENT_UNLOCKED_PTR_SECRET"} {
				if strings.Contains(encoded, forbidden) {
					t.Fatalf("secret %q leaked into audit detail: %s", forbidden, encoded)
				}
			}
			for _, k := range []string{"locked_mutex", "array_mutex", "nocopy_text"} {
				if got[k] != "[unserializable]" {
					t.Fatalf("%s = %#v, want [unserializable]", k, got[k])
				}
			}
			if got["unlocked_ptr"] != "***" {
				t.Fatalf("unlocked_ptr = %#v, want \"***\"", got["unlocked_ptr"])
			}
		})
	}
}

func TestDefaultHMACKeyIsRandom32Bytes(t *testing.T) {
	key := redact.DefaultHMACKey()
	if len(key) != 32 {
		t.Fatalf("expected 32-byte default HMAC key, got %d", len(key))
	}
	legacyFallback := sha256.Sum256([]byte(redact.DomainProxyPreview + ":fallback"))
	if bytes.Equal(key, legacyFallback[:]) {
		t.Fatal("default HMAC key must never equal deterministic fallback digest")
	}
}

func TestTextWithKeyRedactsKeyValueAuthHeaders(t *testing.T) {
	const (
		bearerVal = "BEARER_SECRET_TOKEN_XYZ123"
		basicVal  = "dXNlcjpzZWNyZXRwYXNz"
	)
	in := "upstream err auth=Bearer " + bearerVal + " authorization=Basic " + basicVal
	got := redact.TextWithKey(nil, in)
	for _, s := range []string{bearerVal, basicVal} {
		if strings.Contains(got, s) {
			t.Fatalf("TextWithKey leaked %q: %s", s, got)
		}
	}
	if !strings.Contains(got, "«redacted:") {
		t.Fatalf("expected redacted placeholder, got: %s", got)
	}
}

func TestTextWithKeyBearerAndBasicCharsetTableDriven(t *testing.T) {
	tests := []struct {
		name           string
		input          string
		mustNotContain []string
		mustContain    []string
	}{
		{
			name:           "rfc6750_tilde_in_bearer_token",
			input:          "Authorization: Bearer abcdefgh~SECRETTAIL",
			mustNotContain: []string{"abcdefgh", "SECRETTAIL", "~SECRETTAIL"},
			mustContain:    []string{"Bearer «redacted:"},
		},
		{
			name:           "rfc6750_all_b64token_chars_with_padding",
			input:          "header Bearer A1-._~+/Z9==",
			mustNotContain: []string{"A1-._~+/Z9", "Z9=="},
			mustContain:    []string{"Bearer «redacted:"},
		},
		{
			name:           "basic_exact_8_chars_with_padding",
			input:          "Authorization: Basic YWJjZA==",
			mustNotContain: []string{"YWJjZA=="},
			mustContain:    []string{"Basic «redacted:"},
		},
		{
			name:           "percent_encoded_bearer_token",
			input:          "Authorization: Bearer abcdefgh%7ESECRET%2BTAIL%3D%3D end",
			mustNotContain: []string{"abcdefgh", "SECRET", "TAIL"},
			mustContain:    []string{"Bearer «redacted:", " end"},
		},
		{
			name:           "key_value_percent_encoded_bearer_token",
			input:          "failed auth=Bearer abcdefgh%7ESECRET%2BTAIL%3D%3D end",
			mustNotContain: []string{"abcdefgh", "SECRET", "TAIL"},
			mustContain:    []string{"«redacted:", " end"},
		},
		{
			name:           "short_english_phrases_preserved",
			input:          "Basic Auth requires Bearer token header",
			mustNotContain: []string{"«redacted:"},
			mustContain:    []string{"Basic Auth", "Bearer token"},
		},
		{
			name:           "text_with_key_nbsp_separator",
			input:          "Authorization: Bearer" + string(rune(0x00A0)) + "NBSP_DIRECT_TOK_1111",
			mustNotContain: []string{"NBSP_DIRECT_TOK_1111"},
			mustContain:    []string{"Bearer «redacted:"},
		},
		{
			name:           "text_with_key_line_and_paragraph_separators",
			input:          "Bearer" + string(rune(0x2028)) + "LINESEP_DIRECT_2222 Basic" + string(rune(0x2029)) + "PARASEP_DIRECT_3333",
			mustNotContain: []string{"LINESEP_DIRECT_2222", "PARASEP_DIRECT_3333"},
			mustContain:    []string{"Bearer «redacted:", "Basic «redacted:"},
		},
		{
			name:           "text_with_key_cf_only_separators",
			input:          "Bearer" + string(rune(0x200B)) + "ZWSP_ONLY_TOK_4444 Bearer" + string(rune(0xFEFF)) + "BOM_ONLY_TOK_5555 Bearer" + string(rune(0x2060)) + "WJ_ONLY_TOK_6666 Bearer" + string(rune(0x180E)) + "MVS_ONLY_TOK_7777",
			mustNotContain: []string{"ZWSP_ONLY_TOK_4444", "BOM_ONLY_TOK_5555", "WJ_ONLY_TOK_6666", "MVS_ONLY_TOK_7777"},
			mustContain:    []string{"Bearer «redacted:"},
		},
		{
			name:           "text_with_key_vertical_tab_separator",
			input:          "Bearer\vVTAB_DIRECT_TOK_8811 Basic\vVTAB_BASIC_TOK_8822",
			mustNotContain: []string{"VTAB_DIRECT_TOK_8811", "VTAB_BASIC_TOK_8822"},
			mustContain:    []string{"Bearer «redacted:", "Basic «redacted:"},
		},
		{
			name:           "text_with_key_nel_u0085_separator",
			input:          "Bearer" + string(rune(0x0085)) + "NEL_DIRECT_TOK_9911 Basic" + string(rune(0x0085)) + "NEL_BASIC_TOK_9922",
			mustNotContain: []string{"NEL_DIRECT_TOK_9911", "NEL_BASIC_TOK_9922"},
			mustContain:    []string{"Bearer «redacted:", "Basic «redacted:"},
		},
		{
			name:           "text_with_key_ctrl_x01_only_separator",
			input:          "Bearer\x01CTRL_DIRECT_3333 Basic\x01dXNlcjpwYXNzX2RpcmVjdA==",
			mustNotContain: []string{"CTRL_DIRECT_3333", "dXNlcjpwYXNzX2RpcmVjdA=="},
			mustContain:    []string{"Bearer «redacted:", "Basic «redacted:"},
		},
		{
			name: "text_with_key_mid_token_cf_and_ctrl_bearer",
			input: "a=Bearer SECRETTOKA" + string(rune(0x200B)) + "BCDEFGHIJKLMNOPQRS1234 " +
				"b=Bearer SECRETTOKB\x01BCDEFGHIJKLMNOPQRS2345 " +
				"c=Bearer SECRETTOKC" + string(rune(0x00AD)) + "BCDEFGHIJKLMNOPQRS3456 " +
				"d=Bearer SECRETTOKD" + string(rune(0x200D)) + "BCDEFGHIJKLMNOPQRS4567",
			mustNotContain: []string{
				"SECRETTOKA", "BCDEFGHIJKLMNOPQRS1234",
				"SECRETTOKB", "BCDEFGHIJKLMNOPQRS2345",
				"SECRETTOKC", "BCDEFGHIJKLMNOPQRS3456",
				"SECRETTOKD", "BCDEFGHIJKLMNOPQRS4567",
			},
			mustContain: []string{"Bearer «redacted:"},
		},
		{
			name: "text_with_key_mid_token_cf_and_ctrl_basic",
			input: "a=Basic dXNlcjpwYXNz" + string(rune(0x200B)) + "d29yZEFCREVGR0g= " +
				"b=Basic dXNlcjpwYXNz\x01d29yZEhJSktMTU4= " +
				"c=Basic dXNlcjpwYXNz" + string(rune(0x00AD)) + "d29yZE9QUVJTVFU= " +
				"d=Basic dXNlcjpwYXNz" + string(rune(0x200D)) + "d29yZFZXWFlaMDE=",
			mustNotContain: []string{
				"dXNlcjpwYXNz",
				"d29yZEFCREVGR0g=", "d29yZEhJSktMTU4=", "d29yZE9QUVJTVFU=", "d29yZFZXWFlaMDE=",
			},
			mustContain: []string{"Basic «redacted:"},
		},
		{
			name:           "text_with_key_kv_mid_token_cf_bearer_and_basic",
			input:          "auth=Bearer abc" + string(rune(0x200B)) + "defghijkl~SECRET err=Basic dXN" + string(rune(0x200B)) + "lcjpwYXNzd29yZA==",
			mustNotContain: []string{"defghijkl", "SECRET", "lcjpwYXNzd29yZA=="},
			mustContain:    []string{"«redacted:"},
		},
		{
			name:           "text_with_key_two_credentials_separated_only_by_cf",
			input:          "Bearer FIRST_DIRECT_1111" + string(rune(0x200B)) + "Bearer SECOND_DIRECT_2222",
			mustNotContain: []string{"FIRST_DIRECT_1111", "SECOND_DIRECT_2222"},
			mustContain:    []string{"Bearer «redacted:"},
		},
		{
			name:           "text_with_key_short_phrases_with_invisible_chars_preserved",
			input:          "Bearer to" + strings.Repeat(string(rune(0x200B)), 4) + "ken and Basic Au" + strings.Repeat(string(rune(0x200B)), 5) + "th",
			mustNotContain: []string{"«redacted:"},
			mustContain:    []string{"to", "ken", "Au", "th"},
		},
		{
			name:           "text_with_key_newline_not_swallowed_into_token",
			input:          "Bearer VISIBLE_TOK_123456\nplain_next_line",
			mustNotContain: []string{"VISIBLE_TOK_123456"},
			mustContain:    []string{"Bearer «redacted:", "\nplain_next_line"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := redact.TextWithKey(nil, tc.input)
			for _, bad := range tc.mustNotContain {
				if strings.Contains(got, bad) {
					t.Fatalf("leaked %q in output: %s", bad, got)
				}
			}
			for _, want := range tc.mustContain {
				if !strings.Contains(got, want) {
					t.Fatalf("expected %q in output: %s", want, got)
				}
			}
		})
	}
}

func TestSanitizeAndRedactDisplayStringOrderDefeatsControlCharSmuggling(t *testing.T) {
	const (
		probeTok     = "CTRL_SMUGGLED_TOK_9988"
		probeLineTok = "NEWLINE_SEP_TOK_6655"
		probeBody    = "PEM_CTRL_SMUGGLED_BODY_7766"
	)
	smuggled := "fault: Bearer\x01 " + probeTok + "\nBearer " + probeLineTok + " key=-----BEGIN PRIVATE KEY-----\r\n" + probeBody + "\r\n-----END PRIVATE KEY-----"
	got := redact.SanitizeAndRedactDisplayString(nil, smuggled, 256)
	for _, bad := range []string{probeTok, probeLineTok, probeBody, "\x01", "\r", "\n"} {
		if strings.Contains(got, bad) {
			t.Fatalf("SanitizeAndRedactDisplayString leaked %q: %q", bad, got)
		}
	}
	if !strings.Contains(got, "«redacted:") {
		t.Fatalf("expected redacted marker, got: %q", got)
	}

	unicodeCases := []struct {
		name   string
		input  string
		secret string
	}{
		{
			name:   "nbsp_after_bearer",
			input:  "auth failed: Bearer" + string(rune(0x00A0)) + "NBSP_SECRET_TOKEN_1122",
			secret: "NBSP_SECRET_TOKEN_1122",
		},
		{
			name:   "zwsp_inside_scheme_and_token",
			input:  "auth failed: Bea" + string(rune(0x200B)) + "rer ZWSP" + string(rune(0x200B)) + "_SECRET_TOKEN_2233",
			secret: "SECRET_TOKEN_2233",
		},
		{
			name:   "line_separator_u2028",
			input:  "auth failed: Bearer" + string(rune(0x2028)) + "LINESEP_SECRET_TOKEN_3344",
			secret: "LINESEP_SECRET_TOKEN_3344",
		},
		{
			name:   "paragraph_separator_u2029",
			input:  "auth failed: Bearer" + string(rune(0x2029)) + "PARASEP_SECRET_TOKEN_4455",
			secret: "PARASEP_SECRET_TOKEN_4455",
		},
		{
			name:   "bom_ufeff_smuggling",
			input:  string(rune(0xFEFF)) + "Bearer" + string(rune(0xFEFF)) + " BOM_SECRET_TOKEN_5566",
			secret: "BOM_SECRET_TOKEN_5566",
		},
		{
			name:   "soft_hyphen_u00ad_smuggling",
			input:  "auth failed: Bea" + string(rune(0x00AD)) + "rer SOFTHYPHEN" + string(rune(0x00AD)) + "_SECRET_TOKEN_6677",
			secret: "SECRET_TOKEN_6677",
		},
		{
			name:   "zwsp_only_separator_between_scheme_and_token",
			input:  "auth failed: Bearer" + string(rune(0x200B)) + "ZWSP_SEP_ONLY_TOKEN_7788",
			secret: "ZWSP_SEP_ONLY_TOKEN_7788",
		},
		{
			name:   "bom_only_separator_between_scheme_and_token",
			input:  "auth failed: Bearer" + string(rune(0xFEFF)) + "BOM_SEP_ONLY_TOKEN_8899",
			secret: "BOM_SEP_ONLY_TOKEN_8899",
		},
		{
			name:   "word_joiner_u2060_only_separator",
			input:  "auth failed: Bearer" + string(rune(0x2060)) + "WJ_SEP_ONLY_TOKEN_9900",
			secret: "WJ_SEP_ONLY_TOKEN_9900",
		},
		{
			name:   "mongolian_vowel_separator_u180e_only_separator",
			input:  "auth failed: Bearer" + string(rune(0x180E)) + "MVS_SEP_ONLY_TOKEN_1011",
			secret: "MVS_SEP_ONLY_TOKEN_1011",
		},
	}
	for _, tc := range unicodeCases {
		t.Run(tc.name, func(t *testing.T) {
			out := redact.SanitizeAndRedactDisplayString(nil, tc.input, 256)
			if strings.Contains(out, tc.secret) {
				t.Fatalf("SanitizeAndRedactDisplayString leaked %q: %q", tc.secret, out)
			}
			if !strings.Contains(out, "«redacted:") {
				t.Fatalf("expected redacted placeholder, got: %q", out)
			}
		})
	}

	// 验证在长 token 第 8 个字符之后夹入控制字符或 Cf 字符（含 ZWJ/ZWNJ）时，整段 token 必须被整体脱敏，
	// 绝不能只替换前半段而把后半段以明文漏出（同时覆盖 Bearer 与 Basic 以及“Cf 分隔 + 中段走私”组合）。
	midSmuggleChars := []struct {
		name string
		ch   string
	}{
		{name: "zwsp_u200b", ch: string(rune(0x200B))},
		{name: "soft_hyphen_u00ad", ch: string(rune(0x00AD))},
		{name: "bom_ufeff", ch: string(rune(0xFEFF))},
		{name: "ctrl_x01", ch: "\x01"},
		{name: "zwj_u200d", ch: string(rune(0x200D))},
		{name: "zwnj_u200c", ch: string(rune(0x200C))},
	}
	for _, sc := range midSmuggleChars {
		t.Run("mid_token_bearer_"+sc.name, func(t *testing.T) {
			const prefix = "SECRETTOKA"
			const suffix = "BCDEFGHIJKLMNOPQRS1234"
			in := "upstream err: Bearer " + prefix + sc.ch + suffix
			out := redact.SanitizeAndRedactDisplayString(nil, in, 256)
			for _, bad := range []string{prefix, suffix, sc.ch} {
				if strings.Contains(out, bad) {
					t.Fatalf("Bearer mid-token smuggling (%s) leaked %q in %q", sc.name, bad, out)
				}
			}
			if !strings.Contains(out, "Bearer «redacted:") {
				t.Fatalf("expected full Bearer redaction placeholder, got %q", out)
			}
		})
		t.Run("mid_token_basic_"+sc.name, func(t *testing.T) {
			const prefix = "dXNlcjpwYXNz"
			const suffix = "d29yZEFCREVGR0g="
			in := "upstream err: Basic " + prefix + sc.ch + suffix
			out := redact.SanitizeAndRedactDisplayString(nil, in, 256)
			for _, bad := range []string{prefix, suffix, sc.ch} {
				if strings.Contains(out, bad) {
					t.Fatalf("Basic mid-token smuggling (%s) leaked %q in %q", sc.name, bad, out)
				}
			}
			if !strings.Contains(out, "Basic «redacted:") {
				t.Fatalf("expected full Basic redaction placeholder, got %q", out)
			}
		})
	}
	t.Run("cf_separator_combined_with_mid_token_cf", func(t *testing.T) {
		const prefix = "SECRETTOKA"
		const suffix = "BCDEFGHIJKLMNOPQRS5678"
		in := "upstream err: Bearer" + string(rune(0x200B)) + prefix + string(rune(0x200D)) + suffix
		out := redact.SanitizeAndRedactDisplayString(nil, in, 256)
		for _, bad := range []string{prefix, suffix, string(rune(0x200B)), string(rune(0x200D))} {
			if strings.Contains(out, bad) {
				t.Fatalf("combined Cf-sep + mid-token Cf leaked %q in %q", bad, out)
			}
		}
		if !strings.Contains(out, "Bearer «redacted:") {
			t.Fatalf("expected full Bearer redaction placeholder, got %q", out)
		}
	})

	// 验证 scheme 前后紧邻 Cf 或 C0 控制字符时不会因字符删除导致词元粘连或漏出相邻凭据。
	adjacentCases := []struct {
		name           string
		input          string
		mustNotContain []string
		mustContain    []string
	}{
		{
			name:           "cf_before_bearer_adjacent_to_word",
			input:          "auth" + string(rune(0x200B)) + "Bearer PRE_CF_SECRET_TOK_1111",
			mustNotContain: []string{"PRE_CF_SECRET_TOK_1111", string(rune(0x200B))},
			mustContain:    []string{"Bearer «redacted:"},
		},
		{
			name:           "ctrl_x01_before_bearer_adjacent_to_word",
			input:          "auth\x01Bearer PRE_CTRL_SECRET_TOK_2222",
			mustNotContain: []string{"PRE_CTRL_SECRET_TOK_2222", "\x01"},
			mustContain:    []string{"Bearer «redacted:"},
		},
		{
			name:           "cf_before_basic_adjacent_to_word",
			input:          "auth" + string(rune(0x200B)) + "Basic dXNlcjpwYXNzX3ByZV9jZg==",
			mustNotContain: []string{"dXNlcjpwYXNzX3ByZV9jZg==", string(rune(0x200B))},
			mustContain:    []string{"Basic «redacted:"},
		},
		{
			name:           "two_credentials_separated_only_by_cf",
			input:          "Bearer FIRST_TOK_11111111" + string(rune(0x200B)) + "Bearer SECOND_TOK_22222222",
			mustNotContain: []string{"FIRST_TOK_11111111", "SECOND_TOK_22222222", string(rune(0x200B))},
			mustContain:    []string{"Bearer «redacted:"},
		},
		{
			name:           "bearer_and_basic_separated_only_by_cf",
			input:          "Bearer FIRST_TOK_33333333" + string(rune(0xFEFF)) + "Basic dXNlcjpwYXNzX3NlY29uZA==",
			mustNotContain: []string{"FIRST_TOK_33333333", "dXNlcjpwYXNzX3NlY29uZA==", string(rune(0xFEFF))},
			mustContain:    []string{"Bearer «redacted:", "Basic «redacted:"},
		},
		{
			name:           "ctrl_x01_only_separator_after_scheme",
			input:          "Bearer\x01CTRL_ONLY_SEP_TOK_4444 Basic\x01dXNlcjpwYXNzX2N0cmxfc2Vw",
			mustNotContain: []string{"CTRL_ONLY_SEP_TOK_4444", "dXNlcjpwYXNzX2N0cmxfc2Vw", "\x01"},
			mustContain:    []string{"Bearer «redacted:", "Basic «redacted:"},
		},
	}
	for _, tc := range adjacentCases {
		t.Run(tc.name, func(t *testing.T) {
			out := redact.SanitizeAndRedactDisplayString(nil, tc.input, 256)
			for _, bad := range tc.mustNotContain {
				if strings.Contains(out, bad) {
					t.Fatalf("SanitizeAndRedactDisplayString leaked %q in %q", bad, out)
				}
			}
			for _, want := range tc.mustContain {
				if !strings.Contains(out, want) {
					t.Fatalf("expected %q in %q", want, out)
				}
			}
		})
	}
}

func TestShortAuthValueRescansSubsequentSchemeInTextAndDisplay(t *testing.T) {
	cases := []struct {
		name           string
		input          string
		mustNotContain string
		wantPrefix     string
	}{
		{
			name:           "basic_zwsp_bearer",
			input:          "Basic" + string(rune(0x200B)) + "Bearer SECRETTOKEN12345",
			mustNotContain: "SECRETTOKEN12345",
			wantPrefix:     "Bearer «redacted:",
		},
		{
			name:           "basic_ctrl_x01_bearer",
			input:          "Basic\x01Bearer SECRETTOKEN12345",
			mustNotContain: "SECRETTOKEN12345",
			wantPrefix:     "Bearer «redacted:",
		},
		{
			name:           "basic_plus_bearer",
			input:          "Basic +Bearer SECRETTOKEN12345",
			mustNotContain: "SECRETTOKEN12345",
			wantPrefix:     "Bearer «redacted:",
		},
	}

	for _, tc := range cases {
		t.Run("text_with_key_"+tc.name, func(t *testing.T) {
			out := redact.TextWithKey(nil, tc.input)
			if strings.Contains(out, tc.mustNotContain) {
				t.Fatalf("TextWithKey leaked %q in %q", tc.mustNotContain, out)
			}
			if !strings.Contains(out, tc.wantPrefix) {
				t.Fatalf("TextWithKey expected %q in %q", tc.wantPrefix, out)
			}
		})
		t.Run("sanitize_and_redact_"+tc.name, func(t *testing.T) {
			out := redact.SanitizeAndRedactDisplayString(nil, tc.input, 256)
			if strings.Contains(out, tc.mustNotContain) {
				t.Fatalf("SanitizeAndRedactDisplayString leaked %q in %q", tc.mustNotContain, out)
			}
			if !strings.Contains(out, tc.wantPrefix) {
				t.Fatalf("SanitizeAndRedactDisplayString expected %q in %q", tc.wantPrefix, out)
			}
		})
	}
}

func TestPercentEncodedInvalidUTF8HostPreservesValidUTF8(t *testing.T) {
	cases := []struct {
		name           string
		input          string
		mustNotContain []string
	}{
		{
			name:           "percent_basic_host_with_secret_path",
			input:          "upstream failed at http://%Basic/secret-token-1234",
			mustNotContain: []string{"secret-token-1234", "\xba"},
		},
		{
			name:           "percent_basic_host_with_userinfo_and_query",
			input:          "dial https://alice:hunter2@host%Basic/api?token=topsecret99",
			mustNotContain: []string{"alice", "hunter2", "topsecret99", "\xba"},
		},
	}

	for _, tc := range cases {
		t.Run("text_with_key_"+tc.name, func(t *testing.T) {
			out := redact.TextWithKey(nil, tc.input)
			if !utf8.ValidString(out) {
				t.Fatalf("TextWithKey produced invalid UTF-8: %q", out)
			}
			for _, bad := range tc.mustNotContain {
				if strings.Contains(out, bad) {
					t.Fatalf("TextWithKey leaked %q in %q", bad, out)
				}
			}
			if !strings.Contains(out, "«redacted:") {
				t.Fatalf("expected redacted placeholder in %q", out)
			}
		})
		t.Run("sanitize_and_redact_"+tc.name, func(t *testing.T) {
			out := redact.SanitizeAndRedactDisplayString(nil, tc.input, 256)
			if !utf8.ValidString(out) {
				t.Fatalf("SanitizeAndRedactDisplayString produced invalid UTF-8: %q", out)
			}
			for _, bad := range tc.mustNotContain {
				if strings.Contains(out, bad) {
					t.Fatalf("SanitizeAndRedactDisplayString leaked %q in %q", bad, out)
				}
			}
			if !strings.Contains(out, "«redacted:") {
				t.Fatalf("expected redacted placeholder in %q", out)
			}
		})
	}
}
