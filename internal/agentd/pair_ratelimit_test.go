package agentd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
)

// TestPairRateLimitBeforeVerificationAndNoGlobalInvalidation 验证配对码限流语义：
// 1. 多个不同来源 IP（含不同 IPv6 /64）发送超过 5 次错码，绝不导致配对码全局作废；
// 2. 单一来源 IP（及同一 IPv6 /64）达到限流上限后直接返回 429，且不再校验或消耗正确配对码；
// 3. 在 TTL 内未超限的来源仍可用该正确配对码成功配对。
func TestPairRateLimitBeforeVerificationAndNoGlobalInvalidation(t *testing.T) {
	now := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	srv := newTestAgentServer(t, ServerConfig{
		Now:                 func() time.Time { return now },
		AuthFailLimitPerMin: 3,
	})
	realCode := srv.InitialPairCode()

	doPairFrom := func(remoteAddr, code string) int {
		body, _ := json.Marshal(agentproto.PairRequest{PairCode: code, ClientName: "ohmynet-client"})
		req := httptest.NewRequest(http.MethodPost, agentproto.PathPair, bytes.NewReader(body))
		req.RemoteAddr = remoteAddr
		rr := httptest.NewRecorder()
		srv.httpServer.Handler.ServeHTTP(rr, req)
		return rr.Code
	}

	// 1. 4 个不同来源各自错码 2 次（累计 8 次 > 原 5 次上限），均返回 401，不作废配对码。
	otherSources := []string{
		"192.0.2.10:40001",
		"192.0.2.11:40002",
		"[2001:db8:1::10]:40003",
		"[2001:db8:2::20]:40004",
	}
	for _, src := range otherSources {
		for range 2 {
			if code := doPairFrom(src, "WRONG-CODE-0000"); code != http.StatusUnauthorized {
				t.Fatalf("source %s wrong code: got %d, want 401", src, code)
			}
		}
	}

	// 2. 同一来源（及同一 IPv6 /64 内不同地址）连续 3 次错码后超限，第 4 次即使传正确配对码也必须返回 429，
	//    并且绝不消耗正确配对码。
	ipv6SubnetAddrs := []string{
		"[2001:db8:abcd:0001::1]:50001",
		"[2001:db8:abcd:0001::2]:50002",
		"[2001:db8:abcd:0001::3]:50003",
	}
	for _, addr := range ipv6SubnetAddrs {
		if code := doPairFrom(addr, "WRONG-CODE-0000"); code != http.StatusUnauthorized {
			t.Fatalf("ipv6 /64 attempt %s: got %d, want 401", addr, code)
		}
	}
	// 第 4 次传真正配对码 -> 先命中 429，配对码未被校验也未被消耗！
	if code := doPairFrom("[2001:db8:abcd:0001::99]:50004", realCode); code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited /64 with valid pair code: got %d, want 429", code)
	}

	// 3. 另一未超限来源在 TTL 内使用同一个正确配对码 -> 成功配对 200！
	if code := doPairFrom("198.51.100.25:55555", realCode); code != http.StatusOK {
		t.Fatalf("valid pair code from clean source should still succeed (200), got %d", code)
	}

	// 4. 配对成功后该一次性配对码已消费 -> 再次使用返回 401。
	if code := doPairFrom("203.0.113.30:55556", realCode); code != http.StatusUnauthorized {
		t.Fatalf("consumed pair code reuse: got %d, want 401", code)
	}
}
