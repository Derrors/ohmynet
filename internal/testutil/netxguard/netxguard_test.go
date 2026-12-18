package netxguard

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

type funcTestRunner func() int

func (f funcTestRunner) Run() int { return f() }

func TestRunWithLoopbackDialGuardForTestOrderExitCodesAndRestore(t *testing.T) {
	// 安装一个自定义外层哨兵守卫，验证运行期间被回环守卫替换、返回或 panic 后精确恢复为原守卫。
	sentinelErr := errors.New("sentinel-outer-guard")
	sentinelCalls := 0
	restoreOuter := netx.SetOutboundDialGuardForTest(func(network, addr string) error {
		sentinelCalls++
		return sentinelErr
	})
	defer restoreOuter()

	ctx := context.Background()
	mgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		OverrideSourceV6: netip.MustParseAddr("::1"),
		DNSUpstreams:     []string{"127.0.0.1:1"},
	})

	assertSentinelRestored := func(t *testing.T) {
		t.Helper()
		before := sentinelCalls
		if _, err := mgr.ResolveHost(ctx, "localhost", netx.FamilyAny, time.Second); !errors.Is(err, sentinelErr) || sentinelCalls != before+1 {
			t.Fatalf("expected outer sentinel guard restored, got err=%v calls=%d", err, sentinelCalls-before)
		}
	}

	t.Run("pass_without_non_loopback_dials_returns_0_and_restores_guard", func(t *testing.T) {
		var buf bytes.Buffer
		ran := false
		code := runWithLoopbackDialGuardForTest(funcTestRunner(func() int {
			ran = true
			// localhost 解析必须放行（此时已替换为回环守卫，不应命中外层哨兵）。
			if ips, err := mgr.ResolveHost(ctx, "localhost", netx.FamilyAny, time.Second); err != nil || len(ips) == 0 {
				t.Errorf("localhost resolve should be allowed inside guard, got ips=%v err=%v", ips, err)
			}
			return 0
		}), "internal/example", &buf)
		if !ran {
			t.Fatal("expected m.Run() to be called")
		}
		if code != 0 {
			t.Fatalf("expected exit code 0, got %d", code)
		}
		if buf.Len() != 0 {
			t.Fatalf("expected empty stderr on pass, got %q", buf.String())
		}
		assertSentinelRestored(t)
	})

	t.Run("failing_tests_without_dial_preserves_nonzero_exit_code", func(t *testing.T) {
		var buf bytes.Buffer
		code := runWithLoopbackDialGuardForTest(funcTestRunner(func() int {
			return 2
		}), "internal/example", &buf)
		if code != 2 {
			t.Fatalf("expected original exit code 2, got %d", code)
		}
		if buf.Len() != 0 {
			t.Fatalf("expected empty stderr when no outbound dials occurred, got %q", buf.String())
		}
	})

	t.Run("passing_tests_with_blocked_outbound_dial_returns_1_and_logs_diag", func(t *testing.T) {
		var buf bytes.Buffer
		var dialErr error
		code := runWithLoopbackDialGuardForTest(funcTestRunner(func() int {
			_, _, dialErr = netx.ProbeSystemDNS(ctx, "example.com")
			return 0
		}), "internal/example", &buf)
		if dialErr == nil || !strings.Contains(dialErr.Error(), "blocked by test guard") {
			t.Fatalf("expected guard active during m.Run() to block non-loopback dial, got %v", dialErr)
		}
		if code != 1 {
			t.Fatalf("expected exit code 1 when outbound dial blocked even if m.Run() returned 0, got %d", code)
		}
		msg := buf.String()
		if !strings.Contains(msg, "FAIL: internal/example tests attempted 1 non-loopback outbound dial(s):") ||
			!strings.Contains(msg, "system-dns example.com") {
			t.Fatalf("unexpected diagnostic stderr: %q", msg)
		}
		assertSentinelRestored(t)
	})

	t.Run("failing_tests_with_blocked_outbound_dial_returns_1", func(t *testing.T) {
		var buf bytes.Buffer
		code := runWithLoopbackDialGuardForTest(funcTestRunner(func() int {
			_, _, _ = netx.ProbeSystemDNS(ctx, "blocked.example.com")
			return 3
		}), "internal/example", &buf)
		if code != 1 {
			t.Fatalf("expected exit code 1 when outbound dial blocked, got %d", code)
		}
		if !strings.Contains(buf.String(), "system-dns blocked.example.com") {
			t.Fatalf("expected blocked addr in stderr, got %q", buf.String())
		}
	})

	t.Run("nil_runner_returns_1_and_restores_guard", func(t *testing.T) {
		var buf bytes.Buffer
		code := runWithLoopbackDialGuardForTest(nil, "internal/example", &buf)
		if code != 1 {
			t.Fatalf("expected exit code 1 on nil runner, got %d", code)
		}
		if !strings.Contains(buf.String(), "nil runner") {
			t.Fatalf("expected nil runner message, got %q", buf.String())
		}
		assertSentinelRestored(t)
	})

	t.Run("panic_during_run_still_restores_guard", func(t *testing.T) {
		var buf bytes.Buffer
		panicked := false
		func() {
			defer func() {
				if r := recover(); r != nil {
					panicked = true
				}
			}()
			_ = runWithLoopbackDialGuardForTest(funcTestRunner(func() int {
				panic("simulated test runner panic")
			}), "internal/example", &buf)
		}()
		if !panicked {
			t.Fatal("expected panic to propagate")
		}
		assertSentinelRestored(t)
	})
}
