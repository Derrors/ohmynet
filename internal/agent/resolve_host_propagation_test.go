package agent_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/agent"
	"github.com/Derrors/ohmynet/internal/agentd"
	"github.com/Derrors/ohmynet/internal/netx"
)

func TestResolveHostFuncPropagatedAcrossPairStatusHeartbeatAndRevoke(t *testing.T) {
	ctx := context.Background()

	// 启动本地回环 agentd，但客户端通过域名 URL 访问它，并故意把 DNS 上游指向非回环测试地址：
	// 若 ServiceConfig.ResolveHostFunc 未正确透传到底层 HTTP 客户端，
	// 请求将尝试拨号非回环 DNS 203.0.113.53:53 并立即被 TestMain 回环拨号守卫拦截失败。
	srv, err := agentd.NewServer(agentd.ServerConfig{
		ListenAddr:  "127.0.0.1:0",
		DataDir:     t.TempDir(),
		OwnIPsFn:    func() []netip.Addr { return nil },
		HasFamilyFn: func(ipv6 bool) bool { return !ipv6 },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Close(cctx)
	}()

	_, port, err := net.SplitHostPort(srv.Addr())
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", srv.Addr(), err)
	}

	const agentHost = "vps-resolve-prop.example.com"
	var resolveCalls atomic.Int32
	resolveFn := func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != agentHost {
			return nil, fmt.Errorf("unexpected host lookup %q", host)
		}
		resolveCalls.Add(1)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}

	env := setupAgentTestEnv(t, &netx.Config{
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		DNSUpstreams:     []string{"203.0.113.53:53"},
	}, resolveFn)

	agentURL := "https://" + net.JoinHostPort(agentHost, port)

	// 1. 配对（Pair + 初始 GetFRPSConfig / GetFRPSStatus）必须经由注入解析器。
	beforePair := resolveCalls.Load()
	dto, err := env.agentSvc.PairAgent(ctx, "admin", "127.0.0.1", agent.PairInput{
		Name:       "resolve-prop-agent",
		URL:        agentURL,
		SPKISHA256: srv.SPKIFingerprint(),
		PairCode:   srv.InitialPairCode(),
	})
	if err != nil {
		t.Fatalf("PairAgent: %v", err)
	}
	afterPair := resolveCalls.Load()
	if afterPair <= beforePair {
		t.Fatalf("expected PairAgent to invoke ResolveHostFunc, calls before=%d after=%d", beforePair, afterPair)
	}

	// 2. 心跳与状态轮询（PollAgent 调用 GetInfo 与 GetFRPSStatus）必须经由注入解析器。
	beforePoll := resolveCalls.Load()
	polled, err := env.agentSvc.PollAgent(ctx, dto.ID)
	if err != nil {
		t.Fatalf("PollAgent: %v", err)
	}
	if polled.Status != agent.StatusOnline {
		t.Fatalf("expected polled agent status %q, got %q", agent.StatusOnline, polled.Status)
	}
	afterPoll := resolveCalls.Load()
	if afterPoll-beforePoll < 2 {
		t.Fatalf("expected PollAgent (GetInfo + GetFRPSStatus) to invoke ResolveHostFunc at least twice, delta=%d", afterPoll-beforePoll)
	}

	// 3. 删除并吊销令牌（DeleteAgent -> RevokeToken）必须经由注入解析器。
	beforeRevoke := resolveCalls.Load()
	if err := env.agentSvc.DeleteAgent(ctx, "admin", "127.0.0.1", dto.ID, false); err != nil {
		t.Fatalf("DeleteAgent: %v", err)
	}
	afterRevoke := resolveCalls.Load()
	if afterRevoke <= beforeRevoke {
		t.Fatalf("expected DeleteAgent (RevokeToken) to invoke ResolveHostFunc, calls before=%d after=%d", beforeRevoke, afterRevoke)
	}
}
