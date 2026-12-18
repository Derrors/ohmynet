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
	// 任何新拨号都会尝试查询非回环 DNS 203.0.113.53:53 并立即被 TestMain 回环拨号守卫拦截失败。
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

	// 1. 配对（无 agent ID 的临时请求 + 初始拉取与 DNS 刷新）每次新拨号均必须经由注入解析器。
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
		t.Fatalf("expected PairAgent new dials to invoke ResolveHostFunc, calls before=%d after=%d", beforePair, afterPair)
	}

	// 2. 首次冷连接巡检（PollAgent 依次调用 GetInfo 与 GetFRPSStatus）：
	// 首次新拨号必须经由注入解析器，随后 GetFRPSStatus 复用热 TLS 连接，不再触发无用的重复 DNS 解析。
	beforeColdPoll := resolveCalls.Load()
	polled, err := env.agentSvc.PollAgent(ctx, dto.ID)
	if err != nil {
		t.Fatalf("PollAgent (cold): %v", err)
	}
	if polled.Status != agent.StatusOnline {
		t.Fatalf("expected polled agent status %q, got %q", agent.StatusOnline, polled.Status)
	}
	afterColdPoll := resolveCalls.Load()
	if delta := afterColdPoll - beforeColdPoll; delta != 1 {
		t.Fatalf("expected cold PollAgent (GetInfo + GetFRPSStatus) to resolve host exactly once for the single new dial, delta=%d", delta)
	}

	// 3. 热连接上的紧邻巡检必须直接复用空闲连接，不再触发多余解析。
	beforeWarmPoll := resolveCalls.Load()
	if _, err := env.agentSvc.PollAgent(ctx, dto.ID); err != nil {
		t.Fatalf("PollAgent (warm): %v", err)
	}
	afterWarmPoll := resolveCalls.Load()
	if delta := afterWarmPoll - beforeWarmPoll; delta != 0 {
		t.Fatalf("expected warm PollAgent to reuse pooled TLS connection with zero extra DNS lookups, delta=%d", delta)
	}

	// 4. 禁用 agent 回收其复用连接后重新启用，下一次巡检的新拨号必须重新经由注入解析器，
	// 而同轮第二条请求仍复用该新建连接（delta == 1）。
	disabled := false
	if _, err := env.agentSvc.UpdateAgent(ctx, "admin", "127.0.0.1", dto.ID, agent.UpdateAgentInput{Enabled: &disabled}); err != nil {
		t.Fatalf("UpdateAgent(disable): %v", err)
	}
	enabled := true
	if _, err := env.agentSvc.UpdateAgent(ctx, "admin", "127.0.0.1", dto.ID, agent.UpdateAgentInput{Enabled: &enabled}); err != nil {
		t.Fatalf("UpdateAgent(enable): %v", err)
	}
	beforeReDialPoll := resolveCalls.Load()
	if _, err := env.agentSvc.PollAgent(ctx, dto.ID); err != nil {
		t.Fatalf("PollAgent (after disable/enable eviction): %v", err)
	}
	afterReDialPoll := resolveCalls.Load()
	if delta := afterReDialPoll - beforeReDialPoll; delta != 1 {
		t.Fatalf("expected PollAgent after eviction to perform exactly 1 new dial via ResolveHostFunc, delta=%d", delta)
	}

	// 5. 禁用回收空闲连接后再删除 agent，使 DeleteAgent -> RevokeToken 走一次冷连接新拨号，
	// 验证吊销令牌的新拨号同样透传注入解析器。
	if _, err := env.agentSvc.UpdateAgent(ctx, "admin", "127.0.0.1", dto.ID, agent.UpdateAgentInput{Enabled: &disabled}); err != nil {
		t.Fatalf("UpdateAgent(disable before delete): %v", err)
	}
	beforeRevoke := resolveCalls.Load()
	if err := env.agentSvc.DeleteAgent(ctx, "admin", "127.0.0.1", dto.ID, false); err != nil {
		t.Fatalf("DeleteAgent: %v", err)
	}
	afterRevoke := resolveCalls.Load()
	if delta := afterRevoke - beforeRevoke; delta != 1 {
		t.Fatalf("expected cold DeleteAgent (RevokeToken) to invoke ResolveHostFunc exactly once, delta=%d", delta)
	}
}
