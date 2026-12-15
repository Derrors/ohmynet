package frpengine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fatedier/frp/client"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
)

// fakeClock 为测试提供可控时钟与确定性定时器，消除真实 sleep 导致的脆弱时序依赖。
type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	timers  []*fakeTimer
	created chan time.Duration
}

type fakeTimer struct {
	clock    *fakeClock
	deadline time.Time
	duration time.Duration
	ch       chan time.Time
	stopped  bool
	fired    bool
}

func newFakeClock() *fakeClock {
	return &fakeClock{
		now:     time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		created: make(chan time.Duration, 64),
	}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) NewTimer(d time.Duration) Timer {
	c.mu.Lock()
	ft := &fakeTimer{
		clock:    c,
		deadline: c.now.Add(d),
		duration: d,
		ch:       make(chan time.Time, 1),
	}
	if d <= 0 {
		ft.fired = true
		ft.ch <- c.now
	} else {
		c.timers = append(c.timers, ft)
	}
	c.mu.Unlock()
	select {
	case c.created <- d:
	default:
	}
	return ft
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	remaining := c.timers[:0]
	var toFire []*fakeTimer
	for _, ft := range c.timers {
		if ft.stopped || ft.fired {
			continue
		}
		if !ft.deadline.After(now) {
			ft.fired = true
			toFire = append(toFire, ft)
		} else {
			remaining = append(remaining, ft)
		}
	}
	c.timers = remaining
	c.mu.Unlock()

	for _, ft := range toFire {
		select {
		case ft.ch <- now:
		default:
		}
	}
}

func (c *fakeClock) WaitTimer(t *testing.T, timeout time.Duration) time.Duration {
	t.Helper()
	select {
	case d := <-c.created:
		return d
	case <-time.After(timeout):
		t.Fatal("timed out waiting for fakeClock timer creation")
		return 0
	}
}

func (t *fakeTimer) C() <-chan time.Time { return t.ch }

func (t *fakeTimer) Stop() bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	wasActive := !t.stopped && !t.fired
	t.stopped = true
	return wasActive
}

func TestBuildClientCommonConfigSetsLoginFailExitFalse(t *testing.T) {
	cfg, err := BuildClientCommonConfig(ServerSpec{
		OriginalAddr:   "frps.example.test",
		ResolvedIP:     "198.51.100.10",
		ConnectLocalIP: "192.0.2.10",
		ServerPort:     7000,
		Auth:           AuthSpec{Method: "token", Token: "tok"},
		Transport:      TransportSpec{Protocol: "tcp", TLS: TLSTransport{Enable: boolPtr(false)}},
	})
	if err != nil {
		t.Fatalf("BuildClientCommonConfig failed: %v", err)
	}
	if cfg.LoginFailExit == nil || *cfg.LoginFailExit {
		t.Fatalf("expected LoginFailExit explicitly false, got %v", cfg.LoginFailExit)
	}
}

func TestComputeRetryBackoffBoundsAndGrowth(t *testing.T) {
	initial := 5 * time.Second
	maxDelay := 5 * time.Minute

	// 关闭抖动时验证严格指数增长与上限截断
	wantNoJitter := []time.Duration{
		5 * time.Second,
		10 * time.Second,
		20 * time.Second,
		40 * time.Second,
		80 * time.Second,
		160 * time.Second,
		5 * time.Minute,
		5 * time.Minute,
	}
	for attempt, want := range wantNoJitter {
		if got := computeRetryBackoff(attempt, initial, maxDelay, 0); got != want {
			t.Fatalf("attempt %d without jitter: want %v, got %v", attempt, want, got)
		}
	}

	// 开启 20% 抖动时结果始终落在 [delay*(1-j), min(max, delay*(1+j))] 内
	for i := 0; i < 100; i++ {
		got := computeRetryBackoff(2, initial, maxDelay, 0.2)
		if got < 16*time.Second || got > 24*time.Second {
			t.Fatalf("jittered backoff out of [16s, 24s]: %v", got)
		}
		capped := computeRetryBackoff(10, initial, maxDelay, 0.2)
		if capped < 4*time.Minute || capped > maxDelay {
			t.Fatalf("capped jittered backoff out of [4m, 5m]: %v", capped)
		}
	}
}

// scriptedConnector 在内存管道上模拟真实 frp v1 登录握手（读取 Login 并回复 LoginResp），
// 也可按需模拟黑洞阻塞登录、登录拒绝错误或登录后主动断连。
type scriptedConnector struct {
	ctx       context.Context
	openFn    func() error
	loginErr  string
	hangLogin bool
	closed    chan struct{}
	once      sync.Once
}

func (c *scriptedConnector) Open() error {
	if c.openFn != nil {
		return c.openFn()
	}
	return nil
}

func (c *scriptedConnector) Connect() (net.Conn, error) {
	c1, c2 := net.Pipe()
	go func() {
		defer func() { _ = c2.Close() }()
		go func() {
			select {
			case <-c.closed:
			case <-c.ctx.Done():
			}
			_ = c1.Close()
			_ = c2.Close()
		}()

		rw := msg.NewV1ReadWriter(c2)
		var loginMsg msg.Login
		if err := rw.ReadMsgInto(&loginMsg); err != nil {
			return
		}
		if c.hangLogin {
			_, _ = io.Copy(io.Discard, c2)
			return
		}
		resp := &msg.LoginResp{
			Version: loginMsg.Version,
			RunID:   "run-scripted-test",
			Error:   c.loginErr,
		}
		if err := rw.WriteMsg(resp); err != nil {
			return
		}
		if c.loginErr != "" {
			return
		}
		_, _ = io.Copy(io.Discard, c2)
	}()
	return c1, nil
}

func (c *scriptedConnector) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

type stateEvent struct {
	state   ServerState
	lastErr string
}

type recordObserver struct {
	mu     sync.Mutex
	events []stateEvent
}

func (o *recordObserver) OnServerState(_ string, state ServerState, _ string, lastErr string) {
	o.mu.Lock()
	o.events = append(o.events, stateEvent{state: state, lastErr: lastErr})
	o.mu.Unlock()
}

func (o *recordObserver) OnProxiesObserved(_ string, _ []ProxyRuntimeState) {}
func (o *recordObserver) OnUnexpectedExit(_ string, _ error)                {}
func (o *recordObserver) OnStopped(_ string)                                {}

func (o *recordObserver) snapshot() []stateEvent {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]stateEvent(nil), o.events...)
}

func newTestBundle(serverID, token string) (*RuntimeBundle, error) {
	common, err := BuildClientCommonConfig(ServerSpec{
		OriginalAddr:   "127.0.0.1",
		ResolvedIP:     "127.0.0.1",
		ConnectLocalIP: "127.0.0.1",
		ServerPort:     7000,
		Auth:           AuthSpec{Method: "token", Token: token},
		Transport:      TransportSpec{Protocol: "tcp", TLS: TLSTransport{Enable: boolPtr(false)}},
	})
	if err != nil {
		return nil, err
	}
	return &RuntimeBundle{
		ServerID:     serverID,
		Common:       common,
		CommonHash:   CommonConfigHash(common),
		BoundLocalIP: "127.0.0.1",
	}, nil
}

func leakedEngineGoroutineStacks() string {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	blocks := strings.Split(string(buf[:n]), "\n\n")
	var leaked []string
	markers := []string{
		"frpengine.(*Engine).superviseServer",
		"frpengine.(*Engine).monitorServiceStatus",
		"frpengine.(*Engine).monitorProxyStatus",
		"frpengine.(*Engine).startReserved",
	}
	for _, b := range blocks {
		for _, m := range markers {
			if strings.Contains(b, m) {
				leaked = append(leaked, b)
				break
			}
		}
	}
	return strings.Join(leaked, "\n\n")
}

func TestEngineSupervisorStateMachineAndBackoffTable(t *testing.T) {
	cases := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "buildService fails then retries with deterministic backoff to running",
			run: func(t *testing.T) {
				clk := newFakeClock()
				obs := &recordObserver{}
				var loadAttempts atomic.Int32

				eng, err := New(Options{
					DataDir:             t.TempDir(),
					Observer:            obs,
					Clock:               clk,
					StartupStableWindow: 20 * time.Millisecond,
					ProxyCheckInterval:  time.Hour,
					RetryInitialDelay:   5 * time.Second,
					RetryMaxDelay:       5 * time.Minute,
					RetryJitter:         -1,
					Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
						n := loadAttempts.Add(1)
						if n <= 2 {
							return nil, errors.New("temporary dns lookup failure")
						}
						return newTestBundle(serverID, "tok-retry")
					},
					ConnectorCreator: func(ctx context.Context, _ *v1.ClientCommonConfig) client.Connector {
						return &scriptedConnector{ctx: ctx, closed: make(chan struct{})}
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer eng.StopAll()

				if err := eng.StartSupervised("srvbuild0000001"); err != nil {
					t.Fatalf("StartSupervised failed: %v", err)
				}

				// 精确验证第 1、2 次退避间隔为 5s 与 10s，无需真实等待
				if got := clk.WaitTimer(t, 2*time.Second); got != 5*time.Second {
					t.Fatalf("expected 1st backoff 5s, got %v", got)
				}
				clk.Advance(5 * time.Second)
				if got := clk.WaitTimer(t, 2*time.Second); got != 10*time.Second {
					t.Fatalf("expected 2nd backoff 10s, got %v", got)
				}
				clk.Advance(10 * time.Second)

				waitForCondition(t, 3*time.Second, func() bool {
					evs := obs.snapshot()
					seenErr := false
					for _, e := range evs {
						if e.state == ServerStateError && strings.Contains(e.lastErr, "temporary dns") {
							seenErr = true
						}
						if seenErr && e.state == ServerStateRunning {
							return true
						}
					}
					return false
				}, "buildService failures to recover into running state")

				if got := loadAttempts.Load(); got != 3 {
					t.Fatalf("expected exactly 3 loader attempts, got %d", got)
				}
			},
		},
		{
			name: "Open alone without login never reports running and login success transitions starting -> error -> running",
			run: func(t *testing.T) {
				obs := &recordObserver{}
				var attempts atomic.Int32

				eng, err := New(Options{
					DataDir:             t.TempDir(),
					Observer:            obs,
					StartupStableWindow: 20 * time.Millisecond,
					ProxyCheckInterval:  time.Hour,
					Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
						return newTestBundle(serverID, "tok-open")
					},
					ConnectorCreator: func(ctx context.Context, _ *v1.ClientCommonConfig) client.Connector {
						n := attempts.Add(1)
						switch n {
						case 1:
							return &scriptedConnector{
								ctx:    ctx,
								closed: make(chan struct{}),
								openFn: func() error { return errors.New("simulated first dial refusal") },
							}
						case 2:
							// TCP 连通但登录被拒：绝不能上报 running，且必须保留真实拒绝原因
							return &scriptedConnector{
								ctx:      ctx,
								closed:   make(chan struct{}),
								loginErr: "token in login doesn't match token from configuration",
							}
						default:
							return &scriptedConnector{
								ctx:    ctx,
								closed: make(chan struct{}),
							}
						}
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer eng.StopAll()

				if err := eng.Start("srvstate0000001"); err != nil {
					t.Fatalf("Start failed: %v", err)
				}

				// frp 内部 loopLoginUntilSuccess 首次失败退避约 2s、第二次失败约 4s，总计约 6.5s。
				waitForCondition(t, 10*time.Second, func() bool {
					evs := obs.snapshot()
					return len(evs) > 0 && evs[len(evs)-1].state == ServerStateRunning
				}, "transition starting -> error -> running after login succeeds")

				evs := obs.snapshot()
				startIdx, dialErrIdx, tokenErrIdx, runIdx := -1, -1, -1, -1
				for i, e := range evs {
					if e.state == ServerStateStarting && startIdx == -1 {
						startIdx = i
					}
					if e.state == ServerStateError && strings.Contains(e.lastErr, "simulated first dial refusal") && dialErrIdx == -1 {
						dialErrIdx = i
					}
					if e.state == ServerStateError && strings.Contains(e.lastErr, "token in login doesn't match") && tokenErrIdx == -1 {
						tokenErrIdx = i
					}
					if e.state == ServerStateRunning && runIdx == -1 {
						runIdx = i
					}
				}
				if !(startIdx >= 0 && startIdx < dialErrIdx && dialErrIdx < tokenErrIdx && tokenErrIdx < runIdx) {
					t.Fatalf("expected strict starting -> dial error -> token error -> running without premature running, got %+v", evs)
				}
			},
		},
		{
			name: "manual Stop during backoff emits stopped state, clears error, and stops retries",
			run: func(t *testing.T) {
				clk := newFakeClock()
				obs := &recordObserver{}
				var loadAttempts atomic.Int32

				eng, err := New(Options{
					DataDir:           t.TempDir(),
					Observer:          obs,
					Clock:             clk,
					RetryInitialDelay: 5 * time.Second,
					RetryMaxDelay:     5 * time.Minute,
					RetryJitter:       -1,
					Loader: func(_ context.Context, _ string) (*RuntimeBundle, error) {
						loadAttempts.Add(1)
						return nil, errors.New("temporary dns failure")
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer eng.StopAll()

				const id = "srvstop00000001"
				if err := eng.StartSupervised(id); err != nil {
					t.Fatalf("StartSupervised failed: %v", err)
				}
				if got := clk.WaitTimer(t, 2*time.Second); got != 5*time.Second {
					t.Fatalf("expected 5s backoff timer, got %v", got)
				}
				waitForCondition(t, 2*time.Second, func() bool {
					evs := obs.snapshot()
					return len(evs) > 0 && evs[len(evs)-1].state == ServerStateError
				}, "error state before Stop")

				if err := eng.Stop(id); err != nil {
					t.Fatalf("Stop failed: %v", err)
				}
				evs := obs.snapshot()
				last := evs[len(evs)-1]
				if last.state != ServerStateStopped || last.lastErr != "" {
					t.Fatalf("expected Stop during backoff to emit stopped with empty error, got %+v", last)
				}
				if eng.IsRunning(id) || eng.IsSupervised(id) {
					t.Fatalf("expected neither running nor supervised after Stop")
				}

				afterStop := loadAttempts.Load()
				clk.Advance(10 * time.Minute)
				time.Sleep(30 * time.Millisecond)
				if got := loadAttempts.Load(); got != afterStop {
					t.Fatalf("expected zero retries after manual Stop, attempts grew %d -> %d", afterStop, got)
				}
			},
		},
		{
			name: "backoff resets after real login success and WakeSupervisor wakes long backoff immediately",
			run: func(t *testing.T) {
				clk := newFakeClock()
				obs := &recordObserver{}
				var loadAttempts atomic.Int32
				var failBuild atomic.Bool
				failBuild.Store(true)

				eng, err := New(Options{
					DataDir:             t.TempDir(),
					Observer:            obs,
					Clock:               clk,
					StartupStableWindow: 20 * time.Millisecond,
					ProxyCheckInterval:  time.Hour,
					RetryInitialDelay:   5 * time.Second,
					RetryMaxDelay:       5 * time.Minute,
					RetryJitter:         -1,
					Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
						loadAttempts.Add(1)
						if failBuild.Load() {
							return nil, errors.New("broken config")
						}
						return newTestBundle(serverID, "tok-ok")
					},
					ConnectorCreator: func(ctx context.Context, _ *v1.ClientCommonConfig) client.Connector {
						return &scriptedConnector{ctx: ctx, closed: make(chan struct{})}
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer eng.StopAll()

				const id = "srvwake00000001"
				if err := eng.StartSupervised(id); err != nil {
					t.Fatal(err)
				}
				// 连续失败 3 次使退避增长到 5s -> 10s -> 20s
				if d := clk.WaitTimer(t, 2*time.Second); d != 5*time.Second {
					t.Fatalf("attempt 1 backoff want 5s, got %v", d)
				}
				clk.Advance(5 * time.Second)
				if d := clk.WaitTimer(t, 2*time.Second); d != 10*time.Second {
					t.Fatalf("attempt 2 backoff want 10s, got %v", d)
				}
				clk.Advance(10 * time.Second)
				if d := clk.WaitTimer(t, 2*time.Second); d != 20*time.Second {
					t.Fatalf("attempt 3 backoff want 20s, got %v", d)
				}

				// 20s 退避期间唤醒但配置仍失败：应立即重试且退避重置回 5s（无需推进时钟）
				if !eng.WakeSupervisor(id) {
					t.Fatal("expected WakeSupervisor to return true")
				}
				if d := clk.WaitTimer(t, 2*time.Second); d != 5*time.Second {
					t.Fatalf("expected backoff reset to 5s after WakeSupervisor, got %v", d)
				}

				// 再次唤醒前修复配置：应无需推进时钟立即成功并进入 running
				failBuild.Store(false)
				if !eng.WakeSupervisor(id) {
					t.Fatal("expected WakeSupervisor to return true")
				}
				waitForCondition(t, 2*time.Second, func() bool {
					evs := obs.snapshot()
					return len(evs) > 0 && evs[len(evs)-1].state == ServerStateRunning
				}, "WakeSupervisor recovery to running")

				// 成功登录后再模拟实例退出且下一次启动失败：因已真实登录过，退避应从 5s 重新起步
				failBuild.Store(true)
				if err := eng.StopInstance(id); err != nil {
					t.Fatalf("StopInstance failed: %v", err)
				}
				if d := clk.WaitTimer(t, 2*time.Second); d != 5*time.Second {
					t.Fatalf("expected post-login exit backoff reset to 5s, got %v", d)
				}
			},
		},
		{
			name: "Stop and StopAll exit all supervised and running goroutines without leak",
			run: func(t *testing.T) {
				clk := newFakeClock()
				eng, err := New(Options{
					DataDir:             t.TempDir(),
					Clock:               clk,
					StartupStableWindow: 20 * time.Millisecond,
					ProxyCheckInterval:  time.Hour,
					RetryInitialDelay:   5 * time.Second,
					RetryMaxDelay:       5 * time.Minute,
					RetryJitter:         -1,
					Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
						if serverID == "srvleakfail0001" {
							return nil, errors.New("always failing build")
						}
						return newTestBundle(serverID, "tok-leak")
					},
					ConnectorCreator: func(ctx context.Context, _ *v1.ClientCommonConfig) client.Connector {
						return &scriptedConnector{ctx: ctx, closed: make(chan struct{})}
					},
				})
				if err != nil {
					t.Fatal(err)
				}

				if err := eng.StartSupervised("srvleakfail0001"); err != nil {
					t.Fatal(err)
				}
				if err := eng.StartSupervised("srvleakrun00002"); err != nil {
					t.Fatal(err)
				}
				waitForCondition(t, 2*time.Second, func() bool {
					return eng.IsRunning("srvleakrun00002")
				}, "running supervised server to start")

				if err := eng.Stop("srvleakfail0001"); err != nil {
					t.Fatalf("Stop failed: %v", err)
				}
				eng.StopAll()

				waitForCondition(t, 2*time.Second, func() bool {
					return leakedEngineGoroutineStacks() == ""
				}, "all engine goroutines to exit after StopAll")
				if stacks := leakedEngineGoroutineStacks(); stacks != "" {
					t.Fatalf("leaked engine goroutines after StopAll:\n%s", stacks)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, tc.run)
	}
}

func TestEngineSingleStartupLoadAndRestartMinInterval(t *testing.T) {
	clk := newFakeClock()
	obs := &recordObserver{}
	var loadCount atomic.Int32
	var tokenVer atomic.Int32
	tokenVer.Store(1)

	eng, err := New(Options{
		DataDir:             t.TempDir(),
		Observer:            obs,
		Clock:               clk,
		StartupStableWindow: 20 * time.Millisecond,
		ProxyCheckInterval:  time.Hour,
		RestartMinInterval:  2 * time.Second,
		Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
			loadCount.Add(1)
			return newTestBundle(serverID, fmt.Sprintf("tok-%d", tokenVer.Load()))
		},
		ConnectorCreator: func(ctx context.Context, _ *v1.ClientCommonConfig) client.Connector {
			return &scriptedConnector{ctx: ctx, closed: make(chan struct{})}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.StopAll()

	serverID := "srvsingle000001"
	if err := eng.Start(serverID); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	waitForCondition(t, 2*time.Second, func() bool {
		evs := obs.snapshot()
		return len(evs) > 0 && evs[len(evs)-1].state == ServerStateRunning
	}, "initial login running")

	// 正常启动期间未收到并发热重载请求，loader 应严格只调用一次。
	if got := loadCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 loader call on normal startup, got %d", got)
	}

	// 第一次重启立即执行，不产生等待定时器。
	tokenVer.Store(2)
	if !eng.RequestRestart(serverID) {
		t.Fatal("first RequestRestart returned false")
	}
	waitForCondition(t, 2*time.Second, func() bool {
		return loadCount.Load() >= 2 && eng.isSessionLive(serverID)
	}, "first restart to complete")

	// 立即发起第二次重启，必须等待完整 2s 的 RestartMinInterval 窗口。
	tokenVer.Store(3)
	if !eng.RequestRestart(serverID) {
		t.Fatal("second RequestRestart returned false")
	}
	if d := clk.WaitTimer(t, 2*time.Second); d != 2*time.Second {
		t.Fatalf("expected exact 2s restart wait timer, got %v", d)
	}
	clk.Advance(1999 * time.Millisecond)
	time.Sleep(30 * time.Millisecond)
	if got := loadCount.Load(); got != 2 {
		t.Fatalf("expected restart still waiting at 1999ms, loads=%d", got)
	}
	clk.Advance(1 * time.Millisecond)
	waitForCondition(t, 2*time.Second, func() bool {
		return loadCount.Load() == 3
	}, "second restart to complete right at 2000ms")
}

func TestRequestRestartDuringRestartWaitAndBuildService(t *testing.T) {
	t.Run("during RestartMinInterval wait stays live and reaches running", func(t *testing.T) {
		const id = "srvwaitrestart1"
		clk := newFakeClock()
		obs := &recordObserver{}
		var loads atomic.Int32

		eng, err := New(Options{
			DataDir:             t.TempDir(),
			Observer:            obs,
			Clock:               clk,
			StartupStableWindow: 20 * time.Millisecond,
			ProxyCheckInterval:  time.Hour,
			RestartMinInterval:  2 * time.Second,
			Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
				loads.Add(1)
				return newTestBundle(serverID, "tok")
			},
			ConnectorCreator: func(ctx context.Context, _ *v1.ClientCommonConfig) client.Connector {
				return &scriptedConnector{ctx: ctx, closed: make(chan struct{})}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer eng.StopAll()

		if err := eng.Start(id); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 2*time.Second, func() bool {
			evs := obs.snapshot()
			return len(evs) > 0 && evs[len(evs)-1].state == ServerStateRunning
		}, "initial running")

		// 第一次立即重启，随后立刻发起第二次重启进入 2s 等待窗口
		eng.RequestRestart(id)
		waitForCondition(t, 2*time.Second, func() bool {
			return loads.Load() == 2 && eng.isSessionLive(id)
		}, "first restart loaded")

		eng.RequestRestart(id)
		if d := clk.WaitTimer(t, 2*time.Second); d != 2*time.Second {
			t.Fatalf("expected 2s restart wait timer, got %v", d)
		}
		// 等待窗口期内再次调用 RequestRestart 不得污染新实例的 restartRequested 标志
		eng.RequestRestart(id)

		clk.Advance(2 * time.Second)
		waitForCondition(t, 2*time.Second, func() bool {
			evs := obs.snapshot()
			return loads.Load() == 3 && len(evs) > 0 && evs[len(evs)-1].state == ServerStateRunning
		}, "restarted instance to reach running")

		eng.mu.Lock()
		inst := eng.instances[id]
		rr := inst != nil && inst.restartRequested
		eng.mu.Unlock()
		if rr {
			t.Fatal("expected inst.restartRequested=false after restart wait completes")
		}
		if !eng.isSessionLive(id) {
			t.Fatal("expected isSessionLive=true after restart wait completes")
		}
	})

	t.Run("during buildService schedules fresh reload automatically", func(t *testing.T) {
		const id = "srvbuildrestart"
		clk := newFakeClock()
		obs := &recordObserver{}
		var loads atomic.Int32
		firstLoadEntered := make(chan struct{})
		releaseFirstLoad := make(chan struct{})

		eng, err := New(Options{
			DataDir:             t.TempDir(),
			Observer:            obs,
			Clock:               clk,
			StartupStableWindow: 20 * time.Millisecond,
			ProxyCheckInterval:  time.Hour,
			RestartMinInterval:  time.Millisecond,
			Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
				n := loads.Add(1)
				if n == 1 {
					close(firstLoadEntered)
					<-releaseFirstLoad
					return newTestBundle(serverID, "stale-tok")
				}
				return newTestBundle(serverID, "fresh-tok")
			},
			ConnectorCreator: func(ctx context.Context, _ *v1.ClientCommonConfig) client.Connector {
				return &scriptedConnector{ctx: ctx, closed: make(chan struct{})}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer eng.StopAll()

		startDone := make(chan error, 1)
		go func() { startDone <- eng.Start(id) }()

		select {
		case <-firstLoadEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for first buildService loader call")
		}
		// 在 buildService 尚未完成前触发 RequestRestart，随后放行首次 loader
		if !eng.RequestRestart(id) {
			t.Fatal("expected RequestRestart to return true during buildService")
		}
		close(releaseFirstLoad)
		if err := <-startDone; err != nil {
			t.Fatalf("Start returned unexpected error: %v", err)
		}

		// 第二次加载应自动触发，最终以新配置进入 running 且保持 live
		waitForCondition(t, 2*time.Second, func() bool {
			evs := obs.snapshot()
			return loads.Load() >= 2 && len(evs) > 0 && evs[len(evs)-1].state == ServerStateRunning
		}, "second build with fresh config to reach running")

		if !eng.isSessionLive(id) {
			t.Fatal("expected session live after buildService-pending restart")
		}
		eng.mu.Lock()
		inst := eng.instances[id]
		gotToken := ""
		if inst != nil && inst.common != nil {
			gotToken = inst.common.Auth.Token
		}
		eng.mu.Unlock()
		if gotToken != "fresh-tok" {
			t.Fatalf("expected active config token to be fresh-tok, got %q", gotToken)
		}
	})
}

func TestStopDoesNotRaceSupervisorIntoRevival(t *testing.T) {
	const id = "srvstoprace0001"
	const iters = 3000
	dataDir := t.TempDir()
	discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	revivedLaunches := 0
	runningAfterStop := 0

	for i := 0; i < iters; i++ {
		var engPtr atomic.Pointer[Engine]
		var revived atomic.Bool
		eng, err := New(Options{
			DataDir:             dataDir,
			Logger:              discardLogger,
			StartupStableWindow: 20 * time.Millisecond,
			ProxyCheckInterval:  time.Hour,
			RetryInitialDelay:   time.Microsecond,
			RetryMaxDelay:       time.Microsecond,
			RetryJitter:         -1,
			Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
				e := engPtr.Load()
				e.mu.Lock()
				sup := e.supervisors[serverID]
				inst := e.instances[serverID]
				missed := sup == nil && inst != nil && !inst.stopRequested
				e.mu.Unlock()
				if missed {
					revived.Store(true)
					return newTestBundle(serverID, "tok")
				}
				return nil, errors.New("transient")
			},
			ConnectorCreator: func(ctx context.Context, _ *v1.ClientCommonConfig) client.Connector {
				return &scriptedConnector{
					ctx:    ctx,
					closed: make(chan struct{}),
					openFn: func() error { return errors.New("refused") },
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		engPtr.Store(eng)
		_ = eng.StartSupervised(id)
		time.Sleep(time.Duration(i%7) * 50 * time.Microsecond)
		if err := eng.Stop(id); err != nil {
			eng.StopAll()
			t.Fatalf("iteration %d: Stop failed: %v", i, err)
		}
		if revived.Load() {
			revivedLaunches++
		}
		if eng.IsRunning(id) || eng.IsSupervised(id) {
			runningAfterStop++
		}
		eng.StopAll()
	}

	if revivedLaunches != 0 || runningAfterStop != 0 {
		t.Fatalf("Stop raced supervisor across %d iterations: revivedLaunches=%d runningAfterStop=%d",
			iters, revivedLaunches, runningAfterStop)
	}
}

func TestStopInterruptsBlackholeLoginImmediately(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	accepted := make(chan struct{}, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case accepted <- struct{}{}:
			default:
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(io.Discard, c)
			}(conn)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	obs := &recordObserver{}
	eng, err := New(Options{
		DataDir:             t.TempDir(),
		Observer:            obs,
		StartupStableWindow: 50 * time.Millisecond,
		ProxyCheckInterval:  time.Hour,
		Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
			common, err := BuildClientCommonConfig(ServerSpec{
				OriginalAddr:   "127.0.0.1",
				ResolvedIP:     "127.0.0.1",
				ConnectLocalIP: "127.0.0.1",
				ServerPort:     port,
				Auth:           AuthSpec{Method: "token", Token: "blackhole-tok"},
				Transport:      TransportSpec{Protocol: "tcp", TLS: TLSTransport{Enable: boolPtr(false)}},
			})
			if err != nil {
				return nil, err
			}
			return &RuntimeBundle{
				ServerID:     serverID,
				Common:       common,
				CommonHash:   CommonConfigHash(common),
				BoundLocalIP: "127.0.0.1",
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.StopAll()

	const id = "srvblackhole001"
	if err := eng.Start(id); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for frpc to connect to blackhole listener")
	}
	// 等待客户端写出 Login 并阻塞在 exchangeLogin 的 10s 读超时中
	time.Sleep(100 * time.Millisecond)

	// 黑洞服务器从未回复 LoginResp，绝不能误报 running
	for _, ev := range obs.snapshot() {
		if ev.state == ServerStateRunning {
			t.Fatalf("blackhole login must never report running, got events=%+v", obs.snapshot())
		}
	}

	t0 := time.Now()
	if err := eng.Stop(id); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	elapsed := time.Since(t0)
	if elapsed >= time.Second {
		t.Fatalf("expected Stop to interrupt blackhole login within 1s, took %v", elapsed)
	}
	if eng.IsRunning(id) {
		t.Fatal("expected IsRunning=false after Stop")
	}
}

func TestObservedConnectorCancelDuringOpenIsRaceFree(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer func() { _ = ln.Close() }()

	accepted := make(chan struct{}, 64)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case accepted <- struct{}{}:
			default:
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(io.Discard, c)
			}(conn)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	common, err := BuildClientCommonConfig(ServerSpec{
		OriginalAddr:   "127.0.0.2",
		ResolvedIP:     "127.0.0.2",
		ConnectLocalIP: "127.0.0.2",
		ServerPort:     port,
		Auth:           AuthSpec{Method: "token", Token: "race-tok"},
		Transport:      TransportSpec{Protocol: "tcp", TLS: TLSTransport{Enable: boolPtr(false)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := common.Complete(); err != nil {
		t.Fatalf("common.Complete: %v", err)
	}
	if common.Transport.TCPMux == nil || !*common.Transport.TCPMux {
		t.Fatalf("expected TCPMux enabled after Complete")
	}
	eng, err := New(Options{
		DataDir: t.TempDir(),
		Loader: func(_ context.Context, _ string) (*RuntimeBundle, error) {
			return nil, errors.New("unused")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.StopAll()

	var acceptedHits int
	for i := 0; i < 64; i++ {
		for len(accepted) > 0 {
			<-accepted
		}
		ctx, cancel := context.WithCancel(context.Background())
		inner := defaultSafeConnectorCreator(ctx, common)
		oc := newObservedConnector(ctx, common.Transport.WireProtocol, inner, eng, "srvopenrace0001", "127.0.0.2")

		done := make(chan struct{})
		go func() {
			defer close(done)
			if err := oc.Open(); err == nil {
				_ = oc.Close()
			}
		}()
		if i%2 == 0 {
			select {
			case <-accepted:
				acceptedHits++
			case <-done:
			case <-time.After(time.Second):
			}
		} else {
			runtime.Gosched()
		}
		cancel()
		<-done
	}
	if acceptedHits == 0 {
		t.Fatal("expected at least one TCP connection accepted during Open-vs-Cancel stress loop")
	}
}

func TestRemoveServerDirRejectsPathTraversalAndSymlinkEscape(t *testing.T) {
	dataDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "keep.txt")
	if err := os.WriteFile(outsideSecret, []byte("do-not-delete"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 非法 ID（路径穿越、空串）必须直接拒绝
	for _, bad := range []string{"", ".", "..", "../escape", "srv/nested", "srv..bad"} {
		if err := RemoveServerDir(dataDir, bad); err == nil {
			t.Fatalf("expected RemoveServerDir(%q) to fail, got nil", bad)
		}
	}

	frpcDir := filepath.Join(dataDir, "frpc")
	if err := os.MkdirAll(frpcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// 共享日志文件与合法服务器目录必须保留
	logPath := SharedLogPath(dataDir)
	if err := os.WriteFile(logPath, []byte("log-line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	validDir := filepath.Join(frpcDir, "validserver0001")
	if err := os.MkdirAll(filepath.Join(validDir, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	// 指向外部目录的符号链接只应移除链接本身，不得触碰目标目录内容
	symServerID := "symlinkserv0001"
	if err := os.Symlink(outsideDir, filepath.Join(frpcDir, symServerID)); err != nil {
		t.Fatal(err)
	}
	if err := RemoveServerDir(dataDir, symServerID); err != nil {
		t.Fatalf("RemoveServerDir on symlink failed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(frpcDir, symServerID)); !os.IsNotExist(err) {
		t.Fatalf("expected symlink entry removed, lstat err=%v", err)
	}
	if _, err := os.Stat(outsideSecret); err != nil {
		t.Fatalf("expected outside target file untouched, stat err=%v", err)
	}

	// 孤儿清理应删除孤儿目录与孤儿符号链接，同时保留有效目录与共享日志
	orphanDir := filepath.Join(frpcDir, "orphansrv000001")
	if err := os.MkdirAll(filepath.Join(orphanDir, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	orphanSym := filepath.Join(frpcDir, "orphansym000002")
	if err := os.Symlink(outsideDir, orphanSym); err != nil {
		t.Fatal(err)
	}

	removed, err := CleanupOrphanServerDirs(dataDir, map[string]struct{}{"validserver0001": {}})
	if err != nil {
		t.Fatalf("CleanupOrphanServerDirs failed: %v", err)
	}
	if len(removed) != 2 {
		t.Fatalf("expected 2 orphan entries removed, got %v", removed)
	}
	if _, err := os.Stat(validDir); err != nil {
		t.Fatalf("expected valid server dir preserved: %v", err)
	}
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("expected shared frpc.log preserved: %v", err)
	}
	if _, err := os.Stat(outsideSecret); err != nil {
		t.Fatalf("expected outside file untouched after orphan symlink cleanup: %v", err)
	}
}
