package frpengine

import (
	"context"
	"errors"
	"fmt"
	"io"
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
)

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

type scriptedConnector struct {
	ctx    context.Context
	openFn func() error
	closed chan struct{}
	once   sync.Once
}

func (c *scriptedConnector) Open() error {
	return c.openFn()
}

func (c *scriptedConnector) Connect() (net.Conn, error) {
	c1, c2 := net.Pipe()
	go func() {
		defer func() { _ = c2.Close() }()
		// 持续排空写入侧，避免 frp 登录写入在无响应时永久阻塞，并在关闭或 ctx 取消时立即释放。
		go func() {
			select {
			case <-c.closed:
			case <-c.ctx.Done():
			}
			_ = c1.Close()
			_ = c2.Close()
		}()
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
			name: "buildService fails then retries with backoff to running",
			run: func(t *testing.T) {
				obs := &recordObserver{}
				var loadAttempts atomic.Int32

				eng, err := New(Options{
					DataDir:             t.TempDir(),
					Observer:            obs,
					StartupStableWindow: 40 * time.Millisecond,
					ProxyCheckInterval:  40 * time.Millisecond,
					RetryInitialDelay:   15 * time.Millisecond,
					RetryMaxDelay:       60 * time.Millisecond,
					RetryJitter:         -1,
					Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
						n := loadAttempts.Add(1)
						if n <= 2 {
							return nil, errors.New("temporary dns lookup failure")
						}
						return newTestBundle(serverID, "tok-retry")
					},
					ConnectorCreator: func(ctx context.Context, _ *v1.ClientCommonConfig) client.Connector {
						return &scriptedConnector{
							ctx:    ctx,
							closed: make(chan struct{}),
							openFn: func() error { return nil },
						}
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer eng.StopAll()

				if err := eng.StartSupervised("srvbuild0000001"); err != nil {
					t.Fatalf("StartSupervised failed: %v", err)
				}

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

				if got := loadAttempts.Load(); got < 3 {
					t.Fatalf("expected at least 3 loader attempts, got %d", got)
				}
			},
		},
		{
			name: "first Open fails then retries into running without premature running state",
			run: func(t *testing.T) {
				obs := &recordObserver{}
				var openAttempts atomic.Int32

				eng, err := New(Options{
					DataDir:             t.TempDir(),
					Observer:            obs,
					StartupStableWindow: 40 * time.Millisecond,
					ProxyCheckInterval:  40 * time.Millisecond,
					Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
						return newTestBundle(serverID, "tok-open")
					},
					ConnectorCreator: func(ctx context.Context, _ *v1.ClientCommonConfig) client.Connector {
						n := openAttempts.Add(1)
						return &scriptedConnector{
							ctx:    ctx,
							closed: make(chan struct{}),
							openFn: func() error {
								if n == 1 {
									return errors.New("simulated first dial refusal")
								}
								return nil
							},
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

				waitForCondition(t, 5*time.Second, func() bool {
					evs := obs.snapshot()
					seenErr := false
					for _, e := range evs {
						if e.state == ServerStateError && e.lastErr != "" {
							seenErr = true
						}
						if seenErr && e.state == ServerStateRunning {
							return true
						}
					}
					return false
				}, "transition starting -> error -> running after first Open failure")

				evs := obs.snapshot()
				startIdx, errIdx, runIdx := -1, -1, -1
				for i, e := range evs {
					if e.state == ServerStateStarting && startIdx == -1 {
						startIdx = i
					}
					if e.state == ServerStateError && errIdx == -1 {
						errIdx = i
					}
					if e.state == ServerStateRunning && runIdx == -1 {
						runIdx = i
					}
				}
				if startIdx == -1 || errIdx == -1 || runIdx == -1 || !(startIdx < errIdx && errIdx < runIdx) {
					t.Fatalf("expected strict starting -> error -> running sequence, got %+v", evs)
				}
			},
		},
		{
			name: "manual Stop cancels supervision and stops further retries",
			run: func(t *testing.T) {
				var loadAttempts atomic.Int32

				eng, err := New(Options{
					DataDir:           t.TempDir(),
					RetryInitialDelay: 15 * time.Millisecond,
					RetryMaxDelay:     30 * time.Millisecond,
					RetryJitter:       -1,
					Loader: func(_ context.Context, _ string) (*RuntimeBundle, error) {
						loadAttempts.Add(1)
						return nil, errors.New("persistent upstream error")
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer eng.StopAll()

				if err := eng.StartSupervised("srvstop00000001"); err != nil {
					t.Fatalf("StartSupervised failed: %v", err)
				}
				waitForCondition(t, 2*time.Second, func() bool {
					return loadAttempts.Load() >= 2
				}, "supervised retries to execute at least twice")

				if err := eng.Stop("srvstop00000001"); err != nil {
					t.Fatalf("Stop failed: %v", err)
				}
				afterStop := loadAttempts.Load()
				time.Sleep(150 * time.Millisecond)
				if got := loadAttempts.Load(); got != afterStop {
					t.Fatalf("expected zero retries after manual Stop, attempts grew %d -> %d", afterStop, got)
				}
			},
		},
		{
			name: "Stop and StopAll exit all supervised and running goroutines without leak",
			run: func(t *testing.T) {
				eng, err := New(Options{
					DataDir:             t.TempDir(),
					StartupStableWindow: 30 * time.Millisecond,
					ProxyCheckInterval:  30 * time.Millisecond,
					RetryInitialDelay:   20 * time.Millisecond,
					RetryMaxDelay:       40 * time.Millisecond,
					RetryJitter:         -1,
					Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
						if serverID == "srvleakfail0001" {
							return nil, errors.New("always failing build")
						}
						return newTestBundle(serverID, "tok-leak")
					},
					ConnectorCreator: func(ctx context.Context, _ *v1.ClientCommonConfig) client.Connector {
						return &scriptedConnector{
							ctx:    ctx,
							closed: make(chan struct{}),
							openFn: func() error { return nil },
						}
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
	var loadCount atomic.Int32
	var tokenVer atomic.Int32
	tokenVer.Store(1)

	eng, err := New(Options{
		DataDir:             t.TempDir(),
		StartupStableWindow: 30 * time.Millisecond,
		ProxyCheckInterval:  30 * time.Millisecond,
		RestartMinInterval:  120 * time.Millisecond,
		Loader: func(_ context.Context, serverID string) (*RuntimeBundle, error) {
			loadCount.Add(1)
			return newTestBundle(serverID, fmt.Sprintf("tok-%d", tokenVer.Load()))
		},
		ConnectorCreator: func(ctx context.Context, _ *v1.ClientCommonConfig) client.Connector {
			return &scriptedConnector{
				ctx:    ctx,
				closed: make(chan struct{}),
				openFn: func() error { return nil },
			}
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
	time.Sleep(60 * time.Millisecond)

	// 正常启动期间未收到并发热重载请求，loader 应严格只调用一次。
	if got := loadCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 loader call on normal startup, got %d", got)
	}

	// 连续两次重启之间必须遵守 RestartMinInterval 退避下限。
	tokenVer.Store(2)
	if !eng.RequestRestart(serverID) {
		t.Fatal("first RequestRestart returned false")
	}
	waitForCondition(t, 2*time.Second, func() bool {
		return loadCount.Load() >= 2
	}, "first restart to complete")
	tFirstRestart := time.Now()

	tokenVer.Store(3)
	if !eng.RequestRestart(serverID) {
		t.Fatal("second RequestRestart returned false")
	}
	waitForCondition(t, 2*time.Second, func() bool {
		return loadCount.Load() >= 3
	}, "second restart to complete after min interval")
	elapsed := time.Since(tFirstRestart)
	if elapsed < 90*time.Millisecond {
		t.Fatalf("expected second consecutive restart to respect RestartMinInterval (~120ms), elapsed=%v", elapsed)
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
