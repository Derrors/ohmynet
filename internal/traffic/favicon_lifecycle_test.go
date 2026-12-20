package traffic

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

var testPNGBytes = []byte{
	0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
	0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
	0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
	0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
	0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41,
	0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
	0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00,
	0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
	0x42, 0x60, 0x82,
}

func TestFaviconFirstCallerCancelDoesNotBreakWaiterOrTriggerCooldown(t *testing.T) {
	t.Parallel()
	reqStarted := make(chan struct{}, 2)
	releaseUpstream := make(chan struct{})
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case reqStarted <- struct{}{}:
		default:
		}
		select {
		case <-releaseUpstream:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(testPNGBytes)
	}))
	defer srv.Close()

	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
	p := newFaviconProxy(FaviconProxyOptions{
		CacheDir:        t.TempDir(),
		NetMgr:          netMgr,
		FailCooldown:    10 * time.Minute,
		MaxReqPerMinute: 60,
		FaviconIMBase:   srv.URL,
	})
	defer p.Stop()

	ctx1, cancel1 := context.WithCancel(context.Background())
	err1Ch := make(chan error, 1)
	go func() {
		_, err := p.Fetch(ctx1, FaviconProviderFaviconIM, "shared.example.com")
		err1Ch <- err
	}()

	select {
	case <-reqStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream request did not start")
	}

	waiterJoined := make(chan struct{})
	var joinOnce sync.Once
	p.onInflightJoinHook = func() {
		joinOnce.Do(func() { close(waiterJoined) })
	}

	// 第二个等待者加入同一单飞调用
	type fetchOut struct {
		res *FaviconResult
		err error
	}
	res2Ch := make(chan fetchOut, 1)
	go func() {
		res, err := p.Fetch(context.Background(), FaviconProviderFaviconIM, "shared.example.com")
		res2Ch <- fetchOut{res: res, err: err}
	}()

	// 确定性等待第二个调用方挂入 inflight，避免高并发负载下固定 sleep 误触发时序波动。
	select {
	case <-waiterJoined:
	case <-time.After(2 * time.Second):
		t.Fatal("waiter 2 did not join inflight fetch")
	}

	// 取消第一个调用方，再放行上游响应
	cancel1()
	if err := <-err1Ch; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected caller 1 to receive context.Canceled, got %v", err)
	}

	close(releaseUpstream)
	out2 := <-res2Ch
	if out2.err != nil || out2.res == nil || len(out2.res.Data) == 0 {
		t.Fatalf("expected waiter 2 to succeed after caller 1 cancelled, got res=%v err=%v", out2.res, out2.err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected singleflight 1 upstream hit, got %d", hits.Load())
	}

	// 验证不会错误写入失败冷却：换一个域名单独取消后，后续请求仍可正常抓取
	req2Started := make(chan struct{}, 2)
	release2 := make(chan struct{})
	var once2 sync.Once
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case req2Started <- struct{}{}:
		default:
		}
		select {
		case <-release2:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(testPNGBytes)
	}))
	defer srv2.Close()

	p2 := newFaviconProxy(FaviconProxyOptions{
		NetMgr:          netMgr,
		FailCooldown:    10 * time.Minute,
		MaxReqPerMinute: 60,
		FaviconIMBase:   srv2.URL,
	})
	defer p2.Stop()

	soloCtx, soloCancel := context.WithCancel(context.Background())
	soloErrCh := make(chan error, 1)
	go func() {
		_, err := p2.Fetch(soloCtx, FaviconProviderFaviconIM, "solo.example.com")
		soloErrCh <- err
	}()
	select {
	case <-req2Started:
	case <-time.After(2 * time.Second):
		t.Fatal("solo upstream did not start")
	}
	soloCancel()
	if err := <-soloErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected solo caller context.Canceled, got %v", err)
	}
	once2.Do(func() { close(release2) })

	// 再次请求不应命中 failure cooldown
	resAfter, errAfter := p2.Fetch(context.Background(), FaviconProviderFaviconIM, "solo.example.com")
	if errAfter != nil || resAfter == nil {
		t.Fatalf("caller cancel must not trigger cooldown; next fetch got res=%v err=%v", resAfter, errAfter)
	}
}

func TestFaviconProxyStopCancelsInflightAndLeavesNoGoroutines(t *testing.T) {
	t.Parallel()
	reqStarted := make(chan struct{}, 1)
	upstreamExited := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case reqStarted <- struct{}{}:
		default:
		}
		<-r.Context().Done()
		select {
		case upstreamExited <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()

	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
	p := newFaviconProxy(FaviconProxyOptions{
		NetMgr:          netMgr,
		FailCooldown:    10 * time.Minute,
		MaxReqPerMinute: 60,
		FaviconIMBase:   srv.URL,
	})

	// 先验证 fetchFromUpstream 保留 %w 错误链（取消错误可被 errors.Is 识别）
	canceledCtx, cancelFn := context.WithCancel(context.Background())
	cancelFn()
	if _, err := p.fetchFromUpstream(canceledCtx, FaviconProviderFaviconIM, "wrap.example.com"); !errors.Is(err, ErrFaviconUpstream) || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected wrapped ErrFaviconUpstream + context.Canceled, got %v", err)
	}

	// 启动一个阻塞在慢上游的单飞抓取，随后取消调用方并调用 Stop()
	callerCtx, callerCancel := context.WithCancel(context.Background())
	callerDone := make(chan error, 1)
	go func() {
		_, err := p.Fetch(callerCtx, FaviconProviderFaviconIM, "hang.example.com")
		callerDone <- err
	}()

	select {
	case <-reqStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("hanging upstream request did not start")
	}

	callerCancel()
	if err := <-callerDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected caller context.Canceled, got %v", err)
	}

	stopDone := make(chan struct{})
	go func() {
		p.Stop()
		close(stopDone)
	}()

	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("faviconProxy.Stop() did not finish promptly")
	}

	select {
	case <-upstreamExited:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream handler did not observe cancellation after Stop()")
	}

	p.mu.Lock()
	inflightLen := len(p.inflight)
	failedLen := len(p.failed)
	p.mu.Unlock()
	if inflightLen != 0 {
		t.Fatalf("expected 0 inflight calls after Stop(), got %d", inflightLen)
	}
	if failedLen != 0 {
		t.Fatalf("Stop() cancellation must not populate failure cooldown, got %d entries", failedLen)
	}

	// Stop() 后再次调用 Fetch 应立即返回 context.Canceled 且不启动协程
	if _, err := p.Fetch(context.Background(), FaviconProviderFaviconIM, "after-stop.example.com"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled after Stop(), got %v", err)
	}
	// Stop() 幂等
	p.Stop()
}

func TestFaviconStopBlocksUntilInflightFetchGoroutineExits(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(testPNGBytes)
	}))
	defer srv.Close()

	enteredHook := make(chan struct{})
	releaseHook := make(chan struct{})
	var hookOnce sync.Once

	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
	p := newFaviconProxy(FaviconProxyOptions{
		CacheDir:        t.TempDir(),
		NetMgr:          netMgr,
		FailCooldown:    10 * time.Minute,
		MaxReqPerMinute: 60,
		FaviconIMBase:   srv.URL,
	})
	p.beforeFinishHook = func() {
		hookOnce.Do(func() { close(enteredHook) })
		<-releaseHook
	}

	// 启动抓取并推进至 beforeFinishHook（即 close(call.done) 与 wg.Done 之前）后阻塞。
	fetchErrCh := make(chan error, 1)
	go func() {
		_, err := p.Fetch(context.Background(), FaviconProviderFaviconIM, "waitstop.example.com")
		fetchErrCh <- err
	}()

	select {
	case <-enteredHook:
	case <-time.After(2 * time.Second):
		t.Fatal("background fetch goroutine did not reach beforeFinishHook")
	}

	stopDone := make(chan struct{})
	go func() {
		p.Stop()
		close(stopDone)
	}()

	// 放行抓取协程前，Stop() 必须持续阻塞等待 wg，绝不能提前返回。
	select {
	case <-stopDone:
		close(releaseHook)
		t.Fatal("faviconProxy.Stop() returned before in-flight fetch goroutine exited")
	case <-time.After(120 * time.Millisecond):
	}

	close(releaseHook)

	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("faviconProxy.Stop() did not return after in-flight fetch goroutine exited")
	}
	if err := <-fetchErrCh; err != nil {
		t.Fatalf("expected fetch to succeed once hook released, got %v", err)
	}
}
