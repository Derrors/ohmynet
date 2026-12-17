package frpengine

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fatedier/frp/client"
	frpcsource "github.com/fatedier/frp/pkg/config/source"
	v1 "github.com/fatedier/frp/pkg/config/v1"
)

type syntheticModTimeFileInfo struct {
	modTime time.Time
	size    int64
}

func (f syntheticModTimeFileInfo) Name() string       { return "frpc.log" }
func (f syntheticModTimeFileInfo) Size() int64        { return f.size }
func (f syntheticModTimeFileInfo) Mode() fs.FileMode  { return 0o600 }
func (f syntheticModTimeFileInfo) ModTime() time.Time { return f.modTime }
func (f syntheticModTimeFileInfo) IsDir() bool        { return false }
func (f syntheticModTimeFileInfo) Sys() any           { return nil }

func TestLogFileIdentityDoesNotDependOnModTime(t *testing.T) {
	t1 := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	t2 := t1.Add(5 * time.Second)
	id1 := logFileIdentity(syntheticModTimeFileInfo{modTime: t1, size: 128})
	id2 := logFileIdentity(syntheticModTimeFileInfo{modTime: t2, size: 256})
	if id1 != id2 {
		t.Fatalf("logFileIdentity without inode info must be constant across writes (not ModTime), got %q vs %q", id1, id2)
	}
}

func TestLineReaderPartialBufferBounded(t *testing.T) {
	var r lineReader
	huge := bytes.Repeat([]byte("A"), maxLineReaderPartialBytes+4096)
	lines := r.feedWithOffsets(huge, 0)
	if len(lines) != 1 || len(lines[0].text) != maxLineReaderPartialBytes {
		t.Fatalf("expected 1 bounded flushed line of %d bytes, got count=%d", maxLineReaderPartialBytes, len(lines))
	}
	if len(r.partial) > maxLineReaderPartialBytes {
		t.Fatalf("expected partial buffer bounded <= %d, got %d", maxLineReaderPartialBytes, len(r.partial))
	}

	// 正常换行切分与结束字节偏移均应准确无损。
	r.reset()
	got := r.feedWithOffsets([]byte("line1\nline2\npartial"), 100)
	if len(got) != 2 || got[0].text != "line1" || got[0].endOffset != 106 ||
		got[1].text != "line2" || got[1].endOffset != 112 || string(r.partial) != "partial" {
		t.Fatalf("unexpected normal split: lines=%+v partial=%q", got, string(r.partial))
	}
	got2 := r.feedWithOffsets([]byte("-end\n"), 119)
	if len(got2) != 1 || got2[0].text != "partial-end" || got2[0].endOffset != 124 {
		t.Fatalf("unexpected continued partial split: lines=%+v", got2)
	}
}

func TestMarkServerDeletedUnbindsLogRouterAndSecrets(t *testing.T) {
	eng, err := New(Options{
		DataDir: t.TempDir(),
		Loader: func(_ context.Context, _ string) (*RuntimeBundle, error) {
			return nil, ErrInvalidConfig
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.StopAll()

	const srvID = "srvdeltest01"
	eng.ensureLogSink(srvID, "info", 1, []string{"SENTINEL-SECRET-TOKEN"})

	logRouter.mu.RLock()
	_, boundBefore := logRouter.byServer[srvID]
	logRouter.mu.RUnlock()
	if !boundBefore {
		t.Fatalf("expected server %s bound in global log router", srvID)
	}

	eng.MarkServerDeleted(srvID)

	logRouter.mu.RLock()
	_, boundAfter := logRouter.byServer[srvID]
	logRouter.mu.RUnlock()
	if boundAfter {
		t.Fatalf("expected server %s removed from global log router after MarkServerDeleted", srvID)
	}
	eng.logSink.mu.RLock()
	_, hasSecrets := eng.logSink.secrets[srvID]
	eng.logSink.mu.RUnlock()
	if hasSecrets {
		t.Fatalf("expected server %s secrets removed from engineLogSink after MarkServerDeleted", srvID)
	}
}

func TestValidatePublicCertificatePEMDelegatesToTLSUtil(t *testing.T) {
	priv := "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIB\n-----END " + "RSA PRIVATE KEY-----"
	if err := ValidatePublicCertificatePEM(priv); err == nil || !strings.Contains(strings.ToLower(err.Error()), "private key") {
		t.Fatalf("expected private key rejected via tlsutil, got %v", err)
	}
	if err := ValidatePublicCertificatePEM(""); err != nil {
		t.Fatalf("expected empty PEM allowed, got %v", err)
	}
}

func TestEngineStopAllWaitsForInFlightReloadCallback(t *testing.T) {
	inLoader := make(chan struct{})
	loaderSawCancel := make(chan struct{})
	releaseLoader := make(chan struct{})
	var loaderFinished atomic.Bool

	eng, err := New(Options{
		DataDir:              t.TempDir(),
		ReloadDelay:          10 * time.Millisecond,
		ObserverDrainTimeout: 2 * time.Second,
		Loader: func(ctx context.Context, _ string) (*RuntimeBundle, error) {
			select {
			case <-inLoader:
			default:
				close(inLoader)
			}
			// 等待 StopAll 取消引擎 ctx，确保 StopAll 已进入停机路径并正等待在途 reload 回调结束。
			<-ctx.Done()
			select {
			case <-loaderSawCancel:
			default:
				close(loaderSawCancel)
			}
			<-releaseLoader
			loaderFinished.Store(true)
			return nil, ErrInvalidConfig
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	// 构造真实初始化的 frp client.Service（非 nil），使 RequestReload 触发的 Reconcile 真正进入 Loader。
	common := &v1.ClientCommonConfig{
		ServerAddr: "127.0.0.1",
		ServerPort: 7000,
	}
	if err := common.Complete(); err != nil {
		t.Fatalf("complete client common config: %v", err)
	}
	cfgSrc := frpcsource.NewConfigSource()
	svr, err := client.NewService(client.ServiceOptions{
		Common:                 common,
		ConfigSourceAggregator: frpcsource.NewAggregator(cfgSrc),
	})
	if err != nil {
		t.Fatalf("create frp client.Service: %v", err)
	}

	inst := &instance{
		svr:     svr,
		common:  common,
		stopped: make(chan struct{}),
		stopCh:  make(chan struct{}),
	}
	eng.mu.Lock()
	eng.instances["srvreload01"] = inst
	eng.mu.Unlock()

	// 1. 触发防抖热加载并确认回调已真正进入 Loader。
	eng.RequestReload("srvreload01")
	select {
	case <-inLoader:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-flight reload callback to enter Loader")
	}

	// 2. 闭合实例 stopped（模拟 frpc 运行循环退出）并在 Loader 仍阻塞期间并发启动 StopAll。
	close(inst.stopped)
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		eng.StopAll()
	}()

	// 3. 等待 Loader 观察到 StopAll 发出的 ctx.Done()，证明 StopAll 已越过实例关闭进入 observerWG.Wait()。
	select {
	case <-loaderSawCancel:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for StopAll to cancel engine context")
	}

	// 4. 在未解除 releaseLoader 之前，StopAll 绝不得提前返回。
	select {
	case <-stopDone:
		t.Fatal("StopAll returned before in-flight reload callback finished")
	case <-time.After(50 * time.Millisecond):
	}
	if loaderFinished.Load() {
		t.Fatal("loader unexpectedly finished before releaseLoader was closed")
	}

	// 5. 解除 Loader 阻塞后，StopAll 必须在限定时间内完成返回，且回调确实执行完毕。
	close(releaseLoader)
	select {
	case <-stopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for StopAll to return after releasing reload callback")
	}
	if !loaderFinished.Load() {
		t.Fatal("expected in-flight reload callback to finish before StopAll returned")
	}
}
