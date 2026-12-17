package frpengine

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"log/slog"
	"strings"
	"testing"
	"time"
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
	releaseLoader := make(chan struct{})

	eng, err := New(Options{
		DataDir:              t.TempDir(),
		ReloadDelay:          10 * time.Millisecond,
		ObserverDrainTimeout: 2 * time.Second,
		Loader: func(_ context.Context, _ string) (*RuntimeBundle, error) {
			select {
			case <-inLoader:
			default:
				close(inLoader)
			}
			<-releaseLoader
			return nil, ErrInvalidConfig
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	// 模拟已存在运行中实例以允许触发 RequestReload 定时器。
	eng.mu.Lock()
	eng.instances["srvreload01"] = &instance{stopped: make(chan struct{})}
	eng.mu.Unlock()
	// 注入占位实例触发 RequestReload，确定性等待防抖定时器触发完毕后再执行 StopAll 验证无竞争。
	eng.RequestReload("srvreload01")
	reloadDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(reloadDeadline) {
		eng.mu.Lock()
		_, pending := eng.reloadTimers["srvreload01"]
		eng.mu.Unlock()
		if !pending {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 手动闭合 stopped 以便 StopAll 完成（因为本测试未启动真实 frpc）。
	eng.mu.Lock()
	close(eng.instances["srvreload01"].stopped)
	eng.mu.Unlock()
	close(releaseLoader)

	eng.StopAll()
}
