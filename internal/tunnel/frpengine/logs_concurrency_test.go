package frpengine

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	golog "github.com/fatedier/golib/log"
)

type blockingLogWriter struct {
	writeEntered chan struct{}
	releaseWrite chan struct{}
	writeOnce    sync.Once
	closed       atomic.Bool
	closedDuring atomic.Bool
}

func (w *blockingLogWriter) Write(p []byte) (int, error) {
	w.writeOnce.Do(func() { close(w.writeEntered) })
	<-w.releaseWrite
	if w.closed.Load() {
		w.closedDuring.Store(true)
	}
	return len(p), nil
}

func (w *blockingLogWriter) Close() error {
	w.closed.Store(true)
	return nil
}

type trackingLogWriter struct {
	closed           atomic.Bool
	writes           atomic.Int64
	writesAfterClose atomic.Int64
	closeCalls       atomic.Int64
}

func (w *trackingLogWriter) Write(p []byte) (int, error) {
	w.writes.Add(1)
	if w.closed.Load() {
		w.writesAfterClose.Add(1)
	}
	return len(p), nil
}

func (w *trackingLogWriter) Close() error {
	w.closeCalls.Add(1)
	w.closed.Store(true)
	return nil
}

func TestEngineLogSinkConcurrentWriteAndCloseDoesNotRaceOrReopenFile(t *testing.T) {
	t.Run("fake_writer_never_receives_write_after_close", func(t *testing.T) {
		for iter := 0; iter < 100; iter++ {
			tw := &trackingLogWriter{}
			sink := &engineLogSink{
				path:      "mem",
				writer:    tw,
				serverIDs: make(map[string]struct{}),
				secrets:   make(map[string]map[string]struct{}),
			}
			sink.threshold.Store(int32(golog.InfoLevel))

			var wg sync.WaitGroup
			start := make(chan struct{})
			for g := 0; g < 8; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					for i := 0; i < 40; i++ {
						sink.writeLine([]byte("[ohmynet:s1] concurrent line\n"), golog.InfoLevel)
					}
				}()
			}

			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				sink.close()
			}()

			close(start)
			wg.Wait()

			if got := tw.writesAfterClose.Load(); got != 0 {
				t.Fatalf("iter %d: writer received %d writes after Close()", iter, got)
			}
			if got := tw.closeCalls.Load(); got != 1 {
				t.Fatalf("iter %d: expected exactly 1 Close(), got %d", iter, got)
			}

			beforeExtra := tw.writes.Load()
			sink.writeLine([]byte("[ohmynet:s1] after close\n"), golog.InfoLevel)
			if tw.writes.Load() != beforeExtra {
				t.Fatalf("iter %d: writeLine after close invoked writer.Write", iter)
			}
		}
	})

	t.Run("real_rotate_file_not_reopened_after_close", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "frpc.log")

		for iter := 0; iter < 30; iter++ {
			sink := newEngineLogSink(logPath, "info", 3)

			var wg sync.WaitGroup
			start := make(chan struct{})
			for g := 0; g < 8; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					for i := 0; i < 40; i++ {
						sink.writeLine([]byte("[ohmynet:s1] hello world\n"), golog.InfoLevel)
					}
				}()
			}

			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				sink.close()
			}()

			close(start)
			wg.Wait()

			if err := os.Remove(logPath); err != nil && !os.IsNotExist(err) {
				t.Fatalf("remove log file: %v", err)
			}
			sink.writeLine([]byte("[ohmynet:s1] after close\n"), golog.InfoLevel)
			if _, err := os.Stat(logPath); !os.IsNotExist(err) {
				t.Fatalf("writeLine after close recreated log file: stat err=%v", err)
			}
		}
	})

	t.Run("close_blocks_deterministically_until_inflight_write_finishes", func(t *testing.T) {
		bw := &blockingLogWriter{
			writeEntered: make(chan struct{}),
			releaseWrite: make(chan struct{}),
		}
		sink := &engineLogSink{
			path:      "mem",
			writer:    bw,
			serverIDs: make(map[string]struct{}),
			secrets:   make(map[string]map[string]struct{}),
		}
		sink.threshold.Store(int32(golog.InfoLevel))

		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			sink.writeLine([]byte("[ohmynet:s1] blocking write\n"), golog.InfoLevel)
		}()

		select {
		case <-bw.writeEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("writeLine did not enter writer.Write")
		}

		closeDone := make(chan struct{})
		go func() {
			defer close(closeDone)
			sink.close()
		}()

		// 放行 Write 前，close() 必须持续阻塞等待写锁，不得提前关闭底层 writer 或返回。
		select {
		case <-closeDone:
			close(bw.releaseWrite)
			t.Fatal("engineLogSink.close() returned while writer.Write was still in flight")
		case <-time.After(100 * time.Millisecond):
		}

		close(bw.releaseWrite)

		select {
		case <-writeDone:
		case <-time.After(2 * time.Second):
			t.Fatal("writeLine did not finish after release")
		}
		select {
		case <-closeDone:
		case <-time.After(2 * time.Second):
			t.Fatal("close() did not finish after writeLine released")
		}
		if bw.closedDuring.Load() {
			t.Fatal("writer.Close() ran while writer.Write() was still executing")
		}
	})
}
