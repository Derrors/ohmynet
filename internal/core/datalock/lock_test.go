package datalock

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAcquireMutualExclusionAndTimeout(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	rel1, err := Acquire(dir)
	if err != nil {
		t.Fatalf("first Acquire failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, LockFilename)); err != nil {
		t.Fatalf("expected %s to exist: %v", LockFilename, err)
	}

	// 同目录再次非阻塞获取必须返回 ErrLocked。
	if _, err := Acquire(dir); !errors.Is(err, ErrLocked) {
		t.Fatalf("second Acquire expected ErrLocked, got: %v", err)
	}

	// 有上限等待超时返回 ErrLocked。
	if _, err := AcquireWithTimeout(context.Background(), dir, 120*time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("AcquireWithTimeout while held expected ErrLocked, got: %v", err)
	}

	// 在等待期间释放后，AcquireWithTimeout 应立即成功。
	go func() {
		time.Sleep(80 * time.Millisecond)
		rel1()
		// 验证 release 幂等。
		rel1()
	}()
	rel2, err := AcquireWithTimeout(context.Background(), dir, 2*time.Second)
	if err != nil {
		t.Fatalf("AcquireWithTimeout after release failed: %v", err)
	}
	defer rel2()
}
