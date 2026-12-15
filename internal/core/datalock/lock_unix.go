//go:build unix

// Package datalock 提供数据根目录的进程间独占文件锁（.ohmynet.lock），
// 供 serve、traffic import-neko、update apply 以及独立快照/恢复操作共同互斥。
package datalock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// LockFilename 为数据根目录排他锁文件名，与旧版 serve 锁保持一致以便跨版本升级互斥。
const LockFilename = ".ohmynet.lock"

const retryPollInterval = 50 * time.Millisecond

// ErrLocked 表示目标数据目录锁正被运行中的 ohmynet serve 或其他维护任务（导入/升级/快照）占用。
var ErrLocked = errors.New("data directory is locked by another ohmynet process (stop running ohmynet serve or wait for ongoing import/update to finish)")

// Acquire 在数据根目录获取独占非阻塞文件锁（flock）。
// 返回的 release 函数幂等，应在操作结束且所有数据库句柄关闭后调用。
func Acquire(dataRootDir string) (func(), error) {
	if dataRootDir == "" {
		return func() {}, nil
	}
	if err := os.MkdirAll(dataRootDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data root for data lock: %w", err)
	}
	lockPath := filepath.Join(dataRootDir, LockFilename)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open data lock %q: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("acquire data lock %q: %w", lockPath, err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
		})
	}, nil
}

// AcquireWithTimeout 在限定时间内轮询获取数据根目录独占锁，超时或上下文取消时返回错误。
func AcquireWithTimeout(ctx context.Context, dataRootDir string, timeout time.Duration) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	release, err := Acquire(dataRootDir)
	if err == nil || !errors.Is(err, ErrLocked) || timeout <= 0 {
		return release, err
	}

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(retryPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %w", ErrLocked, ctx.Err())
		case <-deadline.C:
			return nil, fmt.Errorf("%w (timed out after %s)", ErrLocked, timeout)
		case <-ticker.C:
			release, err = Acquire(dataRootDir)
			if err == nil {
				return release, nil
			}
			if !errors.Is(err, ErrLocked) {
				return nil, err
			}
		}
	}
}
