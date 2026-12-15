//go:build unix

package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const serveLockFilename = ".ohmynet.lock"

// ErrServeRunning 表示目标数据目录锁正被运行中的 ohmynet serve 或另一离线导入任务占用（S10、R3）。
var ErrServeRunning = errors.New("data directory is locked by another ohmynet process (stop running ohmynet serve or wait for ongoing import-neko to finish)")

// AcquireServeLock 在数据根目录获取独占非阻塞文件锁（flock），用于标识 ohmynet serve 正在运行。
// 返回的 release 函数应在服务退出时调用。
func AcquireServeLock(dataRootDir string) (func(), error) {
	if dataRootDir == "" {
		return func() {}, nil
	}
	if err := os.MkdirAll(dataRootDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data root for serve lock: %w", err)
	}
	lockPath := filepath.Join(dataRootDir, serveLockFilename)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open serve lock %q: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrServeRunning
		}
		return nil, fmt.Errorf("acquire serve lock %q: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
