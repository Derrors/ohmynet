//go:build !unix

// Package datalock 提供数据根目录的进程间独占文件锁（.ohmynet.lock）。
package datalock

import (
	"context"
	"errors"
	"time"
)

// LockFilename 为数据根目录排他锁文件名。
const LockFilename = ".ohmynet.lock"

// ErrLocked 表示目标数据目录锁正被运行中的 ohmynet 进程占用。
var ErrLocked = errors.New("data directory is locked by another ohmynet process (stop running ohmynet serve or wait for ongoing import/update to finish)")

// Acquire 在非 Unix 平台的空实现。
func Acquire(_ string) (func(), error) {
	return func() {}, nil
}

// AcquireWithTimeout 在非 Unix 平台的空实现。
func AcquireWithTimeout(ctx context.Context, _ string, _ time.Duration) (func(), error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return func() {}, nil
}
