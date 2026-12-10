//go:build !unix

package storage

import "errors"

// ErrServeRunning 表示目标数据目录正被运行中的 ohmynet serve 进程占用（S10）。
var ErrServeRunning = errors.New("ohmynet serve is currently running on this data directory; stop it before running import-neko")

// AcquireServeLock 在非 Unix 平台的空实现。
func AcquireServeLock(_ string) (func(), error) {
	return func() {}, nil
}

// CheckServeNotRunning 在非 Unix 平台的空实现。
func CheckServeNotRunning(_ string) error {
	return nil
}
