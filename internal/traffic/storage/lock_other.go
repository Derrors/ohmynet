//go:build !unix

package storage

import "errors"

// ErrServeRunning 表示目标数据目录锁正被运行中的 ohmynet serve 或另一离线导入任务占用（S10、R3）。
var ErrServeRunning = errors.New("data directory is locked by another ohmynet process (stop running ohmynet serve or wait for ongoing import-neko to finish)")

// AcquireServeLock 在非 Unix 平台的空实现。
func AcquireServeLock(_ string) (func(), error) {
	return func() {}, nil
}

// CheckServeNotRunning 在非 Unix 平台的空实现。
func CheckServeNotRunning(_ string) error {
	return nil
}
