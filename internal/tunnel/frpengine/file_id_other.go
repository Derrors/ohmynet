//go:build !unix

package frpengine

import "os"

// logFileIdentity 在非 Unix 平台返回固定常量 "0"（仅依赖 Size < offset 检测日志轮转）。
// 本项目仅面向 Linux 发布；非 Unix 构建无 inode 可用，不保证日志轮转后相同偏移的事件 ID 去重。
func logFileIdentity(_ os.FileInfo) string {
	return "0"
}
