//go:build !linux

package netx

import (
	"context"
	"net/netip"
	"time"
)

// CheckUnprivilegedICMP 在非 Linux 平台默认返回不可用，避免使用原始套接字或申请特权。
func CheckUnprivilegedICMP() ICMPCapability {
	return ICMPCapability{
		Available: false,
		Reason:    "unprivileged ICMP datagram ping sockets are only supported on Linux",
	}
}

// PingICMP 在非 Linux 平台返回 ErrICMPUnavailable。
func (m *Manager) PingICMP(_ context.Context, _ netip.Addr, _ time.Duration, _ func(netip.Addr) error) (time.Duration, int, error) {
	return 0, 0, ErrICMPUnavailable
}
