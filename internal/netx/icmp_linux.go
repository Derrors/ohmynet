//go:build linux

package netx

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// CheckUnprivilegedICMP 检测当前 Linux 内核是否允许非特权 ICMP datagram ping socket（M6a D6/A4）。
// 严禁使用 SOCK_RAW，严禁修改 sysctl，不申请 CAP_NET_RAW。
func CheckUnprivilegedICMP() ICMPCapability {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.IPPROTO_ICMP)
	if err != nil {
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return ICMPCapability{
				Available: false,
				Reason:    "unprivileged ICMP ping socket is disallowed by kernel (net.ipv4.ping_group_range)",
			}
		}
		return ICMPCapability{
			Available: false,
			Reason:    fmt.Sprintf("unprivileged ICMP ping socket unavailable: %v", err),
		}
	}
	_ = syscall.Close(fd)
	return ICMPCapability{Available: true}
}

// PingICMP 使用绑定物理出口源地址的 Linux 非特权 ICMP datagram socket 发送单次 Echo Request 并等待 Echo Reply（M6a D6/A4）。
// 仅走 direct 路径，绝不使用 SOCK_RAW 或修改 sysctl。
func (m *Manager) PingICMP(ctx context.Context, targetIP netip.Addr, timeout time.Duration, checkTargetIP func(netip.Addr) error) (time.Duration, int, error) {
	ip, err := validateICMPTarget(targetIP, checkTargetIP)
	if err != nil {
		return 0, 0, err
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	srcV4, srcV6 := m.currentSourceIPs()
	chosenSrc := chooseSourceForTarget(ip, srcV4, srcV6)
	if !ip.IsLoopback() && !chosenSrc.IsValid() {
		return 0, 0, fmt.Errorf("no physical source IP available for ICMP target family")
	}

	isV6 := ip.Is6()
	family := FamilyV4
	domain := syscall.AF_INET
	proto := syscall.IPPROTO_ICMP
	traceProto := "icmp4"
	if isV6 {
		family = FamilyV6
		domain = syscall.AF_INET6
		proto = syscall.IPPROTO_ICMPV6
		traceProto = "icmp6"
	}

	fd, err := syscall.Socket(domain, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, proto)
	if err != nil {
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return 0, family, fmt.Errorf("%w (net.ipv4.ping_group_range)", ErrICMPUnavailable)
		}
		return 0, family, fmt.Errorf("create unprivileged ICMP datagram socket: %w", err)
	}
	defer func() { _ = syscall.Close(fd) }()

	// 显式绑定物理出口源地址（绕开 mihomo TUN），不调用 SO_BINDTODEVICE。
	localAddrStr := ""
	if chosenSrc.IsValid() {
		localAddrStr = chosenSrc.String()
		if isV6 {
			sa := &syscall.SockaddrInet6{Addr: chosenSrc.As16()}
			if bErr := syscall.Bind(fd, sa); bErr != nil {
				return 0, family, fmt.Errorf("bind ICMPv6 socket to %s: %w", chosenSrc, bErr)
			}
		} else {
			sa := &syscall.SockaddrInet4{Addr: chosenSrc.As4()}
			if bErr := syscall.Bind(fd, sa); bErr != nil {
				return 0, family, fmt.Errorf("bind ICMPv4 socket to %s: %w", chosenSrc, bErr)
			}
		}
	}

	var dstSA syscall.Sockaddr
	if isV6 {
		dstSA = &syscall.SockaddrInet6{Addr: ip.As16()}
	} else {
		dstSA = &syscall.SockaddrInet4{Addr: ip.As4()}
	}

	seq := nextICMPSequence()
	nonce := randomICMPNonce()
	pkt := buildICMPEchoRequest(isV6, seq, nonce)

	if m != nil && m.tracer.Enabled() {
		m.tracer.Log(TraceEvent{
			Kind:       "icmp",
			Proto:      traceProto,
			Host:       ip.String(),
			LocalAddr:  localAddrStr,
			RemoteAddr: ip.String(),
		})
	}

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	start := time.Now()
	if err := syscall.Sendto(fd, pkt, 0, dstSA); err != nil {
		return 0, family, fmt.Errorf("send ICMP echo request: %w", err)
	}

	buf := make([]byte, 1500)
	for {
		if ctx.Err() != nil {
			return 0, family, ctx.Err()
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return 0, family, context.DeadlineExceeded
		}
		pollSlice := rem
		if pollSlice > 100*time.Millisecond {
			pollSlice = 100 * time.Millisecond
		}
		pollMS := int(pollSlice.Milliseconds())
		if pollMS < 1 {
			pollMS = 1
		}

		pfds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, pollErr := unix.Poll(pfds, pollMS)
		if pollErr != nil {
			if errors.Is(pollErr, unix.EINTR) {
				continue
			}
			return 0, family, fmt.Errorf("poll ICMP socket: %w", pollErr)
		}
		if n == 0 {
			continue
		}

		rn, from, recvErr := syscall.Recvfrom(fd, buf, 0)
		if recvErr != nil {
			if errors.Is(recvErr, syscall.EAGAIN) || errors.Is(recvErr, syscall.EWOULDBLOCK) || errors.Is(recvErr, syscall.EINTR) {
				continue
			}
			return 0, family, fmt.Errorf("recv ICMP echo reply: %w", recvErr)
		}
		if !sockaddrMatchesIP(from, ip) {
			continue
		}
		if matchICMPEchoReply(buf[:rn], isV6, seq, nonce) {
			return time.Since(start), family, nil
		}
	}
}

func sockaddrMatchesIP(sa syscall.Sockaddr, want netip.Addr) bool {
	switch v := sa.(type) {
	case *syscall.SockaddrInet4:
		return want.Is4() && netip.AddrFrom4(v.Addr) == want
	case *syscall.SockaddrInet6:
		return want.Is6() && netip.AddrFrom16(v.Addr).Unmap() == want
	default:
		return false
	}
}
