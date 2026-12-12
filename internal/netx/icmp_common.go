package netx

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
)

const (
	icmpv4TypeEchoRequest = 8
	icmpv4TypeEchoReply   = 0
	icmpv6TypeEchoRequest = 128
	icmpv6TypeEchoReply   = 129
)

var icmpSeqCounter atomic.Uint32

// ErrICMPUnavailable 表示当前内核/权限策略禁止创建非特权 ICMP datagram socket（如 net.ipv4.ping_group_range 未开放）。
var ErrICMPUnavailable = errors.New("unprivileged ICMP ping socket is unavailable on this host")

// ICMPCapability 描述本机非特权 ICMP 探测可用性及不可用原因（M6a D6）。
type ICMPCapability struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

func nextICMPSequence() uint16 {
	return uint16(icmpSeqCounter.Add(1) & 0xffff)
}

func randomICMPNonce() [8]byte {
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		binary.BigEndian.PutUint64(nonce[:], uint64(icmpSeqCounter.Add(1))^0x6f686d796e657431)
	}
	return nonce
}

// buildICMPEchoRequest 构造 RFC 792 (IPv4) / RFC 4443 (IPv6) Echo Request 报文（8 字节头 + 8 字节随机载荷）。
func buildICMPEchoRequest(isV6 bool, seq uint16, nonce [8]byte) []byte {
	pkt := make([]byte, 16)
	if isV6 {
		pkt[0] = icmpv6TypeEchoRequest
	} else {
		pkt[0] = icmpv4TypeEchoRequest
	}
	pkt[1] = 0 // code
	// ID 字段在 Linux 非特权 SOCK_DGRAM ICMP socket 中由内核替换为分配端口；此处置 0，匹配依赖 seq + 8 字节随机载荷。
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	copy(pkt[8:16], nonce[:])
	if !isV6 {
		csum := icmpChecksum(pkt)
		binary.BigEndian.PutUint16(pkt[2:4], csum)
	}
	return pkt
}

// matchICMPEchoReply 校验非特权 datagram ICMP socket 返回的报文是否为匹配的 Echo Reply。
func matchICMPEchoReply(buf []byte, isV6 bool, wantSeq uint16, wantNonce [8]byte) bool {
	if len(buf) < 16 {
		return false
	}
	wantType := byte(icmpv4TypeEchoReply)
	if isV6 {
		wantType = icmpv6TypeEchoReply
	}
	if buf[0] != wantType || buf[1] != 0 {
		return false
	}
	gotSeq := binary.BigEndian.Uint16(buf[6:8])
	if gotSeq != wantSeq {
		return false
	}
	return bytes.Equal(buf[8:16], wantNonce[:])
}

// icmpChecksum 计算 RFC 1071 16 位反码校验和。
func icmpChecksum(data []byte) uint16 {
	var sum uint32
	n := len(data)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(data[n-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func validateICMPTarget(targetIP netip.Addr, checkTargetIP func(netip.Addr) error) (netip.Addr, error) {
	if !targetIP.IsValid() {
		return netip.Addr{}, errors.New("invalid ICMP target IP")
	}
	if targetIP.Zone() != "" {
		return netip.Addr{}, errors.New("ICMP target IP must not contain zone")
	}
	unmapped := targetIP.Unmap()
	if IsFakeIP(unmapped) {
		return netip.Addr{}, fmt.Errorf("%w: target %s", ErrDNSFakeIPHijack, unmapped)
	}
	if checkTargetIP != nil {
		if err := checkTargetIP(targetIP); err != nil {
			return netip.Addr{}, err
		}
		if unmapped != targetIP {
			if err := checkTargetIP(unmapped); err != nil {
				return netip.Addr{}, err
			}
		}
	}
	return unmapped, nil
}
