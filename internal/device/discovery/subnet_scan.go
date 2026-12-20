package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	// defaultSubnetScanMaxHosts 限制单轮同网段主动探测最多覆盖 1 个 /24 网段的 254 个可用主机地址，
	// 即使宿主机配置 /16 或 /22 掩码也自动收敛到本机所在 /24，避免广播风暴与内核 ARP 表溢出。
	defaultSubnetScanMaxHosts = 254
	// defaultSubnetScanBatchSize 控制每批并发触发内核 ARP 的地址数，远低于 Linux 默认 gc_thresh1（128）。
	defaultSubnetScanBatchSize = 32
	// defaultSubnetScanPacketInterval 为单包发送间隔（平滑限速，避免冲击家用交换机/路由器 ARP 队列）。
	defaultSubnetScanPacketInterval = 15 * time.Millisecond
	// defaultSubnetScanBatchPause 为相邻批次间的等待窗口，供内核完成上批 INCOMPLETE 条目回收或应答。
	defaultSubnetScanBatchPause = 300 * time.Millisecond
	// defaultSubnetScanSettleWait 为全部发包结束后的尾窗等待，覆盖处于 DTIM 休眠的无线终端延迟 ARP 应答。
	defaultSubnetScanSettleWait = 1000 * time.Millisecond
	// defaultSubnetScanTotalBudget 为单轮子网探测的硬超时上限。
	defaultSubnetScanTotalBudget = 15 * time.Second
	// subnetScanDiscardPort 使用 RFC 863 Discard UDP 端口 9，仅触发内核发出标准二层 ARP 请求，不做端口扫描。
	subnetScanDiscardPort = 9
)

// SubnetScanStats 记录单轮受控同网段 IPv4 主动探测的脱敏汇总统计（不含任何 IP 或 MAC）。
type SubnetScanStats struct {
	Targets    int `json:"targets"`
	ProbesSent int `json:"probes_sent"`
	Errors     int `json:"errors"`
}

// SubnetScanOptions 配置受控同网段主动探测参数（零值使用安全默认值）。
type SubnetScanOptions struct {
	MaxHosts       int
	BatchSize      int
	PacketInterval time.Duration
	BatchPause     time.Duration
	SettleWait     time.Duration
	TotalBudget    time.Duration
	// OpenUDP4 为单元测试注入钩子，替换真实 UDP socket 构造。
	OpenUDP4 func(srcIP netip.Addr) (net.PacketConn, error)
}

// SubnetScanner 通过绑定物理出口 IPv4 的非特权 UDP socket 向本机同网段私网地址发送 1 字节
// Discard（UDP/9）报文，仅用于触发 Linux 内核在该物理网卡上完成标准 ARP 解析，随后由邻居表
// 发现流程（DiscoverNeighbors）统一读取并归并全部在网设备（含静默终端与同网段网管交换机）。
//
// 安全边界：
//   - 仅限本机物理出口所在的 RFC 1918 私网 IPv4 在链子网，绝不探测公网、CGNAT 或 fake-ip；
//   - 单轮目标硬上限 254（宽掩码自动收敛至本机所属 /24）；
//   - 零特权（无需 root、CAP_NET_RAW 或 AF_PACKET），不执行端口扫描或 ICMP 洪泛；
//   - 全程分批平滑限速并受严格时间预算控制。
type SubnetScanner struct {
	netMgr         *netx.Manager
	maxHosts       int
	batchSize      int
	packetInterval time.Duration
	batchPause     time.Duration
	settleWait     time.Duration
	totalBudget    time.Duration
	openUDP4       func(srcIP netip.Addr) (net.PacketConn, error)
}

// NewSubnetScanner 创建受控低频同网段主动探测客户端。
func NewSubnetScanner(netMgr *netx.Manager, opts SubnetScanOptions) *SubnetScanner {
	maxHosts := opts.MaxHosts
	if maxHosts <= 0 || maxHosts > defaultSubnetScanMaxHosts {
		maxHosts = defaultSubnetScanMaxHosts
	}
	batchSize := opts.BatchSize
	if batchSize <= 0 {
		batchSize = defaultSubnetScanBatchSize
	}
	pktInterval := opts.PacketInterval
	if pktInterval < 0 {
		pktInterval = 0
	} else if pktInterval == 0 && opts.OpenUDP4 == nil {
		pktInterval = defaultSubnetScanPacketInterval
	}
	batchPause := opts.BatchPause
	if batchPause < 0 {
		batchPause = 0
	} else if batchPause == 0 && opts.OpenUDP4 == nil {
		batchPause = defaultSubnetScanBatchPause
	}
	settleWait := opts.SettleWait
	if settleWait < 0 {
		settleWait = 0
	} else if settleWait == 0 && opts.OpenUDP4 == nil {
		settleWait = defaultSubnetScanSettleWait
	}
	budget := opts.TotalBudget
	if budget <= 0 {
		budget = defaultSubnetScanTotalBudget
	}
	return &SubnetScanner{
		netMgr:         netMgr,
		maxHosts:       maxHosts,
		batchSize:      batchSize,
		packetInterval: pktInterval,
		batchPause:     batchPause,
		settleWait:     settleWait,
		totalBudget:    budget,
		openUDP4:       opts.OpenUDP4,
	}
}

// EnumerateSubnetTargets 计算本机物理出口在链 IPv4 子网内的可用主机目标列表：
//   - 仅接受 RFC 1918 私网 IPv4（且非 fake-ip）；
//   - 仅处理前缀长度 1..30；小于 /24 的宽掩码自动收敛为本机所属 /24；
//   - 自动排除网络地址、广播地址与本机自身 IPv4，并按 maxHosts 截断。
func EnumerateSubnetTargets(localIP netip.Addr, prefixLen int, maxHosts int) []netip.Addr {
	ip := localIP.Unmap()
	if !ip.IsValid() || !ip.Is4() || !isPrivateLANAddr(ip) || netx.IsFakeIP(ip) {
		return nil
	}
	if prefixLen <= 0 || prefixLen > 30 {
		return nil
	}
	if maxHosts <= 0 || maxHosts > defaultSubnetScanMaxHosts {
		maxHosts = defaultSubnetScanMaxHosts
	}
	effectiveBits := prefixLen
	if effectiveBits < 24 {
		effectiveBits = 24
	}
	pfx := netip.PrefixFrom(ip, effectiveBits).Masked()
	baseBytes := pfx.Addr().As4()
	baseU32 := binary.BigEndian.Uint32(baseBytes[:])
	hostBits := uint32(32 - effectiveBits)
	totalAddrs := uint32(1) << hostBits
	if totalAddrs <= 2 {
		return nil
	}
	firstHost := baseU32 + 1
	lastHost := baseU32 + totalAddrs - 2

	selfBytes := ip.As4()
	selfU32 := binary.BigEndian.Uint32(selfBytes[:])

	out := make([]netip.Addr, 0, min(int(totalAddrs-2), maxHosts))
	for cur := firstHost; cur <= lastHost; cur++ {
		if cur == selfU32 {
			continue
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], cur)
		cand := netip.AddrFrom4(b)
		if !isPrivateLANAddr(cand) || netx.IsFakeIP(cand) {
			continue
		}
		out = append(out, cand)
		if len(out) >= maxHosts {
			break
		}
	}
	return out
}

// Sweep 对选定物理出口所在同网段私网 IPv4 执行一次分批限速的内核 ARP 触发探测。
func (s *SubnetScanner) Sweep(ctx context.Context, ifaceName string) (SubnetScanStats, error) {
	if s == nil || s.netMgr == nil {
		return SubnetScanStats{}, errors.New("subnet scanner netx manager is nil")
	}

	egress, err := s.netMgr.PhysicalEgressFor(ifaceName)
	if err != nil {
		return SubnetScanStats{}, fmt.Errorf("select physical egress for subnet scan: %w", err)
	}
	if !egress.IPv4.IsValid() {
		return SubnetScanStats{}, nil
	}
	srcV4 := egress.IPv4.Unmap()
	targets := EnumerateSubnetTargets(srcV4, egress.IPv4Prefix, s.maxHosts)
	if len(targets) == 0 {
		return SubnetScanStats{}, nil
	}

	stats := SubnetScanStats{Targets: len(targets)}
	var conn net.PacketConn
	if s.openUDP4 != nil {
		conn, err = s.openUDP4(srcV4)
	} else {
		conn, err = s.netMgr.ListenUnicastUDP4(srcV4)
	}
	if err != nil {
		return stats, fmt.Errorf("open subnet scan udp4 socket: %w", err)
	}
	defer func() { _ = conn.Close() }()

	scanCtx, cancel := context.WithTimeout(ctx, s.totalBudget)
	defer cancel()

	payload := []byte{0}
	for i, target := range targets {
		if scanCtx.Err() != nil {
			break
		}
		dst := &net.UDPAddr{IP: net.IP(target.AsSlice()), Port: subnetScanDiscardPort}
		_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		if _, wErr := conn.WriteTo(payload, dst); wErr != nil {
			stats.Errors++
		} else {
			stats.ProbesSent++
		}

		isLast := i == len(targets)-1
		if isLast {
			break
		}
		if s.batchSize > 0 && (i+1)%s.batchSize == 0 {
			if !sleepCtx(scanCtx, s.batchPause) {
				break
			}
		} else if !sleepCtx(scanCtx, s.packetInterval) {
			break
		}
	}

	if stats.ProbesSent > 0 && s.settleWait > 0 {
		_ = sleepCtx(scanCtx, s.settleWait)
	}
	return stats, nil
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
