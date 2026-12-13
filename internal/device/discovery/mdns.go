package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	mdnsMulticastV4Addr = "224.0.0.251:5353"
	mdnsMulticastV6Addr = "[ff02::fb]:5353"
	mdnsPort            = 5353

	// DNS RR types / classes used by RFC 6762 one-shot mDNS queries.
	dnsTypeA    = 1
	dnsTypePTR  = 12
	dnsTypeTXT  = 16
	dnsTypeAAAA = 28
	dnsTypeSRV  = 33

	dnsClassIN     = 1
	dnsClassINQU   = 0x8001 // RFC 6762 §5.4 unicast-response bit (QU=1) + IN
	maxMDNSLabel   = 63
	maxMDNSNameLen = 255
	maxMDNSJumps   = 16

	// DefaultMDNSCollectWindow 为一次性 mDNS 查询的响应收集窗口（M5 §3.1 #2：2–3 秒）。
	DefaultMDNSCollectWindow = 2500 * time.Millisecond
	// DefaultMDNSMaxPacketBytes 为单条 mDNS UDP 报文读取上限（防止畸形大包耗尽内存）。
	DefaultMDNSMaxPacketBytes = 4096
	// DefaultMDNSMaxResponses 为单轮一次性查询最多处理的响应报文条数上限。
	DefaultMDNSMaxResponses = 512
	maxMDNSRecordsPerPacket = 128
)

// DefaultMDNSServiceTypes 列出 M5 §3.1 #2 一次性 mDNS 查询使用的服务类型清单（同步记录在 report 中）。
var DefaultMDNSServiceTypes = []string{
	"_services._dns-sd._udp.local.",
	"_device-info._tcp.local.",
	"_apple-mobdev2._tcp.local.",
	"_http._tcp.local.",
	"_https._tcp.local.",
	"_ssh._tcp.local.",
	"_smb._tcp.local.",
	"_airplay._tcp.local.",
	"_raop._tcp.local.",
	"_companion-link._tcp.local.",
	"_googlecast._tcp.local.",
	"_hap._tcp.local.",
	"_ipp._tcp.local.",
	"_printer._tcp.local.",
	"_workstation._tcp.local.",
}

// MDNSStats 记录单轮 mDNS 一次性查询的脱敏统计。
type MDNSStats struct {
	QueriesSent        int `json:"queries_sent"`
	PacketsReceived    int `json:"packets_received"`
	TruncatedOrSkipped int `json:"truncated_or_skipped"`
	Observations       int `json:"observations"`
}

// MDNSClient 实现 RFC 6762 §5.1 一次性 mDNS 查询：
//   - 仅从临时端口（:0，绝不绑定 5353）向 224.0.0.251:5353 与 [ff02::fb]:5353 发送带 QU 位的查询；
//   - 所有 socket 通过 netx 绑定物理出口网卡/源地址，绝不走 mihomo TUN；
//   - 收集窗口、最大单包字节数与最大响应条数均有硬上限。
type MDNSClient struct {
	netMgr        *netx.Manager
	serviceTypes  []string
	collectWindow time.Duration
	maxPacketSize int
	maxResponses  int
	// 测试注入钩子：替换底层 PacketConn 构造，单元测试不触碰真实网络。
	openUDP4 func(srcIP netip.Addr) (net.PacketConn, error)
	openUDP6 func(srcIP netip.Addr, iface string, linkIdx int) (net.PacketConn, error)
}

// MDNSOptions 配置 mDNS 客户端参数（零值使用安全默认值）。
type MDNSOptions struct {
	ServiceTypes  []string
	CollectWindow time.Duration
	MaxPacketSize int
	MaxResponses  int
	OpenUDP4      func(srcIP netip.Addr) (net.PacketConn, error)
	OpenUDP6      func(srcIP netip.Addr, iface string, linkIdx int) (net.PacketConn, error)
}

// NewMDNSClient 创建绑定物理网卡的一次性 mDNS 查询客户端。
func NewMDNSClient(netMgr *netx.Manager, opts MDNSOptions) *MDNSClient {
	svcs := opts.ServiceTypes
	if len(svcs) == 0 {
		svcs = append([]string(nil), DefaultMDNSServiceTypes...)
	}
	win := opts.CollectWindow
	if win <= 0 {
		win = DefaultMDNSCollectWindow
	}
	maxPkt := opts.MaxPacketSize
	if maxPkt <= 0 {
		maxPkt = DefaultMDNSMaxPacketBytes
	}
	maxResp := opts.MaxResponses
	if maxResp <= 0 {
		maxResp = DefaultMDNSMaxResponses
	}
	return &MDNSClient{
		netMgr:        netMgr,
		serviceTypes:  svcs,
		collectWindow: win,
		maxPacketSize: maxPkt,
		maxResponses:  maxResp,
		openUDP4:      opts.OpenUDP4,
		openUDP6:      opts.OpenUDP6,
	}
}

// Discover 执行一轮 IPv4 + IPv6 一次性 mDNS 查询，并将解析出的主机名与服务类型汇总为 ObservationInput。
func (c *MDNSClient) Discover(ctx context.Context, ifaceName string, now time.Time) ([]device.ObservationInput, MDNSStats, error) {
	if c == nil || c.netMgr == nil {
		return nil, MDNSStats{}, errors.New("mdns client netx manager is nil")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	egress, err := c.netMgr.PhysicalEgressFor(ifaceName)
	if err != nil {
		return nil, MDNSStats{}, fmt.Errorf("select physical egress for mdns: %w", err)
	}

	var (
		stats   MDNSStats
		perIP   = make(map[string]*mdnsHostAggregate)
		lastErr error
		ranAny  bool
	)

	if egress.IPv4.IsValid() {
		ranAny = true
		if err := c.queryFamily(ctx, 4, egress, perIP, &stats); err != nil {
			lastErr = err
		}
	}

	v6Src := egress.IPv6LinkLocal
	if !v6Src.IsValid() {
		v6Src = egress.IPv6
	}
	if v6Src.IsValid() {
		ranAny = true
		if err := c.queryFamily(ctx, 6, egress, perIP, &stats); err != nil && lastErr == nil {
			// IPv6 组播失败不阻断已成功的 IPv4 结果
			lastErr = err
		}
	}

	if !ranAny {
		return nil, stats, errors.New("physical egress has neither IPv4 nor IPv6 address for mDNS")
	}

	ips := make([]string, 0, len(perIP))
	for ip := range perIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	out := make([]device.ObservationInput, 0, len(ips))
	for _, ip := range ips {
		agg := perIP[ip]
		svcs := make([]string, 0, len(agg.services))
		for s := range agg.services {
			svcs = append(svcs, s)
		}
		sort.Strings(svcs)
		detail := map[string]any{}
		if len(svcs) > 0 {
			detail["mdns_services"] = svcs
		}
		if len(agg.instances) > 0 {
			insts := make([]string, 0, len(agg.instances))
			for inst := range agg.instances {
				insts = append(insts, inst)
			}
			sort.Strings(insts)
			if len(insts) > 16 {
				insts = insts[:16]
			}
			detail["mdns_instances"] = insts
		}
		if agg.model != "" {
			detail["model"] = agg.model
		}
		if agg.rawModel != "" && agg.rawModel != agg.model {
			detail["raw_model"] = agg.rawModel
		}
		if agg.manufacturer != "" {
			detail["manufacturer"] = agg.manufacturer
		}
		out = append(out, device.ObservationInput{
			IP:         ip,
			Source:     device.ObsSourceMDNS,
			Hostname:   agg.hostname,
			Detail:     detail,
			Interface:  egress.Interface,
			ObservedAt: now,
		})
	}
	stats.Observations = len(out)

	if len(out) == 0 && stats.PacketsReceived == 0 && lastErr != nil {
		return nil, stats, lastErr
	}
	return out, stats, nil
}

type mdnsHostAggregate struct {
	hostname     string
	model        string
	rawModel     string
	manufacturer string
	services     map[string]struct{}
	instances    map[string]struct{}
}

func (c *MDNSClient) queryFamily(
	ctx context.Context,
	family int,
	egress *netx.EgressInfo,
	perIP map[string]*mdnsHostAggregate,
	stats *MDNSStats,
) error {
	var (
		conn net.PacketConn
		dst  *net.UDPAddr
		err  error
	)
	if family == 4 {
		if c.openUDP4 != nil {
			conn, err = c.openUDP4(egress.IPv4)
		} else {
			conn, err = c.netMgr.ListenMulticastUDP4WithTTL(egress.IPv4, 255)
		}
		if err != nil {
			return fmt.Errorf("open mdns udp4 socket: %w", err)
		}
		dst = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: mdnsPort}
	} else {
		v6Src := egress.IPv6LinkLocal
		if !v6Src.IsValid() {
			v6Src = egress.IPv6
		}
		if c.openUDP6 != nil {
			conn, err = c.openUDP6(v6Src, egress.Interface, egress.LinkIndex)
		} else {
			conn, err = c.netMgr.ListenMulticastUDP6(v6Src, egress.Interface, egress.LinkIndex, 255)
		}
		if err != nil {
			return fmt.Errorf("open mdns udp6 socket: %w", err)
		}
		dst = &net.UDPAddr{IP: net.ParseIP("ff02::fb"), Port: mdnsPort, Zone: egress.Interface}
	}
	defer func() { _ = conn.Close() }()
	// S2：ctx 取消时立即关闭 UDP socket，解除 ReadFrom 阻塞使 Stop 立刻返回。
	stopClose := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopClose()

	// 安全守卫：绝不允许绑定 5353 端口（RFC 6762 §5.1 一次性查询要求临时端口，不干扰 avahi）。
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok && ua != nil && ua.Port == mdnsPort {
		return errors.New("mdns one-shot query must use an ephemeral source port, never 5353")
	}

	deadline := time.Now().Add(c.collectWindow)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	// 分批将查询问题打包（每包最多 6 条 PTR 查询，确保远低于 1500 字节 MTU）。
	const batchSize = 6
	for start := 0; start < len(c.serviceTypes); start += batchSize {
		end := start + batchSize
		if end > len(c.serviceTypes) {
			end = len(c.serviceTypes)
		}
		pkt, err := BuildMDNSOneShotQuery(c.serviceTypes[start:end])
		if err != nil {
			continue
		}
		c.netMgr.TraceUDP("mdns", conn, dst)
		if _, err := conn.WriteTo(pkt, dst); err != nil {
			return fmt.Errorf("send mdns query: %w", err)
		}
		stats.QueriesSent++
	}

	// 读取缓冲区多留 1 字节以检测超限报文。
	buf := make([]byte, c.maxPacketSize+1)
	for stats.PacketsReceived < c.maxResponses {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		n, raddr, err := conn.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			break
		}
		if n <= 0 {
			continue
		}
		if n > c.maxPacketSize {
			stats.TruncatedOrSkipped++
			continue
		}
		stats.PacketsReceived++

		// M14（RFC 6762 §11）：只接受来源 IP 位于出口网卡 IPv4 前缀或 IPv6 链路本地/本链路前缀内的应答，非本链路应答一律丢弃。
		var senderAddr netip.Addr
		if ua, ok := raddr.(*net.UDPAddr); ok && ua != nil {
			if addr, aOK := netip.AddrFromSlice(ua.IP); aOK {
				senderAddr = addr.Unmap()
			}
		}
		if !isOnLinkMDNSSender(senderAddr, egress) {
			stats.TruncatedOrSkipped++
			continue
		}

		parsed, pErr := ParseMDNSMessage(buf[:n])
		if pErr != nil {
			stats.TruncatedOrSkipped++
			continue
		}

		mergeMDNSPacket(perIP, parsed, senderAddr)
	}
	return nil
}

// BuildMDNSOneShotQuery 构造符合 RFC 6762 §5.1 / §5.4 一次性查询语义的 DNS 查询报文（ID=0, QR=0, QCLASS=IN|QU）。
func BuildMDNSOneShotQuery(names []string) ([]byte, error) {
	validNames := make([]string, 0, len(names))
	for _, raw := range names {
		n := strings.TrimSpace(raw)
		if n == "" {
			continue
		}
		validNames = append(validNames, n)
	}
	if len(validNames) == 0 {
		return nil, errors.New("no mDNS query names provided")
	}

	buf := make([]byte, 12, 256)
	// Header: ID=0 (RFC 6762), Flags=0x0000 (standard query), QDCOUNT=len(validNames)
	binary.BigEndian.PutUint16(buf[4:6], uint16(len(validNames)))

	for _, name := range validNames {
		encoded, err := encodeDNSName(name)
		if err != nil {
			return nil, err
		}
		buf = append(buf, encoded...)
		var tail [4]byte
		binary.BigEndian.PutUint16(tail[0:2], dnsTypePTR)
		binary.BigEndian.PutUint16(tail[2:4], dnsClassINQU)
		buf = append(buf, tail[:]...)
	}
	return buf, nil
}

func encodeDNSName(name string) ([]byte, error) {
	trimmed := strings.TrimSuffix(strings.TrimSpace(name), ".")
	if trimmed == "" || len(trimmed) > maxMDNSNameLen {
		return nil, fmt.Errorf("invalid dns name %q", name)
	}
	labels := strings.Split(trimmed, ".")
	out := make([]byte, 0, len(trimmed)+2)
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > maxMDNSLabel {
			return nil, fmt.Errorf("invalid dns label %q in %q", lbl, name)
		}
		out = append(out, byte(len(lbl)))
		out = append(out, lbl...)
	}
	out = append(out, 0)
	return out, nil
}

// MDNSRecord 表示从 mDNS 响应中解析出的单条资源记录。
type MDNSRecord struct {
	Name   string
	Type   uint16
	Target string            // PTR 目标、SRV target 或 A/AAAA 规范化 IP
	TXT    map[string]string // 仅包含严格白名单的设备型号/名称/厂商键，严禁保留凭据或令牌
}

// ParsedMDNSMessage 表示解析后的 mDNS 响应摘要。
type ParsedMDNSMessage struct {
	IsResponse bool
	Records    []MDNSRecord
}

// ParseMDNSMessage 安全解析单个 mDNS UDP 报文（防压缩指针环、防越界、限制最大记录数，适合 fuzz 测试）。
func ParseMDNSMessage(pkt []byte) (*ParsedMDNSMessage, error) {
	if len(pkt) < 12 || len(pkt) > DefaultMDNSMaxPacketBytes {
		return nil, errors.New("mdns packet length out of bounds")
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	isResp := (flags & 0x8000) != 0
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	nsCount := int(binary.BigEndian.Uint16(pkt[8:10]))
	arCount := int(binary.BigEndian.Uint16(pkt[10:12]))

	if qdCount > maxMDNSRecordsPerPacket || anCount+nsCount+arCount > maxMDNSRecordsPerPacket*2 {
		return nil, errors.New("mdns packet section counts exceed limit")
	}

	off := 12
	for i := 0; i < qdCount; i++ {
		_, next, err := decodeDNSName(pkt, off)
		if err != nil {
			return nil, err
		}
		if next+4 > len(pkt) {
			return nil, errors.New("truncated mdns question")
		}
		off = next + 4
	}

	totalRR := anCount + nsCount + arCount
	if totalRR > maxMDNSRecordsPerPacket {
		totalRR = maxMDNSRecordsPerPacket
	}
	records := make([]MDNSRecord, 0, min(totalRR, 16))
	for i := 0; i < totalRR && off < len(pkt); i++ {
		name, next, err := decodeDNSName(pkt, off)
		if err != nil {
			return nil, err
		}
		if next+10 > len(pkt) {
			return nil, errors.New("truncated mdns rr header")
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(pkt) {
			return nil, errors.New("truncated mdns rdata")
		}

		switch rrType {
		case dnsTypeA:
			if rdLen == 4 {
				if ip, ok := netip.AddrFromSlice(pkt[rdataStart:rdataEnd]); ok {
					records = append(records, MDNSRecord{Name: name, Type: rrType, Target: ip.Unmap().String()})
				}
			}
		case dnsTypeAAAA:
			if rdLen == 16 {
				if ip, ok := netip.AddrFromSlice(pkt[rdataStart:rdataEnd]); ok {
					records = append(records, MDNSRecord{Name: name, Type: rrType, Target: ip.Unmap().String()})
				}
			}
		case dnsTypePTR:
			if target, _, err := decodeDNSName(pkt, rdataStart); err == nil && target != "" {
				records = append(records, MDNSRecord{Name: name, Type: rrType, Target: target})
			}
		case dnsTypeSRV:
			if rdLen >= 7 {
				if target, _, err := decodeDNSName(pkt, rdataStart+6); err == nil && target != "" {
					records = append(records, MDNSRecord{Name: name, Type: rrType, Target: target})
				}
			}
		case dnsTypeTXT:
			// 严格按白名单仅提取设备型号/名称/厂商等非敏感键（model/rpmd/am/md/fn/ty/product/manufacturer/mfg），
			// 其余所有 TXT 键值一律丢弃，绝不落盘任何令牌、公钥或凭据。
			if txt := parseAllowlistedMDNSTXT(pkt[rdataStart:rdataEnd]); len(txt) > 0 {
				records = append(records, MDNSRecord{Name: name, Type: rrType, TXT: txt})
			}
		}
		off = rdataEnd
	}

	return &ParsedMDNSMessage{
		IsResponse: isResp,
		Records:    records,
	}, nil
}

const (
	maxMDNSTXTEntries = 64
	maxMDNSTXTKeyLen  = 32
	maxMDNSTXTValLen  = 128
)

var allowedMDNSTXTKeys = map[string]bool{
	"model":        true,
	"rpmd":         true,
	"am":           true,
	"md":           true,
	"fn":           true,
	"ty":           true,
	"product":      true,
	"manufacturer": true,
	"mfg":          true,
}

func parseAllowlistedMDNSTXT(rdata []byte) map[string]string {
	if len(rdata) == 0 {
		return nil
	}
	var out map[string]string
	pos := 0
	for entries := 0; pos < len(rdata) && entries < maxMDNSTXTEntries; entries++ {
		n := int(rdata[pos])
		pos++
		if n == 0 {
			continue
		}
		if pos+n > len(rdata) {
			break
		}
		kv := string(rdata[pos : pos+n])
		pos += n

		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		if len(key) == 0 || len(key) > maxMDNSTXTKeyLen || !allowedMDNSTXTKeys[key] {
			continue
		}
		val := redact.SanitizeDisplayString(v, maxMDNSTXTValLen)
		if key == "product" && strings.HasPrefix(val, "(") && strings.HasSuffix(val, ")") && len(val) > 2 {
			val = redact.SanitizeDisplayString(val[1:len(val)-1], maxMDNSTXTValLen)
		}
		if val == "" {
			continue
		}
		if out == nil {
			out = make(map[string]string, 4)
		}
		if _, exists := out[key]; !exists {
			out[key] = val
		}
	}
	return out
}

func decodeDNSName(pkt []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(pkt) {
		return "", 0, errors.New("dns name offset out of range")
	}
	var (
		labels  []string
		pos     = offset
		nextOff = -1
		jumps   = 0
		total   = 0
	)
	for {
		if pos >= len(pkt) {
			return "", 0, errors.New("unexpected end of dns name")
		}
		b := pkt[pos]
		if b == 0 {
			if nextOff < 0 {
				nextOff = pos + 1
			}
			break
		}
		// 压缩指针：高两位为 11
		if b&0xC0 == 0xC0 {
			if pos+1 >= len(pkt) {
				return "", 0, errors.New("truncated dns compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(pkt[pos:pos+2]) & 0x3FFF)
			if ptr >= len(pkt) {
				return "", 0, errors.New("dns compression pointer out of bounds")
			}
			if nextOff < 0 {
				nextOff = pos + 2
			}
			jumps++
			if jumps > maxMDNSJumps {
				return "", 0, errors.New("dns compression pointer loop detected")
			}
			pos = ptr
			continue
		}
		if b&0xC0 != 0 {
			return "", 0, errors.New("unsupported dns label bits")
		}
		lblLen := int(b)
		if lblLen > maxMDNSLabel || pos+1+lblLen > len(pkt) {
			return "", 0, errors.New("invalid dns label length")
		}
		total += lblLen + 1
		if total > maxMDNSNameLen {
			return "", 0, errors.New("dns name exceeds maximum length")
		}
		labels = append(labels, string(pkt[pos+1:pos+1+lblLen]))
		pos += 1 + lblLen
	}
	return strings.Join(labels, "."), nextOff, nil
}

// isOnLinkMDNSSender 按 RFC 6762 §11 与 M14 校验 mDNS 应答来源是否位于出口网卡本链路前缀内：
//   - IPv4：必须落入出口网卡任一 IPv4 前缀内；
//   - IPv6：必须是链路本地（fe80::/10）或落入出口网卡任一 IPv6 前缀内。
func isOnLinkMDNSSender(sender netip.Addr, egress *netx.EgressInfo) bool {
	if !sender.IsValid() || egress == nil {
		return false
	}
	sender = sender.Unmap()
	if sender.IsLoopback() || sender.IsUnspecified() || sender.IsMulticast() {
		return false
	}
	if sender.Is4() {
		if egress.IPv4.IsValid() && egress.IPv4.Is4() && egress.IPv4Prefix > 0 && egress.IPv4Prefix <= 32 {
			if netip.PrefixFrom(egress.IPv4, egress.IPv4Prefix).Masked().Contains(sender) {
				return true
			}
		}
		for _, a := range egress.AllIPv4 {
			ip := a.IP.Unmap()
			if ip.IsValid() && ip.Is4() && a.PrefixLen > 0 && a.PrefixLen <= 32 {
				if netip.PrefixFrom(ip, a.PrefixLen).Masked().Contains(sender) {
					return true
				}
			}
		}
		return false
	}
	if sender.Is6() {
		if sender.IsLinkLocalUnicast() {
			return true
		}
		if egress.IPv6.IsValid() && egress.IPv6.Is6() && egress.IPv6Prefix > 0 && egress.IPv6Prefix <= 128 {
			if netip.PrefixFrom(egress.IPv6, egress.IPv6Prefix).Masked().Contains(sender) {
				return true
			}
		}
		for _, a := range egress.IPv6Addrs {
			ip := a.IP.Unmap()
			if ip.IsValid() && ip.Is6() && a.PrefixLen > 0 && a.PrefixLen <= 128 {
				if netip.PrefixFrom(ip, a.PrefixLen).Masked().Contains(sender) {
					return true
				}
			}
		}
	}
	return false
}

func mergeMDNSPacket(perIP map[string]*mdnsHostAggregate, msg *ParsedMDNSMessage, senderAddr netip.Addr) {
	if msg == nil || !msg.IsResponse || len(msg.Records) == 0 || !senderAddr.IsValid() {
		return
	}
	senderAddr = senderAddr.Unmap()

	hostToIPs := make(map[string][]string)
	services := make([]string, 0, 4)
	instances := make([]string, 0, 4)
	srvHosts := make([]string, 0, 4)
	txtModel := ""
	txtModelPrio := 0
	txtManufacturer := ""
	txtFriendlyName := ""

	pickModel := func(val string, prio int) {
		if val == "" || prio <= txtModelPrio {
			return
		}
		txtModel = val
		txtModelPrio = prio
	}

	for _, rr := range msg.Records {
		switch rr.Type {
		case dnsTypeA, dnsTypeAAAA:
			ipNorm, _, isLL, ok := device.NormalizeDiscoveryIP(rr.Target)
			if !ok || isLL {
				continue
			}
			// M14：A/AAAA 记录只接受与应答来源 IP 相同的地址，防止局域网内伪造他机或网关的主机名归属。
			rrAddr, err := netip.ParseAddr(ipNorm)
			if err != nil || rrAddr.Unmap() != senderAddr {
				continue
			}
			host := cleanMDNSHostname(rr.Name)
			if host != "" {
				hostToIPs[host] = append(hostToIPs[host], ipNorm)
			}
		case dnsTypePTR:
			lowerName := strings.ToLower(rr.Name)
			if strings.HasPrefix(lowerName, "_services._dns-sd._udp") {
				if svc := cleanMDNSServiceType(rr.Target); svc != "" {
					services = append(services, svc)
				}
			} else {
				if svc := cleanMDNSServiceType(rr.Name); svc != "" {
					services = append(services, svc)
				}
				if inst := cleanMDNSInstanceName(rr.Target); inst != "" {
					instances = append(instances, inst)
				}
			}
		case dnsTypeSRV:
			if host := cleanMDNSHostname(rr.Target); host != "" {
				srvHosts = append(srvHosts, host)
			}
		case dnsTypeTXT:
			if len(rr.TXT) == 0 {
				continue
			}
			// 按可信度优先级选择型号键：model > rpmd > am > md > ty > product
			pickModel(rr.TXT["model"], 6)
			pickModel(rr.TXT["rpmd"], 5)
			pickModel(rr.TXT["am"], 4)
			pickModel(rr.TXT["md"], 3)
			pickModel(rr.TXT["ty"], 2)
			pickModel(rr.TXT["product"], 1)
			if txtManufacturer == "" {
				if v := rr.TXT["manufacturer"]; v != "" {
					txtManufacturer = v
				} else if v := rr.TXT["mfg"]; v != "" {
					txtManufacturer = v
				}
			}
			if txtFriendlyName == "" {
				if fn := cleanMDNSHostname(rr.TXT["fn"]); fn != "" {
					txtFriendlyName = fn
				}
			}
		}
	}

	applyMeta := func(agg *mdnsHostAggregate) {
		for _, s := range services {
			agg.services[s] = struct{}{}
		}
		for _, inst := range instances {
			agg.instances[inst] = struct{}{}
		}
		if agg.hostname == "" && txtFriendlyName != "" {
			agg.hostname = txtFriendlyName
		}
		if txtModel != "" && agg.model == "" {
			agg.rawModel = txtModel
			agg.model = FormatFriendlyModel(txtModel)
		}
		if agg.manufacturer == "" {
			if txtManufacturer != "" {
				agg.manufacturer = txtManufacturer
			} else if txtModel != "" {
				if inferred := InferManufacturerFromModel(txtModel); inferred != "" {
					agg.manufacturer = inferred
				}
			}
		}
	}

	ensureAgg := func(ip string) *mdnsHostAggregate {
		agg, ok := perIP[ip]
		if !ok {
			agg = &mdnsHostAggregate{
				services:  make(map[string]struct{}),
				instances: make(map[string]struct{}),
			}
			perIP[ip] = agg
		}
		return agg
	}

	matchedAny := false
	for host, ips := range hostToIPs {
		for _, ip := range ips {
			matchedAny = true
			agg := ensureAgg(ip)
			if agg.hostname == "" {
				agg.hostname = host
			}
			applyMeta(agg)
		}
	}

	senderIP := ""
	if ipNorm, _, isLL, valid := device.NormalizeDiscoveryIP(senderAddr.String()); valid && !isLL {
		senderIP = ipNorm
	}
	if !matchedAny && senderIP != "" && (len(srvHosts) > 0 || len(services) > 0 || txtModel != "" || txtManufacturer != "" || txtFriendlyName != "") {
		agg := ensureAgg(senderIP)
		if agg.hostname == "" && len(srvHosts) > 0 {
			agg.hostname = srvHosts[0]
		}
		applyMeta(agg)
	}
}

func cleanMDNSHostname(raw string) string {
	s := redact.SanitizeDisplayString(raw, maxMDNSNameLen)
	s = strings.TrimSuffix(s, ".")
	lower := strings.ToLower(s)
	if strings.HasSuffix(lower, ".local") {
		s = s[:len(s)-len(".local")]
	}
	s = redact.SanitizeDisplayString(s, maxMDNSNameLen)
	// 排除形如 _http._tcp 的纯服务名
	if strings.HasPrefix(s, "_") {
		return ""
	}
	return s
}

func cleanMDNSServiceType(raw string) string {
	s := redact.SanitizeDisplayString(raw, maxMDNSNameLen)
	s = strings.TrimSuffix(s, ".")
	lower := strings.ToLower(s)
	if strings.HasSuffix(lower, ".local") {
		s = s[:len(s)-len(".local")]
	}
	s = redact.SanitizeDisplayString(s, maxMDNSNameLen)
	if !strings.HasPrefix(s, "_") {
		return ""
	}
	return s
}

func cleanMDNSInstanceName(raw string) string {
	s := redact.SanitizeDisplayString(raw, maxMDNSNameLen)
	s = strings.TrimSuffix(s, ".")
	lower := strings.ToLower(s)
	if strings.HasSuffix(lower, ".local") {
		s = s[:len(s)-len(".local")]
	}
	return redact.SanitizeDisplayString(s, maxMDNSNameLen)
}
