package upnp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	// SSDPTargetAll 发现局域网内全部支持 SSDP 的设备。
	SSDPTargetAll = "ssdp:all"
	// SSDPTargetIGD1 发现 UPnP InternetGatewayDevice v1 路由器。
	SSDPTargetIGD1 = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
	// SSDPTargetIGD2 发现 UPnP InternetGatewayDevice v2 路由器。
	SSDPTargetIGD2 = "urn:schemas-upnp-org:device:InternetGatewayDevice:2"

	// DefaultSSDPTimeout 为 SSDP M-SEARCH 默认响应收集窗口。
	DefaultSSDPTimeout = 3 * time.Second
	// DefaultSSDPMaxPacketBytes 为单条 SSDP 应答 UDP 报文的读取上限。
	DefaultSSDPMaxPacketBytes = 8192
	// DefaultSSDPMaxResponses 为单轮 SSDP 搜索读取应答报文数的上限。
	DefaultSSDPMaxResponses = 512
	// DefaultSSDPMX 为 M-SEARCH 报文中默认的 MX 等待秒数。
	DefaultSSDPMX = 2
)

// SSDPResponse 表示一条已解析响应头的 SSDP M-SEARCH 应答。
type SSDPResponse struct {
	SenderIP netip.Addr
	Location string
	Server   string
	ST       string
}

// SSDPSearchResult 表示单轮 SSDP M-SEARCH 的去重响应列表与收包计数。
type SSDPSearchResult struct {
	Responses       []SSDPResponse
	PacketsReceived int
}

// SSDPSearchOptions 配置一次绑定物理源 IPv4 地址的 SSDP M-SEARCH 搜索。
type SSDPSearchOptions struct {
	// NetMgr 用于绑定物理源地址与多播出口（IP_MULTICAST_IF）并记录 UDP 追踪。
	NetMgr *netx.Manager
	// SourceIP 必须为有效的物理出口 IPv4 地址。
	SourceIP netip.Addr
	// Targets 为要发送的 M-SEARCH ST 列表（至少包含一项非空目标）。
	Targets []string
	// Timeout 为响应收集窗口；<= 0 时使用 DefaultSSDPTimeout。
	Timeout time.Duration
	// MX 为 M-SEARCH 报文的 MX 秒数；<= 0 时使用 DefaultSSDPMX。
	MX int
	// MaxPacketBytes 为单包读取缓冲区上限；<= 0 时使用 DefaultSSDPMaxPacketBytes。
	MaxPacketBytes int
	// MaxResponses 为单轮最多读取的 UDP 报文数；<= 0 时使用 DefaultSSDPMaxResponses。
	MaxResponses int
	// IgnoreReadErrors 为 true 时，在 ctx 未取消的情况下遇到非超时 UDP 读错误将终止本轮读取并返回已收集响应与 nil 错误。
	IgnoreReadErrors bool
	// OpenUDP4 可选覆盖底层多播 UDP4 socket 构造器（仅用于单元测试）；为空时走 NetMgr.ListenMulticastUDP4。
	OpenUDP4 func(srcIP netip.Addr) (net.PacketConn, error)
}

// SearchSSDP 绑定物理出口 IPv4 地址与多播网卡发送 SSDP M-SEARCH，并在超时与数量上限内接收、解析及去重响应。
func SearchSSDP(ctx context.Context, opts SSDPSearchOptions) (*SSDPSearchResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	srcIP := opts.SourceIP.Unmap()
	if !srcIP.IsValid() || !srcIP.Is4() {
		return nil, errors.New("ssdp search requires a valid IPv4 source address")
	}

	targets := make([]string, 0, len(opts.Targets))
	for _, raw := range opts.Targets {
		if st := strings.TrimSpace(raw); st != "" {
			targets = append(targets, st)
		}
	}
	if len(targets) == 0 {
		return nil, errors.New("ssdp search requires at least one ST target")
	}

	var (
		conn net.PacketConn
		err  error
	)
	if opts.OpenUDP4 != nil {
		conn, err = opts.OpenUDP4(srcIP)
	} else {
		if opts.NetMgr == nil {
			return nil, errors.New("ssdp search requires netx manager")
		}
		conn, err = opts.NetMgr.ListenMulticastUDP4(srcIP)
	}
	if err != nil {
		return nil, fmt.Errorf("open SSDP socket: %w", err)
	}
	defer func() { _ = conn.Close() }()

	// ctx 取消时立刻关闭 UDP socket，解除 ReadFrom 阻塞使调用方迅速退出。
	stopClose := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopClose()

	waitDur := opts.Timeout
	if waitDur <= 0 {
		waitDur = DefaultSSDPTimeout
	}
	mx := opts.MX
	if mx <= 0 {
		mx = DefaultSSDPMX
	}
	maxPacketBytes := opts.MaxPacketBytes
	if maxPacketBytes <= 0 {
		maxPacketBytes = DefaultSSDPMaxPacketBytes
	}
	maxResponses := opts.MaxResponses
	if maxResponses <= 0 {
		maxResponses = DefaultSSDPMaxResponses
	}

	deadline := time.Now().Add(waitDur)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	for _, st := range targets {
		req := fmt.Sprintf(
			"M-SEARCH * HTTP/1.1\r\nHOST: %s\r\nMAN: \"ssdp:discover\"\r\nMX: %d\r\nST: %s\r\n\r\n",
			ssdpMulticastAddr, mx, st,
		)
		if opts.NetMgr != nil {
			opts.NetMgr.TraceUDP("ssdp", conn, dst)
		}
		if _, err := conn.WriteTo([]byte(req), dst); err != nil {
			return nil, fmt.Errorf("send SSDP M-SEARCH: %w", err)
		}
	}

	res := &SSDPSearchResult{
		Responses: make([]SSDPResponse, 0, 8),
	}
	validHTTPResponses := 0
	seen := make(map[string]struct{})
	buf := make([]byte, maxPacketBytes)

	for res.PacketsReceived < maxResponses {
		select {
		case <-ctx.Done():
			return res, ctx.Err()
		default:
		}
		n, raddr, rErr := conn.ReadFrom(buf)
		if rErr != nil {
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			var ne net.Error
			if errors.As(rErr, &ne) && ne.Timeout() {
				break
			}
			if validHTTPResponses > 0 || opts.IgnoreReadErrors {
				break
			}
			return res, fmt.Errorf("read SSDP response: %w", rErr)
		}
		if n <= 0 {
			continue
		}
		res.PacketsReceived++
		ua, ok := raddr.(*net.UDPAddr)
		if !ok || ua == nil {
			continue
		}
		senderIP, ok := netip.AddrFromSlice(ua.IP)
		if !ok {
			continue
		}
		senderIP = senderIP.Unmap()
		loc, srv, st := ParseSSDPResponseHeaders(buf[:n])
		if loc == "" && srv == "" {
			continue
		}
		key := senderIP.String() + "|" + loc
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		if isValidSSDPLocationScheme(loc) {
			validHTTPResponses++
		}
		res.Responses = append(res.Responses, SSDPResponse{
			SenderIP: senderIP,
			Location: loc,
			Server:   srv,
			ST:       st,
		})
	}
	return res, nil
}

// ParseSSDPResponseHeaders 解析单条 SSDP HTTP 应答报文中的 LOCATION、SERVER 与 ST 响应头。
// 非 HTTP/ 起始行的报文（例如回环收到的 M-SEARCH 请求或非标准载荷）直接忽略并返回空值。
// 当报文含多个 LOCATION 头时，优先取第一个合法的 http/https URL（带非空 host），
// 仅在全部 LOCATION 均非法时回退到第一个非空原始值，供调用方按需统计拒绝数。
func ParseSSDPResponseHeaders(raw []byte) (location, server, st string) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	firstLine := true
	var firstValidLocation, firstRawLocation string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if firstLine {
			firstLine = false
			if !strings.HasPrefix(strings.ToUpper(line), "HTTP/") {
				return "", "", ""
			}
			continue
		}
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val := strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "location":
			if val != "" && firstRawLocation == "" {
				firstRawLocation = val
			}
			if firstValidLocation == "" && isValidSSDPLocationScheme(val) {
				firstValidLocation = val
			}
		case "server":
			server = val
		case "st":
			st = val
		}
	}
	if firstValidLocation != "" {
		location = firstValidLocation
	} else {
		location = firstRawLocation
	}
	return location, server, st
}
