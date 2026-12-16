// Package upnp 提供严格只读并带来源/默认网关/同源校验的 SSDP 与 UPnP IGD 协议客户端，供 netdiag、ddns/ipsource 与 device/adapter/upnpigd 共同复用。
package upnp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	// ActionGetExternalIPAddress 为只读查询路由器 WAN 口 IPv4 地址的标准 UPnP 动作。
	ActionGetExternalIPAddress = "GetExternalIPAddress"
	// ActionGetStatusInfo 为只读查询路由器 WAN 连接状态与运行时长的标准 UPnP 动作。
	ActionGetStatusInfo = "GetStatusInfo"
	// ActionGetConnectionTypeInfo 为只读查询路由器 WAN 连接类型的标准 UPnP 动作。
	ActionGetConnectionTypeInfo = "GetConnectionTypeInfo"

	ssdpMulticastAddr = "239.255.255.250:1900"
	maxUPnPDescBytes  = 256 * 1024
	maxUPnPSOAPBytes  = 64 * 1024
)

// allowedReadOnlySOAPActions 严格白名单：M1 仅允许这 3 个只读 UPnP SOAP 动作，
// 在构造和发送请求之前强制校验，任何不在白名单中的动作均立即返回 ErrActionNotAllowed。
var allowedReadOnlySOAPActions = map[string]struct{}{
	ActionGetExternalIPAddress:  {},
	ActionGetStatusInfo:         {},
	ActionGetConnectionTypeInfo: {},
}

var (
	// ErrActionNotAllowed 表示尝试调用白名单之外的 UPnP SOAP 动作。
	ErrActionNotAllowed = errors.New("upnp soap action is not in the read-only whitelist")
	// ErrServiceTypeNotAllowed 表示尝试调用受支持 IGD 服务类型白名单之外的 serviceType。
	ErrServiceTypeNotAllowed = errors.New("upnp service type is not supported")
	// ErrIGDNotFound 表示局域网内未发现可信的 UPnP IGD 路由器。
	ErrIGDNotFound = errors.New("no trusted UPnP IGD router discovered")
	// ErrUntrustedSSDPOrigin 表示 SSDP LOCATION 不满足 IP 字面量、发送方一致或同子网安全校验。
	ErrUntrustedSSDPOrigin = errors.New("untrusted SSDP location or sender origin")
	// ErrIGDNotDefaultGateway 表示应答设备不是 main 表默认网关（upnp_wan 来源严格拒绝）。
	ErrIGDNotDefaultGateway = errors.New("UPnP IGD responder is not the default gateway")
	// ErrControlURLOriginMismatch 表示 UPnP controlURL 与 LOCATION 不同源（跨主机/端口/协议）。
	ErrControlURLOriginMismatch = errors.New("UPnP controlURL origin does not match LOCATION")
	// ErrRedirectNotAllowed 表示 UPnP 描述或 SOAP 响应返回了被禁止的 HTTP 重定向。
	ErrRedirectNotAllowed = errors.New("HTTP redirects are forbidden for UPnP requests")
)

// IsAllowedReadOnlySOAPAction 返回给定 UPnP 动作名是否在只读白名单中。
func IsAllowedReadOnlySOAPAction(action string) bool {
	_, ok := allowedReadOnlySOAPActions[action]
	return ok
}

// RouterReport 描述通过只读 SSDP + UPnP IGD 获取的路由器信息与 WAN 状态。
type RouterReport struct {
	Discovered       bool   `json:"discovered"`
	SenderIP         string `json:"sender_ip,omitempty"`
	IsDefaultGateway bool   `json:"is_default_gateway"`
	Manufacturer     string `json:"manufacturer,omitempty"`
	ModelName        string `json:"model_name,omitempty"`
	FriendlyName     string `json:"friendly_name,omitempty"`
	Location         string `json:"location,omitempty"`
	ControlURL       string `json:"control_url,omitempty"`
	ServiceType      string `json:"service_type,omitempty"`
	WANIPv4          string `json:"wan_ipv4,omitempty"`
	ConnectionStatus string `json:"connection_status,omitempty"`
	ConnectionType   string `json:"connection_type,omitempty"`
	UptimeSeconds    uint64 `json:"uptime_seconds,omitempty"`
	Error            string `json:"error,omitempty"`
}

// Client 定义只读路由器发现与 WAN 状态查询接口，供 netdiag、ddns/ipsource 与 upnpigd 复用。
type Client interface {
	DiscoverAndQuery(ctx context.Context) (*RouterReport, error)
	ExternalIPv4(ctx context.Context) (netip.Addr, error)
}

// UPnPClient 为 Client 的兼容别名。
type UPnPClient = Client

// SOAPCallLog 记录每一次发出的只读 UPnP SOAP 请求元数据（用于审阅证据与测试断言）。
type SOAPCallLog struct {
	Action      string `json:"action"`
	SOAPAction  string `json:"soap_action"`
	ServiceType string `json:"service_type"`
	ControlURL  string `json:"control_url"`
}

// SSDPCandidate 表示单条 SSDP 应答中的 LOCATION 与 UDP 发送方源 IP。
type SSDPCandidate struct {
	Location string
	SenderIP netip.Addr
}

// GatewayIGDInfo 描述经 SSDP 发现并通过默认网关/同源校验的可信 IGD 控制端点，
// 供 internal/device/adapter/upnpigd 复用，避免重复实现发现与安全校验逻辑（M6b D1）。
type GatewayIGDInfo struct {
	Location     string
	LocationHost string
	ControlURL   string
	ServiceType  string
	SenderIP     netip.Addr
	EgressIPv4   netip.Addr
	Manufacturer string
	ModelName    string
	FriendlyName string
}

// IsSupportedIGDServiceType 校验 UPnP 服务类型是否为允许的 WANIPConnection:1/2 或 WANPPPConnection:1（M6b D2）。
func IsSupportedIGDServiceType(serviceType string) bool {
	switch strings.TrimSpace(serviceType) {
	case "urn:schemas-upnp-org:service:WANIPConnection:1",
		"urn:schemas-upnp-org:service:WANIPConnection:2",
		"urn:schemas-upnp-org:service:WANPPPConnection:1":
		return true
	default:
		return false
	}
}

// ReadOnlyUPnPClient 是严格只读并执行来源/子网/网关/同源校验的 SSDP + UPnP IGD 客户端。
type ReadOnlyUPnPClient struct {
	netMgr            *netx.Manager
	logger            *slog.Logger
	timeout           time.Duration
	onSOAPCall        func(SOAPCallLog)
	httpClientFactory func(srcV4 netip.Addr) *http.Client
}

// NewReadOnlyUPnPClient 创建绑定物理出口源地址的只读 UPnP 客户端。
func NewReadOnlyUPnPClient(netMgr *netx.Manager, logger *slog.Logger) *ReadOnlyUPnPClient {
	if logger == nil {
		logger = slog.Default()
	}
	return &ReadOnlyUPnPClient{
		netMgr:  netMgr,
		logger:  logger,
		timeout: 3 * time.Second,
	}
}

// SetSOAPCallHook 注册只读 SOAP 请求日志回调（供测试断言无非白名单动作发出）。
func (c *ReadOnlyUPnPClient) SetSOAPCallHook(fn func(SOAPCallLog)) {
	c.onSOAPCall = fn
}

// SetHTTPClientFactory 仅用于单元测试注入自定义 HTTP 客户端（仍会强制禁用重定向）。
func (c *ReadOnlyUPnPClient) SetHTTPClientFactory(fn func(srcV4 netip.Addr) *http.Client) {
	c.httpClientFactory = fn
}

// ExternalIPv4 通过只读 SSDP + GetExternalIPAddress 获取路由器 WAN IPv4 地址（供 DDNS upnp_wan 使用）。
// 安全约束（B1）：必须校验发送方与 LOCATION IP 字面量一致、在出口子网内、且必须等于 main 表默认网关。
func (c *ReadOnlyUPnPClient) ExternalIPv4(ctx context.Context) (netip.Addr, error) {
	info, err := c.discoverAndQuery(ctx, true)
	if err != nil {
		return netip.Addr{}, err
	}
	if !info.Discovered || !info.IsDefaultGateway || info.WANIPv4 == "" {
		return netip.Addr{}, ErrIGDNotDefaultGateway
	}
	ip, err := netip.ParseAddr(info.WANIPv4)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid UPnP external IP %q: %w", info.WANIPv4, err)
	}
	return ip.Unmap(), nil
}

// DiscoverAndQuery 使用绑定物理 IPv4 源地址的 SSDP 发现 IGD 路由器，
// 严格校验 LOCATION 来源与 controlURL 同源，并按只读白名单查询 WAN 信息。
// 优先采用来自默认网关的应答；若仅收到同子网非网关设备应答，仍返回供诊断展示但标记 IsDefaultGateway=false。
func (c *ReadOnlyUPnPClient) DiscoverAndQuery(ctx context.Context) (*RouterReport, error) {
	return c.discoverAndQuery(ctx, false)
}

// DiscoverGatewayIGD 复用 SSDP 发现、ValidateSSDPLocation(requireGateway=true)、
// 禁重定向描述抓取与 ValidateControlURLSameOrigin，定位并校验默认网关上的 UPnP IGD 控制端点（M6b D1）。
// 该方法不调用任何端口映射写动作。
func (c *ReadOnlyUPnPClient) DiscoverGatewayIGD(ctx context.Context) (*GatewayIGDInfo, error) {
	if c.netMgr == nil {
		return nil, errors.New("netx manager is nil")
	}
	egress, err := c.netMgr.PhysicalEgress()
	if err != nil {
		return nil, fmt.Errorf("select physical egress for SSDP: %w", err)
	}
	if !egress.IPv4.IsValid() {
		return nil, errors.New("physical egress has no IPv4 address for SSDP")
	}

	candidates, err := c.discoverSSDP(ctx, egress.IPv4)
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, ErrIGDNotFound
	}

	gw := egress.GatewayV4.Unmap()
	sort.SliceStable(candidates, func(i, j int) bool {
		gi := gw.IsValid() && candidates[i].SenderIP.Unmap() == gw
		gj := gw.IsValid() && candidates[j].SenderIP.Unmap() == gw
		return gi && !gj
	})

	var lastErr error
	for _, cand := range candidates {
		info, qErr := c.resolveGatewayIGDFromDescription(ctx, cand.Location, cand.SenderIP, egress)
		if qErr != nil {
			lastErr = qErr
			continue
		}
		if info != nil {
			return info, nil
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrIGDNotFound
}

func (c *ReadOnlyUPnPClient) resolveGatewayIGDFromDescription(
	ctx context.Context,
	descURL string,
	senderIP netip.Addr,
	egress *netx.EgressInfo,
) (*GatewayIGDInfo, error) {
	locURL, _, err := ValidateSSDPLocation(descURL, senderIP, egress, true)
	if err != nil {
		c.logger.Warn("rejected untrusted SSDP LOCATION for gateway IGD",
			"location", descURL,
			"sender_ip", senderIP.String(),
			"error", err,
		)
		return nil, err
	}

	httpClient := c.newHTTPClient(egress.IPv4)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, locURL.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch UPnP description: %w", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxUPnPDescBytes+1))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read UPnP description: %w", readErr)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("%w: description returned HTTP %d", ErrRedirectNotAllowed, resp.StatusCode)
	}
	if len(body) > maxUPnPDescBytes {
		return nil, errors.New("UPnP description XML exceeds size limit")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("UPnP description HTTP status %d", resp.StatusCode)
	}

	desc, err := parseIGDDescription(body)
	if err != nil {
		return nil, fmt.Errorf("parse UPnP description XML: %w", err)
	}
	if desc.ControlURL == "" || !IsSupportedIGDServiceType(desc.ServiceType) {
		return nil, ErrIGDNotFound
	}

	ctrlURL, err := ValidateControlURLSameOrigin(locURL, desc.ControlURL)
	if err != nil {
		c.logger.Warn("rejected cross-origin UPnP controlURL",
			"location", locURL.String(),
			"control_url", desc.ControlURL,
			"error", err,
		)
		return nil, err
	}

	return &GatewayIGDInfo{
		Location:     locURL.String(),
		LocationHost: locURL.Hostname(),
		ControlURL:   ctrlURL,
		ServiceType:  desc.ServiceType,
		SenderIP:     senderIP.Unmap(),
		EgressIPv4:   egress.IPv4.Unmap(),
		Manufacturer: desc.Manufacturer,
		ModelName:    desc.ModelName,
		FriendlyName: desc.FriendlyName,
	}, nil
}

// QueryGatewayExternalIPv4 复用只读白名单动作 GetExternalIPAddress 向已校验的默认网关 IGD 查询实时 WAN IPv4（M6b D2/D7）。
func (c *ReadOnlyUPnPClient) QueryGatewayExternalIPv4(ctx context.Context, igd *GatewayIGDInfo) (netip.Addr, error) {
	if igd == nil || strings.TrimSpace(igd.ControlURL) == "" || !IsSupportedIGDServiceType(igd.ServiceType) {
		return netip.Addr{}, ErrIGDNotFound
	}
	httpClient := c.newHTTPClient(igd.EgressIPv4)
	extBody, err := c.CallReadOnlySOAP(ctx, httpClient, igd.ControlURL, igd.ServiceType, ActionGetExternalIPAddress)
	if err != nil {
		return netip.Addr{}, err
	}
	ipStr := strings.TrimSpace(extractXMLElement(extBody, "NewExternalIPAddress"))
	if ipStr == "" {
		return netip.Addr{}, errors.New("empty NewExternalIPAddress in UPnP response")
	}
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid UPnP external IP %q: %w", ipStr, err)
	}
	return ip.Unmap(), nil
}

func (c *ReadOnlyUPnPClient) discoverAndQuery(ctx context.Context, requireGateway bool) (*RouterReport, error) {
	if c.netMgr == nil {
		return nil, errors.New("netx manager is nil")
	}
	egress, err := c.netMgr.PhysicalEgress()
	if err != nil {
		return nil, fmt.Errorf("select physical egress for SSDP: %w", err)
	}
	if !egress.IPv4.IsValid() {
		return nil, errors.New("physical egress has no IPv4 address for SSDP")
	}

	candidates, err := c.discoverSSDP(ctx, egress.IPv4)
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, ErrIGDNotFound
	}

	// 若同时收到多个应答，默认网关排在最前优先验证。
	gw := egress.GatewayV4.Unmap()
	sort.SliceStable(candidates, func(i, j int) bool {
		gi := gw.IsValid() && candidates[i].SenderIP.Unmap() == gw
		gj := gw.IsValid() && candidates[j].SenderIP.Unmap() == gw
		return gi && !gj
	})

	var lastErr error
	for _, cand := range candidates {
		report, qErr := c.QueryDescriptionURL(ctx, cand.Location, cand.SenderIP, egress, requireGateway)
		if qErr != nil {
			lastErr = qErr
			continue
		}
		if report != nil && report.Discovered {
			return report, nil
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrIGDNotFound
}

// ValidateSSDPLocation 严格校验 SSDP 应答中的 LOCATION URL 与发送方地址：
//  1. LOCATION 必须使用 http/https，且不含内嵌凭据；
//  2. LOCATION 的 host 必须是 IPv4 字面量（拒绝域名/主机名）；
//  3. LOCATION 的 IP 必须严格等于 UDP 应答发送方 IP（防伪造指向第三方或 127.0.0.1）；
//  4. 拒绝回环、链路本地、多播、未指定与 fake-ip；
//  5. 发送方 IP 必须落在物理出口网卡的 IPv4 子网内；
//  6. requireGateway 为 true 时（upnp_wan 来源），发送方还必须等于 main 表的默认网关。
func ValidateSSDPLocation(descURL string, senderIP netip.Addr, egress *netx.EgressInfo, requireGateway bool) (*url.URL, bool, error) {
	if egress == nil || !egress.IPv4.IsValid() {
		return nil, false, fmt.Errorf("%w: physical egress IPv4 unavailable", ErrUntrustedSSDPOrigin)
	}
	if !senderIP.IsValid() {
		return nil, false, fmt.Errorf("%w: missing SSDP sender IP", ErrUntrustedSSDPOrigin)
	}
	senderIP = senderIP.Unmap()
	if !senderIP.Is4() {
		return nil, false, fmt.Errorf("%w: SSDP sender %s is not IPv4", ErrUntrustedSSDPOrigin, senderIP)
	}

	u, err := url.Parse(strings.TrimSpace(descURL))
	if err != nil || u.Host == "" {
		return nil, false, fmt.Errorf("%w: invalid LOCATION URL %q", ErrUntrustedSSDPOrigin, descURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, false, fmt.Errorf("%w: unsupported LOCATION scheme %q", ErrUntrustedSSDPOrigin, u.Scheme)
	}
	if u.User != nil {
		return nil, false, fmt.Errorf("%w: LOCATION must not embed credentials", ErrUntrustedSSDPOrigin)
	}

	host := u.Hostname()
	locIP, err := netip.ParseAddr(host)
	if err != nil {
		return nil, false, fmt.Errorf("%w: LOCATION host %q must be an IP literal, not a hostname", ErrUntrustedSSDPOrigin, host)
	}
	locIP = locIP.Unmap()
	if !locIP.Is4() {
		return nil, false, fmt.Errorf("%w: LOCATION IP %s must be IPv4", ErrUntrustedSSDPOrigin, locIP)
	}
	if locIP.IsLoopback() || locIP.IsUnspecified() || locIP.IsMulticast() || locIP.IsLinkLocalUnicast() || netx.IsFakeIP(locIP) {
		return nil, false, fmt.Errorf("%w: LOCATION IP %s is forbidden", ErrUntrustedSSDPOrigin, locIP)
	}
	if locIP != senderIP {
		return nil, false, fmt.Errorf("%w: LOCATION IP %s does not match SSDP sender %s", ErrUntrustedSSDPOrigin, locIP, senderIP)
	}

	// 检查发送方是否在物理出口网卡的 IPv4 子网内。
	prefixLen := egress.IPv4Prefix
	if prefixLen <= 0 || prefixLen > 32 {
		return nil, false, fmt.Errorf("%w: physical egress IPv4 subnet prefix length unknown", ErrUntrustedSSDPOrigin)
	}
	subnet := netip.PrefixFrom(egress.IPv4.Unmap(), prefixLen).Masked()
	if !subnet.Contains(senderIP) {
		return nil, false, fmt.Errorf("%w: SSDP sender %s is outside egress subnet %s", ErrUntrustedSSDPOrigin, senderIP, subnet)
	}

	isGateway := egress.GatewayV4.IsValid() && senderIP == egress.GatewayV4.Unmap()
	if requireGateway && !isGateway {
		return nil, false, fmt.Errorf("%w: sender %s != default gateway %s", ErrIGDNotDefaultGateway, senderIP, egress.GatewayV4)
	}

	return u, isGateway, nil
}

// ValidateControlURLSameOrigin 解析 controlURL 并断言其 scheme、host 与有效端口均与 LOCATION 严格同源。
func ValidateControlURLSameOrigin(locationURL *url.URL, rawControlURL string) (string, error) {
	if locationURL == nil {
		return "", fmt.Errorf("%w: nil location URL", ErrControlURLOriginMismatch)
	}
	ctrlRef, err := url.Parse(strings.TrimSpace(rawControlURL))
	if err != nil {
		return "", fmt.Errorf("%w: parse controlURL %q: %v", ErrControlURLOriginMismatch, rawControlURL, err)
	}
	if ctrlRef.User != nil {
		return "", fmt.Errorf("%w: controlURL must not embed credentials", ErrControlURLOriginMismatch)
	}
	resolved := locationURL.ResolveReference(ctrlRef)
	if !strings.EqualFold(resolved.Scheme, locationURL.Scheme) ||
		!strings.EqualFold(resolved.Hostname(), locationURL.Hostname()) ||
		effectivePort(resolved) != effectivePort(locationURL) {
		return "", fmt.Errorf("%w: controlURL %q escapes LOCATION origin %s", ErrControlURLOriginMismatch, resolved.String(), locationURL.Host)
	}
	return resolved.String(), nil
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func (c *ReadOnlyUPnPClient) discoverSSDP(ctx context.Context, srcV4 netip.Addr) ([]SSDPCandidate, error) {
	conn, err := c.netMgr.ListenMulticastUDP4(srcV4)
	if err != nil {
		return nil, fmt.Errorf("open SSDP socket: %w", err)
	}
	defer func() { _ = conn.Close() }()

	dstAddr, err := net.ResolveUDPAddr("udp4", ssdpMulticastAddr)
	if err != nil {
		return nil, err
	}

	targets := []string{
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
		"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
	}

	waitDur := c.timeout
	if waitDur <= 0 {
		waitDur = 3 * time.Second
	}
	deadline := time.Now().Add(waitDur)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	seen := make(map[string]struct{})
	candidates := make([]SSDPCandidate, 0, 2)

	for _, st := range targets {
		req := fmt.Sprintf(
			"M-SEARCH * HTTP/1.1\r\nHOST: %s\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: %s\r\n\r\n",
			ssdpMulticastAddr, st,
		)
		c.netMgr.TraceUDP("ssdp", conn, dstAddr)
		if _, err := conn.WriteToUDP([]byte(req), dstAddr); err != nil {
			return nil, fmt.Errorf("send SSDP M-SEARCH: %w", err)
		}
	}

	buf := make([]byte, 8192)
	for {
		select {
		case <-ctx.Done():
			return candidates, ctx.Err()
		default:
		}
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			if len(candidates) > 0 {
				break
			}
			return nil, fmt.Errorf("read SSDP response: %w", err)
		}
		if raddr == nil {
			continue
		}
		senderIP, ok := netip.AddrFromSlice(raddr.IP)
		if !ok {
			continue
		}
		senderIP = senderIP.Unmap()
		if loc := parseSSDPLocation(buf[:n]); loc != "" {
			key := senderIP.String() + "|" + loc
			if _, exists := seen[key]; !exists {
				seen[key] = struct{}{}
				candidates = append(candidates, SSDPCandidate{
					Location: loc,
					SenderIP: senderIP,
				})
			}
		}
	}
	return candidates, nil
}

func parseSSDPLocation(raw []byte) string {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "location:") {
			val := strings.TrimSpace(line[len("location:"):])
			u, err := url.Parse(val)
			if err == nil && (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) && u.Host != "" {
				return val
			}
		}
	}
	return ""
}

func (c *ReadOnlyUPnPClient) newHTTPClient(srcV4 netip.Addr) *http.Client {
	if c.httpClientFactory != nil {
		cl := c.httpClientFactory(srcV4)
		// 即使在测试工厂注入客户端时也强制禁止跟随 HTTP 重定向。
		cl.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
		return cl
	}
	return c.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:         5 * time.Second,
		Family:          netx.FamilyV4,
		SourceV4:        srcV4,
		DisableRedirect: true,
	})
}

// QueryDescriptionURL 在严格校验 LOCATION 来源、子网/网关归属与 controlURL 同源后，
// 读取设备描述 XML 并调用只读白名单 SOAP 动作查询 WAN 信息（全程禁止 HTTP 重定向）。
func (c *ReadOnlyUPnPClient) QueryDescriptionURL(
	ctx context.Context,
	descURL string,
	senderIP netip.Addr,
	egress *netx.EgressInfo,
	requireGateway bool,
) (*RouterReport, error) {
	locURL, isGateway, err := ValidateSSDPLocation(descURL, senderIP, egress, requireGateway)
	if err != nil {
		c.logger.Warn("rejected untrusted SSDP LOCATION",
			"location", descURL,
			"sender_ip", senderIP.String(),
			"error", err,
		)
		return nil, err
	}

	httpClient := c.newHTTPClient(egress.IPv4)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, locURL.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch UPnP description: %w", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxUPnPDescBytes+1))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read UPnP description: %w", readErr)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("%w: description returned HTTP %d", ErrRedirectNotAllowed, resp.StatusCode)
	}
	if len(body) > maxUPnPDescBytes {
		return nil, errors.New("UPnP description XML exceeds size limit")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("UPnP description HTTP status %d", resp.StatusCode)
	}

	desc, err := parseIGDDescription(body)
	if err != nil {
		return nil, fmt.Errorf("parse UPnP description XML: %w", err)
	}
	if desc.ControlURL == "" || desc.ServiceType == "" {
		return nil, ErrIGDNotFound
	}

	ctrlURL, err := ValidateControlURLSameOrigin(locURL, desc.ControlURL)
	if err != nil {
		c.logger.Warn("rejected cross-origin UPnP controlURL",
			"location", locURL.String(),
			"control_url", desc.ControlURL,
			"error", err,
		)
		return nil, err
	}

	report := &RouterReport{
		Discovered:       true,
		SenderIP:         senderIP.Unmap().String(),
		IsDefaultGateway: isGateway,
		Manufacturer:     desc.Manufacturer,
		ModelName:        desc.ModelName,
		FriendlyName:     desc.FriendlyName,
		Location:         locURL.String(),
		ControlURL:       ctrlURL,
		ServiceType:      desc.ServiceType,
	}

	// 1. GetExternalIPAddress
	if extBody, err := c.CallReadOnlySOAP(ctx, httpClient, ctrlURL, desc.ServiceType, ActionGetExternalIPAddress); err == nil {
		if ipStr := extractXMLElement(extBody, "NewExternalIPAddress"); ipStr != "" {
			if ip, parseErr := netip.ParseAddr(strings.TrimSpace(ipStr)); parseErr == nil {
				report.WANIPv4 = ip.Unmap().String()
			}
		}
	} else {
		report.Error = err.Error()
	}

	// 2. GetStatusInfo（可选只读）
	if statusBody, err := c.CallReadOnlySOAP(ctx, httpClient, ctrlURL, desc.ServiceType, ActionGetStatusInfo); err == nil {
		report.ConnectionStatus = extractXMLElement(statusBody, "NewConnectionStatus")
		if upStr := extractXMLElement(statusBody, "NewUptime"); upStr != "" {
			if v, parseErr := strconv.ParseUint(strings.TrimSpace(upStr), 10, 64); parseErr == nil {
				report.UptimeSeconds = v
			}
		}
	}

	// 3. GetConnectionTypeInfo（可选只读）
	if typeBody, err := c.CallReadOnlySOAP(ctx, httpClient, ctrlURL, desc.ServiceType, ActionGetConnectionTypeInfo); err == nil {
		report.ConnectionType = extractXMLElement(typeBody, "NewConnectionType")
	}

	return report, nil
}

// CallReadOnlySOAP 仅允许调用白名单内的只读 UPnP SOAP 动作；非白名单动作在发包前直接返回 ErrActionNotAllowed。
func (c *ReadOnlyUPnPClient) CallReadOnlySOAP(
	ctx context.Context,
	httpClient *http.Client,
	controlURL string,
	serviceType string,
	action string,
) ([]byte, error) {
	if !IsAllowedReadOnlySOAPAction(action) {
		return nil, fmt.Errorf("%w: %q", ErrActionNotAllowed, action)
	}
	cleanServiceType := strings.TrimSpace(serviceType)
	if !IsSupportedIGDServiceType(cleanServiceType) {
		return nil, fmt.Errorf("%w: %q", ErrServiceTypeNotAllowed, serviceType)
	}
	if httpClient == nil {
		httpClient = c.newHTTPClient(netip.Addr{})
	}

	soapAction := fmt.Sprintf(`"%s#%s"`, cleanServiceType, action)
	var escapedST bytes.Buffer
	if err := xml.EscapeText(&escapedST, []byte(cleanServiceType)); err != nil {
		return nil, fmt.Errorf("escape upnp serviceType: %w", err)
	}
	envelope := fmt.Sprintf(
		`<?xml version="1.0" encoding="utf-8"?>`+
			`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">`+
			`<s:Body><u:%s xmlns:u="%s"/></s:Body></s:Envelope>`,
		action, escapedST.String(),
	)

	c.logger.Debug("upnp read-only soap call",
		"action", action,
		"soap_action", soapAction,
		"service_type", cleanServiceType,
		"control_url", controlURL,
	)
	if c.onSOAPCall != nil {
		c.onSOAPCall(SOAPCallLog{
			Action:      action,
			SOAPAction:  soapAction,
			ServiceType: cleanServiceType,
			ControlURL:  controlURL,
		})
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, controlURL, strings.NewReader(envelope))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", soapAction)

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upnp soap %s: %w", action, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxUPnPSOAPBytes+1))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read upnp soap %s response: %w", action, readErr)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("%w: upnp soap %s returned HTTP %d", ErrRedirectNotAllowed, action, resp.StatusCode)
	}
	if len(body) > maxUPnPSOAPBytes {
		return nil, fmt.Errorf("upnp soap %s response exceeds limit", action)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upnp soap %s HTTP status %d", action, resp.StatusCode)
	}
	return body, nil
}

type igdDescription struct {
	Manufacturer string
	ModelName    string
	FriendlyName string
	ServiceType  string
	ControlURL   string
}

type upnpRootXML struct {
	Device upnpDeviceXML `xml:"device"`
}

type upnpDeviceXML struct {
	DeviceType   string          `xml:"deviceType"`
	FriendlyName string          `xml:"friendlyName"`
	Manufacturer string          `xml:"manufacturer"`
	ModelName    string          `xml:"modelName"`
	Services     []upnpService   `xml:"serviceList>service"`
	Devices      []upnpDeviceXML `xml:"deviceList>device"`
}

type upnpService struct {
	ServiceType string `xml:"serviceType"`
	ControlURL  string `xml:"controlURL"`
}

func parseIGDDescription(data []byte) (*igdDescription, error) {
	var root upnpRootXML
	if err := xml.Unmarshal(data, &root); err != nil {
		return nil, err
	}

	out := &igdDescription{
		Manufacturer: strings.TrimSpace(root.Device.Manufacturer),
		ModelName:    strings.TrimSpace(root.Device.ModelName),
		FriendlyName: strings.TrimSpace(root.Device.FriendlyName),
	}

	var findService func(dev upnpDeviceXML)
	findService = func(dev upnpDeviceXML) {
		if out.ControlURL != "" {
			return
		}
		for _, svc := range dev.Services {
			st := strings.TrimSpace(svc.ServiceType)
			ctrl := strings.TrimSpace(svc.ControlURL)
			if ctrl == "" {
				continue
			}
			if IsSupportedIGDServiceType(st) {
				out.ServiceType = st
				out.ControlURL = ctrl
				return
			}
		}
		for _, child := range dev.Devices {
			findService(child)
		}
	}
	findService(root.Device)

	return out, nil
}

func extractXMLElement(data []byte, localName string) string {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if strings.EqualFold(start.Name.Local, localName) {
			var val string
			if err := dec.DecodeElement(&val, &start); err == nil {
				return strings.TrimSpace(val)
			}
		}
	}
}
