package netdiag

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
	// ErrIGDNotFound 表示局域网内未发现支持 UPnP IGD 的路由器。
	ErrIGDNotFound = errors.New("no UPnP IGD router discovered")
)

// IsAllowedReadOnlySOAPAction 返回给定 UPnP 动作名是否在只读白名单中。
func IsAllowedReadOnlySOAPAction(action string) bool {
	_, ok := allowedReadOnlySOAPActions[action]
	return ok
}

// UPnPClient 定义只读路由器发现与 WAN 状态查询接口，供 netdiag 与 ddns/ipsource 复用。
type UPnPClient interface {
	DiscoverAndQuery(ctx context.Context) (*RouterReport, error)
	ExternalIPv4(ctx context.Context) (netip.Addr, error)
}

// SOAPCallLog 记录每一次发出的只读 UPnP SOAP 请求元数据（用于审阅证据与测试断言）。
type SOAPCallLog struct {
	Action      string `json:"action"`
	SOAPAction  string `json:"soap_action"`
	ServiceType string `json:"service_type"`
	ControlURL  string `json:"control_url"`
}

// ReadOnlyUPnPClient 是严格只读的 SSDP + UPnP IGD 客户端。
type ReadOnlyUPnPClient struct {
	netMgr     *netx.Manager
	logger     *slog.Logger
	timeout    time.Duration
	onSOAPCall func(SOAPCallLog)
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

// ExternalIPv4 通过只读 SSDP + GetExternalIPAddress 获取路由器 WAN IPv4 地址。
func (c *ReadOnlyUPnPClient) ExternalIPv4(ctx context.Context) (netip.Addr, error) {
	info, err := c.DiscoverAndQuery(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	if !info.Discovered || info.WANIPv4 == "" {
		return netip.Addr{}, ErrIGDNotFound
	}
	ip, err := netip.ParseAddr(info.WANIPv4)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid UPnP external IP %q: %w", info.WANIPv4, err)
	}
	return ip.Unmap(), nil
}

// DiscoverAndQuery 使用绑定物理 IPv4 源地址的 SSDP 发现 IGD 路由器，
// 读取设备描述 XML，并按只读白名单依次查询 WAN 地址、连接状态与连接类型。
func (c *ReadOnlyUPnPClient) DiscoverAndQuery(ctx context.Context) (*RouterReport, error) {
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

	locations, err := c.discoverSSDP(ctx, egress.IPv4)
	if err != nil {
		return nil, err
	}
	if len(locations) == 0 {
		return nil, ErrIGDNotFound
	}

	var lastErr error
	for _, loc := range locations {
		report, err := c.QueryDescriptionURL(ctx, loc, egress.IPv4)
		if err != nil {
			lastErr = err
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

func (c *ReadOnlyUPnPClient) discoverSSDP(ctx context.Context, srcV4 netip.Addr) ([]string, error) {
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
	locations := make([]string, 0, 2)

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
			return locations, ctx.Err()
		default:
		}
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			if len(locations) > 0 {
				break
			}
			return nil, fmt.Errorf("read SSDP response: %w", err)
		}
		if loc := parseSSDPLocation(buf[:n]); loc != "" {
			if _, ok := seen[loc]; !ok {
				seen[loc] = struct{}{}
				locations = append(locations, loc)
			}
		}
	}
	return locations, nil
}

func parseSSDPLocation(raw []byte) string {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "location:") {
			val := strings.TrimSpace(line[len("location:"):])
			u, err := url.Parse(val)
			if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
				return val
			}
		}
	}
	return ""
}

// QueryDescriptionURL 读取指定设备描述 XML URL 并调用只读白名单 SOAP 动作查询 WAN 信息。
// 对外暴露以便单元测试直接指向本地 httptest 服务器。
func (c *ReadOnlyUPnPClient) QueryDescriptionURL(ctx context.Context, descURL string, srcV4 netip.Addr) (*RouterReport, error) {
	u, err := url.Parse(descURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid UPnP description URL %q", descURL)
	}

	httpClient := c.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:         5 * time.Second,
		Family:          netx.FamilyV4,
		SourceV4:        srcV4,
		DisableRedirect: true,
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, descURL, nil)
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

	ctrlRef, err := url.Parse(desc.ControlURL)
	if err != nil {
		return nil, fmt.Errorf("parse UPnP controlURL %q: %w", desc.ControlURL, err)
	}
	ctrlURL := u.ResolveReference(ctrlRef).String()

	report := &RouterReport{
		Discovered:   true,
		Manufacturer: desc.Manufacturer,
		ModelName:    desc.ModelName,
		FriendlyName: desc.FriendlyName,
		Location:     descURL,
		ControlURL:   ctrlURL,
		ServiceType:  desc.ServiceType,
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
	if httpClient == nil {
		httpClient = c.netMgr.NewHTTPClient(netx.HTTPClientOptions{
			Timeout:         5 * time.Second,
			Family:          netx.FamilyV4,
			DisableRedirect: true,
		})
	}

	soapAction := fmt.Sprintf(`"%s#%s"`, serviceType, action)
	envelope := fmt.Sprintf(
		`<?xml version="1.0" encoding="utf-8"?>`+
			`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">`+
			`<s:Body><u:%s xmlns:u="%s"/></s:Body></s:Envelope>`,
		action, serviceType,
	)

	c.logger.Info("upnp read-only soap call",
		"action", action,
		"soap_action", soapAction,
		"service_type", serviceType,
		"control_url", controlURL,
	)
	if c.onSOAPCall != nil {
		c.onSOAPCall(SOAPCallLog{
			Action:      action,
			SOAPAction:  soapAction,
			ServiceType: serviceType,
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
			if strings.Contains(st, ":WANIPConnection:") || strings.Contains(st, ":WANPPPConnection:") {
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
