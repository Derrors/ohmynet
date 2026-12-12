package upnpigd

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	// AdapterName 为 UPnP IGD 端口映射适配器标识。
	AdapterName = "upnp-igd"

	// D2 动作白名单：仅允许以下 4 个端口映射动作，并复用 netdiag 的 GetExternalIPAddress。
	ActionAddPortMapping              = "AddPortMapping"
	ActionDeletePortMapping           = "DeletePortMapping"
	ActionGetSpecificPortMappingEntry = "GetSpecificPortMappingEntry"
	ActionGetGenericPortMappingEntry  = "GetGenericPortMappingEntry"
	ActionGetExternalIPAddress        = netdiag.ActionGetExternalIPAddress

	// ProtocolTCP 端口映射固定仅支持 TCP（D3）。
	ProtocolTCP = "TCP"

	// MinExternalPort / MaxExternalPort 为外部映射端口允许范围（D3：1024–65535）。
	MinExternalPort = 1024
	MaxExternalPort = 65535

	// MaxGenericScanEntries 为孤儿扫描遍历 GetGenericPortMappingEntry 的硬上限（D13：最多 128 条）。
	MaxGenericScanEntries = 128

	// DefaultMinRequestInterval 为同一 IGD 两次 SOAP 请求之间的最小间隔（D13：200 ms）。
	DefaultMinRequestInterval = 200 * time.Millisecond
	// DefaultSOAPTimeout 为单次 UPnP SOAP 请求超时。
	DefaultSOAPTimeout = 5 * time.Second
	// DefaultMaxSOAPResponseBytes 为 UPnP SOAP 响应体读取上限（64 KiB）。
	DefaultMaxSOAPResponseBytes int64 = 64 * 1024
)

// allowedSOAPActions 为 M6b D2 严格动作白名单，在构造 SOAP 请求前强制校验。
var allowedSOAPActions = map[string]struct{}{
	ActionAddPortMapping:              {},
	ActionDeletePortMapping:           {},
	ActionGetSpecificPortMappingEntry: {},
	ActionGetGenericPortMappingEntry:  {},
	ActionGetExternalIPAddress:        {},
}

var (
	// ErrActionNotAllowed 表示尝试调用 D2 白名单之外的 UPnP SOAP 动作（发包前拒绝）。
	ErrActionNotAllowed = errors.New("upnp soap action is not in M6b D2 whitelist")
	// ErrServiceTypeNotAllowed 表示 IGD 服务类型不属于 WANIPConnection:1/2 或 WANPPPConnection:1。
	ErrServiceTypeNotAllowed = errors.New("upnp service type is not supported for port mapping")
	// ErrPortMappingDisabled 表示端口映射全局开关关闭（D6 第二道防线，发包前拒绝）。
	ErrPortMappingDisabled = errors.New("port mapping is disabled")
	// ErrIGDNotFound 表示未在默认网关发现可用 UPnP IGD。
	ErrIGDNotFound = errors.New("upnp igd not found")
	// ErrIGDNotGateway 表示应答 SSDP 的设备不是默认网关。
	ErrIGDNotGateway = errors.New("upnp igd responder is not the default gateway")
	// ErrPortMappingConflict 表示外部端口已被他人占用（SOAP 718 或 D8 冲突检查）。
	ErrPortMappingConflict = errors.New("port mapping conflict")
	// ErrSamePortRequired 表示路由器要求外部端口与内部端口一致（SOAP 724）。
	ErrSamePortRequired = errors.New("router requires external port to equal internal port")
	// ErrOnlyPermanentLeases 表示路由器只支持永久租期（SOAP 725）。
	ErrOnlyPermanentLeases = errors.New("router only supports permanent port mapping leases")
	// ErrMappingNotFound 表示指定外部端口映射不存在（SOAP 714）。
	ErrMappingNotFound = errors.New("port mapping entry not found")
	// ErrArrayIndexInvalid 表示遍历映射列表到达末尾（SOAP 713）。
	ErrArrayIndexInvalid = errors.New("port mapping array index invalid")
	// ErrRouterDenied 表示路由器拒绝或未开启 UPnP 控制（SOAP 606 / 401 / 501）。
	ErrRouterDenied = errors.New("router denied or disabled UPnP control")
	// ErrInvalidPort 表示端口超出允许范围或与管理界面端口冲突（D3）。
	ErrInvalidPort = errors.New("invalid port mapping port")
	// ErrRedirectNotAllowed 表示 UPnP SOAP 响应返回了被禁止的重定向。
	ErrRedirectNotAllowed = netdiag.ErrRedirectNotAllowed
	// ErrResponseTooLarge 表示 UPnP SOAP 响应体超过上限。
	ErrResponseTooLarge = errors.New("upnp soap response exceeds size limit")
)

// IsAllowedAction 判断动作名是否在 M6b D2 严格白名单内。
func IsAllowedAction(action string) bool {
	_, ok := allowedSOAPActions[action]
	return ok
}

// IsWriteAction 判断动作是否属于写路由器状态的 SOAP 动作（须受 D6 全局开关第二道防线保护）。
func IsWriteAction(action string) bool {
	return action == ActionAddPortMapping || action == ActionDeletePortMapping
}

// SOAPFaultError 表示规范化后的 UPnP SOAP 故障（仅保留故障码与脱敏短描述，绝不包含原始 XML/HTML，§3 #3）。
type SOAPFaultError struct {
	Action     string
	Code       int
	ShortDesc  string
	ReasonCode string
	Cause      error
}

func (e *SOAPFaultError) Error() string {
	if e == nil {
		return ""
	}
	if e.ShortDesc != "" {
		return fmt.Sprintf("upnp %s failed (code %d): %s", e.Action, e.Code, e.ShortDesc)
	}
	return fmt.Sprintf("upnp %s failed (code %d)", e.Action, e.Code)
}

func (e *SOAPFaultError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// SOAPCallRecord 记录每次实际发出的 UPnP SOAP 请求元数据（不含敏感正文，供测试与 §8 审计）。
type SOAPCallRecord struct {
	Action      string `json:"action"`
	SOAPAction  string `json:"soap_action"`
	ServiceType string `json:"service_type"`
	ControlURL  string `json:"control_url"`
	IsWrite     bool   `json:"is_write"`
}

// ClientConfig 配置 UPnP IGD 端口映射客户端。
type ClientConfig struct {
	NetMgr             *netx.Manager
	Locator            IGDLocator
	EnabledCheck       func() bool
	AdminPort          func() int
	MinRequestInterval time.Duration
	Timeout            time.Duration
	MaxResponseBytes   int64
	Logger             *slog.Logger
	OnSOAPCall         func(SOAPCallRecord)
}

// Client 是遵循 M6b D1–D4/D6/D13 的 UPnP IGD 端口映射客户端，实现 adapter.PortMapper。
type Client struct {
	netMgr           *netx.Manager
	locator          IGDLocator
	enabledCheck     func() bool
	adminPort        func() int
	minReqInterval   time.Duration
	timeout          time.Duration
	maxResponseBytes int64
	logger           *slog.Logger

	hookMu     sync.RWMutex
	onSOAPCall func(SOAPCallRecord)

	// 串行化对同一 IGD 的 SOAP 请求并维持至少 MinRequestInterval（默认 200ms）间隔（D13）。
	reqMu       sync.Mutex
	lastReqByIG map[string]time.Time
}

var (
	_ adapter.Adapter    = (*Client)(nil)
	_ adapter.PortMapper = (*Client)(nil)
)

// NewClient 创建 UPnP IGD 端口映射客户端。
func NewClient(cfg ClientConfig) *Client {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	minInterval := cfg.MinRequestInterval
	if minInterval < 0 {
		minInterval = 0
	} else if minInterval == 0 {
		minInterval = DefaultMinRequestInterval
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultSOAPTimeout
	}
	maxResp := cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = DefaultMaxSOAPResponseBytes
	}
	return &Client{
		netMgr:           cfg.NetMgr,
		locator:          cfg.Locator,
		enabledCheck:     cfg.EnabledCheck,
		adminPort:        cfg.AdminPort,
		minReqInterval:   minInterval,
		timeout:          timeout,
		maxResponseBytes: maxResp,
		logger:           logger,
		onSOAPCall:       cfg.OnSOAPCall,
		lastReqByIG:      make(map[string]time.Time),
	}
}

// SetSOAPCallHook 动态注册 SOAP 请求观测回调（用于测试与 §8 核查）。
func (c *Client) SetSOAPCallHook(fn func(SOAPCallRecord)) {
	c.hookMu.Lock()
	c.onSOAPCall = fn
	c.hookMu.Unlock()
}

// Name 实现 adapter.Adapter。
func (c *Client) Name() string { return AdapterName }

// Capabilities 实现 adapter.Adapter。
func (c *Client) Capabilities() []adapter.Capability {
	return []adapter.Capability{adapter.CapWANStatus, adapter.CapPortMapping}
}

// LocateGateway 通过唯一注入的 IGDLocator 定位并校验默认网关上的 UPnP IGD 控制端点。
func (c *Client) LocateGateway(ctx context.Context) (*GatewayEndpoint, error) {
	if c == nil || c.locator == nil {
		return nil, ErrIGDNotFound
	}
	ep, err := c.locator.Locate(ctx)
	if err != nil {
		return nil, err
	}
	if ep == nil || strings.TrimSpace(ep.ControlURL) == "" {
		return nil, ErrIGDNotFound
	}
	if !netdiag.IsSupportedIGDServiceType(ep.ServiceType) {
		return nil, fmt.Errorf("%w: %q", ErrServiceTypeNotAllowed, ep.ServiceType)
	}
	if !ep.EgressIPv4.IsValid() || !ep.EgressIPv4.Unmap().Is4() {
		return nil, fmt.Errorf("%w: gateway endpoint missing physical IPv4 egress address", ErrIGDNotFound)
	}
	return ep, nil
}

// Probe 实现 adapter.Adapter，仅执行只读 IGD 定位返回路由器厂商与型号信息。
func (c *Client) Probe(ctx context.Context) (*adapter.DeviceInfo, error) {
	ep, err := c.LocateGateway(ctx)
	if err != nil {
		return nil, err
	}
	return &adapter.DeviceInfo{
		Vendor: ep.Manufacturer,
		Model:  ep.ModelName,
	}, nil
}

// GetExternalIPv4 实现 adapter.PortMapper，向默认网关 IGD 查询实时 WAN IPv4。
func (c *Client) GetExternalIPv4(ctx context.Context) (string, error) {
	ep, err := c.LocateGateway(ctx)
	if err != nil {
		return "", err
	}
	ip, err := c.GetExternalIPv4OnEndpoint(ctx, ep)
	if err != nil {
		return "", err
	}
	return ip.String(), nil
}

// GetExternalIPv4OnEndpoint 向已校验的默认网关端点执行 GetExternalIPAddress。
func (c *Client) GetExternalIPv4OnEndpoint(ctx context.Context, ep *GatewayEndpoint) (netip.Addr, error) {
	body, err := c.CallSOAP(ctx, ep, ActionGetExternalIPAddress, "")
	if err != nil {
		return netip.Addr{}, err
	}
	ipStr := strings.TrimSpace(extractXMLElement(body, "NewExternalIPAddress"))
	if ipStr == "" {
		return netip.Addr{}, errors.New("empty NewExternalIPAddress in UPnP response")
	}
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid UPnP external IP %q: %w", ipStr, err)
	}
	return ip.Unmap(), nil
}

// GetMapping 实现 adapter.PortMapper，查询 ("", externalPort, "TCP") 映射条目。
// 当路由器返回 714（无此条目）时返回 (nil, ErrMappingNotFound)。
func (c *Client) GetMapping(ctx context.Context, externalPort int) (*adapter.PortMappingEntry, error) {
	ep, err := c.LocateGateway(ctx)
	if err != nil {
		return nil, err
	}
	return c.GetMappingOnEndpoint(ctx, ep, externalPort)
}

// GetMappingOnEndpoint 在已校验的端点上执行 GetSpecificPortMappingEntry("", externalPort, "TCP")。
func (c *Client) GetMappingOnEndpoint(ctx context.Context, ep *GatewayEndpoint, externalPort int) (*adapter.PortMappingEntry, error) {
	if externalPort < 1 || externalPort > MaxExternalPort {
		return nil, fmt.Errorf("%w: external port %d out of range", ErrInvalidPort, externalPort)
	}
	argsXML := fmt.Sprintf(
		`<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>%s</NewProtocol>`,
		externalPort, ProtocolTCP,
	)
	body, err := c.CallSOAP(ctx, ep, ActionGetSpecificPortMappingEntry, argsXML)
	if err != nil {
		return nil, err
	}
	internalPort, _ := strconv.Atoi(strings.TrimSpace(extractXMLElement(body, "NewInternalPort")))
	leaseDur, _ := strconv.Atoi(strings.TrimSpace(extractXMLElement(body, "NewLeaseDuration")))
	enabledStr := strings.TrimSpace(extractXMLElement(body, "NewEnabled"))
	return &adapter.PortMappingEntry{
		RemoteHost:     "",
		ExternalPort:   externalPort,
		Protocol:       ProtocolTCP,
		InternalPort:   internalPort,
		InternalClient: strings.TrimSpace(extractXMLElement(body, "NewInternalClient")),
		Enabled:        enabledStr == "1" || strings.EqualFold(enabledStr, "true"),
		Description:    strings.TrimSpace(extractXMLElement(body, "NewPortMappingDescription")),
		LeaseDuration:  leaseDur,
	}, nil
}

// ListMappings 实现 adapter.PortMapper，遍历 GetGenericPortMappingEntry（硬上限 128 条，D13）。
func (c *Client) ListMappings(ctx context.Context, maxEntries int) ([]adapter.PortMappingEntry, error) {
	ep, err := c.LocateGateway(ctx)
	if err != nil {
		return nil, err
	}
	return c.ListMappingsOnEndpoint(ctx, ep, maxEntries)
}

// ListMappingsOnEndpoint 在已校验的端点上遍历 GetGenericPortMappingEntry（最多 128 条）。
func (c *Client) ListMappingsOnEndpoint(ctx context.Context, ep *GatewayEndpoint, maxEntries int) ([]adapter.PortMappingEntry, error) {
	limit := maxEntries
	if limit <= 0 || limit > MaxGenericScanEntries {
		limit = MaxGenericScanEntries
	}
	entries := make([]adapter.PortMappingEntry, 0, 16)
	for idx := 0; idx < limit; idx++ {
		if ctx.Err() != nil {
			return entries, ctx.Err()
		}
		argsXML := fmt.Sprintf(`<NewPortMappingIndex>%d</NewPortMappingIndex>`, idx)
		body, err := c.CallSOAP(ctx, ep, ActionGetGenericPortMappingEntry, argsXML)
		if err != nil {
			if errors.Is(err, ErrArrayIndexInvalid) || errors.Is(err, ErrMappingNotFound) {
				break
			}
			return entries, err
		}
		extPort, _ := strconv.Atoi(strings.TrimSpace(extractXMLElement(body, "NewExternalPort")))
		intPort, _ := strconv.Atoi(strings.TrimSpace(extractXMLElement(body, "NewInternalPort")))
		leaseDur, _ := strconv.Atoi(strings.TrimSpace(extractXMLElement(body, "NewLeaseDuration")))
		enabledStr := strings.TrimSpace(extractXMLElement(body, "NewEnabled"))
		entries = append(entries, adapter.PortMappingEntry{
			RemoteHost:     strings.TrimSpace(extractXMLElement(body, "NewRemoteHost")),
			ExternalPort:   extPort,
			Protocol:       strings.ToUpper(strings.TrimSpace(extractXMLElement(body, "NewProtocol"))),
			InternalPort:   intPort,
			InternalClient: strings.TrimSpace(extractXMLElement(body, "NewInternalClient")),
			Enabled:        enabledStr == "1" || strings.EqualFold(enabledStr, "true"),
			Description:    strings.TrimSpace(extractXMLElement(body, "NewPortMappingDescription")),
			LeaseDuration:  leaseDur,
		})
	}
	return entries, nil
}

// AddMapping 实现 adapter.PortMapper，严格按 D3 固定参数与 D6 全局开关第二道防线写入映射。
func (c *Client) AddMapping(ctx context.Context, req adapter.PortMappingAddRequest) (*adapter.PortMappingEntry, error) {
	if err := c.checkWriteEnabled(); err != nil {
		return nil, err
	}
	ep, err := c.LocateGateway(ctx)
	if err != nil {
		return nil, err
	}
	return c.AddMappingOnEndpoint(ctx, ep, req)
}

// AddMappingOnEndpoint 在已校验的端点上执行 AddPortMapping（D3 参数固定，D6 再次校验全局开关）。
func (c *Client) AddMappingOnEndpoint(ctx context.Context, ep *GatewayEndpoint, req adapter.PortMappingAddRequest) (*adapter.PortMappingEntry, error) {
	if err := c.checkWriteEnabled(); err != nil {
		return nil, err
	}
	if err := c.validateExternalPort(req.ExternalPort); err != nil {
		return nil, err
	}
	if req.InternalPort < 1 || req.InternalPort > MaxExternalPort {
		return nil, fmt.Errorf("%w: internal port %d out of range", ErrInvalidPort, req.InternalPort)
	}
	if req.LeaseDuration < 0 || req.LeaseDuration > 86400 {
		return nil, fmt.Errorf("invalid lease duration %d (must be 0 or 1..86400)", req.LeaseDuration)
	}
	desc := strings.TrimSpace(req.Description)
	if !strings.HasPrefix(desc, "ohmynet:") || len(desc) > 128 {
		return nil, fmt.Errorf("invalid port mapping description %q (must start with ohmynet:)", desc)
	}
	if ep == nil || !ep.EgressIPv4.IsValid() || !ep.EgressIPv4.Unmap().Is4() {
		return nil, fmt.Errorf("%w: gateway endpoint missing physical IPv4 egress address", ErrIGDNotFound)
	}

	// D3：NewInternalClient 强制取与 IGD 通信的物理网卡 IPv4 源地址，绝不接受调用方或用户输入。
	internalClient := ep.EgressIPv4.Unmap().String()
	argsXML := fmt.Sprintf(
		`<NewRemoteHost></NewRemoteHost>`+
			`<NewExternalPort>%d</NewExternalPort>`+
			`<NewProtocol>%s</NewProtocol>`+
			`<NewInternalPort>%d</NewInternalPort>`+
			`<NewInternalClient>%s</NewInternalClient>`+
			`<NewEnabled>1</NewEnabled>`+
			`<NewPortMappingDescription>%s</NewPortMappingDescription>`+
			`<NewLeaseDuration>%d</NewLeaseDuration>`,
		req.ExternalPort,
		ProtocolTCP,
		req.InternalPort,
		xmlEscapeText(internalClient),
		xmlEscapeText(desc),
		req.LeaseDuration,
	)
	if _, err := c.CallSOAP(ctx, ep, ActionAddPortMapping, argsXML); err != nil {
		return nil, err
	}
	return &adapter.PortMappingEntry{
		RemoteHost:     "",
		ExternalPort:   req.ExternalPort,
		Protocol:       ProtocolTCP,
		InternalPort:   req.InternalPort,
		InternalClient: internalClient,
		Enabled:        true,
		Description:    desc,
		LeaseDuration:  req.LeaseDuration,
	}, nil
}

// DeleteMapping 实现 adapter.PortMapper，严格受 D6 开关保护；路由器返回 714 时视为删除成功（D8 / §3 #3）。
func (c *Client) DeleteMapping(ctx context.Context, externalPort int) error {
	if err := c.checkWriteEnabled(); err != nil {
		return err
	}
	ep, err := c.LocateGateway(ctx)
	if err != nil {
		return err
	}
	return c.DeleteMappingOnEndpoint(ctx, ep, externalPort)
}

// DeleteMappingOnEndpoint 在已校验端点上执行 DeletePortMapping("", externalPort, "TCP")；714 视为成功。
func (c *Client) DeleteMappingOnEndpoint(ctx context.Context, ep *GatewayEndpoint, externalPort int) error {
	if err := c.checkWriteEnabled(); err != nil {
		return err
	}
	if externalPort < 1 || externalPort > MaxExternalPort {
		return fmt.Errorf("%w: external port %d out of range", ErrInvalidPort, externalPort)
	}
	argsXML := fmt.Sprintf(
		`<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>%s</NewProtocol>`,
		externalPort, ProtocolTCP,
	)
	if _, err := c.CallSOAP(ctx, ep, ActionDeletePortMapping, argsXML); err != nil {
		if errors.Is(err, ErrMappingNotFound) {
			return nil
		}
		return err
	}
	return nil
}

// CallSOAP 是唯一的 UPnP SOAP 出口，严格执行：
//  1. D2 动作白名单与服务类型白名单校验（发包前拦截）；
//  2. D6 写动作二次检查全局开关（发包前拦截）；
//  3. D13 同 IGD 串行 + >=200ms 最小间隔；
//  4. 经 netx 绑定源地址发送，禁止重定向，响应体上限 64 KiB，错误码规范化且不含原始 XML/HTML。
func (c *Client) CallSOAP(ctx context.Context, ep *GatewayEndpoint, action, argsXML string) ([]byte, error) {
	if !IsAllowedAction(action) {
		return nil, fmt.Errorf("%w: %q", ErrActionNotAllowed, action)
	}
	if IsWriteAction(action) {
		if err := c.checkWriteEnabled(); err != nil {
			return nil, err
		}
	}
	if ep == nil || strings.TrimSpace(ep.ControlURL) == "" {
		return nil, ErrIGDNotFound
	}
	if !netdiag.IsSupportedIGDServiceType(ep.ServiceType) {
		return nil, fmt.Errorf("%w: %q", ErrServiceTypeNotAllowed, ep.ServiceType)
	}
	if c.netMgr == nil {
		return nil, errors.New("netx manager is nil")
	}

	// D13：串行化对同一 IGD 的 SOAP 请求，两次请求至少间隔 minReqInterval（默认 200ms）。
	igdKey := strings.TrimSpace(ep.LocationHost)
	if igdKey == "" {
		igdKey = ep.ControlURL
	}
	c.reqMu.Lock()
	defer c.reqMu.Unlock()

	if c.minReqInterval > 0 {
		if last, ok := c.lastReqByIG[igdKey]; ok {
			wait := c.minReqInterval - time.Since(last)
			if wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil, ctx.Err()
				case <-timer.C:
				}
			}
		}
	}

	soapAction := fmt.Sprintf(`"%s#%s"`, ep.ServiceType, action)
	var bodyBlock string
	if strings.TrimSpace(argsXML) == "" {
		bodyBlock = fmt.Sprintf(`<u:%s xmlns:u="%s"/>`, action, ep.ServiceType)
	} else {
		bodyBlock = fmt.Sprintf(`<u:%s xmlns:u="%s">%s</u:%s>`, action, ep.ServiceType, argsXML, action)
	}
	envelope := fmt.Sprintf(
		`<?xml version="1.0" encoding="utf-8"?>`+
			`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">`+
			`<s:Body>%s</s:Body></s:Envelope>`,
		bodyBlock,
	)

	c.logger.Info("upnp port mapping soap call",
		"action", action,
		"is_write", IsWriteAction(action),
		"service_type", ep.ServiceType,
		"igd_host", ep.LocationHost,
	)
	c.hookMu.RLock()
	hook := c.onSOAPCall
	c.hookMu.RUnlock()
	if hook != nil {
		hook(SOAPCallRecord{
			Action:      action,
			SOAPAction:  soapAction,
			ServiceType: ep.ServiceType,
			ControlURL:  ep.ControlURL,
			IsWrite:     IsWriteAction(action),
		})
	}

	dialSrc := ep.EgressIPv4.Unmap()
	if parsedCtrl, pErr := url.Parse(ep.ControlURL); pErr == nil {
		if ctrlIP, ipErr := netip.ParseAddr(parsedCtrl.Hostname()); ipErr == nil && ctrlIP.Unmap().IsLoopback() {
			// 仅当测试使用 127.0.0.1 igdmock 时绑定回环源地址；生产 IGDLocator 已拒绝任何回环 LOCATION。
			dialSrc = ctrlIP.Unmap()
		}
	}

	httpClient := c.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:         c.timeout,
		Family:          netx.FamilyV4,
		SourceV4:        dialSrc,
		DisableRedirect: true,
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.ControlURL, strings.NewReader(envelope))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", soapAction)

	c.lastReqByIG[igdKey] = time.Now()
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upnp soap %s: %w", action, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read upnp soap %s response: %w", action, readErr)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("%w: upnp soap %s returned HTTP %d", ErrRedirectNotAllowed, action, resp.StatusCode)
	}
	if int64(len(body)) > c.maxResponseBytes {
		return nil, fmt.Errorf("%w: upnp soap %s exceeded %d bytes", ErrResponseTooLarge, action, c.maxResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, mapSOAPFault(action, resp.StatusCode, body)
	}
	if codeStr := strings.TrimSpace(extractXMLElement(body, "errorCode")); codeStr != "" {
		return nil, mapSOAPFault(action, resp.StatusCode, body)
	}
	return body, nil
}

func (c *Client) checkWriteEnabled() error {
	if c == nil || c.enabledCheck == nil || !c.enabledCheck() {
		return ErrPortMappingDisabled
	}
	return nil
}

func (c *Client) validateExternalPort(port int) error {
	if port < MinExternalPort || port > MaxExternalPort {
		return fmt.Errorf("%w: external port %d must be between %d and %d", ErrInvalidPort, port, MinExternalPort, MaxExternalPort)
	}
	if c != nil && c.adminPort != nil {
		if ap := c.adminPort(); ap > 0 && port == ap {
			return fmt.Errorf("%w: external port %d conflicts with ohmynet admin UI port", ErrInvalidPort, port)
		}
	}
	return nil
}

// mapSOAPFault 按 M6b §3 #3 映射 UPnP SOAP 错误码并剥离原始 HTML/XML 正文。
func mapSOAPFault(action string, httpStatus int, body []byte) error {
	codeStr := strings.TrimSpace(extractXMLElement(body, "errorCode"))
	code, _ := strconv.Atoi(codeStr)
	rawDesc := strings.TrimSpace(extractXMLElement(body, "errorDescription"))
	if rawDesc == "" {
		rawDesc = strings.TrimSpace(extractXMLElement(body, "faultstring"))
	}
	// 仅保留脱敏后的纯短文本描述，绝不透传路由器原始 HTML/XML 全文（§3 #3）。
	shortDesc := redact.SanitizeDisplayString(rawDesc, 128)
	if strings.ContainsAny(shortDesc, "<>") {
		shortDesc = ""
	}

	switch code {
	case 718:
		if shortDesc == "" {
			shortDesc = "ConflictInMappingEntry"
		}
		return &SOAPFaultError{
			Action:     action,
			Code:       718,
			ShortDesc:  shortDesc,
			ReasonCode: "port_mapping_conflict",
			Cause:      ErrPortMappingConflict,
		}
	case 724:
		if shortDesc == "" {
			shortDesc = "SamePortValuesRequired (set external port equal to internal port)"
		}
		return &SOAPFaultError{
			Action:     action,
			Code:       724,
			ShortDesc:  shortDesc,
			ReasonCode: "same_port_required",
			Cause:      ErrSamePortRequired,
		}
	case 725:
		if shortDesc == "" {
			shortDesc = "OnlyPermanentLeasesSupported"
		}
		return &SOAPFaultError{
			Action:    action,
			Code:      725,
			ShortDesc: shortDesc,
			Cause:     ErrOnlyPermanentLeases,
		}
	case 714:
		if shortDesc == "" {
			shortDesc = "NoSuchEntryInArray"
		}
		return &SOAPFaultError{
			Action:    action,
			Code:      714,
			ShortDesc: shortDesc,
			Cause:     ErrMappingNotFound,
		}
	case 713:
		if shortDesc == "" {
			shortDesc = "SpecifiedArrayIndexInvalid"
		}
		return &SOAPFaultError{
			Action:    action,
			Code:      713,
			ShortDesc: shortDesc,
			Cause:     ErrArrayIndexInvalid,
		}
	case 606, 401, 501:
		if shortDesc == "" {
			shortDesc = "router denied or disabled UPnP control"
		}
		return &SOAPFaultError{
			Action:     action,
			Code:       code,
			ShortDesc:  shortDesc,
			ReasonCode: "router_denied",
			Cause:      ErrRouterDenied,
		}
	default:
		if httpStatus == http.StatusUnauthorized || httpStatus == http.StatusForbidden || httpStatus == http.StatusNotImplemented {
			return &SOAPFaultError{
				Action:     action,
				Code:       httpStatus,
				ShortDesc:  "router denied or disabled UPnP control",
				ReasonCode: "router_denied",
				Cause:      ErrRouterDenied,
			}
		}
		if code == 0 {
			code = httpStatus
		}
		if shortDesc == "" {
			shortDesc = fmt.Sprintf("HTTP %d", httpStatus)
		}
		return &SOAPFaultError{
			Action:    action,
			Code:      code,
			ShortDesc: shortDesc,
		}
	}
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

func xmlEscapeText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
