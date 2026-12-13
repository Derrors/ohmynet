package discovery

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	ssdpMulticastAddr         = "239.255.255.250:1900"
	defaultSSDPCollectWindow  = 2500 * time.Millisecond
	defaultSSDPHTTPTimeout    = 3 * time.Second
	defaultSSDPFetchBudget    = 10 * time.Second // M13：每轮 SSDP 描述抓取总时间预算 10 秒
	maxSSDPLocationsPerSender = 4                // M13：每个发送方 IP 每轮最多抓取 4 个 LOCATION
	maxSSDPDescBytes          = 64 * 1024        // M5 §3.1 #3：设备描述 XML 响应体上限 64 KiB
	maxSSDPPacketBytes        = 8192
	maxSSDPResponses          = 512
	defaultSSDPCacheTTL       = 1 * time.Hour // M5 §3.1 #3：同一 LOCATION（含负缓存）缓存 1 小时
	maxSSDPCacheEntries       = 512
)

var (
	// ErrUntrustedSSDPLocation 表示 SSDP LOCATION 未通过同发送方 IP 字面量与私网地址安全校验。
	ErrUntrustedSSDPLocation = errors.New("untrusted SSDP LOCATION URL")
	// ErrSSDPDescTooLarge 表示 SSDP 设备描述 XML 超过 64 KiB 上限。
	ErrSSDPDescTooLarge = errors.New("SSDP device description exceeds 64 KiB limit")
	// ErrSSDPRedirectForbidden 表示 SSDP 描述接口返回了被禁止的 HTTP 重定向。
	ErrSSDPRedirectForbidden = errors.New("HTTP redirects are forbidden for SSDP description GET")
)

// SSDPStats 记录单轮 SSDP 发现的脱敏统计（含被拒绝的 LOCATION 数量，供 M5 §8 #1 报告使用）。
type SSDPStats struct {
	PacketsReceived   int `json:"packets_received"`
	UniqueResponders  int `json:"unique_responders"`
	RejectedLocations int `json:"rejected_locations"`
	CacheHits         int `json:"cache_hits"`
	FetchedXML        int `json:"fetched_xml"`
	Observations      int `json:"observations"`
}

// SSDPDeviceDesc 表示从设备描述 XML 提取的安全只读字段（M5 §3.1 #3）。
type SSDPDeviceDesc struct {
	FriendlyName string `json:"friendlyName,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	ModelName    string `json:"modelName,omitempty"`
	ModelNumber  string `json:"modelNumber,omitempty"`
	DeviceType   string `json:"deviceType,omitempty"`
}

type ssdpCacheEntry struct {
	desc      *SSDPDeviceDesc
	err       error // M13：负缓存（失败结果在 TTL 内不再重复 GET）
	fetchedAt time.Time
}

// SSDPClient 实现绑定物理出口的 `ssdp:all` 发现与受限只读设备描述 GET（不跟随重定向、64 KiB 上限、1 小时正负缓存、每发送方上限 4、每轮 10 秒预算）。
type SSDPClient struct {
	netMgr        *netx.Manager
	collectWindow time.Duration
	httpTimeout   time.Duration
	fetchBudget   time.Duration
	cacheTTL      time.Duration
	now           func() time.Time

	openUDP4          func(srcIP netip.Addr) (net.PacketConn, error)
	httpClientFactory func(srcIP netip.Addr) *http.Client
	allowLoopbackTest bool

	cacheMu sync.Mutex
	cache   map[string]ssdpCacheEntry
}

// SSDPOptions 配置 SSDP 客户端参数。
type SSDPOptions struct {
	CollectWindow     time.Duration
	HTTPTimeout       time.Duration
	FetchBudget       time.Duration
	CacheTTL          time.Duration
	Clock             func() time.Time
	OpenUDP4          func(srcIP netip.Addr) (net.PacketConn, error)
	HTTPClientFactory func(srcIP netip.Addr) *http.Client
}

// NewSSDPClient 创建绑定物理出口的只读 SSDP 设备发现客户端。
func NewSSDPClient(netMgr *netx.Manager, opts SSDPOptions) *SSDPClient {
	win := opts.CollectWindow
	if win <= 0 {
		win = defaultSSDPCollectWindow
	}
	httpTO := opts.HTTPTimeout
	if httpTO <= 0 {
		httpTO = defaultSSDPHTTPTimeout
	}
	budget := opts.FetchBudget
	if budget <= 0 {
		budget = defaultSSDPFetchBudget
	}
	cacheTTL := opts.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultSSDPCacheTTL
	}
	nowFn := opts.Clock
	if nowFn == nil {
		nowFn = time.Now
	}
	return &SSDPClient{
		netMgr:            netMgr,
		collectWindow:     win,
		httpTimeout:       httpTO,
		fetchBudget:       budget,
		cacheTTL:          cacheTTL,
		now:               nowFn,
		openUDP4:          opts.OpenUDP4,
		httpClientFactory: opts.HTTPClientFactory,
		cache:             make(map[string]ssdpCacheEntry),
	}
}

// ValidateSSDPLocationStrict 按 M5 §3.1 #3 严格校验 SSDP LOCATION：
//  1. 仅允许 http / https，禁止内嵌凭据；
//  2. Host 必须是 IP 字面量（拒绝域名/主机名）；
//  3. LOCATION IP 必须严格等于 UDP 应答发送方 IP；
//  4. LOCATION IP 必须是私网地址（RFC 1918 IPv4 或 ULA IPv6），拒绝公网、回环、链路本地、多播、未指定、fake-ip 与 CGNAT。
func ValidateSSDPLocationStrict(rawLocation string, senderIP netip.Addr) (*url.URL, error) {
	if !senderIP.IsValid() {
		return nil, fmt.Errorf("%w: invalid sender IP", ErrUntrustedSSDPLocation)
	}
	senderIP = senderIP.Unmap()

	u, err := url.Parse(strings.TrimSpace(rawLocation))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: invalid URL", ErrUntrustedSSDPLocation)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrUntrustedSSDPLocation, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: embedded userinfo is forbidden", ErrUntrustedSSDPLocation)
	}

	locIP, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return nil, fmt.Errorf("%w: host must be an IP literal", ErrUntrustedSSDPLocation)
	}
	locIP = locIP.Unmap()
	if locIP != senderIP {
		return nil, fmt.Errorf("%w: LOCATION host IP does not match UDP sender IP", ErrUntrustedSSDPLocation)
	}
	if !isPrivateSSDPIP(locIP) {
		return nil, fmt.Errorf("%w: LOCATION IP must be a private LAN address", ErrUntrustedSSDPLocation)
	}
	return u, nil
}

func isPrivateSSDPIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || netx.IsFakeIP(ip) || netx.IsCGNAT(ip) {
		return false
	}
	return netx.IsPrivateIPv4(ip) || netx.IsULA(ip)
}

type ssdpResponder struct {
	senderIP netip.Addr
	location string
	server   string
	st       string
}

// Discover 发送一次 `ST: ssdp:all` M-SEARCH 并只读解析合法私网响应方的设备描述。
func (c *SSDPClient) Discover(ctx context.Context, ifaceName string, now time.Time) ([]device.ObservationInput, SSDPStats, error) {
	if c == nil || c.netMgr == nil {
		return nil, SSDPStats{}, errors.New("ssdp client netx manager is nil")
	}
	if now.IsZero() {
		now = c.now().UTC()
	}

	egress, err := c.netMgr.PhysicalEgressFor(ifaceName)
	if err != nil {
		return nil, SSDPStats{}, fmt.Errorf("select physical egress for ssdp: %w", err)
	}
	if !egress.IPv4.IsValid() {
		return nil, SSDPStats{}, errors.New("physical egress has no IPv4 address for SSDP")
	}

	var conn net.PacketConn
	if c.openUDP4 != nil {
		conn, err = c.openUDP4(egress.IPv4)
	} else {
		conn, err = c.netMgr.ListenMulticastUDP4(egress.IPv4)
	}
	if err != nil {
		return nil, SSDPStats{}, fmt.Errorf("open ssdp udp4 socket: %w", err)
	}
	defer func() { _ = conn.Close() }()
	// S2：ctx 取消时立即关闭 UDP socket，解除 ReadFrom 阻塞使 Stop 立刻返回。
	stopClose := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopClose()

	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	req := fmt.Sprintf(
		"M-SEARCH * HTTP/1.1\r\nHOST: %s\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n",
		ssdpMulticastAddr,
	)

	deadline := time.Now().Add(c.collectWindow)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	c.netMgr.TraceUDP("ssdp", conn, dst)
	if _, err := conn.WriteTo([]byte(req), dst); err != nil {
		return nil, SSDPStats{}, fmt.Errorf("send ssdp M-SEARCH: %w", err)
	}

	var stats SSDPStats
	responders := make(map[string]ssdpResponder)
	buf := make([]byte, maxSSDPPacketBytes)
	for stats.PacketsReceived < maxSSDPResponses {
		select {
		case <-ctx.Done():
			return nil, stats, ctx.Err()
		default:
		}
		n, raddr, rErr := conn.ReadFrom(buf)
		if rErr != nil {
			var ne net.Error
			if errors.As(rErr, &ne) && ne.Timeout() {
				break
			}
			break
		}
		if n <= 0 {
			continue
		}
		stats.PacketsReceived++
		ua, ok := raddr.(*net.UDPAddr)
		if !ok || ua == nil {
			continue
		}
		senderIP, ok := netip.AddrFromSlice(ua.IP)
		if !ok {
			continue
		}
		senderIP = senderIP.Unmap()
		loc, srv, st := parseSSDPResponseHeaders(buf[:n])
		if loc == "" && srv == "" {
			continue
		}
		key := senderIP.String() + "|" + loc
		if _, dup := responders[key]; !dup {
			responders[key] = ssdpResponder{
				senderIP: senderIP,
				location: loc,
				server:   srv,
				st:       st,
			}
		}
	}

	// 按发送方 IP 聚合结果
	byIP := make(map[string]device.ObservationInput)
	keys := make([]string, 0, len(responders))
	for k := range responders {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	stats.UniqueResponders = len(keys)

	fetchCtx, fetchCancel := context.WithTimeout(ctx, c.fetchBudget)
	defer fetchCancel()
	fetchedPerSender := make(map[netip.Addr]int)

	for _, k := range keys {
		resp := responders[k]
		if !isPrivateSSDPIP(resp.senderIP) {
			if resp.location != "" {
				stats.RejectedLocations++
			}
			continue
		}

		detail := map[string]any{}
		if srvClean := redact.SanitizeDisplayString(resp.server, 255); srvClean != "" {
			detail["server"] = srvClean
		}
		if stClean := redact.SanitizeDisplayString(resp.st, 255); stClean != "" {
			detail["st"] = stClean
		}
		hostname := ""

		if resp.location != "" {
			locURL, vErr := ValidateSSDPLocationStrict(resp.location, resp.senderIP)
			if vErr != nil {
				stats.RejectedLocations++
			} else if fetchedPerSender[resp.senderIP] < maxSSDPLocationsPerSender && fetchCtx.Err() == nil {
				// M13：每个发送方每轮最多抓取 4 个 LOCATION，且全轮受 10 秒总预算约束，超出留待下一轮。
				fetchedPerSender[resp.senderIP]++
				desc, fromCache, fErr := c.FetchDescription(fetchCtx, locURL, egress.IPv4, now)
				if fromCache {
					stats.CacheHits++
				} else if fErr == nil {
					stats.FetchedXML++
				}
				if desc != nil {
					if desc.FriendlyName != "" {
						detail["friendlyName"] = desc.FriendlyName
					}
					if desc.Manufacturer != "" {
						detail["manufacturer"] = desc.Manufacturer
					}
					if desc.ModelName != "" {
						detail["modelName"] = desc.ModelName
					}
					if desc.ModelNumber != "" {
						detail["modelNumber"] = desc.ModelNumber
					}
					if desc.DeviceType != "" {
						detail["deviceType"] = desc.DeviceType
					}
					model := buildSSDPModel(desc.ModelName, desc.ModelNumber)
					if model != "" {
						detail["model"] = model
					}
					hostname = chooseSSDPHostname(desc, model)
				}
			}
		}

		ipStr := resp.senderIP.String()
		if existing, ok := byIP[ipStr]; ok {
			if hostname != "" && (existing.Hostname == "" || (isGenericSSDPName(existing.Hostname) && !isGenericSSDPName(hostname))) {
				existing.Hostname = hostname
			}
			for dk, dv := range detail {
				if _, has := existing.Detail[dk]; !has {
					existing.Detail[dk] = dv
				}
			}
			byIP[ipStr] = existing
		} else {
			byIP[ipStr] = device.ObservationInput{
				IP:         ipStr,
				Source:     device.ObsSourceSSDP,
				Hostname:   hostname,
				Detail:     detail,
				Interface:  egress.Interface,
				ObservedAt: now,
			}
		}
	}

	ips := make([]string, 0, len(byIP))
	for ip := range byIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	out := make([]device.ObservationInput, 0, len(ips))
	for _, ip := range ips {
		out = append(out, byIP[ip])
	}
	stats.Observations = len(out)
	return out, stats, nil
}

// FetchDescription 获取并缓存（1 小时）单个合法 SSDP LOCATION 的设备描述 XML（超时 3s、上限 64 KiB、禁止重定向）。
func (c *SSDPClient) FetchDescription(ctx context.Context, locURL *url.URL, srcV4 netip.Addr, now time.Time) (*SSDPDeviceDesc, bool, error) {
	if locURL == nil {
		return nil, false, ErrUntrustedSSDPLocation
	}
	if now.IsZero() {
		now = c.now().UTC()
	}
	cacheKey := locURL.String()

	c.cacheMu.Lock()
	if ent, ok := c.cache[cacheKey]; ok && now.Sub(ent.fetchedAt) < c.cacheTTL {
		c.cacheMu.Unlock()
		return ent.desc, true, ent.err
	}
	c.cacheMu.Unlock()

	cacheFailure := func(fetchErr error) (*SSDPDeviceDesc, bool, error) {
		// M13：仅当非上层 ctx 取消（关机或整轮预算耗尽）时记录 1 小时负缓存，避免坏设备每轮重复 GET。
		if ctx.Err() == nil {
			c.putCache(cacheKey, ssdpCacheEntry{err: fetchErr, fetchedAt: now}, now)
		}
		return nil, false, fetchErr
	}

	var client *http.Client
	if c.httpClientFactory != nil {
		client = c.httpClientFactory(srcV4)
	} else {
		client = c.netMgr.NewHTTPClient(netx.HTTPClientOptions{
			Timeout:         c.httpTimeout,
			Family:          netx.FamilyV4,
			SourceV4:        srcV4,
			DisableRedirect: true,
			CheckTargetIP: func(ip netip.Addr) error {
				if !isPrivateSSDPIP(ip) {
					return ErrUntrustedSSDPLocation
				}
				return nil
			},
		})
	}
	// 强制禁止重定向（即使由测试注入的自定义 client 也一并加锁）。
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return ErrSSDPRedirectForbidden
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.httpTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, cacheKey, nil)
	if err != nil {
		return cacheFailure(err)
	}
	req.Header.Set("Accept", "text/xml, application/xml")
	req.Header.Set("User-Agent", "ohmynet/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return cacheFailure(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return cacheFailure(ErrSSDPRedirectForbidden)
	}
	if resp.StatusCode != http.StatusOK {
		return cacheFailure(fmt.Errorf("ssdp description HTTP status %d", resp.StatusCode))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSSDPDescBytes+1))
	if err != nil {
		return cacheFailure(err)
	}
	if len(body) > maxSSDPDescBytes {
		return cacheFailure(ErrSSDPDescTooLarge)
	}

	desc, err := ParseSSDPDeviceXML(body)
	if err != nil {
		return cacheFailure(err)
	}

	c.putCache(cacheKey, ssdpCacheEntry{desc: desc, fetchedAt: now}, now)
	return desc, false, nil
}

func (c *SSDPClient) putCache(key string, entry ssdpCacheEntry, now time.Time) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if len(c.cache) >= maxSSDPCacheEntries {
		// 清理过期项，仍满时淘汰最旧条目保证缓存严格有界。
		var oldestKey string
		var oldestAt time.Time
		for k, v := range c.cache {
			if now.Sub(v.fetchedAt) >= c.cacheTTL {
				delete(c.cache, k)
				continue
			}
			if oldestKey == "" || v.fetchedAt.Before(oldestAt) {
				oldestKey = k
				oldestAt = v.fetchedAt
			}
		}
		if len(c.cache) >= maxSSDPCacheEntries && oldestKey != "" {
			delete(c.cache, oldestKey)
		}
	}
	c.cache[key] = entry
}

// ParseSSDPDeviceXML 从 UPnP/SSDP 设备描述 XML 安全提取基础设备标识字段（S1：过滤 C0/C1 与 DEL 控制字符）。
func ParseSSDPDeviceXML(data []byte) (*SSDPDeviceDesc, error) {
	if len(data) == 0 {
		return nil, errors.New("empty ssdp XML")
	}
	var root struct {
		Device struct {
			DeviceType   string `xml:"deviceType"`
			FriendlyName string `xml:"friendlyName"`
			Manufacturer string `xml:"manufacturer"`
			ModelName    string `xml:"modelName"`
			ModelNumber  string `xml:"modelNumber"`
		} `xml:"device"`
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("parse ssdp XML: %w", err)
	}
	desc := &SSDPDeviceDesc{
		FriendlyName: redact.SanitizeDisplayString(root.Device.FriendlyName, 255),
		Manufacturer: redact.SanitizeDisplayString(root.Device.Manufacturer, 128),
		ModelName:    redact.SanitizeDisplayString(root.Device.ModelName, 128),
		ModelNumber:  redact.SanitizeDisplayString(root.Device.ModelNumber, 128),
		DeviceType:   redact.SanitizeDisplayString(root.Device.DeviceType, 128),
	}
	if desc.FriendlyName == "" && desc.Manufacturer == "" && desc.ModelName == "" && desc.ModelNumber == "" && desc.DeviceType == "" {
		return nil, errors.New("ssdp XML contains no device metadata fields")
	}
	return desc, nil
}

func isGenericSSDPName(raw string) bool {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" {
		return true
	}
	norm = strings.NewReplacer("-", " ", "_", " ").Replace(norm)
	norm = strings.Join(strings.Fields(norm), " ")
	switch norm {
	case "upnp igd", "igd", "internet gateway device", "internetgatewaydevice",
		"linux igd", "linux upnp igd", "linux internet gateway device",
		"miniupnpd", "miniupnpd router", "wandevice", "wan device",
		"wanconnectiondevice", "rootdevice", "root device",
		"upnp", "upnp device", "router", "gateway", "wireless router",
		"home gateway", "broadband router", "residential gateway",
		"generic", "unknown":
		return true
	}
	return false
}

func buildSSDPModel(modelName, modelNumber string) string {
	mn := strings.TrimSpace(modelName)
	num := strings.TrimSpace(modelNumber)
	if mn == "" {
		return num
	}
	if num == "" {
		return mn
	}
	lowerMN := strings.ToLower(mn)
	lowerNum := strings.ToLower(num)
	if strings.Contains(lowerMN, lowerNum) {
		return mn
	}
	if strings.Contains(lowerNum, lowerMN) {
		return num
	}
	return redact.SanitizeDisplayString(mn+" "+num, 128)
}

func chooseSSDPHostname(desc *SSDPDeviceDesc, model string) string {
	if desc == nil {
		return ""
	}
	if desc.FriendlyName != "" && !isGenericSSDPName(desc.FriendlyName) {
		return desc.FriendlyName
	}
	if model != "" {
		if isGenericSSDPName(model) && desc.Manufacturer != "" {
			return redact.SanitizeDisplayString(desc.Manufacturer+" "+model, 128)
		}
		return model
	}
	return desc.FriendlyName
}

func parseSSDPResponseHeaders(raw []byte) (location, server, st string) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	firstLine := true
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
			location = val
		case "server":
			server = val
		case "st":
			st = val
		}
	}
	return location, server, st
}
