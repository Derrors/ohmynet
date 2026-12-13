package discovery

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/netx"

	"github.com/miekg/dns"
)

const (
	defaultPTRPerQueryTimeout = 400 * time.Millisecond
	defaultPTRTotalBudget     = 2 * time.Second
	defaultPTRMaxIPs          = 64
	defaultPTRConcurrency     = 4
)

// PTRStats 记录单轮本地网关反向 DNS（PTR）查询的脱敏统计。
type PTRStats struct {
	QueriesSent  int `json:"queries_sent"`
	Resolved     int `json:"resolved"`
	Errors       int `json:"errors"`
	Observations int `json:"observations"`
}

// PTROptions 配置本地网关反向 DNS（PTR）查询客户端参数（零值使用安全默认值）。
type PTROptions struct {
	PerQueryTimeout time.Duration
	TotalBudget     time.Duration
	MaxIPs          int
	Concurrency     int
	// ServerAddr 仅用于显式指定本地 DNS 服务器地址（如单元测试回环 mock 服务器）；
	// 生产环境留空，自动且仅查询物理出口默认网关 :53。
	ServerAddr string
}

// PTRClient 通过 netx 物理出口向本地默认网关 :53 发起受限只读 UDP PTR 反向查询，
// 为不支持 mDNS/SSDP 的静默局域网设备补充路由器 DHCP 租约主机名。
type PTRClient struct {
	netMgr          *netx.Manager
	perQueryTimeout time.Duration
	totalBudget     time.Duration
	maxIPs          int
	concurrency     int
	serverAddr      string
}

// NewPTRClient 创建受限本地网关 PTR 查询客户端。
func NewPTRClient(netMgr *netx.Manager, opts PTROptions) *PTRClient {
	perQuery := opts.PerQueryTimeout
	if perQuery <= 0 {
		perQuery = defaultPTRPerQueryTimeout
	}
	budget := opts.TotalBudget
	if budget <= 0 {
		budget = defaultPTRTotalBudget
	}
	maxIPs := opts.MaxIPs
	if maxIPs <= 0 {
		maxIPs = defaultPTRMaxIPs
	}
	conc := opts.Concurrency
	if conc <= 0 {
		conc = defaultPTRConcurrency
	}
	return &PTRClient{
		netMgr:          netMgr,
		perQueryTimeout: perQuery,
		totalBudget:     budget,
		maxIPs:          maxIPs,
		concurrency:     conc,
		serverAddr:      strings.TrimSpace(opts.ServerAddr),
	}
}

// Discover 对给定局域网私网 IP 列表向本地默认网关发起低频受限 UDP PTR 查询。
// 仅查询 RFC 1918 / ULA 私网 IP，绝不查询公网地址或将局域网 IP 发往公网 DNS。
func (c *PTRClient) Discover(ctx context.Context, ifaceName string, ips []string, now time.Time) ([]device.ObservationInput, PTRStats, error) {
	if c == nil || c.netMgr == nil {
		return nil, PTRStats{}, errors.New("ptr client netx manager is nil")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var (
		serverAddr    string
		iface         string
		srcV4         netip.Addr
		srcV6         netip.Addr
		allowLoopback bool
	)

	if c.serverAddr != "" {
		serverAddr = c.serverAddr
		iface = strings.TrimSpace(ifaceName)
		allowLoopback = true
	} else {
		egress, err := c.netMgr.PhysicalEgressFor(ifaceName)
		if err != nil {
			return nil, PTRStats{}, fmt.Errorf("select physical egress for ptr: %w", err)
		}
		if !egress.GatewayV4.IsValid() {
			return nil, PTRStats{}, nil
		}
		gw := egress.GatewayV4.Unmap()
		if !isPrivateLANAddr(gw) {
			return nil, PTRStats{}, nil
		}
		serverAddr = netip.AddrPortFrom(gw, 53).String()
		iface = egress.Interface
		srcV4 = egress.IPv4
		srcV6 = egress.IPv6
	}

	seen := make(map[string]struct{}, len(ips))
	targets := make([]string, 0, min(len(ips), c.maxIPs))
	for _, raw := range ips {
		ipNorm, _, isLL, ok := device.NormalizeDiscoveryIP(raw)
		if !ok || isLL {
			continue
		}
		addr, err := netip.ParseAddr(ipNorm)
		if err != nil || !isPrivateLANAddr(addr.Unmap()) {
			continue
		}
		if _, dup := seen[ipNorm]; dup {
			continue
		}
		seen[ipNorm] = struct{}{}
		targets = append(targets, ipNorm)
	}
	sort.Strings(targets)
	if len(targets) > c.maxIPs {
		targets = targets[:c.maxIPs]
	}
	if len(targets) == 0 {
		return nil, PTRStats{}, nil
	}

	resolver := netx.NewResolver([]string{serverAddr}, srcV4, srcV6, c.perQueryTimeout, c.netMgr.Tracer())
	checkServer := func(srvIP netip.Addr) error {
		srvIP = srvIP.Unmap()
		if allowLoopback && srvIP.IsLoopback() {
			return nil
		}
		if !isPrivateLANAddr(srvIP) {
			return errors.New("ptr server must be a private LAN gateway address")
		}
		return nil
	}

	budgetCtx, cancel := context.WithTimeout(ctx, c.totalBudget)
	defer cancel()

	jobs := make(chan string, len(targets))
	for _, ip := range targets {
		jobs <- ip
	}
	close(jobs)

	var (
		mu    sync.Mutex
		stats PTRStats
		out   []device.ObservationInput
		wg    sync.WaitGroup
	)

	workers := min(c.concurrency, len(targets))
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if budgetCtx.Err() != nil {
					return
				}
				arpa, err := dns.ReverseAddr(ip)
				if err != nil {
					continue
				}
				qCtx, qCancel := context.WithTimeout(budgetCtx, c.perQueryTimeout)
				resp, _, _, qErr := resolver.QueryUDPOnly(qCtx, serverAddr, arpa, dns.TypePTR, checkServer)
				qCancel()

				mu.Lock()
				stats.QueriesSent++
				if qErr != nil {
					stats.Errors++
					mu.Unlock()
					continue
				}
				mu.Unlock()

				if resp == nil || resp.Rcode != dns.RcodeSuccess {
					continue
				}
				rawTarget, cleanHost := extractPTRHostname(resp, ip)
				if cleanHost == "" {
					continue
				}
				detail := map[string]any{}
				if rawTarget != "" {
					detail["ptr_fqdn"] = rawTarget
				}
				mu.Lock()
				stats.Resolved++
				out = append(out, device.ObservationInput{
					IP:         ip,
					Source:     device.ObsSourcePTR,
					Hostname:   cleanHost,
					Detail:     detail,
					Interface:  iface,
					ObservedAt: now,
				})
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	stats.Observations = len(out)
	return out, stats, nil
}

func isPrivateLANAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	return addr.IsPrivate()
}

func extractPTRHostname(resp *dns.Msg, ip string) (rawFQDN, cleanHost string) {
	if resp == nil {
		return "", ""
	}
	for _, rr := range resp.Answer {
		ptr, ok := rr.(*dns.PTR)
		if !ok || ptr == nil {
			continue
		}
		fqdn := redact.SanitizeDisplayString(strings.TrimSuffix(ptr.Ptr, "."), 255)
		host := cleanPTRHostname(fqdn, ip)
		if host != "" {
			return fqdn, host
		}
	}
	return "", ""
}

// cleanPTRHostname 清洗本地路由器返回的 PTR 域名并过滤无意义占位值（如 IP 自身、localhost、bogon 等）。
func cleanPTRHostname(raw, ip string) string {
	s := redact.SanitizeDisplayString(strings.TrimSuffix(strings.TrimSpace(raw), "."), 255)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	for _, suffix := range []string{
		".home.arpa",
		".localdomain",
		".internal",
		".local",
		".lan",
		".home",
	} {
		if strings.HasSuffix(lower, suffix) {
			s = s[:len(s)-len(suffix)]
			lower = strings.ToLower(s)
			break
		}
	}
	s = strings.TrimSpace(strings.TrimSuffix(s, "."))
	if s == "" {
		return ""
	}
	lower = strings.ToLower(s)
	switch lower {
	case "localhost", "unknown", "bogon", "broadcasthost", "invalid", "none", "null", "default":
		return ""
	}
	if lower == strings.ToLower(ip) {
		return ""
	}
	ipDash := strings.NewReplacer(".", "-", ":", "-").Replace(strings.ToLower(ip))
	ipUnderscore := strings.NewReplacer(".", "_", ":", "_").Replace(strings.ToLower(ip))
	if lower == ipDash || lower == ipUnderscore ||
		strings.HasSuffix(lower, "-"+ipDash) || strings.HasSuffix(lower, "_"+ipUnderscore) {
		return ""
	}
	return redact.SanitizeDisplayString(s, 128)
}
