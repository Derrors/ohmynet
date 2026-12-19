package ingress

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/netx"
)

// checkAdminUIProtection 实现管理界面暴露保护（保存时检查）：
// 解析上游地址，若其指向 ohmynet 管理界面的监听地址（包括通配 0.0.0.0 / :: 对应本机所有地址），
// 拒绝保存除非显式开启 allow_admin_ui=true。
func (s *Service) checkAdminUIProtection(ctx context.Context, upstreamHost string, upstreamPort int) error {
	adminAddr := s.adminHTTPAddrValue()
	if adminAddr == "" {
		return nil
	}
	_, adminPort, err := parseAddrPort(adminAddr)
	if err != nil || adminPort == 0 || upstreamPort != adminPort {
		return nil
	}

	var upstreamIPs []netip.Addr
	cleanHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(upstreamHost)), ".")
	if ip, err := netip.ParseAddr(cleanHost); err == nil {
		ip = ip.Unmap()
		if ip.IsUnspecified() {
			upstreamIPs = append(upstreamIPs, netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1"))
		} else {
			upstreamIPs = append(upstreamIPs, ip)
		}
	} else if cleanHost == "localhost" {
		upstreamIPs = append(upstreamIPs, netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1"))
	} else if s.netMgr != nil {
		if resolved, err := s.netMgr.ResolveHost(ctx, cleanHost, netx.FamilyAny, 3*time.Second); err == nil {
			upstreamIPs = append(upstreamIPs, resolved...)
		}
	}

	for _, uip := range upstreamIPs {
		if s.isAdminUIAddr(uip, upstreamPort) {
			return ErrAdminUIProtected
		}
	}
	return nil
}

// isAdminUIAddr 判断给定目标 IP 与端口是否指向 ohmynet 管理界面监听地址（供保存时与拨号时复用）。
func (s *Service) isAdminUIAddr(ip netip.Addr, port int) bool {
	adminAddr := s.adminHTTPAddrValue()
	if adminAddr == "" || !ip.IsValid() || port <= 0 {
		return false
	}
	adminHost, adminPort, err := parseAddrPort(adminAddr)
	if err != nil || adminPort == 0 || port != adminPort {
		return false
	}
	var localIPs []netip.Addr
	if isWildcardBindHost(adminHost) && !ip.Unmap().IsLoopback() {
		localIPs, _ = s.snapshotLocalIPs()
	}
	return isAdminUIAddrWithLocalIPs(adminHost, adminPort, ip, port, localIPs)
}

func (s *Service) snapshotLocalIPs() ([]netip.Addr, error) {
	if s.localAllIPsFn == nil {
		return nil, nil
	}
	return s.localAllIPsFn()
}

func addrInSlice(target netip.Addr, list []netip.Addr) bool {
	uip := target.Unmap()
	for _, lip := range list {
		if uip == lip.Unmap() {
			return true
		}
	}
	return false
}

func isAdminUIAddrWithLocalIPs(adminHost string, adminPort int, ip netip.Addr, port int, localIPs []netip.Addr) bool {
	if adminPort == 0 || !ip.IsValid() || port != adminPort {
		return false
	}
	uip := ip.Unmap()

	if isWildcardBindHost(adminHost) {
		if uip.IsLoopback() {
			return true
		}
		return addrInSlice(uip, localIPs)
	}

	if adminIP, err := netip.ParseAddr(adminHost); err == nil {
		adminIP = adminIP.Unmap()
		if uip == adminIP {
			return true
		}
		if adminIP.IsLoopback() && uip.IsLoopback() && adminIP.Is4() && uip.Is4() {
			return true
		}
	}
	return false
}

func sha256Sum(raw []byte) string {
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}

// DirectTLSProbeInfo 描述当前监听中的 direct 入口端口及其期望证书指纹，供 netdiag 入站可达性校验使用。
type DirectTLSProbeInfo struct {
	ListenAddr string
	Port       int
	SNI        string
	CertSHA256 string
}

// ActiveDirectTLSInfo 返回所有运行中的 direct 监听器端口与当前加载证书的只读摘要（不暴露私钥）。
func (s *Service) ActiveDirectTLSInfo() []DirectTLSProbeInfo {
	sni, fp, ok := s.certStore.FirstValidCertTarget()
	if !ok {
		return nil
	}
	s.listenerMu.Lock()
	defer s.listenerMu.Unlock()
	var out []DirectTLSProbeInfo
	for _, al := range s.listeners {
		if al == nil || al.listenerType != ListenerDirect || al.rawListener == nil {
			continue
		}
		bound := al.boundAddr
		if bound == "" {
			bound = al.rawListener.Addr().String()
		}
		_, port, err := parseAddrPort(bound)
		if err != nil || port <= 0 {
			continue
		}
		out = append(out, DirectTLSProbeInfo{
			ListenAddr: al.configAddr,
			Port:       port,
			SNI:        sni,
			CertSHA256: fp,
		})
	}
	return out
}

// isConnToAdminUI 判断已建立连接是否指向管理界面监听地址。
func (s *Service) isConnToAdminUI(conn net.Conn) bool {
	if conn == nil || conn.RemoteAddr() == nil {
		return false
	}
	if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		ap := tcpAddr.AddrPort()
		return s.isAdminUIAddr(ap.Addr(), int(ap.Port()))
	}
	host, portStr, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
	if err != nil {
		return false
	}
	return s.isAdminUIAddr(ip, port)
}

type ingressAdminProtoCtxKey struct{}

type verifiedAdminDialAddrKey struct{}

var errNotAdminTarget = errors.New("dial target is not ohmynet admin listener")

// adminTokenTransport 在把请求交给带内部令牌的连接池前先校验目标地址是否指向 ohmynet 管理监听，
// 并在拨号层复核底层远端地址；普通上游直接走无令牌 regular 连接池，不会因回退路径提前关闭请求体。
const (
	adminTargetCacheTTL         = 30 * time.Second
	adminTargetNegativeCacheTTL = 5 * time.Second
	adminTargetCacheMaxEntries  = 256
)

type adminTargetCacheKey struct {
	adminAddr string
	host      string
	port      int
}

type adminTargetCacheEntry struct {
	pinnedAddr string
	isAdmin    bool
	expiresAt  time.Time
}

type adminTokenTransport struct {
	svc       *Service
	adminOnly *http.Transport
	regular   *http.Transport

	cacheMu sync.Mutex
	cache   map[adminTargetCacheKey]adminTargetCacheEntry
}

func (s *Service) newAdminTokenTransport(netMgr *netx.Manager, opts netx.HTTPClientOptions) *adminTokenTransport {
	regular := netMgr.NewReverseProxyTransport(opts)
	adminOnly := netMgr.NewReverseProxyTransport(opts)
	baseDial := adminOnly.DialContext
	adminOnly.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialAddr := addr
		if pinned, ok := ctx.Value(verifiedAdminDialAddrKey{}).(string); ok && pinned != "" {
			dialAddr = pinned
		}
		if host, portStr, splitErr := net.SplitHostPort(dialAddr); splitErr == nil {
			if port, pErr := strconv.Atoi(portStr); pErr == nil {
				cleanHost := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
				if ip, ipErr := netip.ParseAddr(cleanHost); ipErr == nil {
					if !s.isAdminUIAddr(ip, port) {
						return nil, errNotAdminTarget
					}
				}
			}
		}
		conn, err := baseDial(ctx, network, dialAddr)
		if err != nil {
			return nil, err
		}
		if !s.isConnToAdminUI(conn) {
			_ = conn.Close()
			return nil, errNotAdminTarget
		}
		return conn, nil
	}
	return &adminTokenTransport{
		svc:       s,
		adminOnly: adminOnly,
		regular:   regular,
		cache:     make(map[adminTargetCacheKey]adminTargetCacheEntry),
	}
}

func (t *adminTokenTransport) lookupCachedTarget(key adminTargetCacheKey, now time.Time) (string, bool, bool) {
	t.cacheMu.Lock()
	defer t.cacheMu.Unlock()
	entry, ok := t.cache[key]
	if !ok {
		return "", false, false
	}
	if !now.Before(entry.expiresAt) {
		delete(t.cache, key)
		return "", false, false
	}
	return entry.pinnedAddr, entry.isAdmin, true
}

func (t *adminTokenTransport) storeCachedTarget(key adminTargetCacheKey, pinnedAddr string, isAdmin bool, now time.Time) {
	t.cacheMu.Lock()
	defer t.cacheMu.Unlock()
	if len(t.cache) >= adminTargetCacheMaxEntries {
		for k, v := range t.cache {
			if !now.Before(v.expiresAt) {
				delete(t.cache, k)
			}
		}
		if len(t.cache) >= adminTargetCacheMaxEntries {
			clear(t.cache)
		}
	}
	ttl := adminTargetCacheTTL
	if !isAdmin {
		ttl = adminTargetNegativeCacheTTL
	}
	t.cache[key] = adminTargetCacheEntry{
		pinnedAddr: pinnedAddr,
		isAdmin:    isAdmin,
		expiresAt:  now.Add(ttl),
	}
}

// resolveAdminTarget 在交由 adminOnly 连接池前先判定请求目标是否为已校验的管理监听地址。
// 若目标为 IP 字面量直接比对；若为主机名则经 netx.ResolveHost 按与拨号一致的规则解析并固定拨号 IP（结果按 host:port 缓存 30s）。
func (t *adminTokenTransport) resolveAdminTarget(ctx context.Context, u *url.URL) (string, bool) {
	if u == nil || t.svc == nil {
		return "", false
	}
	adminAddr := t.svc.adminHTTPAddrValue()
	if adminAddr == "" {
		return "", false
	}
	host := strings.TrimSuffix(strings.TrimPrefix(u.Hostname(), "["), "]")
	if host == "" {
		return "", false
	}
	portStr := u.Port()
	if portStr == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			portStr = "443"
		case "http":
			portStr = "80"
		default:
			return "", false
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		return "", false
	}
	adminHost, adminPort, splitErr := parseAddrPort(adminAddr)
	if splitErr != nil || adminPort == 0 || port != adminPort {
		return "", false
	}

	cleanHost := strings.TrimSuffix(strings.ToLower(host), ".")
	now := t.svc.now()
	cacheKey := adminTargetCacheKey{adminAddr: adminAddr, host: cleanHost, port: port}
	if pinned, isAdmin, hit := t.lookupCachedTarget(cacheKey, now); hit {
		return pinned, isAdmin
	}

	if ip, ipErr := netip.ParseAddr(cleanHost); ipErr == nil {
		var localIPs []netip.Addr
		var localErr error
		if isWildcardBindHost(adminHost) && !ip.Unmap().IsLoopback() {
			localIPs, localErr = t.svc.snapshotLocalIPs()
		}
		if isAdminUIAddrWithLocalIPs(adminHost, adminPort, ip, port, localIPs) {
			pinned := net.JoinHostPort(ip.Unmap().String(), portStr)
			t.storeCachedTarget(cacheKey, pinned, true, now)
			return pinned, true
		}
		if localErr == nil {
			t.storeCachedTarget(cacheKey, "", false, now)
		}
		return "", false
	}

	var ips []netip.Addr
	if cleanHost == "localhost" {
		ips = []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}
	} else if t.svc.netMgr != nil {
		resolved, lookupErr := t.svc.netMgr.ResolveHost(ctx, cleanHost, netx.FamilyAny, 3*time.Second)
		if lookupErr != nil || len(resolved) == 0 {
			return "", false
		}
		ips = resolved
	} else {
		return "", false
	}

	needLocalIPs := isWildcardBindHost(adminHost)
	if !needLocalIPs {
		for _, ip := range ips {
			if !ip.Unmap().IsLoopback() {
				needLocalIPs = true
				break
			}
		}
	}
	var localIPs []netip.Addr
	var localErr error
	if needLocalIPs {
		localIPs, localErr = t.svc.snapshotLocalIPs()
	}

	var matched string
	for _, ip := range ips {
		ip = ip.Unmap()
		if isAdminUIAddrWithLocalIPs(adminHost, adminPort, ip, port, localIPs) {
			if matched == "" {
				matched = net.JoinHostPort(ip.String(), portStr)
			}
			continue
		}
		// 双栈本机主机名可能同时解析出不监听管理端口的本机地址（如仅绑 IPv4 时的本机 AAAA），
		// 仅当出现不属于本机的外部地址（DNS 污染/重绑定）时才拒绝注入管理令牌。
		if !ip.IsLoopback() && !addrInSlice(ip, localIPs) {
			if localErr == nil {
				t.storeCachedTarget(cacheKey, "", false, now)
			}
			return "", false
		}
	}
	isAdmin := matched != ""
	if isAdmin || localErr == nil {
		t.storeCachedTarget(cacheKey, matched, isAdmin, now)
	}
	return matched, isAdmin
}

func (t *adminTokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Header.Del(streamguard.HeaderIngressProto)
	req.Header.Del(streamguard.HeaderIngressToken)

	proto, hasProto := req.Context().Value(ingressAdminProtoCtxKey{}).(string)
	tok := t.svc.ingressProtoTokenValue()
	if hasProto && proto != "" && tok != "" {
		if pinnedAddr, ok := t.resolveAdminTarget(req.Context(), req.URL); ok {
			outCtx := context.WithValue(req.Context(), verifiedAdminDialAddrKey{}, pinnedAddr)
			out := req.Clone(outCtx)
			out.Header.Set(streamguard.HeaderIngressProto, proto)
			out.Header.Set(streamguard.HeaderIngressToken, tok)
			resp, err := t.adminOnly.RoundTrip(out)
			if err == nil || !errors.Is(err, errNotAdminTarget) {
				return resp, err
			}
			// 仅在无请求体或可通过 GetBody 重建请求体时才允许回退，避免读取已被关闭的 Body。
			if req.Body != nil && req.Body != http.NoBody {
				if req.GetBody == nil {
					return nil, err
				}
				rebuilt, rbErr := req.GetBody()
				if rbErr != nil {
					return nil, err
				}
				req = req.Clone(req.Context())
				req.Body = rebuilt
			}
		}
	}
	return t.regular.RoundTrip(req)
}

func (t *adminTokenTransport) CloseIdleConnections() {
	if t == nil {
		return
	}
	if t.adminOnly != nil {
		t.adminOnly.CloseIdleConnections()
	}
	if t.regular != nil {
		t.regular.CloseIdleConnections()
	}
}

// wrapAdminUIGuardTransport 为未开启 allow_admin_ui 的路由包裹拨号期管理界面保护：
// 防止上游域名在保存时解析失败或 DNS 变更后绕过管理界面保护。
func (s *Service) wrapAdminUIGuardTransport(tr *http.Transport) *http.Transport {
	baseDial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if host, portStr, splitErr := net.SplitHostPort(addr); splitErr == nil {
			if port, pErr := strconv.Atoi(portStr); pErr == nil {
				cleanHost := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
				if ip, ipErr := netip.ParseAddr(cleanHost); ipErr == nil {
					if s.isAdminUIAddr(ip, port) {
						return nil, ErrAdminUIProtected
					}
				}
			}
		}
		conn, err := baseDial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if s.isConnToAdminUI(conn) {
			_ = conn.Close()
			return nil, ErrAdminUIProtected
		}
		return conn, nil
	}
	return tr
}
