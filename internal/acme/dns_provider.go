package acme

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/go-acme/lego/v4/challenge/dns01"
)

const (
	defaultPropagationTimeout = 120 * time.Second
	defaultPollingInterval    = 3 * time.Second
	defaultChallengeTTL       = 60
)

func init() {
	// M3a §3.2：lego v4 的 dns01.GetChallengeInfo 在未设置 LEGO_DISABLE_CNAME_SUPPORT=true 时
	// 会硬编码调用内部未绑定源地址的 dnsQuery 追踪 _acme-challenge 的 CNAME，可能被宿主机 TUN 劫持。
	// 关闭 CNAME 跟随可从根源消除 lego 自身的未绑定 DNS 查询。
	_ = os.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
}

// ensureLegoCNAMEDisabled 在每次发起 ACME 挑战前再次确保 LEGO_DISABLE_CNAME_SUPPORT=true，
// 防止同进程测试或外部代码修改环境变量导致未绑定 CNAME 查询复活。
func ensureLegoCNAMEDisabled() {
	if os.Getenv("LEGO_DISABLE_CNAME_SUPPORT") != "true" {
		_ = os.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	}
}

// dns01ChallengeProvider 桥接 lego 的 challenge.Provider 与 ohmynet 的 TXTProvider + netx 传播检查。
type dns01ChallengeProvider struct {
	ctx                context.Context
	app                core.App
	netMgr             *netx.Manager
	txtProv            provider.TXTProvider
	providerID         string
	providerType       string
	certID             string
	authNSOverride     string
	nsPortFn           func(nsHost string) string // 仅 package 内部单元测试覆盖权威 NS 端口（生产始终为 "53"）
	propagationTimeout time.Duration
	pollingInterval    time.Duration
	logger             *slog.Logger

	mu        sync.Mutex
	presented map[string]string // fqdn + "|" + value -> zone
}

func newDNS01ChallengeProvider(
	ctx context.Context,
	app core.App,
	netMgr *netx.Manager,
	txtProv provider.TXTProvider,
	providerID, providerType, certID, authNSOverride string,
	timeout, interval time.Duration,
	logger *slog.Logger,
) *dns01ChallengeProvider {
	if timeout <= 0 {
		timeout = defaultPropagationTimeout
	}
	if interval <= 0 {
		interval = defaultPollingInterval
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &dns01ChallengeProvider{
		ctx:                ctx,
		app:                app,
		netMgr:             netMgr,
		txtProv:            txtProv,
		providerID:         providerID,
		providerType:       providerType,
		certID:             certID,
		authNSOverride:     strings.TrimSpace(authNSOverride),
		propagationTimeout: timeout,
		pollingInterval:    interval,
		logger:             logger,
		presented:          make(map[string]string),
	}
}

// Timeout 实现 lego challenge.ProviderTimeout 接口，控制传播轮询间隔与超时。
func (p *dns01ChallengeProvider) Timeout() (timeout, interval time.Duration) {
	return p.propagationTimeout, p.pollingInterval
}

// Present 在下发 TXT 记录前先持久化到 acme_pending_txt，再调用 AddTXT（按值新增，绝不覆盖同 FQDN 其他值）。
func (p *dns01ChallengeProvider) Present(domain, _ /*token*/, keyAuth string) error {
	base := normalizeChallengeBaseDomain(domain)
	fqdn := "_acme-challenge." + base
	value := computeChallengeTXTValue(keyAuth)

	zone, err := discoverZoneForDomain(p.ctx, base, p.providerType, p.authNSOverride, p.netMgr)
	if err != nil {
		return fmt.Errorf("discover DNS zone for %s: %w", domain, err)
	}

	// 先持久化待清理记录，确保即使进程在下发途中崩溃，重启后也能补清。
	if err := savePendingTXT(p.app, p.providerID, zone, fqdn, value, p.certID); err != nil {
		return fmt.Errorf("persist pending ACME TXT record: %w", err)
	}

	if err := p.txtProv.AddTXT(p.ctx, zone, fqdn, value, defaultChallengeTTL); err != nil {
		// 尽力回滚本次写入；仅当确认远端清理成功时移除待清理记录，否则保留供重启补清。
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if remErr := p.txtProv.RemoveTXT(cleanupCtx, zone, fqdn, value); remErr == nil {
			_ = deletePendingTXT(p.app, p.providerID, fqdn, value)
		}
		return fmt.Errorf("add ACME TXT record %s: %w", fqdn, err)
	}

	p.mu.Lock()
	p.presented[fqdn+"|"+value] = zone
	p.mu.Unlock()
	return nil
}

// CleanUp 按值删除对应的 TXT 记录，仅删除成功后才从 acme_pending_txt 移除记录。
func (p *dns01ChallengeProvider) CleanUp(domain, _ /*token*/, keyAuth string) error {
	base := normalizeChallengeBaseDomain(domain)
	fqdn := "_acme-challenge." + base
	value := computeChallengeTXTValue(keyAuth)

	p.mu.Lock()
	zone := p.presented[fqdn+"|"+value]
	delete(p.presented, fqdn+"|"+value)
	p.mu.Unlock()

	if zone == "" {
		if z, ok := lookupPendingTXTZone(p.app, p.providerID, fqdn, value); ok {
			zone = z
		} else {
			zone, _ = discoverZoneForDomain(context.Background(), base, p.providerType, p.authNSOverride, p.netMgr)
		}
	}
	if zone == "" {
		return fmt.Errorf("cannot determine DNS zone to clean up %s", fqdn)
	}

	cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := p.txtProv.RemoveTXT(cleanupCtx, zone, fqdn, value); err != nil {
		return fmt.Errorf("remove ACME TXT record %s: %w", fqdn, err)
	}
	_ = deletePendingTXT(p.app, p.providerID, fqdn, value)
	return nil
}

// PreCheck 供 dns01.WrapPreCheck 使用：完全替代 lego 默认传播检查，绝不调用 lego 内置 precheck 回调。
// 通过 netx.Resolver 向 zone 的全部权威 NS 发起绑定源地址的 TXT 查询，所有权威 NS 均返回期望值方可通过。
// M7：若 ctx 已取消或超时，返回 (true, ctx.Err()) 使 lego wait.For 立即停止轮询。
func (p *dns01ChallengeProvider) PreCheck(domain, fqdn, value string, _ dns01.PreCheckFunc) (bool, error) {
	if err := p.ctx.Err(); err != nil {
		return true, err
	}
	cleanFQDN := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	wantVal := provider.NormalizeTXTValue(value)
	if cleanFQDN == "" || wantVal == "" {
		return true, fmt.Errorf("invalid ACME precheck target fqdn=%q", fqdn)
	}

	// S7：单次 NS 探测使用 2.5s 超时避免黑洞 IP 拖慢轮询，并在无全局 IPv6 出口时跳过非回环 IPv6 NS IP
	resolver := p.netMgr.Resolver(2500 * time.Millisecond)
	if p.authNSOverride != "" {
		vals, err := resolver.LookupTXTAtServer(p.ctx, p.authNSOverride, cleanFQDN)
		if p.ctx.Err() != nil {
			return true, p.ctx.Err()
		}
		if err != nil {
			return false, nil
		}
		return txtValuesContain(vals, wantVal), nil
	}

	base := normalizeChallengeBaseDomain(domain)
	zone, nsHosts, err := discoverZoneAndNS(p.ctx, base, resolver)
	if p.ctx.Err() != nil {
		return true, p.ctx.Err()
	}
	if err != nil || len(nsHosts) == 0 {
		p.logger.Debug("acme precheck waiting for authoritative NS lookup", "domain", domain, "zone", zone, "error", err)
		return false, nil
	}

	hasV6 := p.netMgr.HasIPv6Source()
	for _, nsHost := range nsHosts {
		if p.ctx.Err() != nil {
			return true, p.ctx.Err()
		}
		ips, ipErr := resolver.LookupIP(p.ctx, nsHost, netx.FamilyAny)
		if p.ctx.Err() != nil {
			return true, p.ctx.Err()
		}
		if ipErr != nil || len(ips) == 0 {
			p.logger.Debug("acme precheck failed to resolve NS IP", "ns", nsHost, "error", ipErr)
			return false, nil
		}
		nsMatched := false
		for _, ip := range ips {
			if p.ctx.Err() != nil {
				return true, p.ctx.Err()
			}
			// S7：本机无 IPv6 出口源地址时，跳过非回环 IPv6 NS IP 以免白等超时
			if ip.Is6() && !ip.IsLoopback() && !hasV6 {
				continue
			}
			port := "53"
			if p.nsPortFn != nil {
				if customPort := p.nsPortFn(nsHost); customPort != "" {
					port = customPort
				}
			}
			serverAddr := net.JoinHostPort(ip.String(), port)
			vals, qErr := resolver.LookupTXTAtServer(p.ctx, serverAddr, cleanFQDN)
			if p.ctx.Err() != nil {
				return true, p.ctx.Err()
			}
			if qErr != nil {
				continue
			}
			if txtValuesContain(vals, wantVal) {
				nsMatched = true
				break
			}
			// 该 NS 已成功响应但尚未包含目标 TXT，直接等待下一轮轮询
			return false, nil
		}
		if !nsMatched {
			return false, nil
		}
	}
	return true, nil
}

func normalizeChallengeBaseDomain(domain string) string {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	return strings.TrimPrefix(d, "*.")
}

func computeChallengeTXTValue(keyAuth string) string {
	sum := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func txtValuesContain(vals []string, want string) bool {
	for _, v := range vals {
		if provider.NormalizeTXTValue(v) == want {
			return true
		}
	}
	return false
}

// discoverZoneForDomain 逐级向上查找主域名 zone。
// 生产环境通过 netx.Resolver.LookupNS 查询权威 NS；隔离测试（authNSOverride 非空或 fake provider）回退为二级注册后缀。
func discoverZoneForDomain(ctx context.Context, baseDomain, providerType, authNSOverride string, netMgr *netx.Manager) (string, error) {
	base := normalizeChallengeBaseDomain(baseDomain)
	labels := strings.Split(base, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("domain %q has fewer than two labels", baseDomain)
	}

	// 隔离测试模式（如 Pebble + challtestsrv）不依赖公网 NS 查询
	if authNSOverride == "" && netMgr != nil && providerType != provider.TypeFake {
		if zone, _, err := discoverZoneAndNS(ctx, base, netMgr.Resolver(5*time.Second)); err == nil && zone != "" {
			return zone, nil
		}
	}
	return strings.Join(labels[len(labels)-2:], "."), nil
}

// discoverZoneAndNS 从最具体子域名逐级向上查询 netx.Resolver.LookupNS，返回首个存在权威 NS 的 zone 及其 NS 列表。
func discoverZoneAndNS(ctx context.Context, baseDomain string, resolver *netx.Resolver) (string, []string, error) {
	if resolver == nil {
		return "", nil, fmt.Errorf("netx resolver is nil")
	}
	base := normalizeChallengeBaseDomain(baseDomain)
	labels := strings.Split(base, ".")
	if len(labels) < 2 {
		return "", nil, fmt.Errorf("domain %q has fewer than two labels", baseDomain)
	}
	var lastErr error
	for i := 0; i <= len(labels)-2; i++ {
		candidate := strings.Join(labels[i:], ".")
		ns, err := resolver.LookupNS(ctx, candidate)
		if err == nil && len(ns) > 0 {
			return candidate, ns, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return "", nil, lastErr
	}
	return "", nil, fmt.Errorf("no authoritative NS found for %q", baseDomain)
}

func savePendingTXT(app core.App, providerID, zone, fqdn, value, certID string) error {
	if app == nil {
		return nil
	}
	col, err := app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
	if err != nil {
		return err
	}
	var existing []*core.Record
	err = app.RecordQuery(col).
		Where(dbx.HashExp{
			"provider": providerID,
			"fqdn":     fqdn,
			"value":    value,
		}).
		Limit(1).
		All(&existing)
	if err == nil && len(existing) > 0 {
		return nil
	}
	rec := core.NewRecord(col)
	rec.Set("provider", providerID)
	rec.Set("zone", zone)
	rec.Set("fqdn", fqdn)
	rec.Set("value", value)
	rec.Set("cert_id", certID)
	return app.Save(rec)
}

func deletePendingTXT(app core.App, providerID, fqdn, value string) error {
	if app == nil {
		return nil
	}
	col, err := app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
	if err != nil {
		return err
	}
	var recs []*core.Record
	if err := app.RecordQuery(col).
		Where(dbx.HashExp{
			"provider": providerID,
			"fqdn":     fqdn,
			"value":    value,
		}).
		All(&recs); err != nil {
		return err
	}
	for _, r := range recs {
		_ = app.Delete(r)
	}
	return nil
}

func lookupPendingTXTZone(app core.App, providerID, fqdn, value string) (string, bool) {
	if app == nil {
		return "", false
	}
	col, err := app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
	if err != nil {
		return "", false
	}
	var recs []*core.Record
	if err := app.RecordQuery(col).
		Where(dbx.HashExp{
			"provider": providerID,
			"fqdn":     fqdn,
			"value":    value,
		}).
		Limit(1).
		All(&recs); err != nil || len(recs) == 0 {
		return "", false
	}
	return recs[0].GetString("zone"), true
}
