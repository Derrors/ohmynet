package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	// FaviconProviderOff 默认关闭网站图标代理，绝不向第三方泄露访问过的域名（M2b §3.2）。
	FaviconProviderOff = "off"
	// FaviconProviderFaviconIM 通过 favicon.im 后端代理获取图标。
	FaviconProviderFaviconIM = "faviconim"
	// FaviconProviderGoogle 通过 Google s2 后端代理获取图标。
	FaviconProviderGoogle = "google"

	defaultFaviconIMBaseURL     = "https://favicon.im"
	defaultFaviconGoogleBaseURL = "https://www.google.com/s2/favicons"

	faviconCacheSubdir         = "favicons"
	faviconMaxBodyBytes        = 64 * 1024 // 单图标上限 64 KiB
	faviconDefaultCacheTTL     = 7 * 24 * time.Hour
	faviconDefaultMaxCacheSize = 50 * 1024 * 1024 // 磁盘缓存总量上限 50 MiB
	faviconDefaultFailCooldown = 10 * time.Minute
	faviconDefaultRatePerMin   = 60
	faviconHTTPTimeout         = 5 * time.Second
)

var (
	// ErrFaviconDisabled 表示网站图标代理当前处于关闭状态。
	ErrFaviconDisabled = errors.New("favicon proxy is disabled")
	// ErrFaviconInvalidDomain 表示传入的域名不合法或属于本地/IP 地址，禁止发往第三方。
	ErrFaviconInvalidDomain = errors.New("invalid domain for favicon lookup")
	// ErrFaviconRateLimited 表示超过每分钟上游抓取速率限制。
	ErrFaviconRateLimited = errors.New("favicon proxy rate limit exceeded")
	// ErrFaviconUpstream 表示上游服务商返回失败、非图片或超限响应。
	ErrFaviconUpstream = errors.New("favicon upstream fetch failed")
)

// FaviconRateLimitError 携带按滑动窗口计算的精确退避秒数（M6）。
type FaviconRateLimitError struct {
	RetryAfterSeconds int
}

func (e *FaviconRateLimitError) Error() string { return ErrFaviconRateLimited.Error() }
func (e *FaviconRateLimitError) Unwrap() error { return ErrFaviconRateLimited }

// allowedFaviconContentTypes 仅允许常见位图与 ico 图标类型，显式拒绝 SVG 等脚本化图片格式（S3）。
var allowedFaviconContentTypes = map[string]bool{
	"image/png":                true,
	"image/x-icon":             true,
	"image/vnd.microsoft.icon": true,
	"image/jpeg":               true,
	"image/gif":                true,
	"image/webp":               true,
	"image/bmp":                true,
	"image/avif":               true,
}

func isAllowedFaviconContentType(mediaType string) bool {
	return allowedFaviconContentTypes[strings.ToLower(strings.TrimSpace(mediaType))]
}

// FaviconConfigView 返回给已登录用户（含 viewer）的只读网站图标配置视图（零出网）。
type FaviconConfigView struct {
	Enabled  bool   `json:"enabled"`
	Provider string `json:"provider"`
}

// FaviconResult 为后端代理返回的图片字节与规范化 Content-Type。
type FaviconResult struct {
	Data        []byte
	ContentType string
	FromCache   bool
}

// FaviconProxyOptions 配置网站图标代理（零值均采用 M2b §3.2 规定的生产默认值）。
type FaviconProxyOptions struct {
	CacheDir        string
	NetMgr          *netx.Manager
	Now             func() time.Time
	CacheTTL        time.Duration
	MaxCacheBytes   int64
	FailCooldown    time.Duration
	MaxReqPerMinute int
	FaviconIMBase   string
	GoogleBase      string
}

type faviconCacheMeta struct {
	ContentType string `json:"content_type"`
	CachedAt    int64  `json:"cached_at_unix"`
}

type faviconInflight struct {
	done chan struct{}
	res  *FaviconResult
	err  error
}

type faviconProxy struct {
	cacheDir      string
	netMgr        *netx.Manager
	now           func() time.Time
	cacheTTL      time.Duration
	maxCacheBytes int64
	failCooldown  time.Duration
	maxReqPerMin  int
	faviconIMBase string
	googleBase    string

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu       sync.Mutex
	closed   bool
	failed   map[string]time.Time
	rateHits []time.Time
	inflight map[string]*faviconInflight
	diskMu   sync.Mutex

	// beforeFinishHook 仅供同包测试在关闭 call.done 与 wg.Done 之前阻塞抓取协程，确定性验证 Stop 等待逻辑。
	beforeFinishHook func()
	// onInflightJoinHook 仅供同包测试在第二个调用方挂入已有单飞请求后发出确定性同步信号，替代固定 sleep。
	onInflightJoinHook func()
}

func newFaviconProxy(opts FaviconProxyOptions) *faviconProxy {
	netMgr := opts.NetMgr
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{})
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	ttl := opts.CacheTTL
	if ttl <= 0 {
		ttl = faviconDefaultCacheTTL
	}
	maxCache := opts.MaxCacheBytes
	if maxCache <= 0 {
		maxCache = faviconDefaultMaxCacheSize
	}
	cooldown := opts.FailCooldown
	if cooldown <= 0 {
		cooldown = faviconDefaultFailCooldown
	}
	rateLimit := opts.MaxReqPerMinute
	if rateLimit <= 0 {
		rateLimit = faviconDefaultRatePerMin
	}
	fimBase := strings.TrimRight(strings.TrimSpace(opts.FaviconIMBase), "/")
	if fimBase == "" {
		fimBase = defaultFaviconIMBaseURL
	}
	gBase := strings.TrimRight(strings.TrimSpace(opts.GoogleBase), "/")
	if gBase == "" {
		gBase = defaultFaviconGoogleBaseURL
	}
	pCtx, pCancel := context.WithCancel(context.Background())
	return &faviconProxy{
		cacheDir:      strings.TrimSpace(opts.CacheDir),
		netMgr:        netMgr,
		now:           nowFn,
		cacheTTL:      ttl,
		maxCacheBytes: maxCache,
		failCooldown:  cooldown,
		maxReqPerMin:  rateLimit,
		faviconIMBase: fimBase,
		googleBase:    gBase,
		ctx:           pCtx,
		cancel:        pCancel,
		failed:        make(map[string]time.Time),
		inflight:      make(map[string]*faviconInflight),
	}
}

// Stop 取消全部在途上游图标抓取并等待后台协程退出（可安全重复调用）。
func (p *faviconProxy) Stop() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()

	p.cancel()
	p.wg.Wait()
}

// normalizeFaviconDomain 严格校验域名：拒绝 IP 字面量、URL/路径、单标签主机、
// 全数字尾标签（如 192.168.1、127.1）及局域网/基础设施保留后缀（.local/.lan/.arpa/.internal/.localhost/.localdomain）。
// IDN 需由调用方先行转为 punycode（xn--...）后再请求。
func normalizeFaviconDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimSuffix(d, ".")
	if d == "" || len(d) > 253 {
		return "", ErrFaviconInvalidDomain
	}
	if strings.ContainsAny(d, "/\\:@?# \t\r\n") {
		return "", ErrFaviconInvalidDomain
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", ErrFaviconInvalidDomain
	}
	if !strings.Contains(d, ".") {
		return "", ErrFaviconInvalidDomain
	}
	for _, suffix := range []string{".local", ".lan", ".arpa", ".internal", ".localhost", ".localdomain"} {
		if strings.HasSuffix(d, suffix) {
			return "", ErrFaviconInvalidDomain
		}
	}
	labels := strings.Split(d, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", ErrFaviconInvalidDomain
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", ErrFaviconInvalidDomain
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !valid {
				return "", ErrFaviconInvalidDomain
			}
		}
	}
	// 拒绝最后一段全为数字的主机名（避免 192.168.1、127.1 等简写/不完整内网地址泄露给第三方，S2）。
	lastLabel := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(lastLabel); i++ {
		if lastLabel[i] < '0' || lastLabel[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", ErrFaviconInvalidDomain
	}
	return d, nil
}

// ClearCache 清空磁盘缓存目录与内存失败冷却表（关闭 favicon 代理时调用，S1）。
func (p *faviconProxy) ClearCache() {
	p.mu.Lock()
	clear(p.failed)
	p.mu.Unlock()

	if p.cacheDir == "" {
		return
	}
	p.diskMu.Lock()
	defer p.diskMu.Unlock()
	entries, err := os.ReadDir(p.cacheDir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		_ = os.Remove(filepath.Join(p.cacheDir, ent.Name()))
	}
}

func (p *faviconProxy) Fetch(ctx context.Context, provider, rawDomain string) (*FaviconResult, error) {
	prov := strings.ToLower(strings.TrimSpace(provider))
	if prov == "" || prov == FaviconProviderOff {
		return nil, ErrFaviconDisabled
	}
	if prov != FaviconProviderFaviconIM && prov != FaviconProviderGoogle {
		return nil, ErrFaviconDisabled
	}

	domain, err := normalizeFaviconDomain(rawDomain)
	if err != nil {
		return nil, err
	}

	// 1. 优先命中磁盘缓存（不消耗上游速率配额）
	if cached, ok := p.readDiskCache(prov, domain); ok {
		return cached, nil
	}

	cacheKey := prov + ":" + domain

	// 2. 合并同域名的并发上游抓取，并检查失败冷却
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, context.Canceled
	}
	if until, cooling := p.failed[cacheKey]; cooling {
		if p.now().Before(until) {
			p.mu.Unlock()
			return nil, fmt.Errorf("%w: domain in failure cooldown", ErrFaviconUpstream)
		}
		delete(p.failed, cacheKey)
	}
	if call, exists := p.inflight[cacheKey]; exists {
		hook := p.onInflightJoinHook
		p.mu.Unlock()
		if hook != nil {
			hook()
		}
		select {
		case <-call.done:
			return call.res, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return nil, err
	}

	// 3. 校验每分钟上游请求速率上限（顺带清理过期失败冷却项）
	if retryAfterSec, allowed := p.allowUpstreamRateLocked(); !allowed {
		p.mu.Unlock()
		return nil, &FaviconRateLimitError{RetryAfterSeconds: retryAfterSec}
	}

	call := &faviconInflight{done: make(chan struct{})}
	p.inflight[cacheKey] = call
	p.wg.Add(1)
	p.mu.Unlock()

	// 合并抓取运行在独立子上下文（派生自 faviconProxy 生命周期上下文而非首个调用方 ctx），
	// 防止首个调用方取消连带中断其余等待者或错误写入失败冷却。
	go func() {
		defer p.wg.Done()
		defer close(call.done)

		fetchCtx, fetchCancel := context.WithTimeout(p.ctx, faviconHTTPTimeout)
		defer fetchCancel()

		res, fetchErr := p.fetchFromUpstream(fetchCtx, prov, domain)

		p.mu.Lock()
		delete(p.inflight, cacheKey)
		if fetchErr != nil && !errors.Is(fetchErr, context.Canceled) {
			p.failed[cacheKey] = p.now().Add(p.failCooldown)
		}
		p.mu.Unlock()

		if fetchErr == nil && res != nil {
			p.writeDiskCache(prov, domain, res.Data, res.ContentType)
		}

		call.res = res
		call.err = fetchErr
		if hook := p.beforeFinishHook; hook != nil {
			hook()
		}
	}()

	select {
	case <-call.done:
		return call.res, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *faviconProxy) allowUpstreamRateLocked() (retryAfterSec int, allowed bool) {
	now := p.now()
	// 顺带清理过期的失败冷却表，避免长期运行堆积旧域名条目（S4）。
	for k, until := range p.failed {
		if !now.Before(until) {
			delete(p.failed, k)
		}
	}
	cutoff := now.Add(-time.Minute)
	kept := p.rateHits[:0]
	for _, ts := range p.rateHits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	p.rateHits = kept
	if len(p.rateHits) >= p.maxReqPerMin {
		retrySec := 60
		if len(p.rateHits) > 0 {
			rem := p.rateHits[0].Add(time.Minute).Sub(now)
			if sec := int(math.Ceil(rem.Seconds())); sec > 0 && sec <= 60 {
				retrySec = sec
			} else if sec <= 0 {
				retrySec = 1
			}
		}
		return retrySec, false
	}
	p.rateHits = append(p.rateHits, now)
	return 0, true
}

func (p *faviconProxy) upstreamURL(provider, domain string) string {
	switch provider {
	case FaviconProviderGoogle:
		return p.googleBase + "?domain=" + url.QueryEscape(domain) + "&sz=128"
	default: // FaviconProviderFaviconIM
		return p.faviconIMBase + "/" + url.PathEscape(domain) + "?larger=true"
	}
}

func (p *faviconProxy) fetchFromUpstream(ctx context.Context, provider, domain string) (*FaviconResult, error) {
	targetURL := p.upstreamURL(provider, domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: build request: %w", ErrFaviconUpstream, err)
	}
	req.Header.Set("Accept", "image/png,image/x-icon,image/vnd.microsoft.icon,image/webp,image/jpeg,image/gif,image/avif,*/*;q=0.1")

	// 严格经由 netx 客户端出网且禁用重定向（M2b §3.2）
	client := p.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:         faviconHTTPTimeout,
		DisableRedirect: true,
	})
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: request failed: %w", ErrFaviconUpstream, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: upstream returned HTTP %d", ErrFaviconUpstream, resp.StatusCode)
	}

	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || !isAllowedFaviconContentType(mediaType) {
		return nil, fmt.Errorf("%w: unsupported content-type %q", ErrFaviconUpstream, resp.Header.Get("Content-Type"))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, faviconMaxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read body: %w", ErrFaviconUpstream, err)
	}
	if len(body) == 0 {
		return nil, fmt.Errorf("%w: empty favicon body", ErrFaviconUpstream)
	}
	if len(body) > faviconMaxBodyBytes {
		return nil, fmt.Errorf("%w: favicon exceeds %d bytes limit", ErrFaviconUpstream, faviconMaxBodyBytes)
	}
	// 防止恶意/错误上游以位图头返回 HTML 或 XML/SVG 文档（S3）
	sniffed := strings.ToLower(http.DetectContentType(body))
	if strings.HasPrefix(sniffed, "text/html") || strings.HasPrefix(sniffed, "text/xml") || strings.HasPrefix(sniffed, "application/xml") {
		return nil, fmt.Errorf("%w: response body sniffed as %s", ErrFaviconUpstream, sniffed)
	}
	trimmedHead := strings.ToLower(strings.TrimSpace(string(body[:min(len(body), 512)])))
	if strings.Contains(trimmedHead, "<svg") {
		return nil, fmt.Errorf("%w: response body contains SVG markup", ErrFaviconUpstream)
	}

	return &FaviconResult{
		Data:        body,
		ContentType: strings.ToLower(mediaType),
		FromCache:   false,
	}, nil
}

func faviconCacheStem(provider, domain string) string {
	sum := sha256.Sum256([]byte(provider + "\x00" + domain))
	return provider + "-" + hex.EncodeToString(sum[:16])
}

func (p *faviconProxy) readDiskCache(provider, domain string) (*FaviconResult, bool) {
	if p.cacheDir == "" {
		return nil, false
	}
	stem := faviconCacheStem(provider, domain)
	binPath := filepath.Join(p.cacheDir, stem+".bin")
	metaPath := filepath.Join(p.cacheDir, stem+".meta")

	p.diskMu.Lock()
	defer p.diskMu.Unlock()

	rawMeta, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, false
	}
	var meta faviconCacheMeta
	if err := json.Unmarshal(rawMeta, &meta); err != nil {
		return nil, false
	}
	cachedAt := time.Unix(meta.CachedAt, 0)
	if p.now().Sub(cachedAt) > p.cacheTTL {
		_ = os.Remove(binPath)
		_ = os.Remove(metaPath)
		return nil, false
	}
	if !isAllowedFaviconContentType(meta.ContentType) {
		return nil, false
	}
	data, err := os.ReadFile(binPath)
	if err != nil || len(data) == 0 || len(data) > faviconMaxBodyBytes {
		return nil, false
	}
	return &FaviconResult{
		Data:        data,
		ContentType: meta.ContentType,
		FromCache:   true,
	}, true
}

func (p *faviconProxy) writeDiskCache(provider, domain string, data []byte, contentType string) {
	if p.cacheDir == "" || len(data) == 0 || len(data) > faviconMaxBodyBytes {
		return
	}
	p.diskMu.Lock()
	defer p.diskMu.Unlock()

	if err := os.MkdirAll(p.cacheDir, 0o700); err != nil {
		return
	}
	stem := faviconCacheStem(provider, domain)
	binPath := filepath.Join(p.cacheDir, stem+".bin")
	metaPath := filepath.Join(p.cacheDir, stem+".meta")

	metaBytes, err := json.Marshal(faviconCacheMeta{
		ContentType: contentType,
		CachedAt:    p.now().Unix(),
	})
	if err != nil {
		return
	}
	if err := atomicWriteFile(binPath, data); err != nil {
		return
	}
	if err := atomicWriteFile(metaPath, metaBytes); err != nil {
		_ = os.Remove(binPath)
		return
	}
	p.pruneDiskCacheLocked()
}

func atomicWriteFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".fav-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (p *faviconProxy) pruneDiskCacheLocked() {
	entries, err := os.ReadDir(p.cacheDir)
	if err != nil {
		return
	}
	type cacheItem struct {
		stem     string
		size     int64
		cachedAt time.Time
	}
	byStem := make(map[string]*cacheItem)
	var totalBytes int64
	now := p.now()

	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		var stem string
		switch {
		case strings.HasSuffix(name, ".bin"):
			stem = strings.TrimSuffix(name, ".bin")
		case strings.HasSuffix(name, ".meta"):
			stem = strings.TrimSuffix(name, ".meta")
		default:
			continue
		}
		info, err := ent.Info()
		if err != nil {
			continue
		}
		it, ok := byStem[stem]
		if !ok {
			it = &cacheItem{stem: stem, cachedAt: info.ModTime()}
			byStem[stem] = it
		}
		it.size += info.Size()
		totalBytes += info.Size()
		if strings.HasSuffix(name, ".meta") {
			if raw, rErr := os.ReadFile(filepath.Join(p.cacheDir, name)); rErr == nil {
				var m faviconCacheMeta
				if json.Unmarshal(raw, &m) == nil && m.CachedAt > 0 {
					it.cachedAt = time.Unix(m.CachedAt, 0)
				}
			}
		}
	}

	// 先清理过期项，再按最旧时间淘汰直到总大小 <= maxCacheBytes
	active := make([]*cacheItem, 0, len(byStem))
	for _, it := range byStem {
		if now.Sub(it.cachedAt) > p.cacheTTL {
			_ = os.Remove(filepath.Join(p.cacheDir, it.stem+".bin"))
			_ = os.Remove(filepath.Join(p.cacheDir, it.stem+".meta"))
			totalBytes -= it.size
			continue
		}
		active = append(active, it)
	}
	if totalBytes <= p.maxCacheBytes {
		return
	}
	sort.Slice(active, func(i, j int) bool {
		if !active[i].cachedAt.Equal(active[j].cachedAt) {
			return active[i].cachedAt.Before(active[j].cachedAt)
		}
		return active[i].stem < active[j].stem
	})
	for _, it := range active {
		if totalBytes <= p.maxCacheBytes {
			break
		}
		_ = os.Remove(filepath.Join(p.cacheDir, it.stem+".bin"))
		_ = os.Remove(filepath.Join(p.cacheDir, it.stem+".meta"))
		totalBytes -= it.size
	}
}
