package proxy

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/mihomo"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// /sub/ 有界每 IP 失败限速器（每 IP 每分钟最多 10 次失败，超出后返回 429 持续 10 分钟，键数上限 4096）
// -----------------------------------------------------------------------------

type subFailEntry struct {
	fails       []time.Time
	bannedUntil time.Time
	lastSeen    time.Time
}

type subFailRateLimiter struct {
	mu      sync.Mutex
	maxKeys int
	entries map[string]*subFailEntry
}

func newSubFailRateLimiter(maxKeys int) *subFailRateLimiter {
	if maxKeys <= 0 {
		maxKeys = subRateLimiterMaxKeys
	}
	return &subFailRateLimiter{
		maxKeys: maxKeys,
		entries: make(map[string]*subFailEntry),
	}
}

func (l *subFailRateLimiter) keyCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// normalizeSubRateLimitKey 将来源 IP 规范化为限速键：
//   - IPv4-mapped IPv6（::ffff:a.b.c.d）还原为 IPv4；
//   - IPv6 统一按 /64 前缀计键，防止同一 /64 子网用不同主机地址灌满 4096 键表；
//   - 非法/空地址回退原串。
func normalizeSubRateLimitKey(rawIP string) string {
	trimmed := strings.TrimSpace(rawIP)
	if trimmed == "" {
		return "unknown"
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return trimmed
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

func (l *subFailRateLimiter) isBanned(ip string, now time.Time) (bool, int) {
	key := normalizeSubRateLimitKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	ent, ok := l.entries[key]
	if !ok {
		return false, 0
	}
	if now.Before(ent.bannedUntil) {
		ent.lastSeen = now
		rem := int(math.Ceil(ent.bannedUntil.Sub(now).Seconds()))
		if rem < 1 {
			rem = 1
		}
		return true, rem
	}
	return false, 0
}

func (l *subFailRateLimiter) recordFailure(ip string, now time.Time) (bool, int) {
	key := normalizeSubRateLimitKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()

	ent, exists := l.entries[key]
	if !exists {
		if len(l.entries) >= l.maxKeys {
			l.evictLocked(now)
		}
		// 若全部 maxKeys 槽位均被处于封禁期内的条目占满，则绝不淘汰活跃封禁条目，
		// 直接跳过插入新键以同时保证内存上界与封禁不被绕过。
		if len(l.entries) >= l.maxKeys {
			return false, 0
		}
		ent = &subFailEntry{}
		l.entries[key] = ent
	}

	ent.lastSeen = now
	if now.Before(ent.bannedUntil) {
		rem := int(math.Ceil(ent.bannedUntil.Sub(now).Seconds()))
		if rem < 1 {
			rem = 1
		}
		return true, rem
	}

	cutoff := now.Add(-subFailWindow)
	keepFrom := 0
	for keepFrom < len(ent.fails) && !ent.fails[keepFrom].After(cutoff) {
		keepFrom++
	}
	ent.fails = append(ent.fails[keepFrom:], now)

	if len(ent.fails) > subMaxFailsPerIPPerMin {
		ent.bannedUntil = now.Add(subBanDuration)
		ent.fails = nil
		return true, int(subBanDuration.Seconds())
	}
	return false, 0
}

func (l *subFailRateLimiter) evictLocked(now time.Time) {
	cutoff := now.Add(-subFailWindow)
	for k, ent := range l.entries {
		if !now.Before(ent.bannedUntil) && ent.lastSeen.Before(cutoff) {
			delete(l.entries, k)
		}
	}
	// 仅从非封禁条目中按最久未活跃顺序淘汰，仍在封禁期（now < bannedUntil）的条目绝不参与淘汰。
	for len(l.entries) >= l.maxKeys {
		var oldestKey string
		var oldestSeen time.Time
		found := false
		for k, ent := range l.entries {
			if now.Before(ent.bannedUntil) {
				continue
			}
			if !found || ent.lastSeen.Before(oldestSeen) {
				oldestKey = k
				oldestSeen = ent.lastSeen
				found = true
			}
		}
		if !found {
			break
		}
		delete(l.entries, oldestKey)
	}
}

// SubRateLimiterKeyCount 返回当前 /sub/ 失败限速器的键数（供测试验证键数上限）。
func (s *Service) SubRateLimiterKeyCount() int {
	if s.subLimit == nil {
		return 0
	}
	return s.subLimit.keyCount()
}

// SetSubPanicHookForTest 仅供内部单测注入 /sub/ handler panic 验证脱敏恢复。
func (s *Service) SetSubPanicHookForTest(fn func()) {
	s.subPanic = fn
}

// SetBeforeSubFetchUpdateHookForTest 仅供内部单测在拉取统计定向 UPDATE 之前注入并发轮换或停用。
func (s *Service) SetBeforeSubFetchUpdateHookForTest(fn func(subID string)) {
	s.beforeSubFetchUpdate = fn
}

// -----------------------------------------------------------------------------
// 公开订阅下发 GET /sub/{token}
// -----------------------------------------------------------------------------

func (s *Service) isViaIngressRequest(r *http.Request) bool {
	var tok string
	if s.console != nil && s.console.logGuard != nil {
		tok = s.console.logGuard.IngressToken()
	}
	return streamguard.IsViaIngress(r, tok)
}

// ServeSubInvalidPath 处理发往 /sub/* 的非规范路径（如 /sub/<t>/extra、/SUB/<t>、/%73ub/<t>、/sub%2F<t>）：
// 先做零系统调用的基础对端检查与封禁检查，再做实时网卡与局域网判据校验；
// 其余直连局域网来源计入失败限速并返回与未知 token 相同的 404。
func (s *Service) ServeSubInvalidPath(w http.ResponseWriter, r *http.Request) {
	now := s.now().UTC()
	peerAddr, clientIP, ok := s.parseDirectSubPeer(w, r, now)
	if !ok {
		return
	}
	if banned, retryAfter := s.subLimit.isBanned(clientIP, now); banned {
		writeSubRateLimited(w, retryAfter)
		return
	}
	if !s.verifyDirectLANSubPeer(w, peerAddr, now) {
		return
	}
	if newlyBanned, retryAfter := s.subLimit.recordFailure(clientIP, now); newlyBanned {
		writeSubRateLimited(w, retryAfter)
		return
	}
	writeSubNotFound(w)
}

// ServeDeviceSubscription 处理 GET /sub/{token}：
//   - 仅接受局域网设备直连：TCP 对端为回环、本机任一网卡实时地址、非有效 IP 或非局域网地址时一律 403 拒绝，
//     不解析 token、不计入失败限速，并按来源去重告警；绝不读取 X-Forwarded-* 等客户端可控头；
//   - 已封禁来源在枚举网卡前即返回 429，降低高并发探测对系统的负担；
//   - 未知、禁用、非 full 模式或无已部署记录一律返回逐字节相同的 404，并计入每 IP 10次/分 -> 429 持续 10 分钟的限速；
//   - 绝不在任何日志、审计或错误中记录 token 明文。
func (s *Service) ServeDeviceSubscription(w http.ResponseWriter, r *http.Request, rawToken string) {
	now := s.now().UTC()
	peerAddr, clientIP, ok := s.parseDirectSubPeer(w, r, now)
	if !ok {
		return
	}
	if banned, retryAfter := s.subLimit.isBanned(clientIP, now); banned {
		writeSubRateLimited(w, retryAfter)
		return
	}
	if !s.verifyDirectLANSubPeer(w, peerAddr, now) {
		return
	}

	// 仅供内部单测注入 panic 验证恢复路径不泄露 token。
	if s.subPanic != nil {
		s.subPanic()
	}

	fail := func() {
		if newlyBanned, retryAfter := s.subLimit.recordFailure(clientIP, now); newlyBanned {
			writeSubRateLimited(w, retryAfter)
			return
		}
		writeSubNotFound(w)
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		fail()
		return
	}

	ctx := r.Context()
	subRec, tokHash, inst, instSettings, found := s.lookupEnabledDeviceSubForServe(ctx, rawToken)
	if !found {
		fail()
		return
	}

	compiled, err := s.loadCompiledDeviceSubForServe(ctx, subRec, tokHash, inst, instSettings)
	if err != nil || compiled == nil {
		if err != nil && !errors.Is(err, ErrDeployedArtifactMissing) && s.logger != nil {
			s.logger.Warn("device subscription compile failed", "sub_id", subRec.Id, "token_prefix", subRec.GetString("token_prefix"), "error", err)
		}
		fail()
		return
	}

	// 在返回内容和写成功审计之前，用带 token_hash 与 enabled=1 条件的定向 SQL UPDATE 原子递增拉取统计；
	// 若影响 0 行（编译期间发生轮换、停用或删除），视同失败返回与未知 token 完全相同的 404，绝不复活旧 token 或停用状态。
	// 注意：本更新走定向 SQL，不触发 PocketBase OnRecordUpdate 钩子与 realtime 事件。
	if !s.recordDeviceSubFetchStats(subRec.Id, tokHash, clientIP, now) {
		fail()
		return
	}

	// 每次成功拉取写审计（订阅 ID、token_prefix、来源 IP、User-Agent 前 64 字符）
	ua := truncateRunes(strings.TrimSpace(r.UserAgent()), subAuditMaxUARunes)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  audit.SystemActor(ModuleName),
		Action: "proxy.device_sub.fetch",
		Target: subRec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"sub_id":       subRec.Id,
			"sub_name":     subRec.GetString("name"),
			"instance_id":  inst.ID,
			"token_prefix": subRec.GetString("token_prefix"),
			"format":       subRec.GetString("format"),
			"user_agent":   ua,
		},
		IP: clientIP,
	})

	writeDeviceSubYAMLResponse(w, r, subRec, compiled)
}

func (s *Service) lookupEnabledDeviceSubForServe(
	ctx context.Context,
	rawToken string,
) (*core.Record, string, *mihomo.InstanceDTO, InstanceSettings, bool) {
	token := strings.TrimSpace(rawToken)
	if token == "" || len(token) > 128 || strings.ContainsAny(token, "/\\ \t\r\n") {
		return nil, "", nil, InstanceSettings{}, false
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyDeviceSubscriptions)
	if err != nil {
		return nil, "", nil, InstanceSettings{}, false
	}
	tokHash := hashDeviceSubToken(token)
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"token_hash": tokHash}).
		Limit(1).
		All(&recs); err != nil || len(recs) == 0 {
		return nil, "", nil, InstanceSettings{}, false
	}
	subRec := recs[0]
	if !subRec.GetBool("enabled") {
		return nil, "", nil, InstanceSettings{}, false
	}

	inst, err := s.getInstance(ctx, subRec.GetString("instance"))
	if err != nil || !inst.Enabled {
		return nil, "", nil, InstanceSettings{}, false
	}
	instSettings, sErr := s.getInstanceSettings(s.app, inst.ID)
	if sErr != nil || instSettings.ProxyMode != ProxyModeFull {
		return nil, "", nil, InstanceSettings{}, false
	}
	return subRec, tokHash, inst, instSettings, true
}

func (s *Service) loadCompiledDeviceSubForServe(
	ctx context.Context,
	subRec *core.Record,
	tokHash string,
	inst *mihomo.InstanceDTO,
	instSettings InstanceSettings,
) (*DeviceSubCompileOutput, error) {
	applyState := instSettings.LastApplyState
	lastApplySHA := instSettings.LastApplySHA256
	deployedRef := strings.TrimSpace(applyState.DeployedRef)

	compileFn := func(loadCtx context.Context) (*DeviceSubCompileOutput, error) {
		art, _, err := s.LoadOrBackfillDeployedArtifact(loadCtx, inst.ID)
		if err != nil || art == nil {
			if err == nil {
				err = ErrDeployedArtifactMissing
			}
			return nil, err
		}
		return CompileDeviceSubscription(DeviceSubCompileInput{
			Artifact:                 art,
			Format:                   subRec.GetString("format"),
			Template:                 subRec.GetString("template"),
			IncludeUpstreamURLs:      subRec.GetBool("include_upstream_urls"),
			IncludeGroups:            decodeJSONField[[]string](subRec, "include_groups"),
			ExcludeRulesWithPolicies: decodeJSONField[[]string](subRec, "exclude_rules_with_policies"),
		})
	}

	if deployedRef != "" && s.subCache != nil {
		cacheKey := strings.Join([]string{
			subRec.Id,
			tokHash,
			subRec.GetString("updated"),
			inst.ID,
			lastApplySHA,
			deployedRef,
			strings.TrimSpace(applyState.DeployedAt),
		}, "\x00")
		compiled, _, err := s.subCache.GetOrLoad(ctx, cacheKey, inst.ID, subRec.Id, compileFn)
		return compiled, err
	}
	return compileFn(ctx)
}

func (s *Service) recordDeviceSubFetchStats(subID, tokHash, clientIP string, now time.Time) bool {
	if s.beforeSubFetchUpdate != nil {
		s.beforeSubFetchUpdate(subID)
	}
	res, uErr := s.app.DB().NewQuery(
		"UPDATE " + collections.CollectionProxyDeviceSubscriptions + `
		SET fetch_count = fetch_count + 1,
			last_fetched_at = {:at},
			last_fetched_ip = {:ip}
		WHERE id = {:id} AND token_hash = {:hash} AND enabled = 1
	`).Bind(dbx.Params{
		"at":   now.Format(time.RFC3339),
		"ip":   clientIP,
		"id":   subID,
		"hash": tokHash,
	}).Execute()
	if uErr != nil {
		if s.logger != nil {
			s.logger.Warn("failed to update device subscription fetch stats", "sub_id", subID, "error", uErr)
		}
		return false
	}
	affected, rErr := res.RowsAffected()
	return rErr == nil && affected == 1
}

func writeDeviceSubYAMLResponse(w http.ResponseWriter, r *http.Request, subRec *core.Record, compiled *DeviceSubCompileOutput) {
	interval := subRec.GetInt("update_interval_hours")
	if interval <= 0 {
		interval = DefaultDeviceSubUpdateIntervalHours
	}

	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", formatSubContentDisposition(subRec.GetString("name")))
	w.Header().Set("profile-update-interval", strconv.Itoa(interval))
	if compiled.HasUserInfoHeader && compiled.UserInfoHeader != "" {
		w.Header().Set("subscription-userinfo", compiled.UserInfoHeader)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(compiled.YAML)
	}
}

func writeSubNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write(subNotFoundBody)
}

func writeSubRateLimited(w http.ResponseWriter, retryAfterSec int) {
	if retryAfterSec <= 0 {
		retryAfterSec = 60
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSec))
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write(subRateLimitedBody)
}

func writeSubForbiddenDirectOnly(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(subForbiddenDirectOnlyBody)
}

// parseDirectSubPeer 仅依据 TCP RemoteAddr 解析并执行零系统调用的基础拒绝（空/非 IP、回环与未指定地址）。
// 绝不读取任何 X-Forwarded-* 头；命中时返回 403、跳过 token 解析与失败限速，并写入去重告警日志。
func (s *Service) parseDirectSubPeer(w http.ResponseWriter, r *http.Request, now time.Time) (netip.Addr, string, bool) {
	peerRaw := extractDirectRemoteIP(r)
	addr, err := netip.ParseAddr(peerRaw)
	if err != nil || !addr.IsValid() {
		s.logRejectedSubPeer(peerRaw, "non_tcp_or_missing_peer", nil, now)
		writeSubForbiddenDirectOnly(w)
		return netip.Addr{}, "", false
	}
	norm := addr.Unmap()
	bare := norm.WithZone("")
	if bare.IsLoopback() || bare.IsUnspecified() {
		s.logRejectedSubPeer(bare.String(), "loopback_or_unspecified", nil, now)
		writeSubForbiddenDirectOnly(w)
		return netip.Addr{}, "", false
	}
	return norm, peerRaw, true
}

// verifyDirectLANSubPeer 基于实时网卡信息校验对端为非本机且合法的局域网直连设备；
// netMgr 不可用、网卡读取失败、命中本机任一网卡地址（链路本地按 zone 比较）或非局域网地址时均闭环返回 403。
func (s *Service) verifyDirectLANSubPeer(w http.ResponseWriter, addr netip.Addr, now time.Time) bool {
	if s.netMgr == nil {
		s.logRejectedSubPeer(addr.String(), "local_interface_lookup_failed", errors.New("netx manager unavailable"), now)
		writeSubForbiddenDirectOnly(w)
		return false
	}
	allowed, reason, lookupErr := s.netMgr.CheckDirectLANPeer(addr)
	if lookupErr != nil || !allowed {
		if reason == "" {
			reason = "non_lan_peer"
		}
		s.logRejectedSubPeer(addr.String(), reason, lookupErr, now)
		writeSubForbiddenDirectOnly(w)
		return false
	}
	return true
}

func (s *Service) logRejectedSubPeer(peerKey, reason string, lookupErr error, now time.Time) {
	if s.logger == nil {
		return
	}
	if s.subLocalWarn != nil && !s.subLocalWarn.ShouldLog(peerKey+"|"+reason, now) {
		return
	}
	if lookupErr != nil {
		s.logger.Warn("rejected non-direct device subscription request",
			"peer_ip", peerKey,
			"reason", reason,
			"path", redact.SubRedactedPath,
			"error", lookupErr,
		)
		return
	}
	s.logger.Warn("rejected non-direct device subscription request",
		"peer_ip", peerKey,
		"reason", reason,
		"path", redact.SubRedactedPath,
	)
}

func extractDirectRemoteIP(r *http.Request) string {
	// 绝不信任 Host、X-Forwarded-For 或 X-Forwarded-Host，直接从 TCP RemoteAddr 提取来源 IP。
	if r == nil {
		return "unknown"
	}
	raw := strings.TrimSpace(r.RemoteAddr)
	if raw == "" {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(raw); err == nil && host != "" {
		return host
	}
	return raw
}

func formatSubContentDisposition(name string) string {
	clean := strings.TrimSpace(name)
	clean = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' || r == '/' || r == ';' {
			return '_'
		}
		return r
	}, clean)
	clean = strings.ReplaceAll(clean, "..", "_")
	if clean == "" {
		clean = "subscription"
	}
	if !strings.HasSuffix(strings.ToLower(clean), ".yaml") {
		clean += ".yaml"
	}
	// ASCII 安全文件名（兼容不支持 RFC 5987 的客户端）
	asciiOnly := true
	var asciiBuf strings.Builder
	for _, r := range clean {
		if r >= 0x20 && r <= 0x7e {
			asciiBuf.WriteRune(r)
		} else {
			asciiOnly = false
			asciiBuf.WriteByte('_')
		}
	}
	asciiName := strings.Trim(asciiBuf.String(), "_")
	if asciiName == "" || asciiName == ".yaml" {
		asciiName = "subscription.yaml"
	}
	if asciiOnly {
		return fmt.Sprintf(`attachment; filename="%s"`, asciiName)
	}
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, asciiName, encodeRFC5987AttrValue(clean))
}

// encodeRFC5987AttrValue 严格按 RFC 5987 §3.2.1 attr-char 集合编码 UTF-8 字符串：
// 仅保留 ALPHA / DIGIT / ! # $ & + - . ^ _ ` | ~，其余字节一律以大写 %XX 百分号编码。
func encodeRFC5987AttrValue(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) * 2)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '!' || c == '#' || c == '$' || c == '&' || c == '+' || c == '-' || c == '.' ||
			c == '^' || c == '_' || c == '`' || c == '|' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0f])
	}
	return b.String()
}
