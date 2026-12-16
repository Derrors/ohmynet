package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managedspec"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// DNS 解析（经由 netx.Resolver）与物理出口源 IP 绑定（M3b §3、Q4）
// -----------------------------------------------------------------------------

func (s *Service) resolveServerAddr(ctx context.Context, host string) ([]netip.Addr, error) {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: server_addr is required", ErrInvalidInput)
	}
	rctx, cancel := context.WithTimeout(ctx, s.resolveTimeout)
	defer cancel()

	var ips []netip.Addr
	var err error
	if s.resolveHostFn != nil {
		ips, err = s.resolveHostFn(rctx, trimmed)
	} else {
		ips, err = s.netMgr.ResolveHost(rctx, trimmed, netx.FamilyAny, s.resolveTimeout)
	}
	if err != nil {
		if errors.Is(err, netx.ErrDNSFakeIPHijack) {
			return nil, fmt.Errorf("%w: %v", ErrFakeIPRejected, err)
		}
		return nil, err
	}

	seen := make(map[netip.Addr]struct{}, len(ips))
	out := make([]netip.Addr, 0, len(ips))
	for _, raw := range ips {
		ip := raw.Unmap()
		if !ip.IsValid() {
			continue
		}
		if netx.IsFakeIP(ip) {
			return nil, fmt.Errorf("%w: %s resolved to %s", ErrFakeIPRejected, trimmed, ip)
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid IP addresses resolved for %q", trimmed)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int {
		return a.Compare(b)
	})
	return out, nil
}

func (s *Service) selectSourceIPForTarget(target netip.Addr) (netip.Addr, error) {
	target = target.Unmap()
	if s.selectLocalIPFn != nil {
		src, err := s.selectLocalIPFn(target)
		if err != nil {
			return netip.Addr{}, err
		}
		src = src.Unmap()
		if !src.IsValid() || src.Is4() != target.Is4() {
			return netip.Addr{}, fmt.Errorf("selected source IP %v does not match target %s family", src, target)
		}
		return src, nil
	}

	if target.IsLoopback() {
		if target.Is4() {
			return netip.MustParseAddr("127.0.0.1"), nil
		}
		return netip.MustParseAddr("::1"), nil
	}

	egress, err := s.netMgr.PhysicalEgress()
	if err != nil {
		return netip.Addr{}, fmt.Errorf("select physical egress for %s: %w", target, err)
	}
	if target.Is4() {
		if egress.IPv4.IsValid() {
			return egress.IPv4.Unmap(), nil
		}
		return netip.Addr{}, fmt.Errorf("no physical IPv4 egress address available for %s", target)
	}
	if egress.IPv6.IsValid() {
		return egress.IPv6.Unmap(), nil
	}
	return netip.Addr{}, fmt.Errorf("no physical IPv6 egress address available for %s", target)
}

func (s *Service) getLastTargetIP(serverID string) (netip.Addr, bool) {
	s.targetIPMu.RLock()
	ip, ok := s.lastTargetIP[serverID]
	s.targetIPMu.RUnlock()
	return ip, ok && ip.IsValid()
}

func (s *Service) setLastTargetIP(serverID string, ip netip.Addr) {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return
	}
	s.targetIPMu.Lock()
	if s.lastTargetIP == nil {
		s.lastTargetIP = make(map[string]netip.Addr)
	}
	s.lastTargetIP[serverID] = ip
	s.targetIPMu.Unlock()
}

func (s *Service) clearLastTargetIP(serverID string) {
	s.targetIPMu.Lock()
	delete(s.lastTargetIP, serverID)
	s.targetIPMu.Unlock()
}

func equalIPSet(a, b []string) bool {
	canonical := func(list []string) map[string]struct{} {
		set := make(map[string]struct{}, len(list))
		for _, raw := range list {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			if addr, err := netip.ParseAddr(trimmed); err == nil {
				set[addr.Unmap().String()] = struct{}{}
			} else {
				set[trimmed] = struct{}{}
			}
		}
		return set
	}
	setA := canonical(a)
	setB := canonical(b)
	if len(setA) != len(setB) {
		return false
	}
	for k := range setA {
		if _, ok := setB[k]; !ok {
			return false
		}
	}
	return true
}

func containsIP(list []string, target netip.Addr) bool {
	target = target.Unmap()
	if !target.IsValid() {
		return false
	}
	for _, raw := range list {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err == nil && addr.Unmap() == target {
			return true
		}
	}
	return false
}

func (s *Service) rotateTargetIP(serverID string, sortedIPs []netip.Addr, prev netip.Addr) (netip.Addr, bool) {
	if len(sortedIPs) <= 1 {
		return netip.Addr{}, false
	}
	prev = prev.Unmap()
	startIdx := -1
	if prev.IsValid() {
		for i, ip := range sortedIPs {
			if ip.Unmap() == prev {
				startIdx = i
				break
			}
		}
	}
	for step := 1; step <= len(sortedIPs); step++ {
		cand := sortedIPs[(startIdx+step)%len(sortedIPs)].Unmap()
		if !cand.IsValid() || cand == prev || netx.IsFakeIP(cand) {
			continue
		}
		if _, err := s.selectSourceIPForTarget(cand); err == nil {
			s.setLastTargetIP(serverID, cand)
			return cand, true
		}
	}
	return netip.Addr{}, false
}

// handleConnectFailover 在同一目标 IP 连续连接/登录失败达到阈值后，轮换到已解析集合中的下一个可用 IP 并触发重启。
func (s *Service) handleConnectFailover(ctx context.Context, serverID string) {
	if ctx.Err() != nil {
		return
	}
	unlock := s.lockServer(serverID)
	rec, err := s.app.FindRecordById(collections.CollectionFRPServers, serverID)
	if err != nil || !rec.GetBool("enabled") {
		unlock()
		return
	}
	resolved := parseNonFakeIPs(decodeStringSlice(rec, "resolved_ips"))
	unlock()

	if len(resolved) <= 1 {
		return
	}
	slices.SortFunc(resolved, func(a, b netip.Addr) int {
		return a.Compare(b)
	})
	prev, _ := s.getLastTargetIP(serverID)
	nextIP, ok := s.rotateTargetIP(serverID, resolved, prev)
	if !ok {
		return
	}
	s.logger.Warn("frp server hit consecutive connect failures; failing over to next resolved IP",
		"server_id", serverID,
		"previous_ip", prev.String(),
		"next_ip", nextIP.String(),
	)
	s.engine.RequestRestart(serverID)
}

func (s *Service) chooseTargetAndSourceIP(serverID string, ips []netip.Addr) (netip.Addr, netip.Addr, error) {
	if prev, ok := s.getLastTargetIP(serverID); ok {
		for _, raw := range ips {
			ip := raw.Unmap()
			if ip == prev {
				if netx.IsFakeIP(ip) {
					return netip.Addr{}, netip.Addr{}, fmt.Errorf("%w: %s", ErrFakeIPRejected, ip)
				}
				if src, err := s.selectSourceIPForTarget(ip); err == nil {
					return ip, src, nil
				}
				break
			}
		}
	}

	var lastErr error
	for _, raw := range ips {
		ip := raw.Unmap()
		if netx.IsFakeIP(ip) {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("%w: %s", ErrFakeIPRejected, ip)
		}
		src, err := s.selectSourceIPForTarget(ip)
		if err == nil {
			s.setLastTargetIP(serverID, ip)
			return ip, src, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return netip.Addr{}, netip.Addr{}, lastErr
	}
	return netip.Addr{}, netip.Addr{}, errors.New("no resolved IP matched an available egress address family")
}

// RefreshAllServers 对所有已启用服务器执行一次定时重新解析（§3 #4、Q4 #2、review-1 B2/B3/M4）：
//   - 解析成功后始终幂等同步 TUN 排除，地址变化时重启运行中的 frpc；
//   - 结束时兜底清理所有不属于现存且启用服务器的孤儿 frp_server:* 托管条目（B3）。
func (s *Service) RefreshAllServers(ctx context.Context) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"enabled": true}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		s.logger.Warn("list enabled frp servers for re-resolve failed", "error", err)
		return
	}

	for _, rec := range recs {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_ = s.refreshSingleServerByID(ctx, rec.Id, nil)
	}
	if ctx.Err() == nil {
		s.reconcileOrphanTUNExcludeOwners(ctx)
	}
}

// ResolveServer 手动触发单台服务器的重新解析与 TUN 排除同步。
func (s *Service) ResolveServer(ctx context.Context, actor, ip, serverID string) (*ServerDTO, error) {
	if _, err := s.findServerRecord(serverID); err != nil {
		return nil, err
	}
	resolveErr := s.refreshSingleServerByID(ctx, serverID, nil)
	reloaded, err := s.findServerRecord(serverID)
	if err != nil {
		return nil, err
	}
	res := audit.ResultOK
	detail := map[string]any{
		"name":         reloaded.GetString("name"),
		"server_addr":  reloaded.GetString("server_addr"),
		"resolved_ips": decodeStringSlice(reloaded, "resolved_ips"),
	}
	if resolveErr != nil {
		res = audit.ResultError
		detail["error"] = resolveErr.Error()
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.resolve",
		Target: reloaded.Id,
		Result: res,
		Detail: detail,
		IP:     ip,
	})
	dto := s.recordToServerDTO(reloaded)
	if resolveErr != nil {
		return &dto, resolveErr
	}
	return &dto, nil
}

// refreshSingleServerByID 在锁外执行网络解析，并在 per-server 锁内重读最新记录：
//   - 若解析期间记录已被删除、禁用或修改了 server_addr，直接丢弃本次结果（B2/B3）；
//   - 若 ctx 已取消（如服务关停），不写入误导性的 context canceled 到 last_error（S2）；
//   - 仅更新运行时列（resolved_ips/resolved_at/last_error），不覆盖用户并发修改的配置列（B2）；
//   - 每次解析成功都幂等同步 TUN 排除并支持共享 IP 接管（M4/M5）。
func (s *Service) refreshSingleServerByID(ctx context.Context, serverID string, prevIPsOverride []string) error {
	unlock := s.lockServer(serverID)
	snap, err := s.findServerRecord(serverID)
	if err != nil || !snap.GetBool("enabled") {
		unlock()
		return nil
	}
	addr := strings.TrimSpace(snap.GetString("server_addr"))
	snapOldIPs := decodeStringSlice(snap, "resolved_ips")
	unlock()

	ips, resErr := s.resolveServerAddr(ctx, addr)
	if ctx.Err() != nil {
		// S2：服务关停/上下文取消期间不写库，避免将 context canceled 写入 last_error。
		return ctx.Err()
	}

	unlock = s.lockServer(serverID)
	fresh, err := s.app.FindRecordById(collections.CollectionFRPServers, serverID)
	if err != nil || !fresh.GetBool("enabled") || !strings.EqualFold(strings.TrimSpace(fresh.GetString("server_addr")), addr) {
		// B2/B3：解析期间记录被删除、禁用或改地址，丢弃陈旧结果，绝不写回旧值也不复活托管条目。
		unlock()
		return nil
	}
	freshOldIPs := decodeStringSlice(fresh, "resolved_ips")

	if resErr != nil {
		s.logger.Warn("frp server DNS re-resolution failed; keeping previous resolved_ips if any",
			"server_id", serverID,
			"server_addr", addr,
			"kept_ips", freshOldIPs,
			"error", resErr,
		)
		if len(freshOldIPs) == 0 || !s.engine.IsRunning(serverID) {
			_ = s.updateServerRuntimeCols(serverID, map[string]any{
				"last_error": truncateErr(resErr.Error()),
			})
		}
		unlock()
		return resErr
	}

	newIPs := addrsToStrings(ips)
	// 仅在当前粘性目标 IP 已从最新解析集合消失时才触发重启；DNS 返回含当前目标的子集时只更新解析集与 TUN 排除，不中断现网连接。
	needRestart := false
	if lastTarget, hasTarget := s.getLastTargetIP(serverID); hasTarget {
		needRestart = !containsIP(newIPs, lastTarget)
	} else {
		needRestart = !equalIPSet(freshOldIPs, newIPs)
	}

	cols := map[string]any{
		"resolved_ips": mustJSON(newIPs),
		"resolved_at":  time.Now().UTC().Format(time.RFC3339),
	}
	curLastErr := fresh.GetString("last_error")
	if fresh.GetString("status") != string(frpengine.ServerStateError) ||
		strings.Contains(curLastErr, "resolve") ||
		strings.Contains(curLastErr, "fake-ip") {
		cols["last_error"] = ""
	}
	if err := s.updateServerRuntimeCols(serverID, cols); err != nil {
		s.logger.Warn("save resolved_ips failed", "server_id", serverID, "error", err)
		unlock()
		return err
	}

	// M5：把修改前/快照旧 IP 与当前旧 IP 合并，确保改地址后共享 IP 能交给同 IP 的其他服务器。
	effectivePrev := dedupeNonEmpty(append(append(append([]string(nil), prevIPsOverride...), snapOldIPs...), freshOldIPs...))
	// M4 + B3：在持有 per-server 锁期间始终幂等同步本 server 的 TUN 排除条目。
	dropped := s.syncServerTUNExcludeOwnedLocked(ctx, serverID, fresh.GetString("name"), addr, true, newIPs, effectivePrev)
	unlock()

	if len(dropped) > 0 {
		s.handoffSharedIPs(ctx, serverID, dropped)
	}
	if !equalIPSet(freshOldIPs, newIPs) {
		s.engine.ResetFailoverBackoff(serverID)
	}
	if needRestart && s.engine.IsRunning(serverID) {
		s.logger.Info("frp server active target IP disappeared from resolved set; restarting frpc",
			"server_id", serverID,
			"old_ips", freshOldIPs,
			"new_ips", newIPs,
		)
		s.engine.RequestRestart(serverID)
	}
	return nil
}

// -----------------------------------------------------------------------------
// TUN 排除同步（M3b §5、Q4）
// -----------------------------------------------------------------------------

func ownerKeyForServer(serverID string) string {
	return OwnerPrefixFRPServer + strings.TrimSpace(serverID)
}

func ipsToTUNExcludeEntries(serverName, serverAddr string, ips []string) []managedspec.OwnerEntrySpec {
	if len(ips) == 0 {
		return nil
	}
	note := fmt.Sprintf("frp server %s (%s)", strings.TrimSpace(serverName), strings.TrimSpace(serverAddr))
	entries := make([]managedspec.OwnerEntrySpec, 0, len(ips))
	for _, raw := range ips {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if netx.IsFakeIP(ip) {
			continue
		}
		cidr := ip.String() + "/32"
		if ip.Is6() {
			cidr = ip.String() + "/128"
		}
		entries = append(entries, managedspec.OwnerEntrySpec{
			Kind:  managedspec.KindRouteExclude,
			Value: cidr,
			Note:  note,
		})
	}
	return entries
}

// syncServerTUNExcludeOwnedLocked 在持有 serverID 锁的前提下同步本服务器的 TUN 排除条目，
// 返回本次移除的旧 IP 列表，由调用方在释放锁后调用 handoffSharedIPs 交接给同 IP 的其他服务器（避免锁序反转）。
func (s *Service) syncServerTUNExcludeOwnedLocked(
	ctx context.Context,
	serverID, serverName, serverAddr string,
	enabled bool,
	currentIPs, prevIPs []string,
) []string {
	if s.mihomoManaged == nil || strings.TrimSpace(serverID) == "" {
		return nil
	}
	var entries []managedspec.OwnerEntrySpec
	if enabled {
		entries = ipsToTUNExcludeEntries(serverName, serverAddr, currentIPs)
	}
	if _, err := s.mihomoManaged.OwnerSync(ctx, SystemActorTunnel, ownerKeyForServer(serverID), entries); err != nil {
		s.logger.Warn("sync mihomo TUN exclude for frp server failed", "server_id", serverID, "error", err)
	}
	if len(prevIPs) == 0 {
		return nil
	}
	curSet := make(map[string]struct{}, len(currentIPs))
	if enabled {
		for _, ip := range currentIPs {
			curSet[ip] = struct{}{}
		}
	}
	dropped := make([]string, 0)
	for _, old := range prevIPs {
		if _, still := curSet[old]; !still {
			dropped = append(dropped, old)
		}
	}
	return dropped
}

// reconcileOrphanTUNExcludeOwners 兜底扫描并清理所有不对应「现存且已启用 frp_servers」的 frp_server:* 托管条目（review-1 B3 / S4）。
func (s *Service) reconcileOrphanTUNExcludeOwners(ctx context.Context) {
	if s.mihomoManaged == nil {
		return
	}
	owners, err := s.mihomoManaged.ListOwnersByPrefix(ctx, OwnerPrefixFRPServer)
	if err != nil {
		s.logger.Warn("list frp_server managed owners failed", "error", err)
		return
	}
	if len(owners) == 0 {
		return
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return
	}
	var enabledRecs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"enabled": true}).All(&enabledRecs); err != nil {
		return
	}
	activeOwners := make(map[string]struct{}, len(enabledRecs))
	for _, r := range enabledRecs {
		activeOwners[ownerKeyForServer(r.Id)] = struct{}{}
	}
	for _, owner := range owners {
		if _, active := activeOwners[owner]; active {
			continue
		}
		srvID := strings.TrimPrefix(owner, OwnerPrefixFRPServer)
		unlock := s.lockServer(srvID)
		// 锁内再次核对，防止与刚刚重新启用的 server 竞态
		if fresh, err := s.app.FindRecordById(collections.CollectionFRPServers, srvID); err == nil && fresh.GetBool("enabled") {
			unlock()
			continue
		}
		if _, err := s.mihomoManaged.OwnerSync(ctx, SystemActorTunnel, owner, nil); err != nil {
			s.logger.Warn("cleanup orphan frp_server TUN exclude owner failed", "owner", owner, "error", err)
		}
		unlock()
	}
}

func (s *Service) handoffSharedIPs(ctx context.Context, excludeServerID string, droppedIPs []string) {
	if s.mihomoManaged == nil || len(droppedIPs) == 0 {
		return
	}
	droppedSet := make(map[string]struct{}, len(droppedIPs))
	for _, ip := range droppedIPs {
		droppedSet[ip] = struct{}{}
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return
	}
	var others []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"enabled": true}).
		AndWhere(dbx.Not(dbx.HashExp{"id": excludeServerID})).
		OrderBy("created ASC", "id ASC").
		All(&others); err != nil {
		return
	}
	for _, other := range others {
		otherIPs := decodeStringSlice(other, "resolved_ips")
		overlaps := false
		for _, ip := range otherIPs {
			if _, hit := droppedSet[ip]; hit {
				overlaps = true
				break
			}
		}
		if overlaps {
			entries := ipsToTUNExcludeEntries(other.GetString("name"), other.GetString("server_addr"), otherIPs)
			_, _ = s.mihomoManaged.OwnerSync(ctx, SystemActorTunnel, ownerKeyForServer(other.Id), entries)
		}
	}
}

// OnMihomoInstanceChanged 监听 mihomo 实例变更钩子：
// 当实例 manage_config=true（含 false→true 切换）时，自动将所有已启用 frp 服务器的解析地址补齐到该实例（Q4 #1）。
func (s *Service) OnMihomoInstanceChanged(dto mihomo.InstanceDTO) {
	if s.mihomoManaged == nil || !dto.ManageConfig {
		return
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"enabled": true}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		s.logger.Warn("list enabled frp servers for mihomo backfill failed", "instance_id", dto.ID, "error", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// S4：先兜底清理该实例/全局残留的已禁用或已删除 server 孤儿条目，再补齐所有已启用 server。
	s.reconcileOrphanTUNExcludeOwners(ctx)
	for _, r := range recs {
		entries := ipsToTUNExcludeEntries(r.GetString("name"), r.GetString("server_addr"), decodeStringSlice(r, "resolved_ips"))
		if len(entries) == 0 {
			continue
		}
		if _, err := s.mihomoManaged.OwnerSyncInstance(ctx, SystemActorTunnel, dto.ID, ownerKeyForServer(r.Id), entries); err != nil {
			s.logger.Warn("backfill frp TUN exclude on mihomo instance failed",
				"instance_id", dto.ID,
				"server_id", r.Id,
				"error", err,
			)
		}
	}
}
