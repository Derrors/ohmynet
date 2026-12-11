package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"
)

// PlanDesired 传入 ddns reconcile.Module.Plan(ctx, desired) 的期望状态结构。
type PlanDesired struct {
	Source         string // Reconciler 来源标识，如 "ddns:<record_id>" 或 "ddns:new"
	ProviderID     string
	ProviderType   string
	Zone           string
	Name           string
	Type           string
	Value          string
	TTL            int
	Proxied        bool
	KnownRemoteID  string
	Delete         bool
	DeleteRemote   bool
	ExistingRemote *provider.Record // 若已由调用方预查询，可复用减少重复 API 调用
}

// Name 返回模块唯一名称 "ddns"（实现 reconcile.Module）。
func (s *Service) Name() string {
	return ModuleName
}

// Plan 比较远端 DNS 状态与期望记录，生成只读变更计划（实现 reconcile.Module）。
func (s *Service) Plan(ctx context.Context, desired any) (*reconcile.Plan, error) {
	d, ok := desired.(PlanDesired)
	if !ok {
		if ptr, okPtr := desired.(*PlanDesired); okPtr && ptr != nil {
			d = *ptr
		} else {
			return nil, fmt.Errorf("%w: unexpected desired type %T", ErrInvalidInput, desired)
		}
	}

	normZone, fqdn, _, err := provider.NormalizeZoneAndName(d.Zone, d.Name)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	recType := strings.ToUpper(strings.TrimSpace(d.Type))
	target := fmt.Sprintf("dns:%s:%s/%s", d.ProviderType, fqdn, recType)

	existing := d.ExistingRemote
	if existing == nil && (!d.Delete || d.DeleteRemote) {
		p, err := s.buildProvider(ctx, d.ProviderID)
		if err != nil {
			return nil, err
		}
		list, err := p.List(ctx, normZone, fqdn, recType)
		if err != nil {
			return nil, fmt.Errorf("list remote DNS records: %w", err)
		}
		existing = matchRemoteRecord(list, d.KnownRemoteID)
	}

	plan := &reconcile.Plan{
		ID:     newPlanID(),
		Source: d.Source,
	}
	if plan.Source == "" {
		plan.Source = "ddns:" + fqdn
	}

	// 删除路径
	if d.Delete {
		if !d.DeleteRemote || existing == nil {
			plan.Changes = []reconcile.Change{{
				Module:     ModuleName,
				Target:     target,
				Op:         reconcile.OpNoop,
				Before:     recordToChangeState(d.ProviderID, d.ProviderType, existing),
				After:      recordToChangeState(d.ProviderID, d.ProviderType, existing),
				Reversible: false,
			}}
			if !d.DeleteRemote && existing != nil {
				plan.Warns = append(plan.Warns, fmt.Sprintf("仅删除本地 DDNS 配置，远端记录 %s (%s) 将保持不变", fqdn, existing.Value))
			}
			return plan, nil
		}

		before := recordToChangeState(d.ProviderID, d.ProviderType, existing)
		plan.Changes = []reconcile.Change{{
			Module:     ModuleName,
			Target:     target,
			Op:         reconcile.OpDelete,
			Before:     before,
			After:      nil,
			Reversible: true,
		}}
		return plan, nil
	}

	// 创建 / 更新 / 同步路径
	ttl := d.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	proxied := d.Proxied && d.ProviderType == provider.TypeCloudflare

	after := &ChangeState{
		ProviderID:   d.ProviderID,
		ProviderType: d.ProviderType,
		Zone:         normZone,
		Name:         fqdn,
		Type:         recType,
		Value:        strings.TrimSpace(d.Value),
		TTL:          ttl,
		Proxied:      proxied,
	}

	if existing == nil {
		plan.Changes = []reconcile.Change{{
			Module:     ModuleName,
			Target:     target,
			Op:         reconcile.OpCreate,
			Before:     nil,
			After:      after,
			Reversible: true,
		}}
		return plan, nil
	}

	before := recordToChangeState(d.ProviderID, d.ProviderType, existing)
	after.RemoteID = existing.ID

	sameValue := strings.EqualFold(strings.TrimSpace(existing.Value), after.Value)
	sameTTL := existing.TTL == after.TTL || (d.ProviderType == provider.TypeCloudflare && after.Proxied)
	sameProxied := d.ProviderType != provider.TypeCloudflare || existing.Proxied == after.Proxied

	if sameValue && sameTTL && sameProxied {
		plan.Changes = []reconcile.Change{{
			Module:     ModuleName,
			Target:     target,
			Op:         reconcile.OpNoop,
			Before:     before,
			After:      before,
			Reversible: false,
		}}
		return plan, nil
	}

	// M1 无法区分远端已存在同名记录是否为本系统创建：凡远端已存在不同值的记录均在预览中显式提示覆盖。
	if d.KnownRemoteID == "" || d.KnownRemoteID != existing.ID {
		plan.Warns = append(plan.Warns, fmt.Sprintf("将覆盖现有记录 %s → %s", existing.Value, after.Value))
	}

	plan.Changes = []reconcile.Change{{
		Module:     ModuleName,
		Target:     target,
		Op:         reconcile.OpUpdate,
		Before:     before,
		After:      after,
		Reversible: true,
	}}
	return plan, nil
}

// Observe 返回当前受管 DDNS 记录的摘要状态（实现 reconcile.Module）。
func (s *Service) Observe(_ context.Context) (any, error) {
	return s.ListRecords()
}

// ApplyChange 执行单条 DDNS 变更（幂等，实现 reconcile.Module）。
// 当状态携带 Owner 非空时（如 Exposure 聚合 Plan），同步维护本地 owned dns_records 与 owned ip_sources。
func (s *Service) ApplyChange(ctx context.Context, c reconcile.Change) error {
	switch c.Op {
	case reconcile.OpNoop:
		return nil
	case reconcile.OpCreate, reconcile.OpUpdate:
		after, err := decodeChangeState(c.After)
		if err != nil {
			return err
		}
		if strings.TrimSpace(after.Owner) != "" {
			return s.applyOwnedChange(ctx, c)
		}
		p, err := s.buildProvider(ctx, after.ProviderID)
		if err != nil {
			return err
		}
		rec := provider.Record{
			ID:      after.RemoteID,
			Zone:    after.Zone,
			Name:    after.Name,
			Type:    after.Type,
			Value:   after.Value,
			TTL:     after.TTL,
			Proxied: after.Proxied,
		}
		// 幂等保护：create 重试时若远端已存在同 (zone, name, type) 记录则走更新而非重复建多条。
		if rec.ID == "" {
			if existingList, listErr := p.List(ctx, rec.Zone, rec.Name, rec.Type); listErr == nil && len(existingList) > 0 {
				rec.ID = existingList[0].ID
			}
		}
		// 清除旧缓存，避免失败后 RevertChange 误读历史 remote_id。
		_ = s.takeAppliedRemoteID(after.ProviderID, after.Zone, after.Name, after.Type)
		updated, err := p.Upsert(ctx, rec)
		if err != nil {
			return err
		}
		s.rememberAppliedRemoteID(after.ProviderID, after.Zone, after.Name, after.Type, updated.ID)
		return nil

	case reconcile.OpDelete:
		before, err := decodeChangeState(c.Before)
		if err != nil {
			return err
		}
		if strings.TrimSpace(before.Owner) != "" {
			return s.applyOwnedDelete(ctx, before, true)
		}
		if strings.TrimSpace(before.RemoteID) == "" {
			return nil
		}
		p, err := s.buildProvider(ctx, before.ProviderID)
		if err != nil {
			return err
		}
		return p.Delete(ctx, provider.Record{
			ID:   before.RemoteID,
			Zone: before.Zone,
			Name: before.Name,
			Type: before.Type,
		})

	default:
		return fmt.Errorf("unsupported ddns change op %q", c.Op)
	}
}

// RevertChange 依据 c.Before 回滚已执行或部分生效的远端与本地 DNS 变更（幂等，实现 reconcile.Module）。
func (s *Service) RevertChange(ctx context.Context, c reconcile.Change) error {
	if c.Op == reconcile.OpNoop {
		return nil
	}
	if isOwnedDDNSChange(c) {
		return s.revertOwnedChange(ctx, c)
	}
	switch c.Op {
	case reconcile.OpCreate:
		after, err := decodeChangeState(c.After)
		if err != nil {
			return err
		}
		remoteID := strings.TrimSpace(after.RemoteID)
		if remoteID == "" {
			remoteID = strings.TrimSpace(s.takeAppliedRemoteID(after.ProviderID, after.Zone, after.Name, after.Type))
		}
		// 若本步从未成功写入远端，不得按名称盲删。
		if remoteID == "" {
			return nil
		}
		p, err := s.buildProvider(ctx, after.ProviderID)
		if err != nil {
			return err
		}
		return p.Delete(ctx, provider.Record{
			ID:   remoteID,
			Zone: after.Zone,
			Name: after.Name,
			Type: after.Type,
		})
	case reconcile.OpUpdate, reconcile.OpDelete:
		before, err := decodeChangeState(c.Before)
		if err != nil {
			return err
		}
		p, err := s.buildProvider(ctx, before.ProviderID)
		if err != nil {
			return err
		}
		_, err = p.Upsert(ctx, provider.Record{
			ID:      before.RemoteID,
			Zone:    before.Zone,
			Name:    before.Name,
			Type:    before.Type,
			Value:   before.Value,
			TTL:     before.TTL,
			Proxied: before.Proxied,
		})
		return err
	default:
		return fmt.Errorf("unsupported ddns revert op %q", c.Op)
	}
}

func isOwnedDDNSChange(c reconcile.Change) bool {
	if c.After != nil {
		if st, err := decodeChangeState(c.After); err == nil && strings.TrimSpace(st.Owner) != "" {
			return true
		}
	}
	if c.Before != nil {
		if st, err := decodeChangeState(c.Before); err == nil && strings.TrimSpace(st.Owner) != "" {
			return true
		}
	}
	return false
}

// VerifyAuthoritativeNS 使用自建解析器查询 zone 的权威 NS 并直接验证目标记录是否已生效。
// 校验失败或结果不一致仅返回告警，绝不触发回滚。
func (s *Service) VerifyAuthoritativeNS(ctx context.Context, zone, fqdn, recType, expectedIP string) (bool, string) {
	if s.netMgr == nil {
		return false, "authoritative NS verify skipped: netx manager unavailable"
	}
	wantIP, err := netip.ParseAddr(strings.TrimSpace(expectedIP))
	if err != nil {
		return false, fmt.Sprintf("invalid expected IP %q for NS verification", expectedIP)
	}
	wantIP = wantIP.Unmap()

	family := netx.FamilyV4
	if strings.EqualFold(recType, "AAAA") {
		family = netx.FamilyV6
	}

	verifyCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	resolver := s.netMgr.Resolver(4 * time.Second)
	// 允许测试注入直连权威 DNS 地址（如本地 miekg/dns）以避开公网查询。
	if s.authoritativeDNSOverride != "" {
		got, err := resolver.LookupAtServer(verifyCtx, s.authoritativeDNSOverride, fqdn, family)
		if err != nil {
			return false, fmt.Sprintf("authoritative NS query failed: %v", err)
		}
		for _, ip := range got {
			if ip.Unmap() == wantIP {
				return true, ""
			}
		}
		return false, fmt.Sprintf("authoritative NS returned %v, expected %s", got, wantIP)
	}

	nsHosts, err := resolver.LookupNS(verifyCtx, zone)
	if err != nil {
		return false, fmt.Sprintf("lookup NS for %s failed: %v", zone, err)
	}

	var lastWarn string
	for _, nsHost := range nsHosts {
		nsIPs, err := resolver.LookupIP(verifyCtx, nsHost, netx.FamilyV4)
		if err != nil || len(nsIPs) == 0 {
			lastWarn = fmt.Sprintf("resolve NS %s failed: %v", nsHost, err)
			continue
		}
		got, err := resolver.LookupAtServer(verifyCtx, nsIPs[0].String()+":53", fqdn, family)
		if err != nil {
			lastWarn = fmt.Sprintf("query authoritative NS %s (%s) failed: %v", nsHost, nsIPs[0], err)
			continue
		}
		for _, ip := range got {
			if ip.Unmap() == wantIP {
				return true, ""
			}
		}
		return false, fmt.Sprintf("authoritative NS %s returned %v, expected %s", nsHost, got, wantIP)
	}
	if lastWarn == "" {
		lastWarn = "no authoritative NS responded"
	}
	return false, lastWarn
}

func recordToChangeState(providerID, providerType string, r *provider.Record) *ChangeState {
	if r == nil {
		return nil
	}
	return &ChangeState{
		ProviderID:   providerID,
		ProviderType: providerType,
		Zone:         r.Zone,
		Name:         r.Name,
		Type:         r.Type,
		Value:        r.Value,
		TTL:          r.TTL,
		Proxied:      r.Proxied,
		RemoteID:     r.ID,
	}
}

func decodeChangeState(v any) (*ChangeState, error) {
	if v == nil {
		return nil, errors.New("ddns change state is nil")
	}
	switch s := v.(type) {
	case *ChangeState:
		if s == nil {
			return nil, errors.New("ddns change state is nil")
		}
		return s, nil
	case ChangeState:
		return &s, nil
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("encode ddns change state: %w", err)
		}
		var out ChangeState
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("decode ddns change state: %w", err)
		}
		return &out, nil
	}
}

func matchRemoteRecord(list []provider.Record, preferredID string) *provider.Record {
	if len(list) == 0 {
		return nil
	}
	if preferredID != "" {
		for i := range list {
			if list[i].ID == preferredID {
				cp := list[i]
				return &cp
			}
		}
	}
	cp := list[0]
	return &cp
}

func sameRemoteRecord(a, b *provider.Record) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.ID == b.ID &&
		strings.EqualFold(a.Value, b.Value) &&
		a.TTL == b.TTL &&
		a.Proxied == b.Proxied
}
