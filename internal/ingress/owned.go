package ingress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// OwnerConflictError 携带同名冲突路由的对象 ID 与所有者信息，供 Exposure 预检返回 409（M3d §3 / §4.2）。
type OwnerConflictError struct {
	ConflictID    string `json:"conflict_id"`
	ConflictOwner string `json:"conflict_owner,omitempty"`
	Resource      string `json:"resource"`
	Detail        string `json:"detail"`
}

func (e *OwnerConflictError) Error() string { return e.Detail }
func (e *OwnerConflictError) Unwrap() error { return ErrOwnerConflict }

// OwnedRouteSpec 描述外部所有者（如 exposure:<id>）声明的一条入口路由期望状态（M3d §3）。
type OwnedRouteSpec struct {
	Hostname              string `json:"hostname"`
	Upstream              string `json:"upstream"`
	UpstreamTLSSkipVerify bool   `json:"upstream_tls_skip_verify"`
	Access                string `json:"access"`
	BasicAuthSecretID     string `json:"basic_auth,omitempty"`
	AllowAdminUI          bool   `json:"allow_admin_ui"`
	Enabled               bool   `json:"enabled"`
}

// OwnedRouteChangeState 存储在 reconcile.Change.Before / After 中的受管入口路由状态（绝不含凭据明文）。
type OwnedRouteChangeState struct {
	Owner                 string `json:"owned_by"`
	Hostname              string `json:"hostname"`
	Upstream              string `json:"upstream"`
	UpstreamTLSSkipVerify bool   `json:"upstream_tls_skip_verify"`
	Access                string `json:"access"`
	BasicAuthSecretID     string `json:"basic_auth,omitempty"`
	AllowAdminUI          bool   `json:"allow_admin_ui"`
	Enabled               bool   `json:"enabled"`
}

// Name 实现 reconcile.Module（M3d D2）。
func (s *Service) Name() string {
	return ModuleName
}

// Observe 实现 reconcile.Module，返回全部入口路由只读视图。
func (s *Service) Observe(ctx context.Context) (any, error) {
	return s.ListRoutes(ctx)
}

// Plan 实现 reconcile.Module：ingress 仅作为聚合 Plan（如 Exposure）的受管步骤执行，不单独构建手动 Plan。
func (s *Service) Plan(_ context.Context, _ any) (*reconcile.Plan, error) {
	return nil, fmt.Errorf("%w: ingress module only executes owned changes as part of an aggregated plan", ErrInvalidInput)
}

// ApplyChange 实现 reconcile.Module：仅处理 owned_by 非空的受管路由变更（幂等，M3d D2 / §3）。
func (s *Service) ApplyChange(ctx context.Context, c reconcile.Change) error {
	switch c.Op {
	case reconcile.OpNoop:
		return nil
	case reconcile.OpCreate, reconcile.OpUpdate:
		after, err := decodeOwnedRouteState(c.After)
		if err != nil {
			return err
		}
		if strings.TrimSpace(after.Owner) == "" {
			return fmt.Errorf("%w: ingress reconcile module only handles owned routes", ErrInvalidInput)
		}
		dto, err := s.UpsertOwnedRoute(ctx, after.Owner, OwnedRouteSpec{
			Hostname:              after.Hostname,
			Upstream:              after.Upstream,
			UpstreamTLSSkipVerify: after.UpstreamTLSSkipVerify,
			Access:                after.Access,
			BasicAuthSecretID:     after.BasicAuthSecretID,
			AllowAdminUI:          after.AllowAdminUI,
			Enabled:               after.Enabled,
		})
		if err != nil {
			return err
		}
		reconcile.SetStepDetail(ctx, "route_id", dto.ID)
		reconcile.SetStepDetail(ctx, "hostname", dto.Hostname)
		return nil

	case reconcile.OpDelete:
		before, err := decodeOwnedRouteState(c.Before)
		if err != nil {
			return err
		}
		if strings.TrimSpace(before.Owner) == "" {
			return fmt.Errorf("%w: ingress reconcile module only handles owned routes", ErrInvalidInput)
		}
		return s.DeleteOwnedRoute(ctx, before.Owner, before.Hostname)

	default:
		return fmt.Errorf("unsupported ingress change op %q", c.Op)
	}
}

// RevertChange 实现 reconcile.Module：幂等回滚受管入口路由变更（M3d D2 / §3）。
func (s *Service) RevertChange(ctx context.Context, c reconcile.Change) error {
	switch c.Op {
	case reconcile.OpNoop:
		return nil
	case reconcile.OpCreate:
		after, err := decodeOwnedRouteState(c.After)
		if err != nil {
			return err
		}
		if strings.TrimSpace(after.Owner) == "" {
			return fmt.Errorf("%w: ingress reconcile module only handles owned routes", ErrInvalidInput)
		}
		return s.DeleteOwnedRoute(ctx, after.Owner, after.Hostname)

	case reconcile.OpUpdate:
		before, err := decodeOwnedRouteState(c.Before)
		if err != nil {
			return err
		}
		if strings.TrimSpace(before.Owner) == "" {
			return fmt.Errorf("%w: ingress reconcile module only handles owned routes", ErrInvalidInput)
		}
		if after, aErr := decodeOwnedRouteState(c.After); aErr == nil && after.Owner == before.Owner && !strings.EqualFold(after.Hostname, before.Hostname) {
			_ = s.DeleteOwnedRoute(ctx, after.Owner, after.Hostname)
		}
		_, err = s.UpsertOwnedRoute(ctx, before.Owner, OwnedRouteSpec{
			Hostname:              before.Hostname,
			Upstream:              before.Upstream,
			UpstreamTLSSkipVerify: before.UpstreamTLSSkipVerify,
			Access:                before.Access,
			BasicAuthSecretID:     before.BasicAuthSecretID,
			AllowAdminUI:          before.AllowAdminUI,
			Enabled:               before.Enabled,
		})
		return err

	case reconcile.OpDelete:
		before, err := decodeOwnedRouteState(c.Before)
		if err != nil {
			return err
		}
		if strings.TrimSpace(before.Owner) == "" {
			return fmt.Errorf("%w: ingress reconcile module only handles owned routes", ErrInvalidInput)
		}
		_, err = s.UpsertOwnedRoute(ctx, before.Owner, OwnedRouteSpec{
			Hostname:              before.Hostname,
			Upstream:              before.Upstream,
			UpstreamTLSSkipVerify: before.UpstreamTLSSkipVerify,
			Access:                before.Access,
			BasicAuthSecretID:     before.BasicAuthSecretID,
			AllowAdminUI:          before.AllowAdminUI,
			Enabled:               before.Enabled,
		})
		return err

	default:
		return fmt.Errorf("unsupported ingress revert op %q", c.Op)
	}
}

// CheckAdminUIProtection 校验上游 host:port 是否指向 ohmynet 管理界面，供 Exposure 复用相同保护规则（M3d §2.1）。
func (s *Service) CheckAdminUIProtection(ctx context.Context, upstreamHost string, upstreamPort int) error {
	return s.checkAdminUIProtection(ctx, upstreamHost, upstreamPort)
}

// DirectListenPorts 按 direct_listen 配置顺序返回监听端口列表（运行中取实际绑定端口，未启动时取配置端口，M3d §5.2）。
func (s *Service) DirectListenPorts(ctx context.Context) []int {
	s.listenerMu.Lock()
	var runningPorts []int
	seen := make(map[int]struct{})
	for _, al := range s.listeners {
		if al == nil || al.listenerType != ListenerDirect || al.rawListener == nil || al.errMsg != "" {
			continue
		}
		addr := al.boundAddr
		if addr == "" {
			addr = al.rawListener.Addr().String()
		}
		if _, port, err := parseAddrPort(addr); err == nil && port > 0 {
			if _, ok := seen[port]; !ok {
				seen[port] = struct{}{}
				runningPorts = append(runningPorts, port)
			}
		}
	}
	started := s.started
	s.listenerMu.Unlock()

	if started && len(runningPorts) > 0 {
		return runningPorts
	}

	st, err := s.GetSettings(ctx)
	if err != nil {
		return nil
	}
	out := make([]int, 0, len(st.DirectListen))
	for _, raw := range st.DirectListen {
		if _, port, pErr := parseAddrPort(raw); pErr == nil && port > 0 {
			if _, ok := seen[port]; !ok {
				seen[port] = struct{}{}
				out = append(out, port)
			}
		}
	}
	return out
}

// FRPListenHostPort 返回 ingress frp 监听器的回环主机与端口（优先返回实际绑定地址，供 Exposure 组装 frp 代理目标，M3d §3）。
func (s *Service) FRPListenHostPort(ctx context.Context) (host string, port int, ok bool) {
	s.listenerMu.Lock()
	for _, al := range s.listeners {
		if al != nil && al.listenerType == ListenerFRP && al.rawListener != nil && al.errMsg == "" {
			addr := al.boundAddr
			if addr == "" {
				addr = al.rawListener.Addr().String()
			}
			if h, p, err := parseAddrPort(addr); err == nil && p > 0 {
				s.listenerMu.Unlock()
				if h == "" {
					h = "127.0.0.1"
				}
				return h, p, true
			}
		}
	}
	s.listenerMu.Unlock()

	st, err := s.GetSettings(ctx)
	if err != nil || strings.TrimSpace(st.FRPListen) == "" {
		return "", 0, false
	}
	h, p, err := parseAddrPort(st.FRPListen)
	if err != nil || p <= 0 {
		return "", 0, false
	}
	if h == "" {
		h = "127.0.0.1"
	}
	return h, p, true
}

// CheckManualRouteConflict 检查 hostname 是否与手动 ingress 路由或其他所有者的路由冲突（M3d §3 / §4.2）。
func (s *Service) CheckManualRouteConflict(hostname, owner string) (*OwnerConflictError, error) {
	host, err := NormalizeRouteHostname(hostname)
	if err != nil {
		return nil, err
	}
	rec, err := s.findRouteByHostname(host)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, nil
	}
	existingOwner := strings.TrimSpace(rec.GetString("owned_by"))
	if existingOwner == strings.TrimSpace(owner) {
		return nil, nil
	}
	ownerDesc := "manual ingress route"
	if existingOwner != "" {
		ownerDesc = fmt.Sprintf("owner %q", existingOwner)
	}
	return &OwnerConflictError{
		ConflictID:    rec.Id,
		ConflictOwner: existingOwner,
		Resource:      "ingress_route",
		Detail:        fmt.Sprintf("ingress route for hostname %q conflicts with existing %s (id=%s)", host, ownerDesc, rec.Id),
	}, nil
}

// UpsertOwnedRoute 按所有者幂等创建或更新入口路由并立即热重载（同名冲突时返回 ErrOwnerConflict，绝不覆盖，M3d §3）。
func (s *Service) UpsertOwnedRoute(ctx context.Context, owner string, spec OwnedRouteSpec) (*RouteDTO, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	host, err := NormalizeRouteHostname(spec.Hostname)
	if err != nil {
		return nil, err
	}
	upstreamURL, upHost, upPort, err := ValidateUpstreamURL(spec.Upstream)
	if err != nil {
		return nil, err
	}
	access, err := ValidateAccessMode(spec.Access)
	if err != nil {
		return nil, err
	}
	if !spec.AllowAdminUI {
		if err := s.checkAdminUIProtection(ctx, upHost, upPort); err != nil {
			return nil, err
		}
	}
	basicAuthID := strings.TrimSpace(spec.BasicAuthSecretID)
	if err := s.validateBasicAuthBinding(ctx, access, basicAuthID); err != nil {
		return nil, err
	}
	if access != AccessBasicAuth {
		basicAuthID = ""
	}

	existing, err := s.findRouteByHostname(host)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		existingOwner := strings.TrimSpace(existing.GetString("owned_by"))
		if existingOwner != cleanOwner {
			ownerDesc := "manual ingress route"
			if existingOwner != "" {
				ownerDesc = fmt.Sprintf("owner %q", existingOwner)
			}
			return nil, &OwnerConflictError{
				ConflictID:    existing.Id,
				ConflictOwner: existingOwner,
				Resource:      "ingress_route",
				Detail:        fmt.Sprintf("ingress route for hostname %q conflicts with existing %s (id=%s)", host, ownerDesc, existing.Id),
			}
		}
	}

	rec := existing
	if rec == nil {
		col, cErr := s.app.FindCollectionByNameOrId(migrations.CollectionIngressRoutes)
		if cErr != nil {
			return nil, cErr
		}
		rec = core.NewRecord(col)
		rec.Set("hostname", host)
		rec.Set("owned_by", cleanOwner)
	}
	rec.Set("upstream", upstreamURL.String())
	rec.Set("upstream_tls_skip_verify", spec.UpstreamTLSSkipVerify)
	rec.Set("access", access)
	rec.Set("basic_auth", basicAuthID)
	rec.Set("allow_admin_ui", spec.AllowAdminUI)
	rec.Set("enabled", spec.Enabled)

	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("save owned ingress route: %w", err)
	}
	_ = s.ReloadRoutes(ctx)
	dto := s.recordToRouteDTO(rec)

	s.recordAudit(ctx, audit.Event{
		Actor:  audit.SystemActor(ModuleName),
		Action: "ingress.route.upsert_owned",
		Target: dto.Hostname,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"owner":          cleanOwner,
			"route_id":       dto.ID,
			"upstream":       dto.Upstream,
			"access":         dto.Access,
			"allow_admin_ui": dto.AllowAdminUI,
			"enabled":        dto.Enabled,
		},
	})
	return &dto, nil
}

// DeleteOwnedRoute 按所有者幂等删除入口路由并热重载（hostname 为空时删除该所有者的全部路由，M3d §3）。
func (s *Service) DeleteOwnedRoute(ctx context.Context, owner, hostname string) error {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	if strings.TrimSpace(hostname) != "" {
		host, err := NormalizeRouteHostname(hostname)
		if err != nil {
			return err
		}
		rec, err := s.findRouteByHostname(host)
		if err != nil {
			return err
		}
		if rec == nil {
			return nil // 幂等
		}
		existingOwner := strings.TrimSpace(rec.GetString("owned_by"))
		if existingOwner != cleanOwner {
			return &OwnerConflictError{
				ConflictID:    rec.Id,
				ConflictOwner: existingOwner,
				Resource:      "ingress_route",
				Detail:        fmt.Sprintf("cannot delete ingress route %q: owned by %q, not %q", host, existingOwner, cleanOwner),
			}
		}
		if err := s.app.Delete(rec); err != nil {
			return fmt.Errorf("delete owned ingress route: %w", err)
		}
		_ = s.ReloadRoutes(ctx)
		s.recordAudit(ctx, audit.Event{
			Actor:  audit.SystemActor(ModuleName),
			Action: "ingress.route.delete_owned",
			Target: host,
			Result: audit.ResultOK,
			Detail: map[string]any{"owner": cleanOwner, "route_id": rec.Id},
		})
		return nil
	}

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionIngressRoutes)
	if err != nil {
		return err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"owned_by": cleanOwner}).All(&recs); err != nil {
		return err
	}
	for _, r := range recs {
		if err := s.app.Delete(r); err != nil {
			return fmt.Errorf("delete owned ingress route %s: %w", r.Id, err)
		}
	}
	if len(recs) > 0 {
		_ = s.ReloadRoutes(ctx)
	}
	return nil
}

// ListOwned 列出属于指定所有者的全部入口路由（M3d §3）。
func (s *Service) ListOwned(_ context.Context, owner string) ([]RouteDTO, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionIngressRoutes)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"owned_by": cleanOwner}).
		OrderBy("hostname ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	out := make([]RouteDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToRouteDTO(r))
	}
	return out, nil
}

// ListAllOwnedByPrefix 列出所有 owned_by 以指定前缀（如 "exposure:"）开头的入口路由，供孤儿扫描使用（M3d §3）。
func (s *Service) ListAllOwnedByPrefix(_ context.Context, prefix string) ([]RouteDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionIngressRoutes)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.NewExp("[[owned_by]] LIKE {:pfx}", dbx.Params{"pfx": prefix + "%"})).
		OrderBy("owned_by ASC", "hostname ASC").
		All(&recs); err != nil {
		return nil, err
	}
	out := make([]RouteDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToRouteDTO(r))
	}
	return out, nil
}

// AdminHTTPPort 返回 ohmynet 管理界面当前监听端口（用于 D3 禁止将管理界面端口映射至公网）；未知时返回 0。
func (s *Service) AdminHTTPPort() int {
	if s == nil || strings.TrimSpace(s.adminHTTPAddr) == "" {
		return 0
	}
	_, port, err := parseAddrPort(s.adminHTTPAddr)
	if err != nil || port <= 0 {
		return 0
	}
	return port
}

// DirectPortAcceptsIPv4 只读判断 ingress 的指定 direct 监听端口是否接受来自 NAS 局域网 IPv4 的连接（M6b D5 / §6）。
// localIPv4 非空时，若某条 direct_listen 绑定到具体 IPv4 地址则要求与 localIPv4 一致；通配地址（"" / 0.0.0.0 / ::）均视为接受。
// 仅监听在具体 IPv6 地址（如 [2001:db8::1]:8443）或回环地址上的端口返回 false。
func (s *Service) DirectPortAcceptsIPv4(ctx context.Context, port int, localIPv4 string) (bool, error) {
	if port <= 0 || port > 65535 {
		return false, nil
	}
	cfg, err := s.GetSettings(ctx)
	if err != nil {
		return false, err
	}
	var wantIP netip.Addr
	if trimmed := strings.TrimSpace(localIPv4); trimmed != "" {
		if parsed, pErr := netip.ParseAddr(trimmed); pErr == nil && parsed.Unmap().Is4() {
			wantIP = parsed.Unmap()
		}
	}
	for _, raw := range cfg.DirectListen {
		host, p, pErr := parseAddrPort(raw)
		if pErr != nil || p != port {
			continue
		}
		if directBindHostAcceptsLANIPv4(host, wantIP) {
			return true, nil
		}
	}
	return false, nil
}

// DirectIPv4ListenPorts 只读返回所有已配置的 direct_listen 端口中接受 NAS 局域网 IPv4 的端口列表与全部 direct 端口列表（M6b D5）。
func (s *Service) DirectIPv4ListenPorts(ctx context.Context, localIPv4 string) (ipv4Ports []int, allDirectPorts []int, err error) {
	cfg, err := s.GetSettings(ctx)
	if err != nil {
		return nil, nil, err
	}
	var wantIP netip.Addr
	if trimmed := strings.TrimSpace(localIPv4); trimmed != "" {
		if parsed, pErr := netip.ParseAddr(trimmed); pErr == nil && parsed.Unmap().Is4() {
			wantIP = parsed.Unmap()
		}
	}
	seenAll := make(map[int]struct{}, len(cfg.DirectListen))
	seenV4 := make(map[int]struct{}, len(cfg.DirectListen))
	for _, raw := range cfg.DirectListen {
		host, p, pErr := parseAddrPort(raw)
		if pErr != nil || p <= 0 || p > 65535 {
			continue
		}
		if _, ok := seenAll[p]; !ok {
			seenAll[p] = struct{}{}
			allDirectPorts = append(allDirectPorts, p)
		}
		if directBindHostAcceptsLANIPv4(host, wantIP) {
			if _, ok := seenV4[p]; !ok {
				seenV4[p] = struct{}{}
				ipv4Ports = append(ipv4Ports, p)
			}
		}
	}
	return ipv4Ports, allDirectPorts, nil
}

func directBindHostAcceptsLANIPv4(host string, wantLocalIPv4 netip.Addr) bool {
	// net.Listen("tcp", ":port" / "0.0.0.0:port" / "[::]:port") 在双栈主机上均接受 IPv4 入站。
	if isWildcardBindHost(host) {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	if !ip.Is4() || ip.IsLoopback() {
		return false
	}
	if wantLocalIPv4.IsValid() {
		return ip == wantLocalIPv4
	}
	return true
}

func (s *Service) findRouteByHostname(normHost string) (*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionIngressRoutes)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"hostname": normHost}).Limit(1).All(&recs); err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	return recs[0], nil
}

func decodeOwnedRouteState(v any) (*OwnedRouteChangeState, error) {
	if v == nil {
		return nil, errors.New("ingress owned change state is nil")
	}
	switch s := v.(type) {
	case *OwnedRouteChangeState:
		if s == nil {
			return nil, errors.New("ingress owned change state is nil")
		}
		return s, nil
	case OwnedRouteChangeState:
		return &s, nil
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("encode ingress change state: %w", err)
		}
		var out OwnedRouteChangeState
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("decode ingress change state: %w", err)
		}
		return &out, nil
	}
}
