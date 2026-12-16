// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/application/proxy/conflicts.go
package tunnel

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// checkProxyConflicts 在保存已启用代理前校验端口与域名冲突，避免错误只出现在运行时 frpc 日志里：
//   - 同一服务器下启用的 tcp/udp 代理共享非 0 remote_port 时冲突（tcp 与 udp 端口空间相互独立）；
//   - 同一服务器下启用的 http/https/tcpmux 代理共享 subdomain 或 custom_domains 时冲突（http 仅在 locations 重叠时冲突）；
//   - 处于同一负载均衡组（loadBalancer.group 与 groupKey 相同，仅 tcp/http/tcpmux 支持）或不同 routeByHTTPUser（仅 http/tcpmux）允许共享；
//   - 禁用状态的代理不参与冲突检查。
func checkProxyConflicts(app core.App, r *core.Record) error {
	if !r.GetBool("enabled") {
		return nil
	}
	proxyType := strings.ToLower(strings.TrimSpace(r.GetString("proxy_type")))
	switch proxyType {
	case "tcp", "udp", "http", "https", "tcpmux":
	default:
		return nil
	}

	exprs := []dbx.Expression{
		dbx.HashExp{
			"server":     r.GetString("server"),
			"proxy_type": proxyType,
			"enabled":    true,
		},
	}
	if r.Id != "" {
		exprs = append(exprs, dbx.Not(dbx.HashExp{"id": r.Id}))
	}

	others, err := app.FindAllRecords(collections.CollectionFRPProxies, exprs...)
	if err != nil {
		return err
	}
	opts := proxyConflictOptionsOf(r)

	if proxyType == "tcp" || proxyType == "udp" {
		port := r.GetInt("remote_port")
		if port <= 0 {
			return nil // 0 表示由 frps 自动分配空闲端口
		}
		for _, o := range others {
			if o.GetBool("pending_delete") {
				continue
			}
			if o.GetInt("remote_port") == port && !opts.sharesWith(proxyConflictOptionsOf(o), proxyType) {
				return &ValidationError{
					Field:   "remote_port",
					Code:    CodePortConflict,
					Message: fmt.Sprintf("Remote %s port %d is already used by proxy %q.", proxyType, port, o.GetString("name")),
					Params:  map[string]any{"name": o.GetString("name")},
				}
			}
		}
		return nil
	}

	subdomain := strings.ToLower(strings.TrimSpace(r.GetString("subdomain")))
	domains := lowerNonEmpty(decodeStringSlice(r, "custom_domains"))
	for _, o := range others {
		if o.GetBool("pending_delete") {
			continue
		}
		other := proxyConflictOptionsOf(o)
		if opts.sharesWith(other, proxyType) || (proxyType == "http" && !slicesOverlap(opts.locations(), other.locations())) {
			continue
		}
		if subdomain != "" && strings.EqualFold(strings.TrimSpace(o.GetString("subdomain")), subdomain) {
			return &ValidationError{
				Field:   "subdomain",
				Code:    CodeDomainConflict,
				Message: fmt.Sprintf("Subdomain %q is already used by proxy %q.", subdomain, o.GetString("name")),
				Params:  map[string]any{"name": o.GetString("name")},
			}
		}
		otherDomains := lowerNonEmpty(decodeStringSlice(o, "custom_domains"))
		for _, d := range domains {
			if slices.Contains(otherDomains, d) {
				return &ValidationError{
					Field:   "custom_domains",
					Code:    CodeDomainConflict,
					Message: fmt.Sprintf("Domain %q is already used by proxy %q.", d, o.GetString("name")),
					Params:  map[string]any{"name": o.GetString("name")},
				}
			}
		}
	}
	return nil
}

type proxyConflictOptions struct {
	LoadBalancer struct {
		Group    string `json:"group"`
		GroupKey string `json:"groupKey"`
	} `json:"loadBalancer"`
	Locations       []string `json:"locations"`
	RouteByHTTPUser string   `json:"routeByHTTPUser"`
}

func proxyConflictOptionsOf(r *core.Record) proxyConflictOptions {
	var o proxyConflictOptions
	_ = r.UnmarshalJSONField("options", &o)
	return o
}

func (o proxyConflictOptions) sharesWith(other proxyConflictOptions, proxyType string) bool {
	if proxyType != "tcp" && proxyType != "http" && proxyType != "tcpmux" {
		return false
	}
	if o.LoadBalancer.Group != "" &&
		o.LoadBalancer.Group == other.LoadBalancer.Group &&
		o.LoadBalancer.GroupKey == other.LoadBalancer.GroupKey {
		return true
	}
	return (proxyType == "http" || proxyType == "tcpmux") && o.RouteByHTTPUser != other.RouteByHTTPUser
}

func (o proxyConflictOptions) locations() []string {
	if len(o.Locations) == 0 {
		return []string{""}
	}
	return o.Locations
}

func slicesOverlap(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

// checkVisitorConflicts 校验全宿主机范围内所有已启用访问者的本地监听端口冲突（跨服务器检查）：
//   - stcp 与 xtcp 共享本地 TCP 端口空间；sudp 占用独立的 UDP 端口空间；
//   - 通配地址（0.0.0.0 / ::）保守地视为与双栈任一地址重叠；
//   - bind_port <= 0 表示仅内部连接不监听本地端口，跳过检查。
func checkVisitorConflicts(app core.App, r *core.Record) error {
	if !r.GetBool("enabled") {
		return nil
	}
	port := r.GetInt("bind_port")
	if port <= 0 {
		return nil
	}

	exprs := []dbx.Expression{
		dbx.HashExp{
			"bind_port": port,
			"enabled":   true,
		},
	}
	if r.Id != "" {
		exprs = append(exprs, dbx.Not(dbx.HashExp{"id": r.Id}))
	}

	others, err := app.FindAllRecords(collections.CollectionFRPVisitors, exprs...)
	if err != nil {
		return err
	}
	addr := effectiveVisitorBindAddr(r)
	for _, o := range others {
		if o.GetBool("pending_delete") {
			continue
		}
		if visitorTransportProto(r) != visitorTransportProto(o) {
			continue
		}
		if bindAddrsOverlap(addr, effectiveVisitorBindAddr(o)) {
			return &ValidationError{
				Field:   "bind_port",
				Code:    CodeBindConflict,
				Message: fmt.Sprintf("Local port %d is already used by visitor %q.", port, o.GetString("name")),
				Params:  map[string]any{"name": o.GetString("name")},
			}
		}
	}
	return nil
}

func visitorTransportProto(r *core.Record) string {
	if strings.EqualFold(strings.TrimSpace(r.GetString("visitor_type")), "sudp") {
		return "udp"
	}
	return "tcp"
}

func effectiveVisitorBindAddr(r *core.Record) string {
	if a := strings.TrimSpace(r.GetString("bind_addr")); a != "" {
		return a
	}
	return "127.0.0.1"
}

func bindAddrsOverlap(a, b string) bool {
	left, leftErr := netip.ParseAddr(a)
	right, rightErr := netip.ParseAddr(b)
	if leftErr != nil || rightErr != nil {
		return strings.EqualFold(a, b)
	}
	left, right = left.Unmap(), right.Unmap()
	if left.IsUnspecified() || right.IsUnspecified() {
		return true
	}
	return left == right
}

func lowerNonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func decodeStringSlice(r *core.Record, field string) []string {
	var out []string
	_ = r.UnmarshalJSONField(field, &out)
	if out == nil {
		return []string{}
	}
	return out
}
