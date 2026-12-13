// Package upnpigd 实现基于 UPnP IGD 的端口映射写客户端（docs/design.md §5.11 / M6b D1–D4）。
// 发现与来源/默认网关/同源校验全部复用 internal/upnp，动作受 D2 严格白名单与 D6 全局开关双重保护。
package upnpigd

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/Derrors/ohmynet/internal/upnp"
)

// GatewayEndpoint 表示经默认网关校验与 controlURL 同源校验的可信 IGD 控制端点。
type GatewayEndpoint struct {
	Location     string
	LocationHost string
	ControlURL   string
	ServiceType  string
	SenderIP     netip.Addr
	EgressIPv4   netip.Addr
	Manufacturer string
	ModelName    string
	FriendlyName string
}

// IGDLocator 定义定位已校验默认网关 IGD 控制端点的唯一接口（M6b §3 #2）。
// 生产代码仅存在 NetdiagIGDLocator 一种实现，绝不接受用户手工输入的 IGD 地址或 controlURL。
type IGDLocator interface {
	Locate(ctx context.Context) (*GatewayEndpoint, error)
}

// NetdiagIGDLocator 是唯一的生产 IGDLocator 实现，完全复用 internal/upnp 的 SSDP 发现、
// ValidateSSDPLocation(requireGateway=true)、禁重定向描述抓取与 ValidateControlURLSameOrigin。
type NetdiagIGDLocator struct {
	roClient *upnp.ReadOnlyUPnPClient
}

// NewNetdiagIGDLocator 创建基于 upnp.ReadOnlyUPnPClient 的生产 IGDLocator（M6b §3 #2）。
func NewNetdiagIGDLocator(roClient *upnp.ReadOnlyUPnPClient) *NetdiagIGDLocator {
	return &NetdiagIGDLocator{roClient: roClient}
}

// NewUPnPIGDLocator 为 NewNetdiagIGDLocator 的语义化构造方法（供上层装配逐步去 netdiag 命名）。
func NewUPnPIGDLocator(roClient *upnp.ReadOnlyUPnPClient) *NetdiagIGDLocator {
	return NewNetdiagIGDLocator(roClient)
}

// Locate 发现并校验局域网默认网关上的 UPnP IGD 控制端点。
func (l *NetdiagIGDLocator) Locate(ctx context.Context) (*GatewayEndpoint, error) {
	if l == nil || l.roClient == nil {
		return nil, fmt.Errorf("%w: read-only UPnP client unavailable", ErrIGDNotFound)
	}
	info, err := l.roClient.DiscoverGatewayIGD(ctx)
	if err != nil {
		switch {
		case errors.Is(err, upnp.ErrIGDNotDefaultGateway):
			return nil, fmt.Errorf("%w: %v", ErrIGDNotGateway, err)
		case errors.Is(err, upnp.ErrIGDNotFound):
			return nil, fmt.Errorf("%w: %v", ErrIGDNotFound, err)
		case errors.Is(err, upnp.ErrRedirectNotAllowed):
			return nil, fmt.Errorf("%w: %v", ErrRedirectNotAllowed, err)
		default:
			return nil, fmt.Errorf("%w: %v", ErrIGDNotFound, err)
		}
	}
	if info == nil || info.ControlURL == "" || !upnp.IsSupportedIGDServiceType(info.ServiceType) {
		return nil, ErrIGDNotFound
	}
	return &GatewayEndpoint{
		Location:     info.Location,
		LocationHost: info.LocationHost,
		ControlURL:   info.ControlURL,
		ServiceType:  info.ServiceType,
		SenderIP:     info.SenderIP.Unmap(),
		EgressIPv4:   info.EgressIPv4.Unmap(),
		Manufacturer: info.Manufacturer,
		ModelName:    info.ModelName,
		FriendlyName: info.FriendlyName,
	}, nil
}
