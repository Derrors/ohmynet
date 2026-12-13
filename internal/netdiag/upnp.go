package netdiag

import (
	"log/slog"
	"net/netip"
	"net/url"

	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/upnp"
)

// 复用 internal/upnp 提供的只读 UPnP IGD 协议客户端与常量（统一唯一实现来源）。
const (
	ActionGetExternalIPAddress  = upnp.ActionGetExternalIPAddress
	ActionGetStatusInfo         = upnp.ActionGetStatusInfo
	ActionGetConnectionTypeInfo = upnp.ActionGetConnectionTypeInfo
)

var (
	ErrActionNotAllowed         = upnp.ErrActionNotAllowed
	ErrIGDNotFound              = upnp.ErrIGDNotFound
	ErrUntrustedSSDPOrigin      = upnp.ErrUntrustedSSDPOrigin
	ErrIGDNotDefaultGateway     = upnp.ErrIGDNotDefaultGateway
	ErrControlURLOriginMismatch = upnp.ErrControlURLOriginMismatch
	ErrRedirectNotAllowed       = upnp.ErrRedirectNotAllowed
)

type (
	UPnPClient         = upnp.Client
	SOAPCallLog        = upnp.SOAPCallLog
	SSDPCandidate      = upnp.SSDPCandidate
	GatewayIGDInfo     = upnp.GatewayIGDInfo
	ReadOnlyUPnPClient = upnp.ReadOnlyUPnPClient
)

func IsAllowedReadOnlySOAPAction(action string) bool {
	return upnp.IsAllowedReadOnlySOAPAction(action)
}

func IsSupportedIGDServiceType(serviceType string) bool {
	return upnp.IsSupportedIGDServiceType(serviceType)
}

func NewReadOnlyUPnPClient(netMgr *netx.Manager, logger *slog.Logger) *ReadOnlyUPnPClient {
	return upnp.NewReadOnlyUPnPClient(netMgr, logger)
}

func ValidateSSDPLocation(descURL string, senderIP netip.Addr, egress *netx.EgressInfo, requireGateway bool) (*url.URL, bool, error) {
	return upnp.ValidateSSDPLocation(descURL, senderIP, egress, requireGateway)
}

func ValidateControlURLSameOrigin(locationURL *url.URL, rawControlURL string) (string, error) {
	return upnp.ValidateControlURLSameOrigin(locationURL, rawControlURL)
}
