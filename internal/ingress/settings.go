package ingress

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// NormalizeAndValidateSettings 校验并规范化 ingress 监听配置：
// - direct_listen 允许为空（默认不监听），非空时每项必须为合法 host:port 且不得与管理界面地址冲突；
// - frp_listen 允许为空，非空时必须为回环地址（127.0.0.0/8 或 ::1）加端口，且不得与管理界面或 direct_listen 冲突。
func NormalizeAndValidateSettings(in Settings, adminHTTPAddr string) (Settings, error) {
	out := Settings{
		DirectListen: make([]string, 0, len(in.DirectListen)),
	}
	seenDirect := make(map[string]struct{}, len(in.DirectListen))

	for _, raw := range in.DirectListen {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		norm, err := normalizeListenAddr(addr, false)
		if err != nil {
			return Settings{}, fmt.Errorf("%w: direct_listen %q: %v", ErrInvalidInput, addr, err)
		}
		if _, dup := seenDirect[norm]; dup {
			continue
		}
		if adminHTTPAddr != "" && listenAddrsConflict(norm, adminHTTPAddr) {
			return Settings{}, fmt.Errorf("%w: direct_listen %q conflicts with admin HTTP address %q", ErrInvalidInput, norm, adminHTTPAddr)
		}
		seenDirect[norm] = struct{}{}
		out.DirectListen = append(out.DirectListen, norm)
	}

	if frpRaw := strings.TrimSpace(in.FRPListen); frpRaw != "" {
		normFRP, err := normalizeListenAddr(frpRaw, true)
		if err != nil {
			return Settings{}, fmt.Errorf("%w: frp_listen %q: %v", ErrInvalidInput, frpRaw, err)
		}
		if adminHTTPAddr != "" && listenAddrsConflict(normFRP, adminHTTPAddr) {
			return Settings{}, fmt.Errorf("%w: frp_listen %q conflicts with admin HTTP address %q", ErrInvalidInput, normFRP, adminHTTPAddr)
		}
		for _, dl := range out.DirectListen {
			if listenAddrsConflict(normFRP, dl) {
				return Settings{}, fmt.Errorf("%w: frp_listen %q conflicts with direct_listen %q", ErrInvalidInput, normFRP, dl)
			}
		}
		out.FRPListen = normFRP
	}

	return out, nil
}

func normalizeListenAddr(raw string, requireLoopback bool) (string, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("must be host:port (%v)", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", fmt.Errorf("invalid port %q", portStr)
	}
	// 端口 0 仅在明确绑 127.0.0.1:0 / [::1]:0 供测试动态端口时合法；常规场景也检查 host 合法性
	if host == "" {
		if requireLoopback {
			return "", fmt.Errorf("frp_listen must bind to a loopback IP (e.g. 127.0.0.1:18443), not wildcard")
		}
		return net.JoinHostPort("", portStr), nil
	}

	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", fmt.Errorf("host %q must be an IP literal", host)
	}
	ip = ip.Unmap()
	if requireLoopback && !ip.IsLoopback() {
		return "", fmt.Errorf("frp_listen must bind strictly to a loopback IP (127.0.0.0/8 or ::1), got %s", ip)
	}
	return net.JoinHostPort(ip.String(), portStr), nil
}

func listenAddrsConflict(a, b string) bool {
	ha, pa, errA := parseAddrPort(a)
	hb, pb, errB := parseAddrPort(b)
	if errA != nil || errB != nil {
		return false
	}
	if pa == 0 || pb == 0 || pa != pb {
		return false
	}
	// 任意一方为通配地址（"" / 0.0.0.0 / ::）且端口一致，视为冲突
	if isWildcardBindHost(ha) || isWildcardBindHost(hb) {
		return true
	}
	return ha == hb
}

func parseAddrPort(raw string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, err
	}
	if host == "" {
		return "", port, nil
	}
	if strings.EqualFold(host, "localhost") {
		return "127.0.0.1", port, nil
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String(), port, nil
	}
	return strings.ToLower(host), port, nil
}

func isWildcardBindHost(host string) bool {
	if host == "" || host == "0.0.0.0" || host == "::" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsUnspecified()
	}
	return false
}
