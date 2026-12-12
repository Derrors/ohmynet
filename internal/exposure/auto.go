package exposure

import (
	"context"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/netdiag"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const netdiagPathIPv6Direct = "ipv6_direct"

type autoResolution struct {
	resolvedStrategy string
	resolveReason    string
	ipv6Port         int
	warnings         []string
	ipv6Available    bool
	frpAvailable     bool
	profileStale     bool
	profileMissing   bool
	missingPortProbe bool
}

type ipv6CheckResult struct {
	available        bool
	selectedPort     int
	directPorts      []int
	openPorts        []int
	profileMissing   bool
	profileStale     bool
	missingPortProbe bool
	reason           string
}

type frpCheckResult struct {
	available  bool
	vhostPort  int
	publicIPv4 string
	reason     string
}

// evaluateIPv6ForAuto 按 M3d §5.2 规则 1 & 4 判定 auto 策略下 IPv6 直连是否可用：
//   - 需要存在环境画像且未超过 24h；
//   - 画像中 ipv6_direct 为 available；
//   - 在 ingress direct_listen 端口配置顺序中，至少有一个端口在候选端口检查或 ingress 端口检查中被确认为 open（且检查未超过 24h）；
//   - 取第一个满足条件的端口作为 ipv6_port。
func (s *Service) evaluateIPv6ForAuto(ctx context.Context) ipv6CheckResult {
	res := ipv6CheckResult{}
	if s.netdiag == nil {
		res.profileMissing = true
		res.reason = "未配置网络诊断画像，请先运行网络诊断"
		return res
	}
	paths, generatedAt, ok := s.netdiag.ExposurePaths()
	if !ok {
		res.profileMissing = true
		res.reason = "尚未生成网络环境画像，请先运行网络诊断"
		return res
	}
	now := s.now()
	if generatedAt.IsZero() || now.Sub(generatedAt) > StaleProfileAge {
		res.profileStale = true
		res.reason = "网络环境画像已超过 24 小时，请先重新运行网络诊断"
		return res
	}

	var v6Path *netdiag.ExposurePath
	for i := range paths {
		if paths[i].Path == netdiagPathIPv6Direct {
			v6Path = &paths[i]
			break
		}
	}
	if v6Path == nil || !v6Path.Available {
		if v6Path != nil && strings.TrimSpace(v6Path.Reason) != "" {
			res.reason = fmt.Sprintf("环境画像判定 IPv6 直连不可用（%s）", v6Path.Reason)
		} else {
			res.reason = "环境画像判定 IPv6 直连不可用"
		}
		return res
	}

	if s.ingress == nil {
		res.reason = "ingress 模块未就绪，无法读取 direct 监听端口"
		return res
	}
	directPorts := s.ingress.DirectListenPorts(ctx)
	res.directPorts = directPorts
	if len(directPorts) == 0 {
		res.reason = "ingress 未配置任何 direct 监听端口"
		return res
	}

	anyProbed := false
	anyFreshProbe := false
	for _, port := range directPorts {
		open, checkedAt, found := s.netdiag.InboundIPv6Port(port)
		if !found {
			continue
		}
		anyProbed = true
		if !checkedAt.IsZero() && now.Sub(checkedAt) > StaleProfileAge {
			continue
		}
		anyFreshProbe = true
		if open {
			res.openPorts = append(res.openPorts, port)
			if res.selectedPort == 0 {
				res.selectedPort = port
			}
		}
	}

	if !anyProbed {
		res.missingPortProbe = true
		res.reason = "缺少 IPv6 候选端口或 ingress 端口可达性检查结果，请先在网络诊断页运行候选端口检查"
		return res
	}
	if !anyFreshProbe {
		res.profileStale = true
		res.reason = "IPv6 入站端口检查结果已超过 24 小时，请先重新运行网络诊断或候选端口检查"
		return res
	}
	if res.selectedPort == 0 {
		res.reason = fmt.Sprintf("ingress direct 监听端口 %v 在入站检查中均未确认为 open", directPorts)
		return res
	}

	res.available = true
	res.reason = fmt.Sprintf("IPv6 直连可用（端口 %d 已确认 open）", res.selectedPort)
	return res
}

// evaluateFRPForStrategy 检查 §4.2 的 frp 策略前提是否满足。
func (s *Service) evaluateFRPForStrategy(ctx context.Context, expRec *core.Record, frpInfo *resolvedFRPInfo) frpCheckResult {
	res := frpCheckResult{}
	if expRec.GetString("access") == AccessLANOnly {
		res.reason = "access=lan_only 不能使用 frp 路径"
		return res
	}
	if strings.TrimSpace(expRec.GetString("frp_server")) == "" {
		res.reason = "未配置 frp_server"
		return res
	}
	if frpInfo == nil {
		res.reason = "关联的 frp_server 不存在或无法读取"
		return res
	}
	if !frpInfo.serverEnabled {
		res.reason = fmt.Sprintf("frp_server %q 未启用", frpInfo.serverName)
		return res
	}
	if !frpInfo.serverRunning {
		res.reason = fmt.Sprintf("frp_server %q 当前未运行", frpInfo.serverName)
		return res
	}

	tlsMode := expRec.GetString("tls_mode")
	var vhostPort int
	if tlsMode == TLSModeNone {
		vhostPort = frpInfo.vhostHTTPPort
		if vhostPort <= 0 {
			res.reason = fmt.Sprintf("frp_server %q 未配置有效的 vhostHTTPPort", frpInfo.serverName)
			return res
		}
	} else {
		vhostPort = frpInfo.vhostHTTPSPort
		if vhostPort <= 0 {
			res.reason = fmt.Sprintf("frp_server %q 未配置有效的 vhostHTTPSPort", frpInfo.serverName)
			return res
		}
	}

	pubV4 := strings.TrimSpace(frpInfo.publicIPv4)
	if pubV4 == "" {
		pubV4 = strings.TrimSpace(expRec.GetString("frp_public_ipv4"))
	}
	if pubV4 == "" {
		res.reason = fmt.Sprintf("frp_server %q 缺少公网 IPv4 地址（frp_public_ipv4）", frpInfo.serverName)
		return res
	}

	if tlsMode == TLSModeACME {
		if s.ingress == nil {
			res.reason = "ingress 模块未就绪"
			return res
		}
		if _, _, ok := s.ingress.FRPListenHostPort(ctx); !ok {
			res.reason = "ingress 未配置 frp_listen 监听地址"
			return res
		}
	}

	res.available = true
	res.vhostPort = vhostPort
	res.publicIPv4 = pubV4
	res.reason = fmt.Sprintf("frp 可用（server=%s, vhost_port=%d, ipv4=%s）", frpInfo.serverName, vhostPort, pubV4)
	return res
}

// resolveAutoStrategy 按 M3d §5.2 规则在生成 Plan 时选定具体策略并生成可解释理由与告警（D5）。
// 按 M6b D9，auto 策略绝不选择 port_forward（用户须显式指定 port_forward）。
func (s *Service) resolveAutoStrategy(ctx context.Context, expRec *core.Record, frpInfo *resolvedFRPInfo) (*autoResolution, error) {
	v6 := s.evaluateIPv6ForAuto(ctx)
	frp := s.evaluateFRPForStrategy(ctx, expRec, frpInfo)

	out := &autoResolution{
		ipv6Available:    v6.available,
		frpAvailable:     frp.available,
		profileStale:     v6.profileStale,
		profileMissing:   v6.profileMissing,
		missingPortProbe: v6.missingPortProbe,
	}

	if v6.profileStale {
		out.warnings = append(out.warnings, "环境画像已超过 24 小时，本次规划未启用 IPv6 直连，建议重新运行网络诊断")
	} else if v6.profileMissing || v6.missingPortProbe {
		out.warnings = append(out.warnings, v6.reason)
	}

	switch {
	case v6.available && frp.available:
		// M3d §5.2 修订（M4）：在已确认 open 的 direct 端口中，若存在等于 frps vhostHTTPSPort 的端口，
		// 优先取它作为 ipv6_port（得到 hybrid）；否则按配置顺序取第一个 open 端口作为提示。
		matchedPort := 0
		for _, p := range v6.openPorts {
			if p == frp.vhostPort {
				matchedPort = p
				break
			}
		}
		if matchedPort > 0 {
			out.resolvedStrategy = StrategyHybrid
			out.ipv6Port = matchedPort
			out.resolveReason = fmt.Sprintf(
				"IPv6 直连（端口 %d）与 frp（%s，vhostHTTPSPort=%d）均可用且端口一致，已选择 hybrid 双栈策略",
				matchedPort, frpInfo.serverName, frp.vhostPort,
			)
			return out, nil
		}
		out.resolvedStrategy = StrategyFRP
		out.ipv6Port = 0
		out.resolveReason = fmt.Sprintf(
			"IPv6 直连（端口 %d）与 frp（vhostHTTPSPort=%d）均可用但端口不一致，已选择 frp；将 frps vhostHTTPSPort 改为 %d 可启用 hybrid",
			v6.selectedPort, frp.vhostPort, v6.selectedPort,
		)
		return out, nil

	case frp.available && !v6.available:
		out.resolvedStrategy = StrategyFRP
		out.resolveReason = fmt.Sprintf("仅 frp 路径可用（%s）；IPv6 直连未采用：%s", frp.reason, v6.reason)
		return out, nil

	case v6.available && !frp.available:
		out.resolvedStrategy = StrategyIPv6
		out.ipv6Port = v6.selectedPort
		out.resolveReason = fmt.Sprintf("仅 IPv6 直连可用（端口 %d）；frp 不可用：%s", v6.selectedPort, frp.reason)
		out.warnings = append(out.warnings, "仅 IPv6 直连生效，纯 IPv4 访客不可达")
		return out, nil

	default:
		return nil, fmt.Errorf("%w: auto strategy could not find any available path (IPv6: %s; frp: %s)", ErrPrecheckFailed, v6.reason, frp.reason)
	}
}

// resolveExplicitIPv6Port 为显式 strategy=ipv6 / hybrid 选择并校验 direct 监听端口与环境画像前提（§4.2）。
func (s *Service) resolveExplicitIPv6Port(ctx context.Context, requirePort int) (port int, warnings []string, err error) {
	if s.ingress == nil {
		return 0, nil, fmt.Errorf("%w: ingress manager unavailable", ErrPrecheckFailed)
	}
	directPorts := s.ingress.DirectListenPorts(ctx)
	if len(directPorts) == 0 {
		return 0, nil, fmt.Errorf("%w: ingress has no direct_listen ports configured", ErrPrecheckFailed)
	}
	if s.netdiag == nil {
		return 0, nil, fmt.Errorf("%w: netdiag inspector unavailable; cannot verify ipv6_direct availability", ErrPrecheckFailed)
	}
	paths, generatedAt, ok := s.netdiag.ExposurePaths()
	if !ok {
		return 0, nil, fmt.Errorf("%w: no network diagnostic profile available; run network diagnostics first", ErrPrecheckFailed)
	}
	if !generatedAt.IsZero() && s.now().Sub(generatedAt) > StaleProfileAge {
		warnings = append(warnings, "环境画像已超过 24 小时，建议重新运行网络诊断以确认 IPv6 直连状态")
	}

	ipv6DirectOK := false
	ipv6Reason := "ipv6_direct path not present in network diagnostic profile"
	for _, p := range paths {
		if p.Path == netdiagPathIPv6Direct {
			ipv6DirectOK = p.Available
			if strings.TrimSpace(p.Reason) != "" {
				ipv6Reason = p.Reason
			}
			break
		}
	}
	if !ipv6DirectOK {
		return 0, nil, fmt.Errorf("%w: netdiag profile reports ipv6_direct is unavailable (%s)", ErrPrecheckFailed, ipv6Reason)
	}

	// 按 direct_listen 配置顺序收集已确认为 open 的端口；若尚未运行候选端口检查，则按配置顺序兜底并附告警。
	var openPorts []int
	anyProbed := false
	for _, p := range directPorts {
		open, _, found := s.netdiag.InboundIPv6Port(p)
		if found {
			anyProbed = true
			if open {
				openPorts = append(openPorts, p)
			}
		}
	}

	if requirePort > 0 {
		// hybrid 模式：要求 frp_vhost_https_port == ipv6_port（§4.2）。
		inDirect := false
		for _, p := range directPorts {
			if p == requirePort {
				inDirect = true
				break
			}
		}
		if !inDirect {
			fallbackPort := directPorts[0]
			if len(openPorts) > 0 {
				fallbackPort = openPorts[0]
			}
			return 0, nil, fmt.Errorf(
				"%w: hybrid strategy requires frp_vhost_https_port (%d) == ipv6_port (%d); direct_listen ports are %v",
				ErrPrecheckFailed, requirePort, fallbackPort, directPorts,
			)
		}
		if open, _, found := s.netdiag.InboundIPv6Port(requirePort); found && !open {
			return 0, nil, fmt.Errorf(
				"%w: hybrid strategy port %d matches frp_vhost_https_port but was not open in inbound IPv6 probe",
				ErrPrecheckFailed, requirePort,
			)
		} else if !found {
			warnings = append(warnings, fmt.Sprintf("端口 %d 尚未经过入站可达性探测确认 open，建议运行候选端口检查", requirePort))
		}
		return requirePort, warnings, nil
	}

	// 显式 ipv6 模式：优先取第一个确认为 open 的 direct 端口，其次回落到 direct_listen[0] 并告警。
	if len(openPorts) > 0 {
		return openPorts[0], warnings, nil
	}
	if !anyProbed {
		warnings = append(warnings, fmt.Sprintf("尚未执行 IPv6 入站候选端口检查，暂按配置顺序选用 direct 监听端口 %d", directPorts[0]))
	} else {
		warnings = append(warnings, fmt.Sprintf("ingress direct 监听端口 %v 尚未在入站检查中确认 open，暂选用 %d，请确认端口未被运营商或防火墙封锁", directPorts, directPorts[0]))
	}
	return directPorts[0], warnings, nil
}

// evaluateAutoReplanSuggestion 在只读健康检查中评估 auto 策略是否有更优路径（D5：仅返回建议文案，绝不自动切换）。
func (s *Service) evaluateAutoReplanSuggestion(ctx context.Context, expRec *core.Record, frpInfo *resolvedFRPInfo) string {
	if expRec.GetString("strategy") != StrategyAuto {
		return ""
	}
	current := expRec.GetString("resolved_strategy")
	if current == "" {
		return ""
	}
	res, err := s.resolveAutoStrategy(ctx, expRec, frpInfo)
	if err != nil || res == nil || res.resolvedStrategy == "" {
		return ""
	}
	if res.resolvedStrategy != current {
		return fmt.Sprintf("环境画像变化：当前为 %s，建议重新规划以评估切换为 %s（%s）", current, res.resolvedStrategy, res.resolveReason)
	}
	if current == StrategyIPv6 || current == StrategyHybrid {
		curPort := expRec.GetInt("ipv6_port")
		if curPort > 0 && res.ipv6Port > 0 && curPort != res.ipv6Port {
			return fmt.Sprintf("环境画像变化：当前 IPv6 端口为 %d，建议重新规划（最新首选开放端口为 %d）", curPort, res.ipv6Port)
		}
	}
	return ""
}
