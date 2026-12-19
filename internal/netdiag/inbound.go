package netdiag

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/netx/ipclass"
)

const (
	InboundStatusNoAgent = "no_agent"
	InboundStatusOK      = "ok"
	InboundStatusPartial = "partial"
	InboundStatusFailed  = "failed"

	CandidateStatusOpen          = "open"
	CandidateStatusBlocked       = "blocked"
	CandidateStatusSkippedInUse  = "skipped_in_use"
	CandidateStatusSkipped       = "skipped" // agent 总超时截断导致未测，绝不误判为 blocked
	CandidateStatusNonceMismatch = "nonce_mismatch"
	CandidateStatusUnreachable   = "unreachable"
	CandidateStatusNoRouteFamily = "no_route_family"
	CandidateStatusRejected      = "rejected"
	CandidateStatusBindError     = "bind_error"

	DefaultCandidateListenTimeout = 30 * time.Second
	maxCandidateConnsPerPort      = 16 // 临时监听单端口最大受理连接数上限，防止 30s 窗口内被扫描打满 goroutine
)

// DefaultCandidatePorts 为默认候选入站端口列表。
var DefaultCandidatePorts = []int{443, 8443, 2053, 2083, 2087, 2096, 9443}

var (
	// ErrInboundInvalid 表示入站可达性探测输入非法（如目标 IP 不属于本机网卡、端口越界等）。
	ErrInboundInvalid = errors.New("invalid inbound probe request")
	// ErrNoAgentAvailable 表示尚未配置可用的在线 VPS agent。
	ErrNoAgentAvailable = errors.New("no VPS agent configured")
	// ErrCandidateCheckInProgress 表示当前已有候选端口检查正在执行。
	ErrCandidateCheckInProgress = errors.New("candidate port check is already in progress")
)

// InboundAgentInfo 描述可用于入站探测的 VPS agent 摘要。
type InboundAgentInfo struct {
	ID                       string
	Name                     string
	Status                   string
	AllowPrivateProbeTargets bool
}

// InboundAgentProber 定义 netdiag 调用 agent 模块执行外网反向探测的最小接口（docs/design.md §9）。
type InboundAgentProber interface {
	ListProbeAgents(ctx context.Context) ([]InboundAgentInfo, error)
	ProbeTargets(ctx context.Context, agentID string, targets []agentproto.ProbeTarget) (*agentproto.ProbeResponse, error)
}

// InboundDirectTLSInfo 描述 ingress direct 监听器端口与期望证书指纹。
type InboundDirectTLSInfo struct {
	ListenAddr string
	Port       int
	SNI        string
	CertSHA256 string
}

// InboundIngressInspector 定义 netdiag 读取 ingress 对外 TLS 监听信息的只读接口。
type InboundIngressInspector interface {
	ActiveDirectTLSInfo() []InboundDirectTLSInfo
}

// InboundFRPSProxyTarget 描述关联 agent 的 frp_server 上已启用的 TCP 代理端口。
type InboundFRPSProxyTarget struct {
	AgentID    string
	ServerID   string
	ServerName string
	ProxyID    string
	ProxyName  string
	RemotePort int
}

// InboundFRPSProxyInspector 定义 netdiag 读取关联 agent 的 TCP 代理端口的只读接口。
type InboundFRPSProxyInspector interface {
	ListAgentTCPProxyTargets(ctx context.Context) ([]InboundFRPSProxyTarget, error)
}

// InboundIngressCheck 记录单个 ingress 对外端口的 TLS 证书指纹核验结果。
type InboundIngressCheck struct {
	ListenAddr     string `json:"listen_addr"`
	TargetIP       string `json:"target_ip"`
	Port           int    `json:"port"`
	SNI            string `json:"sni"`
	Status         string `json:"status"` // open | refused | timeout | unreachable | no_route_family | cert_mismatch | rejected
	CertMatched    bool   `json:"cert_matched"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	ObservedSHA256 string `json:"observed_sha256,omitempty"`
	DurationMS     int64  `json:"duration_ms"`
	Error          string `json:"error,omitempty"`
}

// InboundFRPSPortCheck 记录单个关联 agent 的 frp TCP 代理端到端端口探测结果。
type InboundFRPSPortCheck struct {
	AgentID    string `json:"agent_id"`
	ServerID   string `json:"server_id"`
	ServerName string `json:"server_name"`
	ProxyID    string `json:"proxy_id"`
	ProxyName  string `json:"proxy_name"`
	Port       int    `json:"port"`
	Status     string `json:"status"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// CandidatePortResult 描述候选端口检查中单个端口的结论。
type CandidatePortResult struct {
	Port         int    `json:"port"`
	Status       string `json:"status"` // open | blocked | skipped_in_use | nonce_mismatch | unreachable | no_route_family | rejected | bind_error
	ProbeStatus  string `json:"probe_status,omitempty"`
	NonceMatched bool   `json:"nonce_matched"`
	DurationMS   int64  `json:"duration_ms"`
	Reason       string `json:"reason,omitempty"`
}

// CandidatePortsReport 记录一次手动触发的候选端口检查汇总结果（写入环境画像供暴露编排 auto 策略使用）。
type CandidatePortsReport struct {
	CheckedAt       time.Time             `json:"checked_at"`
	AgentID         string                `json:"agent_id"`
	AgentName       string                `json:"agent_name"`
	TargetIP        string                `json:"target_ip"`
	IsPrivateTarget bool                  `json:"is_private_target"`
	Results         []CandidatePortResult `json:"results"`
	OpenPorts       []int                 `json:"open_ports,omitempty"`
}

// InboundReport 汇总 netdiag 的入站可达性诊断结果。
type InboundReport struct {
	Status         string                 `json:"status"` // no_agent | ok | partial | failed
	AgentID        string                 `json:"agent_id,omitempty"`
	AgentName      string                 `json:"agent_name,omitempty"`
	AllowPrivate   bool                   `json:"allow_private_probe_targets,omitempty"`
	IngressChecks  []InboundIngressCheck  `json:"ingress_checks,omitempty"`
	FRPSPortChecks []InboundFRPSPortCheck `json:"frps_port_checks,omitempty"`
	CandidatePorts *CandidatePortsReport  `json:"candidate_ports,omitempty"`
	Message        string                 `json:"message,omitempty"`
}

// CandidatePortCheckInput 为手动触发候选端口检查的请求参数。
type CandidatePortCheckInput struct {
	AgentID  string `json:"agent_id,omitempty"`
	TargetIP string `json:"target_ip,omitempty"` // 留空则默认选本机稳定公网 IPv6；若填写必须属于 LocalAllIPs()
	Ports    []int  `json:"ports,omitempty"`     // 留空使用 DefaultCandidatePorts，最多 16 个
}

// InboundPortProbeInput 为手动执行单次入站探测（tcp / tls / frps_port）的请求参数。
type InboundPortProbeInput struct {
	AgentID    string `json:"agent_id,omitempty"`
	TargetIP   string `json:"target_ip,omitempty"` // tcp/tls 必须属于 LocalAllIPs()；frps_port 必须为空
	Port       int    `json:"port"`
	Mode       string `json:"mode"` // tcp | tls | frps_port
	SNI        string `json:"sni,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
}

// LocalTargetOption 描述可供候选端口检查选择的本机网卡地址（私网地址在 UI 标注「仅测试环境」）。
type LocalTargetOption struct {
	IP        string `json:"ip"`
	Family    string `json:"family"` // ipv6 | ipv4
	IsPrivate bool   `json:"is_private"`
	IsDefault bool   `json:"is_default"`
}

// ExposurePaths 从最新环境画像中读取各暴露路径的可用性结论与画像生成时间。
func (s *Service) ExposurePaths() (paths []ExposurePath, generatedAt time.Time, ok bool) {
	rec, err := s.LatestReport()
	if err != nil || rec == nil || rec.Profile == nil {
		return nil, time.Time{}, false
	}
	out := make([]ExposurePath, len(rec.Profile.ExposurePaths))
	copy(out, rec.Profile.ExposurePaths)
	genAt := rec.Profile.GeneratedAt
	if genAt.IsZero() && rec.Created != "" {
		if parsed, pErr := time.Parse(time.RFC3339, rec.Created); pErr == nil {
			genAt = parsed
		}
	}
	return out, genAt, true
}

// InboundIPv6Port 从最新环境画像的入站探测结果（候选端口检查或 ingress 端口检查）中查询指定端口的可达状态。
// 当候选端口检查与 ingress 端口检查同时存在时，优先采纳较新的一次检查；若候选端口检查结果为 skipped_in_use（已被 ingress 占用），则回退采用 ingress 端口检查结果。
func (s *Service) InboundIPv6Port(port int) (open bool, checkedAt time.Time, ok bool) {
	if port < 1 || port > 65535 {
		return false, time.Time{}, false
	}
	rec, err := s.LatestReport()
	if err != nil || rec == nil || rec.Profile == nil || rec.Profile.Inbound == nil {
		return false, time.Time{}, false
	}
	inb := rec.Profile.Inbound
	profTime := rec.Profile.GeneratedAt

	var (
		hasCand  bool
		candOpen bool
		candTime time.Time
	)
	if inb.CandidatePorts != nil {
		ct := inb.CandidatePorts.CheckedAt
		if ct.IsZero() {
			ct = profTime
		}
		for _, r := range inb.CandidatePorts.Results {
			if r.Port != port {
				continue
			}
			// skipped_in_use 说明该端口正被 ingress 监听占用，交由 IngressChecks 判定
			if r.Status == CandidateStatusSkippedInUse || r.Status == CandidateStatusSkipped {
				continue
			}
			hasCand = true
			candOpen = r.Status == CandidateStatusOpen
			candTime = ct
			break
		}
	}

	var (
		hasIng  bool
		ingOpen bool
		ingTime time.Time
	)
	for _, c := range inb.IngressChecks {
		if c.Port != port {
			continue
		}
		hasIng = true
		ingOpen = c.Status == agentproto.ProbeStatusOpen
		ingTime = profTime
		if ingOpen {
			break
		}
	}

	switch {
	case hasCand && hasIng:
		if candTime.After(ingTime) {
			return candOpen, candTime, true
		}
		return ingOpen, ingTime, true
	case hasIng:
		return ingOpen, ingTime, true
	case hasCand:
		return candOpen, candTime, true
	default:
		return false, time.Time{}, false
	}
}

// SetInboundDeps 注入入站可达性探测所需的跨模块只读依赖（由 server.go 装配时注入）。
func (s *Service) SetInboundDeps(prober InboundAgentProber, ing InboundIngressInspector, frp InboundFRPSProxyInspector) {
	s.inboundMu.Lock()
	s.agentProber = prober
	s.ingressInspector = ing
	s.frpsInspector = frp
	s.inboundMu.Unlock()
}

func (s *Service) getInboundDeps() (InboundAgentProber, InboundIngressInspector, InboundFRPSProxyInspector, func(string, string) (net.Listener, error), time.Duration) {
	s.inboundMu.RLock()
	defer s.inboundMu.RUnlock()
	listenFn := s.listenTCPFn
	if listenFn == nil {
		listenFn = net.Listen
	}
	timeout := s.candidateTimeout
	if timeout <= 0 {
		timeout = DefaultCandidateListenTimeout
	}
	return s.agentProber, s.ingressInspector, s.frpsInspector, listenFn, timeout
}

// LocalProbeTargets 返回可供候选端口检查选择的本机网卡地址清单（默认选中稳定全局 IPv6）。
func (s *Service) LocalProbeTargets(_ context.Context) ([]LocalTargetOption, string) {
	var defaultV6 string
	if latest, err := s.LatestReport(); err == nil && latest != nil && latest.Profile != nil {
		defaultV6 = strings.TrimSpace(latest.Profile.IPv6.PreferredStable)
	}
	if defaultV6 == "" && s.netMgr != nil {
		if eg, err := s.netMgr.PhysicalEgress(); err == nil && eg != nil && eg.IPv6.IsValid() && eg.IPv6.IsGlobalUnicast() && !eg.IPv6.IsPrivate() {
			defaultV6 = eg.IPv6.String()
		}
	}

	var rawIPs []netip.Addr
	if s.netMgr != nil {
		rawIPs, _ = s.netMgr.LocalAllIPs()
	}
	opts := make([]LocalTargetOption, 0, len(rawIPs))
	for _, a := range rawIPs {
		ip := a.Unmap()
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			continue
		}
		fam := "ipv4"
		if ip.Is6() {
			fam = "ipv6"
		}
		isPriv := ip.IsPrivate() || ip.IsLoopback() || ipclass.IsCGNAT(ip)
		ipStr := ip.String()
		opts = append(opts, LocalTargetOption{
			IP:        ipStr,
			Family:    fam,
			IsPrivate: isPriv,
			IsDefault: defaultV6 != "" && ipStr == defaultV6,
		})
	}
	sort.Slice(opts, func(i, j int) bool {
		if opts[i].IsDefault != opts[j].IsDefault {
			return opts[i].IsDefault
		}
		if opts[i].IsPrivate != opts[j].IsPrivate {
			return !opts[i].IsPrivate
		}
		if opts[i].Family != opts[j].Family {
			return opts[i].Family == "ipv6"
		}
		return opts[i].IP < opts[j].IP
	})
	return opts, defaultV6
}

// buildInboundReport 在一次常规 netdiag.Run 中执行 ingress TLS 指纹检查与 frps_port 检查（不自动跑候选端口检查）。
func (s *Service) buildInboundReport(ctx context.Context, profile *Profile, prev *Profile) *InboundReport {
	prober, ingInsp, frpInsp, _, _ := s.getInboundDeps()
	rep := &InboundReport{
		Status: InboundStatusNoAgent,
	}
	if prev != nil && prev.Inbound != nil && prev.Inbound.CandidatePorts != nil {
		cp := *prev.Inbound.CandidatePorts
		rep.CandidatePorts = &cp
	}
	if prober == nil {
		rep.Message = "未配置 VPS agent"
		return rep
	}
	agents, err := prober.ListProbeAgents(ctx)
	if err != nil || len(agents) == 0 {
		rep.Message = "no VPS agent configured"
		return rep
	}

	selected := selectPreferredAgent(agents, "")
	rep.AgentID = selected.ID
	rep.AgentName = selected.Name
	rep.AllowPrivate = selected.AllowPrivateProbeTargets

	ingChecks, ingOK, ingFail := probeInboundIngressTLS(ctx, prober, selected.ID, ingInsp, profile)
	rep.IngressChecks = ingChecks
	frpChecks, frpOK, frpFail := probeInboundFRPSPorts(ctx, prober, frpInsp)
	rep.FRPSPortChecks = frpChecks

	hasSuccess := ingOK || frpOK
	hasFailure := ingFail || frpFail
	switch {
	case !hasFailure:
		rep.Status = InboundStatusOK
	case hasSuccess:
		rep.Status = InboundStatusPartial
	default:
		rep.Status = InboundStatusFailed
	}
	return rep
}

func probeInboundIngressTLS(
	ctx context.Context,
	prober InboundAgentProber,
	agentID string,
	ingInsp InboundIngressInspector,
	profile *Profile,
) (checks []InboundIngressCheck, hasSuccess, hasFailure bool) {
	if ingInsp == nil || profile == nil || strings.TrimSpace(profile.IPv6.PreferredStable) == "" {
		return nil, false, false
	}
	directInfos := ingInsp.ActiveDirectTLSInfo()
	if len(directInfos) == 0 {
		return nil, false, false
	}
	targets := make([]agentproto.ProbeTarget, 0, len(directInfos))
	for _, di := range directInfos {
		targets = append(targets, agentproto.ProbeTarget{
			IP:         profile.IPv6.PreferredStable,
			Port:       di.Port,
			Mode:       agentproto.ProbeModeTLS,
			SNI:        di.SNI,
			TimeoutSec: 4,
		})
	}
	pResp, pErr := prober.ProbeTargets(ctx, agentID, targets)
	if pErr != nil {
		for _, di := range directInfos {
			checks = append(checks, InboundIngressCheck{
				ListenAddr:     di.ListenAddr,
				TargetIP:       profile.IPv6.PreferredStable,
				Port:           di.Port,
				SNI:            di.SNI,
				Status:         "unreachable",
				ExpectedSHA256: di.CertSHA256,
				Error:          pErr.Error(),
			})
		}
		return checks, false, true
	}
	if pResp == nil {
		return nil, false, false
	}
	for i, di := range directInfos {
		if i >= len(pResp.Results) {
			break
		}
		r := pResp.Results[i]
		matched := r.Status == agentproto.ProbeStatusOpen &&
			di.CertSHA256 != "" &&
			subtle.ConstantTimeCompare([]byte(r.CertSHA256), []byte(di.CertSHA256)) == 1
		st := r.Status
		if r.Status == agentproto.ProbeStatusOpen && !matched {
			st = "cert_mismatch"
		}
		if st == agentproto.ProbeStatusOpen && matched {
			hasSuccess = true
		} else {
			hasFailure = true
		}
		checks = append(checks, InboundIngressCheck{
			ListenAddr:     di.ListenAddr,
			TargetIP:       profile.IPv6.PreferredStable,
			Port:           di.Port,
			SNI:            di.SNI,
			Status:         st,
			CertMatched:    matched,
			ExpectedSHA256: di.CertSHA256,
			ObservedSHA256: r.CertSHA256,
			DurationMS:     r.DurationMS,
			Error:          r.Error,
		})
	}
	return checks, hasSuccess, hasFailure
}

func probeInboundFRPSPorts(
	ctx context.Context,
	prober InboundAgentProber,
	frpInsp InboundFRPSProxyInspector,
) (checks []InboundFRPSPortCheck, hasSuccess, hasFailure bool) {
	if frpInsp == nil {
		return nil, false, false
	}
	proxyTargets, err := frpInsp.ListAgentTCPProxyTargets(ctx)
	if err != nil || len(proxyTargets) == 0 {
		return nil, false, false
	}
	byAgent := make(map[string][]InboundFRPSProxyTarget)
	for _, pt := range proxyTargets {
		byAgent[pt.AgentID] = append(byAgent[pt.AgentID], pt)
	}
	for agID, list := range byAgent {
		// 分批最多 16 个目标
		for start := 0; start < len(list); start += agentproto.MaxProbeTargets {
			end := start + agentproto.MaxProbeTargets
			if end > len(list) {
				end = len(list)
			}
			chunk := list[start:end]
			targets := make([]agentproto.ProbeTarget, 0, len(chunk))
			for _, pt := range chunk {
				targets = append(targets, agentproto.ProbeTarget{
					Port:       pt.RemotePort,
					Mode:       agentproto.ProbeModeFRPSPort,
					TimeoutSec: 4,
				})
			}
			pResp, pErr := prober.ProbeTargets(ctx, agID, targets)
			if pErr != nil {
				hasFailure = true
				for _, pt := range chunk {
					checks = append(checks, InboundFRPSPortCheck{
						AgentID:    pt.AgentID,
						ServerID:   pt.ServerID,
						ServerName: pt.ServerName,
						ProxyID:    pt.ProxyID,
						ProxyName:  pt.ProxyName,
						Port:       pt.RemotePort,
						Status:     "unreachable",
						Error:      pErr.Error(),
					})
				}
				continue
			}
			for i, pt := range chunk {
				if i >= len(pResp.Results) {
					break
				}
				r := pResp.Results[i]
				if r.Status == agentproto.ProbeStatusOpen {
					hasSuccess = true
				} else {
					hasFailure = true
				}
				checks = append(checks, InboundFRPSPortCheck{
					AgentID:    pt.AgentID,
					ServerID:   pt.ServerID,
					ServerName: pt.ServerName,
					ProxyID:    pt.ProxyID,
					ProxyName:  pt.ProxyName,
					Port:       pt.RemotePort,
					Status:     r.Status,
					DurationMS: r.DurationMS,
					Error:      r.Error,
				})
			}
		}
	}
	return checks, hasSuccess, hasFailure
}
