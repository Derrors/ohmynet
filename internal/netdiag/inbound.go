package netdiag

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/netx/ipclass"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	InboundStatusNoAgent = "no_agent"
	InboundStatusOK      = "ok"
	InboundStatusPartial = "partial"
	InboundStatusFailed  = "failed"

	CandidateStatusOpen          = "open"
	CandidateStatusBlocked       = "blocked"
	CandidateStatusSkippedInUse  = "skipped_in_use"
	CandidateStatusSkipped       = "skipped" // M3: agent 总超时截断导致未测，绝不误判为 blocked
	CandidateStatusNonceMismatch = "nonce_mismatch"
	CandidateStatusUnreachable   = "unreachable"
	CandidateStatusNoRouteFamily = "no_route_family"
	CandidateStatusRejected      = "rejected"
	CandidateStatusBindError     = "bind_error"

	DefaultCandidateListenTimeout = 30 * time.Second
	maxCandidateConnsPerPort      = 16 // S3: 临时监听单端口最大受理连接数上限，防止 30s 窗口内被扫描打满 goroutine
)

// DefaultCandidatePorts 为 §4.2 默认候选入站端口列表。
var DefaultCandidatePorts = []int{443, 8443, 2053, 2083, 2087, 2096, 9443}

var (
	// ErrInboundInvalid 表示入站可达性探测输入非法（如目标 IP 不属于本机网卡、端口越界等）。
	ErrInboundInvalid = errors.New("invalid inbound probe request")
	// ErrNoAgentAvailable 表示尚未配置可用的在线 VPS agent。
	ErrNoAgentAvailable = errors.New("no VPS agent configured")
	// ErrCandidateCheckInProgress 表示当前已有候选端口检查正在执行（S3）。
	ErrCandidateCheckInProgress = errors.New("candidate port check is already in progress")
)

// InboundAgentInfo 描述可用于入站探测的 VPS agent 摘要。
type InboundAgentInfo struct {
	ID                       string
	Name                     string
	Status                   string
	AllowPrivateProbeTargets bool
}

// InboundAgentProber 定义 netdiag 调用 agent 模块执行外网反向探测的最小接口（design §9）。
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

// InboundIngressCheck 记录单个 ingress 对外端口的 TLS 证书指纹核验结果（§4.2）。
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

// InboundFRPSPortCheck 记录单个关联 agent 的 frp TCP 代理端到端端口探测结果（§4.2）。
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

// CandidatePortsReport 记录一次手动触发的候选端口检查汇总结果（写入环境画像供 M3d auto 策略使用）。
type CandidatePortsReport struct {
	CheckedAt       time.Time             `json:"checked_at"`
	AgentID         string                `json:"agent_id"`
	AgentName       string                `json:"agent_name"`
	TargetIP        string                `json:"target_ip"`
	IsPrivateTarget bool                  `json:"is_private_target"`
	Results         []CandidatePortResult `json:"results"`
	OpenPorts       []int                 `json:"open_ports,omitempty"`
}

// InboundReport 汇总 netdiag 的入站可达性诊断结果（§4.2）。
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

// CandidatePortCheckInput 为手动触发候选端口检查的请求参数（Q3 #2）。
type CandidatePortCheckInput struct {
	AgentID  string `json:"agent_id,omitempty"`
	TargetIP string `json:"target_ip,omitempty"` // 留空则默认选本机稳定公网 IPv6；若填写必须属于 LocalAllIPs()
	Ports    []int  `json:"ports,omitempty"`     // 留空使用 DefaultCandidatePorts，最多 16 个
}

// InboundPortProbeInput 为手动执行单次入站探测（tcp / tls / frps_port）的请求参数（Q3 #1）。
type InboundPortProbeInput struct {
	AgentID    string `json:"agent_id,omitempty"`
	TargetIP   string `json:"target_ip,omitempty"` // tcp/tls 必须属于 LocalAllIPs()；frps_port 必须为空
	Port       int    `json:"port"`
	Mode       string `json:"mode"` // tcp | tls | frps_port
	SNI        string `json:"sni,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
}

// LocalTargetOption 描述可供候选端口检查选择的本机网卡地址（Q3 #2：私网地址在 UI 标注「仅测试环境」）。
type LocalTargetOption struct {
	IP        string `json:"ip"`
	Family    string `json:"family"` // ipv6 | ipv4
	IsPrivate bool   `json:"is_private"`
	IsDefault bool   `json:"is_default"`
}

// ExposurePaths 从最新环境画像中读取各暴露路径的可用性结论与画像生成时间（M3d §3 / §5.2）。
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

// InboundIPv6Port 从最新环境画像的入站探测结果（候选端口检查或 ingress 端口检查）中查询指定端口的可达状态（M3d §3 / §5.2）。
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

// SetCandidateListenHooks 允许测试注入监听函数与超时（确保本机测试绝不绑定公网地址且不等待 30s，§8 #1、§7 #6）。
func (s *Service) SetCandidateListenHooks(listenFn func(network, addr string) (net.Listener, error), timeout time.Duration) {
	s.inboundMu.Lock()
	s.listenTCPFn = listenFn
	if timeout > 0 {
		s.candidateTimeout = timeout
	}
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

// LocalProbeTargets 返回可供候选端口检查选择的本机网卡地址清单（默认选中稳定全局 IPv6，Q3 #2）。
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

	hasFailure := false
	hasSuccess := false

	// 1. ingress 对外 TLS 端口检查（使用本机稳定全局 IPv6 + 证书指纹比对）
	if ingInsp != nil && profile != nil && strings.TrimSpace(profile.IPv6.PreferredStable) != "" {
		directInfos := ingInsp.ActiveDirectTLSInfo()
		if len(directInfos) > 0 {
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
			pResp, pErr := prober.ProbeTargets(ctx, selected.ID, targets)
			if pErr != nil {
				hasFailure = true
				for _, di := range directInfos {
					rep.IngressChecks = append(rep.IngressChecks, InboundIngressCheck{
						ListenAddr:     di.ListenAddr,
						TargetIP:       profile.IPv6.PreferredStable,
						Port:           di.Port,
						SNI:            di.SNI,
						Status:         "unreachable",
						ExpectedSHA256: di.CertSHA256,
						Error:          pErr.Error(),
					})
				}
			} else if pResp != nil {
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
					rep.IngressChecks = append(rep.IngressChecks, InboundIngressCheck{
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
			}
		}
	}

	// 2. 关联 agent 的 frp_server 上 TCP 代理端口检查（mode=frps_port）
	if frpInsp != nil {
		if proxyTargets, err := frpInsp.ListAgentTCPProxyTargets(ctx); err == nil && len(proxyTargets) > 0 {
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
							rep.FRPSPortChecks = append(rep.FRPSPortChecks, InboundFRPSPortCheck{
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
						rep.FRPSPortChecks = append(rep.FRPSPortChecks, InboundFRPSPortCheck{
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
		}
	}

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

// RunCandidatePortCheck 手动触发候选端口入站可达性检查（§4.2、Q3）：
//   - 目标地址严格限制为 ohmynet 自身网卡地址（默认稳定全局 IPv6，私网仅测试 agent 允许）；
//   - 临时监听绑定到具体的 <target_ip>:<port>（最长 30s，探测完立即关闭，绝不抢占已占用端口）；
//   - 常量时间比对随机 nonce，结果写入最新诊断环境画像。
func (s *Service) RunCandidatePortCheck(ctx context.Context, actor, ip string, in CandidatePortCheckInput) (*CandidatePortsReport, error) {
	// S3: 全局互斥，避免并发两次检查互相把临时监听端口误判为 skipped_in_use。
	if !s.candidateCheckMu.TryLock() {
		return nil, ErrCandidateCheckInProgress
	}
	defer s.candidateCheckMu.Unlock()

	prober, _, _, listenTCP, listenTimeout := s.getInboundDeps()
	if prober == nil {
		return nil, ErrNoAgentAvailable
	}
	agents, err := prober.ListProbeAgents(ctx)
	if err != nil || len(agents) == 0 {
		return nil, ErrNoAgentAvailable
	}
	selected := selectPreferredAgent(agents, strings.TrimSpace(in.AgentID))
	if selected.ID == "" {
		return nil, fmt.Errorf("%w: specified agent not found or disabled", ErrInboundInvalid)
	}

	ports, err := normalizeCandidatePorts(in.Ports)
	if err != nil {
		return nil, err
	}

	targetAddr, isPrivate, err := s.resolveAndValidateLocalTargetIP(ctx, in.TargetIP, selected.AllowPrivateProbeTargets)
	if err != nil {
		return nil, err
	}

	type activePortListener struct {
		port     int
		nonce    string
		listener net.Listener
	}

	resultByPort := make(map[int]CandidatePortResult, len(ports))
	bound := make([]activePortListener, 0, len(ports))
	var boundMu sync.Mutex
	listenersClosed := false
	closeAllListeners := func() {
		boundMu.Lock()
		if listenersClosed {
			boundMu.Unlock()
			return
		}
		listenersClosed = true
		snapshot := append([]activePortListener(nil), bound...)
		boundMu.Unlock()
		for _, b := range snapshot {
			_ = b.listener.Close()
		}
	}
	var wg sync.WaitGroup

	// 严格在函数返回时立即关闭全部临时监听，并附 30s 硬超时兜底（§4.2、§7 #6）。
	hardTimer := time.AfterFunc(listenTimeout, closeAllListeners)
	defer func() {
		hardTimer.Stop()
		closeAllListeners()
		wg.Wait()
	}()

	for _, port := range ports {
		bindAddr := net.JoinHostPort(targetAddr.String(), strconv.Itoa(port))
		ln, lErr := listenTCP("tcp", bindAddr)
		if lErr != nil {
			if isAddrInUseError(lErr) {
				resultByPort[port] = CandidatePortResult{
					Port:   port,
					Status: CandidateStatusSkippedInUse,
					Reason: "port already in use; skipped without preemption",
				}
			} else {
				resultByPort[port] = CandidatePortResult{
					Port:   port,
					Status: CandidateStatusBindError,
					Reason: lErr.Error(),
				}
			}
			continue
		}
		nonce := randomNonceHex(16)
		boundMu.Lock()
		if listenersClosed {
			boundMu.Unlock()
			_ = ln.Close()
			break
		}
		bound = append(bound, activePortListener{
			port:     port,
			nonce:    nonce,
			listener: ln,
		})
		boundMu.Unlock()
		wg.Add(1)
		go func(l net.Listener, expectedNonce string) {
			defer wg.Done()
			connSem := make(chan struct{}, maxCandidateConnsPerPort)
			accepted := 0
			for {
				conn, aErr := l.Accept()
				if aErr != nil {
					return
				}
				accepted++
				if accepted > maxCandidateConnsPerPort {
					_ = conn.Close()
					_ = l.Close()
					return
				}
				select {
				case connSem <- struct{}{}:
				default:
					_ = conn.Close()
					continue
				}
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					defer func() { <-connSem }()
					defer func() { _ = c.Close() }()
					_ = c.SetWriteDeadline(time.Now().Add(3 * time.Second))
					_, _ = io.WriteString(c, agentproto.NonceLinePrefix+expectedNonce+"\n")
				}(conn)
			}
		}(ln, nonce)
	}

	if len(bound) > 0 {
		targets := make([]agentproto.ProbeTarget, 0, len(bound))
		for _, b := range bound {
			targets = append(targets, agentproto.ProbeTarget{
				IP:         targetAddr.String(),
				Port:       b.port,
				Mode:       agentproto.ProbeModeNonce,
				TimeoutSec: 4,
			})
		}
		probeCtx, cancel := context.WithTimeout(ctx, listenTimeout)
		pResp, pErr := prober.ProbeTargets(probeCtx, selected.ID, targets)
		cancel()
		if pErr != nil {
			return nil, fmt.Errorf("agent candidate port probe failed: %w", pErr)
		}
		for i, b := range bound {
			if i >= len(pResp.Results) {
				break
			}
			resultByPort[b.port] = ClassifyCandidateProbeResult(pResp.Results[i], b.nonce)
		}
	}

	ordered := make([]CandidatePortResult, 0, len(ports))
	openPorts := make([]int, 0)
	for _, port := range ports {
		r := resultByPort[port]
		ordered = append(ordered, r)
		if r.Status == CandidateStatusOpen && r.NonceMatched {
			openPorts = append(openPorts, port)
		}
	}

	report := &CandidatePortsReport{
		CheckedAt:       s.now().UTC(),
		AgentID:         selected.ID,
		AgentName:       selected.Name,
		TargetIP:        targetAddr.String(),
		IsPrivateTarget: isPrivate,
		Results:         ordered,
		OpenPorts:       openPorts,
	}

	// 将候选端口结果写回最新诊断环境画像（供 M3d auto 策略消费，§4.2）。
	s.persistCandidatePortsToLatestReport(report)

	if s.audit != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "netdiag.inbound.candidate_ports",
			Target: selected.ID,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"agent_name":        selected.Name,
				"target_ip":         report.TargetIP,
				"is_private_target": report.IsPrivateTarget,
				"ports":             ports,
				"open_ports":        openPorts,
			},
			IP: ip,
		})
	}
	return report, nil
}

// RunInboundPortProbe 通过 agent 执行受控单目标入站探测（tcp / tls / frps_port，Q3 #1）：
// tcp / tls 模式严格校验 target_ip 属于 ohmynet 自身网卡地址，杜绝任意第三方扫描。
func (s *Service) RunInboundPortProbe(ctx context.Context, actor, ip string, in InboundPortProbeInput) (*agentproto.ProbeResult, error) {
	prober, _, _, _, _ := s.getInboundDeps()
	if prober == nil {
		return nil, ErrNoAgentAvailable
	}
	agents, err := prober.ListProbeAgents(ctx)
	if err != nil || len(agents) == 0 {
		return nil, ErrNoAgentAvailable
	}
	selected := selectPreferredAgent(agents, strings.TrimSpace(in.AgentID))
	if selected.ID == "" {
		return nil, fmt.Errorf("%w: specified agent not found or disabled", ErrInboundInvalid)
	}
	if in.Port < 1 || in.Port > 65535 {
		return nil, fmt.Errorf("%w: port must be between 1 and 65535", ErrInboundInvalid)
	}

	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	target := agentproto.ProbeTarget{
		Port:       in.Port,
		Mode:       mode,
		SNI:        strings.TrimSpace(in.SNI),
		TimeoutSec: in.TimeoutSec,
	}
	switch mode {
	case agentproto.ProbeModeFRPSPort:
		if strings.TrimSpace(in.TargetIP) != "" {
			return nil, fmt.Errorf("%w: target_ip must be empty for frps_port mode", ErrInboundInvalid)
		}
	case agentproto.ProbeModeTCP, agentproto.ProbeModeTLS:
		targetAddr, _, err := s.resolveAndValidateLocalTargetIP(ctx, in.TargetIP, selected.AllowPrivateProbeTargets)
		if err != nil {
			return nil, err
		}
		target.IP = targetAddr.String()
	default:
		return nil, fmt.Errorf("%w: unsupported mode %q (allowed: tcp, tls, frps_port)", ErrInboundInvalid, in.Mode)
	}

	resp, err := prober.ProbeTargets(ctx, selected.ID, []agentproto.ProbeTarget{target})
	if err != nil {
		return nil, err
	}
	if len(resp.Results) == 0 {
		return nil, errors.New("agent returned empty probe results")
	}
	res := resp.Results[0]
	if s.audit != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "netdiag.inbound.probe",
			Target: selected.ID,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"mode":   res.Mode,
				"ip":     res.IP,
				"port":   res.Port,
				"status": res.Status,
			},
			IP: ip,
		})
	}
	return &res, nil
}

// ClassifyCandidateProbeResult 将 agent 的 nonce 探测结果归一化为候选端口判定结果（Q3 #1：refused/timeout 判定为 blocked）。
func ClassifyCandidateProbeResult(res agentproto.ProbeResult, expectedNonce string) CandidatePortResult {
	out := CandidatePortResult{
		Port:        res.Port,
		ProbeStatus: res.Status,
		DurationMS:  res.DurationMS,
	}
	switch res.Status {
	case agentproto.ProbeStatusOpen:
		prefixOK := res.NonceMatched == nil || *res.NonceMatched
		if prefixOK && expectedNonce != "" && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(res.Nonce)), []byte(expectedNonce)) == 1 {
			out.Status = CandidateStatusOpen
			out.NonceMatched = true
		} else {
			out.Status = CandidateStatusNonceMismatch
			out.NonceMatched = false
			out.Reason = "port answered TCP connection but nonce did not match (possible middlebox or different service)"
		}
	case agentproto.ProbeStatusSkipped:
		// M3: 外层探测截止时间触发跳过属于「未测」，绝不判为 blocked 污染环境画像。
		out.Status = CandidateStatusSkipped
		out.Reason = "probe skipped because overall request deadline expired (untested)"
	case agentproto.ProbeStatusRefused, agentproto.ProbeStatusTimeout:
		out.Status = CandidateStatusBlocked
		out.Reason = fmt.Sprintf("port blocked or unreachable (%s)", res.Status)
	case agentproto.ProbeStatusNoRouteFamily:
		out.Status = CandidateStatusNoRouteFamily
		out.Reason = res.Error
	case agentproto.ProbeStatusRejected:
		out.Status = CandidateStatusRejected
		out.Reason = res.Error
	default:
		out.Status = CandidateStatusUnreachable
		out.Reason = res.Error
	}
	return out
}

func (s *Service) resolveAndValidateLocalTargetIP(ctx context.Context, rawTargetIP string, agentAllowsPrivate bool) (netip.Addr, bool, error) {
	opts, defaultV6 := s.LocalProbeTargets(ctx)
	targetStr := strings.TrimSpace(rawTargetIP)
	if targetStr == "" {
		if defaultV6 == "" {
			return netip.Addr{}, false, fmt.Errorf("%w: no stable global IPv6 address detected; select a local interface IP explicitly", ErrInboundInvalid)
		}
		targetStr = defaultV6
	}
	ip, err := netip.ParseAddr(targetStr)
	if err != nil {
		return netip.Addr{}, false, fmt.Errorf("%w: target_ip must be a valid IP literal", ErrInboundInvalid)
	}
	if ip.Is4In6() {
		return netip.Addr{}, false, fmt.Errorf("%w: IPv4-mapped IPv6 address is forbidden", ErrInboundInvalid)
	}
	ip = ip.Unmap()

	// Q3 #2：严格校验目标地址属于 ohmynet 自己网卡上的地址（LocalAllIPs()）。
	isLocal := false
	for _, o := range opts {
		if o.IP == ip.String() {
			isLocal = true
			break
		}
	}
	if !isLocal && s.netMgr != nil {
		if all, aErr := s.netMgr.LocalAllIPs(); aErr == nil {
			for _, a := range all {
				if a.Unmap() == ip {
					isLocal = true
					break
				}
			}
		}
	}
	if !isLocal {
		return netip.Addr{}, false, fmt.Errorf("%w: target_ip %s is not assigned to any local interface of ohmynet", ErrInboundInvalid, ip)
	}

	isPrivate := ip.IsPrivate() || ip.IsLoopback() || ipclass.IsCGNAT(ip)
	if isPrivate && !agentAllowsPrivate {
		return netip.Addr{}, true, fmt.Errorf("%w: private/loopback target_ip %s requires agent --allow-private-probe-targets (test environments only)", ErrInboundInvalid, ip)
	}
	return ip, isPrivate, nil
}

func (s *Service) persistCandidatePortsToLatestReport(report *CandidatePortsReport) {
	if s.app == nil || report == nil {
		return
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionNetdiagReports)
	if err != nil {
		return
	}
	var records []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created DESC", "rowid DESC").Limit(1).All(&records); err != nil {
		return
	}
	if len(records) > 0 {
		rec := records[0]
		var prof Profile
		if json.Unmarshal([]byte(rec.GetString("report_json")), &prof) == nil {
			if prof.Inbound == nil {
				prof.Inbound = &InboundReport{
					Status:       InboundStatusOK,
					AgentID:      report.AgentID,
					AgentName:    report.AgentName,
					AllowPrivate: report.IsPrivateTarget,
				}
			}
			prof.Inbound.CandidatePorts = report
			if raw, mErr := json.Marshal(&prof); mErr == nil {
				rec.Set("report_json", string(raw))
				_ = s.app.Save(rec)
			}
		}
		return
	}
	// 若尚无诊断报告记录，写入一条包含候选端口画像的报告记录。
	prof := Profile{
		GeneratedAt: s.now().UTC(),
		Trigger:     TriggerManual,
		NAT:         NATReport{Type: NATUnknown},
		Inbound: &InboundReport{
			Status:         InboundStatusOK,
			AgentID:        report.AgentID,
			AgentName:      report.AgentName,
			CandidatePorts: report,
		},
	}
	if raw, mErr := json.Marshal(&prof); mErr == nil {
		pbRec := core.NewRecord(col)
		pbRec.Set("report_json", string(raw))
		pbRec.Set("nat_type", NATUnknown)
		pbRec.Set("has_public_ipv4", false)
		pbRec.Set("has_ipv6", false)
		pbRec.Set("trigger", TriggerManual)
		pbRec.Set("duration_ms", 0)
		_ = s.app.Save(pbRec)
	}
}

func selectPreferredAgent(agents []InboundAgentInfo, preferredID string) InboundAgentInfo {
	if preferredID != "" {
		for _, a := range agents {
			if a.ID == preferredID {
				return a
			}
		}
		return InboundAgentInfo{}
	}
	for _, a := range agents {
		if a.Status == "online" {
			return a
		}
	}
	if len(agents) > 0 {
		return agents[0]
	}
	return InboundAgentInfo{}
}

func normalizeCandidatePorts(raw []int) ([]int, error) {
	if len(raw) == 0 {
		return append([]int(nil), DefaultCandidatePorts...), nil
	}
	if len(raw) > agentproto.MaxProbeTargets {
		return nil, fmt.Errorf("%w: at most %d candidate ports are allowed", ErrInboundInvalid, agentproto.MaxProbeTargets)
	}
	seen := make(map[int]struct{}, len(raw))
	out := make([]int, 0, len(raw))
	for _, p := range raw {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("%w: port %d out of range (1..65535)", ErrInboundInvalid, p)
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out, nil
}

func isAddrInUseError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "address already in use")
}

func randomNonceHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
