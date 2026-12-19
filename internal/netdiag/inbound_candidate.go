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

type activeCandidatePortListener struct {
	port     int
	nonce    string
	listener net.Listener
}

// RunCandidatePortCheck 手动触发候选端口入站可达性检查：
//   - 目标地址严格限制为 ohmynet 自身网卡地址（默认稳定全局 IPv6，私网仅测试 agent 允许）；
//   - 临时监听绑定到具体的 <target_ip>:<port>（最长 30s，探测完立即关闭，绝不抢占已占用端口）；
//   - 常量时间比对随机 nonce，结果写入最新诊断环境画像。
func (s *Service) RunCandidatePortCheck(ctx context.Context, actor, ip string, in CandidatePortCheckInput) (*CandidatePortsReport, error) {
	// 全局互斥，避免并发两次检查互相把临时监听端口误判为 skipped_in_use。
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

	bound := make([]activeCandidatePortListener, 0, len(ports))
	var boundMu sync.Mutex
	listenersClosed := false
	closeAllListeners := func() {
		boundMu.Lock()
		if listenersClosed {
			boundMu.Unlock()
			return
		}
		listenersClosed = true
		snapshot := append([]activeCandidatePortListener(nil), bound...)
		boundMu.Unlock()
		for _, b := range snapshot {
			_ = b.listener.Close()
		}
	}
	var wg sync.WaitGroup

	// 严格在函数返回时立即关闭全部临时监听，并附 30s 硬超时兜底。
	hardTimer := time.AfterFunc(listenTimeout, closeAllListeners)
	defer func() {
		hardTimer.Stop()
		closeAllListeners()
		wg.Wait()
	}()

	resultByPort := bindCandidatePortListeners(ports, targetAddr, listenTCP, &bound, &boundMu, &listenersClosed, &wg)

	if len(bound) > 0 {
		if err := probeBoundCandidatePorts(ctx, prober, selected.ID, targetAddr, bound, listenTimeout, resultByPort); err != nil {
			return nil, err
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

	// 将候选端口结果写回最新诊断环境画像（供暴露编排 auto 策略消费）。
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

func bindCandidatePortListeners(
	ports []int,
	targetAddr netip.Addr,
	listenTCP func(string, string) (net.Listener, error),
	bound *[]activeCandidatePortListener,
	boundMu *sync.Mutex,
	listenersClosed *bool,
	wg *sync.WaitGroup,
) map[int]CandidatePortResult {
	resultByPort := make(map[int]CandidatePortResult, len(ports))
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
		if *listenersClosed {
			boundMu.Unlock()
			_ = ln.Close()
			break
		}
		*bound = append(*bound, activeCandidatePortListener{
			port:     port,
			nonce:    nonce,
			listener: ln,
		})
		boundMu.Unlock()
		wg.Add(1)
		go serveCandidateNonceListener(ln, nonce, wg)
	}
	return resultByPort
}

func serveCandidateNonceListener(l net.Listener, expectedNonce string, wg *sync.WaitGroup) {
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
}

func probeBoundCandidatePorts(
	ctx context.Context,
	prober InboundAgentProber,
	agentID string,
	targetAddr netip.Addr,
	bound []activeCandidatePortListener,
	listenTimeout time.Duration,
	resultByPort map[int]CandidatePortResult,
) error {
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
	pResp, pErr := prober.ProbeTargets(probeCtx, agentID, targets)
	cancel()
	if pErr != nil {
		return fmt.Errorf("agent candidate port probe failed: %w", pErr)
	}
	for i, b := range bound {
		if i >= len(pResp.Results) {
			break
		}
		resultByPort[b.port] = ClassifyCandidateProbeResult(pResp.Results[i], b.nonce)
	}
	return nil
}

// RunInboundPortProbe 通过 agent 执行受控单目标入站探测（tcp / tls / frps_port）：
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

// ClassifyCandidateProbeResult 将 agent 的 nonce 探测结果归一化为候选端口判定结果（refused/timeout 判定为 blocked）。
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
		// 外层探测截止时间触发跳过属于「未测」，绝不判为 blocked 污染环境画像。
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

	// 严格校验目标地址属于 ohmynet 自己网卡上的地址（LocalAllIPs()）。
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
