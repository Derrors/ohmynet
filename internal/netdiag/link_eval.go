package netdiag

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/netdiag/linkprobe"
)

// LinkPathTransition 描述单次去抖状态机推进产生的状态迁移事件（用于去重通知判定）。
type LinkPathTransition struct {
	TargetID   string
	TargetName string
	Region     string
	Path       string
	From       string
	To         string
	NotifyKind string // "" | "down" | "degraded" | "recovered"
}

// ComputePercentile 使用 R-7 线性插值计算升序切片的第 p 分位数（p ∈ [0, 1]），保留 2 位小数。
func ComputePercentile(values []float64, p float64) float64 {
	n := len(values)
	if n == 0 {
		return 0
	}
	sorted := make([]float64, n)
	copy(sorted, values)
	sort.Float64s(sorted)
	if n == 1 {
		return round2(sorted[0])
	}
	if p <= 0 {
		return round2(sorted[0])
	}
	if p >= 1 {
		return round2(sorted[n-1])
	}
	idx := p * float64(n-1)
	lo := int(math.Floor(idx))
	hi := int(math.Ceil(idx))
	if lo == hi {
		return round2(sorted[lo])
	}
	val := sorted[lo] + (idx-float64(lo))*(sorted[hi]-sorted[lo])
	return round2(val)
}

// ComputeJitter 计算按时间正序排列的成功样本相邻耗时绝对差均值（ms），样本不足 2 个时返回 0。
func ComputeJitter(chronologicalLatencies []float64) float64 {
	n := len(chronologicalLatencies)
	if n < 2 {
		return 0
	}
	var sum float64
	for i := 1; i < n; i++ {
		sum += math.Abs(chronologicalLatencies[i] - chronologicalLatencies[i-1])
	}
	return round2(sum / float64(n-1))
}

func round2(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*100) / 100
}

func round4(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*10000) / 10000
}

// EvaluateRawPathWindow 计算单个「目标 × 路径」在最近窗口内的原始候选状态与统计指标。
// windowSamples 须按时间正序（旧 → 新）排列，长度不超过 windowRounds。
func EvaluateRawPathWindow(
	path string,
	proxyConfigured bool,
	windowSamples []LinkSamplePoint,
	baseline24hP50 *float64,
) LinkPathStatus {
	out := LinkPathStatus{
		Path:          path,
		BaselineP50Ms: baseline24hP50,
	}

	if path == linkprobe.PathProxy && !proxyConfigured {
		out.State = LinkPathStateUnconfigured
		out.RawState = LinkPathStateUnconfigured
		return out
	}

	n := len(windowSamples)
	if n == 0 {
		out.State = LinkPathStateUnknown
		out.RawState = LinkPathStateUnknown
		return out
	}

	latest := windowSamples[n-1]
	out.Latest = &latest
	out.WindowCount = n

	okLatencies := make([]float64, 0, n)
	failCount := 0
	proxyErrCount := 0
	for _, s := range windowSamples {
		if s.OK {
			okLatencies = append(okLatencies, s.TotalMs)
		} else {
			failCount++
			if s.ErrorCategory == linkprobe.ErrCatProxy {
				proxyErrCount++
			}
		}
	}

	out.WindowOK = len(okLatencies)
	out.LossRate = round4(float64(failCount) / float64(n))

	if len(okLatencies) > 0 {
		p50 := ComputePercentile(okLatencies, 0.50)
		p95 := ComputePercentile(okLatencies, 0.95)
		jitter := ComputeJitter(okLatencies)
		out.WindowP50Ms = &p50
		out.WindowP95Ms = &p95
		out.WindowJitterMs = &jitter
	}

	// 原始窗口状态判定：
	// - 全部失败：若全部失败均属 error_category="proxy" 则为 proxy_error，否则为 down；
	// - 丢失率 >= 34%：若全部失败均属 error_category="proxy" 则为 proxy_error，否则为 degraded；
	// - p95 超过基线 3 倍且 > 300ms：degraded；
	// - 其余：ok。
	rawState := LinkPathStateOK
	if out.WindowOK == 0 {
		if path == linkprobe.PathProxy && proxyErrCount == failCount {
			rawState = LinkPathStateProxyError
		} else {
			rawState = LinkPathStateDown
		}
	} else {
		highLoss := out.LossRate >= 0.34
		highLatency := baseline24hP50 != nil && *baseline24hP50 > 0 &&
			out.WindowP95Ms != nil && *out.WindowP95Ms > 3.0*(*baseline24hP50) && *out.WindowP95Ms > 300.0
		if highLoss {
			if path == linkprobe.PathProxy && proxyErrCount == failCount {
				rawState = LinkPathStateProxyError
			} else {
				rawState = LinkPathStateDegraded
			}
		} else if highLatency {
			rawState = LinkPathStateDegraded
		}
	}

	out.RawState = rawState
	out.State = rawState
	return out
}

// AdvanceDebounceState 执行路径状态去抖迁移：
//   - 无样本 → unknown；proxy 未配置 → unconfigured；
//   - unknown 首次收到 ok → 立即生效为 ok，不发通知；
//   - unknown → degraded/down/proxy_error 及一切已确认状态间迁移，均须连续 2 轮满足才迁移；
//   - proxy_error 不触发单目标通知，仅计入综合定位规则 ⑤（由综合定位变更通知）。
func AdvanceDebounceState(prev PathDebounceState, rawState string, now time.Time) (PathDebounceState, string, string, string) {
	ts := now.UTC().Format(time.RFC3339)
	if rawState == LinkPathStateUnconfigured || rawState == LinkPathStateUnknown {
		next := PathDebounceState{
			ConfirmedState: rawState,
			ConfirmedSince: prev.ConfirmedSince,
		}
		if prev.ConfirmedState != rawState {
			next.ConfirmedSince = ts
		}
		return next, prev.ConfirmedState, rawState, ""
	}

	cur := prev.ConfirmedState
	if cur == "" || cur == LinkPathStateUnconfigured {
		cur = LinkPathStateUnknown
	}
	next := prev
	next.ConfirmedState = cur

	if rawState == cur {
		next.PendingState = ""
		next.PendingCount = 0
		if next.ConfirmedSince == "" {
			next.ConfirmedSince = ts
		}
		return next, cur, cur, ""
	}

	// 冷启动快路径：unknown 首次判定为 ok 时立即生效，不发恢复通知。
	if cur == LinkPathStateUnknown && rawState == LinkPathStateOK {
		next.ConfirmedState = LinkPathStateOK
		next.ConfirmedSince = ts
		next.PendingState = ""
		next.PendingCount = 0
		return next, cur, LinkPathStateOK, ""
	}

	// 其余所有状态迁移须连续 2 轮满足才生效。
	if next.PendingState == rawState {
		next.PendingCount++
	} else {
		next.PendingState = rawState
		next.PendingCount = 1
	}

	if next.PendingCount < 2 {
		return next, cur, cur, ""
	}

	// 连续 2 轮满足条件，正式迁移。
	oldState := cur
	next.ConfirmedState = rawState
	next.ConfirmedSince = ts
	next.PendingState = ""
	next.PendingCount = 0

	notifyKind := ""
	switch rawState {
	case LinkPathStateDown:
		notifyKind = "down"
	case LinkPathStateDegraded:
		notifyKind = "degraded"
	case LinkPathStateOK:
		// 仅从告警态（down/degraded）恢复为 ok 时发恢复通知；proxy_error 恢复不发单目标通知。
		if oldState == LinkPathStateDown || oldState == LinkPathStateDegraded {
			notifyKind = "recovered"
		}
	case LinkPathStateProxyError:
		// proxy_error 不发单目标通知，只计入综合定位规则 ⑤。
		notifyKind = ""
	}

	return next, oldState, rawState, notifyKind
}

type evalPathEntry struct {
	target    LinkTarget
	state     string
	frpStatus *FrpServerStatus
}

type evalPartition struct {
	directAll       []evalPathEntry
	cnDirect        []evalPathEntry
	intlDirect      []evalPathEntry
	vpsDirect       []evalPathEntry
	otherDirect     []evalPathEntry
	dnsDirect       []evalPathEntry
	ipLiteralDirect []evalPathEntry
	proxyAll        []evalPathEntry
	nonVPSProxy     []evalPathEntry
	downVPS         []evalPathEntry
	baselineOK      bool
}

// EvaluateDiagnosis 按固定优先级规则顺序（① → ② → ④ → ⑤ → ③ → ⑥）生成可解释的综合定位结论。
func EvaluateDiagnosis(targets []LinkTargetStatus) LinkDiagnosis {
	p := partitionDiagnosisTargets(targets)
	if len(p.directAll) == 0 && len(p.proxyAll) == 0 {
		return LinkDiagnosis{
			Code:     DiagNoData,
			Rule:     0,
			Alert:    false,
			Summary:  "No evaluated probe samples yet",
			Evidence: []string{},
		}
	}

	if d, ok := evalRuleLocalEgressDown(p); ok {
		return d
	}
	if d, ok := evalRuleDNSFailure(p); ok {
		return d
	}
	if d, ok := evalRuleVPSFailure(p); ok {
		return d
	}
	if d, ok := evalRuleProxyError(p); ok {
		return d
	}
	if d, ok := evalRuleIntlDirectRestricted(p); ok {
		return d
	}
	if d, ok := evalRulePartialFailure(targets); ok {
		return d
	}

	return LinkDiagnosis{
		Code:     DiagHealthy,
		Rule:     0,
		Alert:    false,
		Summary:  "All configured targets are healthy",
		Evidence: []string{},
	}
}

func partitionDiagnosisTargets(targets []LinkTargetStatus) evalPartition {
	var p evalPartition
	isEvaluated := func(st string) bool {
		return st != "" && st != LinkPathStateUnknown && st != LinkPathStateUnconfigured
	}
	for _, ts := range targets {
		if !ts.Target.Enabled {
			continue
		}
		if ts.Direct != nil && isEvaluated(ts.Direct.State) {
			entry := evalPathEntry{target: ts.Target, state: ts.Direct.State, frpStatus: ts.FRPStatus}
			p.directAll = append(p.directAll, entry)
			switch ts.Target.Region {
			case linkprobe.RegionCN:
				p.cnDirect = append(p.cnDirect, entry)
			case linkprobe.RegionIntl:
				p.intlDirect = append(p.intlDirect, entry)
			case linkprobe.RegionVPS:
				p.vpsDirect = append(p.vpsDirect, entry)
			default:
				p.otherDirect = append(p.otherDirect, entry)
			}
			if ts.Target.Kind == linkprobe.KindDNS {
				p.dnsDirect = append(p.dnsDirect, entry)
			}
			if (ts.Target.Kind == linkprobe.KindTCP || ts.Target.Kind == linkprobe.KindHTTPS) &&
				isTargetAddressIPLiteral(ts.Target.Kind, ts.Target.Address) {
				p.ipLiteralDirect = append(p.ipLiteralDirect, entry)
			}
		}
		if ts.Proxy != nil && isEvaluated(ts.Proxy.State) {
			entry := evalPathEntry{target: ts.Target, state: ts.Proxy.State, frpStatus: ts.FRPStatus}
			p.proxyAll = append(p.proxyAll, entry)
			if ts.Target.Region != linkprobe.RegionVPS {
				p.nonVPSProxy = append(p.nonVPSProxy, entry)
			}
		}
	}

	// 基准正常：所有 cn direct 都不是 down；若未配置 cn 目标，退而要求至少一个 direct 不是 down。
	if len(p.cnDirect) > 0 {
		p.baselineOK = true
		for _, e := range p.cnDirect {
			if e.state == LinkPathStateDown {
				p.baselineOK = false
				break
			}
		}
	} else if len(p.directAll) > 0 {
		for _, e := range p.directAll {
			if e.state != LinkPathStateDown {
				p.baselineOK = true
				break
			}
		}
	}

	for _, e := range p.vpsDirect {
		if e.state == LinkPathStateDown {
			p.downVPS = append(p.downVPS, e)
		}
	}
	return p
}

// evalRuleLocalEgressDown 对应规则 ①：所有 direct 目标 down（按字面含 intl）-> 本机出口中断。
func evalRuleLocalEgressDown(p evalPartition) (LinkDiagnosis, bool) {
	if len(p.directAll) == 0 || !allMatchState(p.directAll, LinkPathStateDown) {
		return LinkDiagnosis{}, false
	}
	ev := make([]string, 0, len(p.directAll))
	for _, e := range p.directAll {
		ev = append(ev, fmt.Sprintf("%s (direct): down", e.target.Name))
	}
	return LinkDiagnosis{
		Code:     DiagLocalEgressDown,
		Rule:     1,
		Alert:    true,
		Summary:  "Local egress appears down (all direct targets failed)",
		Evidence: ev,
	}, true
}

// evalRuleDNSFailure 对应规则 ②：direct DNS 全部失败，但 direct TCP/HTTPS 到 IP 字面量的目标正常 -> DNS 故障。
func evalRuleDNSFailure(p evalPartition) (LinkDiagnosis, bool) {
	if len(p.dnsDirect) == 0 || !allMatchState(p.dnsDirect, LinkPathStateDown) ||
		len(p.ipLiteralDirect) == 0 || !anyMatchState(p.ipLiteralDirect, LinkPathStateOK) {
		return LinkDiagnosis{}, false
	}
	ev := make([]string, 0, len(p.dnsDirect)+len(p.ipLiteralDirect))
	for _, e := range p.dnsDirect {
		ev = append(ev, fmt.Sprintf("%s (dns/direct): down", e.target.Name))
	}
	for _, e := range p.ipLiteralDirect {
		if e.state == LinkPathStateOK {
			ev = append(ev, fmt.Sprintf("%s (%s/direct IP): ok", e.target.Name, e.target.Kind))
		}
	}
	return LinkDiagnosis{
		Code:     DiagDNSFailure,
		Rule:     2,
		Alert:    true,
		Summary:  "DNS resolution failure (all direct DNS probes down while direct IP probes succeed)",
		Evidence: ev,
	}, true
}

// evalRuleVPSFailure 对应规则 ④（优先级高于 ⑤/③）：存在 vps 目标 direct 为 down + 基准正常 + 非 vps proxy 若有配置则至少一个未失败。
func evalRuleVPSFailure(p evalPartition) (LinkDiagnosis, bool) {
	if len(p.downVPS) == 0 || !p.baselineOK {
		return LinkDiagnosis{}, false
	}
	nonVPSProxyOK := true
	if len(p.nonVPSProxy) > 0 {
		nonVPSProxyOK = false
		for _, e := range p.nonVPSProxy {
			if e.state != LinkPathStateDown && e.state != LinkPathStateProxyError {
				nonVPSProxyOK = true
				break
			}
		}
	}
	if !nonVPSProxyOK {
		return LinkDiagnosis{}, false
	}
	ev := make([]string, 0, len(p.downVPS)+2)
	var affectedFRP []FrpServerStatus
	seenFRP := make(map[string]bool)
	for _, e := range p.downVPS {
		ev = append(ev, fmt.Sprintf("%s (vps/direct): down", e.target.Name))
		if e.frpStatus != nil && !seenFRP[e.frpStatus.ID] {
			seenFRP[e.frpStatus.ID] = true
			affectedFRP = append(affectedFRP, *e.frpStatus)
			ev = append(ev, fmt.Sprintf("frpc %s: %s", e.frpStatus.Name, e.frpStatus.State))
		}
	}
	ev = append(ev, "baseline direct targets healthy")
	return LinkDiagnosis{
		Code:        DiagVPSFailure,
		Rule:        4,
		Alert:       true,
		Summary:     "Path to VPS or VPS itself is unreachable",
		Evidence:    ev,
		AffectedFRP: affectedFRP,
	}, true
}

// evalRuleProxyError 对应规则 ⑤：所有启用了 proxy 路径的目标 proxy 都失败（含 proxy_error）+ 基准正常 -> 代理（mihomo）异常。
func evalRuleProxyError(p evalPartition) (LinkDiagnosis, bool) {
	if len(p.proxyAll) == 0 || !p.baselineOK || !allProxyFailed(p.proxyAll) {
		return LinkDiagnosis{}, false
	}
	ev := make([]string, 0, len(p.proxyAll)+1)
	for _, e := range p.proxyAll {
		ev = append(ev, fmt.Sprintf("%s (proxy): %s", e.target.Name, e.state))
	}
	ev = append(ev, "baseline direct targets healthy")
	return LinkDiagnosis{
		Code:     DiagProxyError,
		Rule:     5,
		Alert:    true,
		Summary:  "Local proxy (mihomo) appears abnormal (all proxy paths failed while baseline direct is healthy)",
		Evidence: ev,
	}, true
}

// evalRuleIntlDirectRestricted 对应规则 ③（优先级低于 ④/⑤，显式要求 !anyVPSDown）：
// 国内目标正常、无 vps/other/proxy 异常、国外 direct 失败，且（全部 proxy 正常 或 未配置代理）-> 正常（国外直连受限），不告警。
func evalRuleIntlDirectRestricted(p evalPartition) (LinkDiagnosis, bool) {
	if len(p.downVPS) > 0 ||
		len(p.cnDirect) == 0 || !allMatchState(p.cnDirect, LinkPathStateOK) ||
		!allMatchState(p.vpsDirect, LinkPathStateOK) ||
		!allMatchState(p.otherDirect, LinkPathStateOK) ||
		(len(p.proxyAll) > 0 && !allMatchState(p.proxyAll, LinkPathStateOK)) ||
		!anyAbnormal(p.intlDirect) {
		return LinkDiagnosis{}, false
	}
	ev := make([]string, 0, len(p.intlDirect)+2)
	for _, e := range p.intlDirect {
		if e.state != LinkPathStateOK {
			ev = append(ev, fmt.Sprintf("%s (intl/direct): %s", e.target.Name, e.state))
		}
	}
	ev = append(ev, fmt.Sprintf("cn direct: %d/%d ok", len(p.cnDirect), len(p.cnDirect)))
	proxyUncompared := len(p.proxyAll) == 0
	summary := "Normal (international direct restricted; domestic direct and proxy paths are healthy)"
	if proxyUncompared {
		summary = "Normal (international direct restricted; proxy not configured, unable to compare / 未配置代理，无法对比)"
		ev = append(ev, "proxy: not configured, unable to compare (未配置代理，无法对比)")
	} else {
		ev = append(ev, fmt.Sprintf("proxy paths: %d/%d ok", len(p.proxyAll), len(p.proxyAll)))
	}
	return LinkDiagnosis{
		Code:            DiagIntlDirectRestricted,
		Rule:            3,
		Alert:           false,
		ProxyUncompared: proxyUncompared,
		Summary:         summary,
		Evidence:        ev,
	}, true
}

// evalRulePartialFailure 对应规则 ⑥：其他存在异常目标的情况，列出各个异常目标。
func evalRulePartialFailure(targets []LinkTargetStatus) (LinkDiagnosis, bool) {
	var abnormal []string
	for _, ts := range targets {
		if !ts.Target.Enabled {
			continue
		}
		if ts.Direct != nil && isAbnormalState(ts.Direct.State) {
			abnormal = append(abnormal, fmt.Sprintf("%s (direct): %s", ts.Target.Name, ts.Direct.State))
		}
		if ts.Proxy != nil && isAbnormalState(ts.Proxy.State) {
			abnormal = append(abnormal, fmt.Sprintf("%s (proxy): %s", ts.Target.Name, ts.Proxy.State))
		}
	}
	if len(abnormal) == 0 {
		return LinkDiagnosis{}, false
	}
	return LinkDiagnosis{
		Code:     DiagPartialFailure,
		Rule:     6,
		Alert:    true,
		Summary:  "Partial link degradation or outage detected",
		Evidence: abnormal,
	}, true
}

func isTargetAddressIPLiteral(kind, addr string) bool {
	trimmed := strings.TrimSpace(addr)
	switch kind {
	case linkprobe.KindTCP:
		host, _, err := net.SplitHostPort(trimmed)
		if err != nil {
			return false
		}
		_, err = netip.ParseAddr(host)
		return err == nil
	case linkprobe.KindHTTPS:
		u, err := url.Parse(trimmed)
		if err != nil || u.Hostname() == "" {
			return false
		}
		_, err = netip.ParseAddr(u.Hostname())
		return err == nil
	default:
		return false
	}
}

func allMatchState(entries []evalPathEntry, want string) bool {
	for _, e := range entries {
		if e.state != want {
			return false
		}
	}
	return true
}

func anyMatchState(entries []evalPathEntry, want string) bool {
	for _, e := range entries {
		if e.state == want {
			return true
		}
	}
	return false
}

func allProxyFailed(entries []evalPathEntry) bool {
	for _, e := range entries {
		if e.state != LinkPathStateDown && e.state != LinkPathStateProxyError {
			return false
		}
	}
	return true
}

func isAbnormalState(st string) bool {
	return st == LinkPathStateDown || st == LinkPathStateDegraded || st == LinkPathStateProxyError
}

func anyAbnormal(entries []evalPathEntry) bool {
	for _, e := range entries {
		if isAbnormalState(e.state) {
			return true
		}
	}
	return false
}
