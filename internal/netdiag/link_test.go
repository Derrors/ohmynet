package netdiag_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netdiag/linkprobe"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{t: start.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fakeLinkProber struct {
	mu        sync.Mutex
	fn        func(req linkprobe.ProbeRequest) linkprobe.ProbeResult
	calls     int64
	active    int64
	maxActive int64
	delay     time.Duration
	icmpCap   netx.ICMPCapability
}

func (p *fakeLinkProber) Probe(_ context.Context, req linkprobe.ProbeRequest) linkprobe.ProbeResult {
	cur := atomic.AddInt64(&p.active, 1)
	for {
		prev := atomic.LoadInt64(&p.maxActive)
		if cur <= prev || atomic.CompareAndSwapInt64(&p.maxActive, prev, cur) {
			break
		}
	}
	atomic.AddInt64(&p.calls, 1)
	if p.delay > 0 {
		time.Sleep(p.delay)
	}
	defer atomic.AddInt64(&p.active, -1)

	p.mu.Lock()
	fn := p.fn
	p.mu.Unlock()
	if fn != nil {
		return fn(req)
	}
	return linkprobe.ProbeResult{
		TargetID:       req.Target.ID,
		Path:           req.Path,
		OK:             true,
		TotalMs:        20,
		RemoteIPFamily: 4,
	}
}

func (p *fakeLinkProber) ICMPCapability() netx.ICMPCapability {
	return p.icmpCap
}

type captureNotifier struct {
	mu     sync.Mutex
	events []notify.Event
}

func (n *captureNotifier) Notify(_ context.Context, ev notify.Event) error {
	n.mu.Lock()
	n.events = append(n.events, ev)
	n.mu.Unlock()
	return nil
}

func (n *captureNotifier) Events() []notify.Event {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]notify.Event(nil), n.events...)
}

func (n *captureNotifier) Reset() {
	n.mu.Lock()
	n.events = nil
	n.mu.Unlock()
}

type fakeFRPReader struct {
	statuses []netdiag.FrpServerStatus
}

func (f *fakeFRPReader) ListServerStatuses(_ context.Context) ([]netdiag.FrpServerStatus, error) {
	return append([]netdiag.FrpServerStatus(nil), f.statuses...), nil
}

func enableLinkSettings(t *testing.T, svc *netdiag.Service, enabled bool, proxyURL string, windowRounds int, notifyOn bool) {
	t.Helper()
	cfg, _, err := svc.GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Link = &netdiag.LinkSettings{
		Enabled:      enabled,
		ProxyURL:     proxyURL,
		WindowRounds: windowRounds,
		Notify:       notifyOn,
	}
	if _, _, err := svc.UpdateSettings(context.Background(), "admin1", "127.0.0.1", cfg); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
}

// TestLinkDebounceStateMachineAndProxyError 覆盖 §7 #5 与 qa.md A2 状态机全部边界。
func TestLinkDebounceStateMachineAndProxyError(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC)

	// 1. 无样本 -> unknown；proxy_url 为空 -> unconfigured
	st := netdiag.EvaluateRawPathWindow(linkprobe.PathDirect, false, nil, nil)
	if st.State != netdiag.LinkPathStateUnknown {
		t.Fatalf("empty direct window = %q, want unknown", st.State)
	}
	st = netdiag.EvaluateRawPathWindow(linkprobe.PathProxy, false, nil, nil)
	if st.State != netdiag.LinkPathStateUnconfigured {
		t.Fatalf("unconfigured proxy window = %q, want unconfigured", st.State)
	}

	// 2. 冷启动 unknown -> ok 立即生效且不发恢复通知（A2）
	var deb netdiag.PathDebounceState
	deb, _, newSt, notifyKind := netdiag.AdvanceDebounceState(deb, netdiag.LinkPathStateOK, t0)
	if newSt != netdiag.LinkPathStateOK || deb.ConfirmedState != netdiag.LinkPathStateOK || notifyKind != "" {
		t.Fatalf("unknown->ok should confirm immediately without notify, got state=%q notify=%q deb=%+v", newSt, notifyKind, deb)
	}

	// 3. unknown -> down 须连续 2 轮才生效
	var debCold netdiag.PathDebounceState
	debCold, _, st1, n1 := netdiag.AdvanceDebounceState(debCold, netdiag.LinkPathStateDown, t0)
	if st1 != netdiag.LinkPathStateUnknown || n1 != "" {
		t.Fatalf("1st down from unknown must stay unknown without notify, got st=%q n=%q", st1, n1)
	}
	_, _, st2, n2 := netdiag.AdvanceDebounceState(debCold, netdiag.LinkPathStateDown, t0.Add(time.Minute))
	if st2 != netdiag.LinkPathStateDown || n2 != "down" {
		t.Fatalf("2nd consecutive down must confirm down and notify, got st=%q n=%q", st2, n2)
	}

	// 4. ok -> degraded 单轮抖动不迁移，连续 2 轮迁移，再连续 2 轮 ok 恢复
	deb, _, st1, n1 = netdiag.AdvanceDebounceState(deb, netdiag.LinkPathStateDegraded, t0.Add(2*time.Minute))
	if st1 != netdiag.LinkPathStateOK || n1 != "" {
		t.Fatalf("single degraded round must stay ok, got st=%q n=%q", st1, n1)
	}
	// 中间恢复 1 轮 ok 应清零 pending
	deb, _, st1, n1 = netdiag.AdvanceDebounceState(deb, netdiag.LinkPathStateOK, t0.Add(3*time.Minute))
	if st1 != netdiag.LinkPathStateOK || n1 != "" || deb.PendingCount != 0 {
		t.Fatalf("ok should reset pending debounce without notify, got st=%q n=%q deb=%+v", st1, n1, deb)
	}
	deb, _, _, _ = netdiag.AdvanceDebounceState(deb, netdiag.LinkPathStateDegraded, t0.Add(4*time.Minute))
	deb, _, st2, n2 = netdiag.AdvanceDebounceState(deb, netdiag.LinkPathStateDegraded, t0.Add(5*time.Minute))
	if st2 != netdiag.LinkPathStateDegraded || n2 != "degraded" {
		t.Fatalf("2nd degraded round must confirm degraded, got st=%q n=%q", st2, n2)
	}
	deb, _, st1, n1 = netdiag.AdvanceDebounceState(deb, netdiag.LinkPathStateOK, t0.Add(6*time.Minute))
	if st1 != netdiag.LinkPathStateDegraded || n1 != "" {
		t.Fatalf("1st recovery round must stay degraded, got st=%q n=%q", st1, n1)
	}
	deb, _, st2, n2 = netdiag.AdvanceDebounceState(deb, netdiag.LinkPathStateOK, t0.Add(7*time.Minute))
	if st2 != netdiag.LinkPathStateOK || n2 != "recovered" {
		t.Fatalf("2nd recovery round must confirm ok with recovered notify, got st=%q n=%q", st2, n2)
	}

	// 5. D7 延迟劣化判定：p95 > 3*baseline 且 > 300ms
	base := 50.0
	highLatSamples := []netdiag.LinkSamplePoint{
		{OK: true, TotalMs: 40},
		{OK: true, TotalMs: 50},
		{OK: true, TotalMs: 45},
		{OK: true, TotalMs: 360}, // p95 > 150 且 > 300
	}
	latSt := netdiag.EvaluateRawPathWindow(linkprobe.PathDirect, false, highLatSamples, &base)
	if latSt.RawState != netdiag.LinkPathStateDegraded {
		t.Fatalf("high p95 latency want degraded, got %+v", latSt)
	}
	// p95 > 3*baseline 但 <= 300ms 不应误判为 degraded
	lowBase := 20.0
	mildLatSamples := []netdiag.LinkSamplePoint{
		{OK: true, TotalMs: 20},
		{OK: true, TotalMs: 20},
		{OK: true, TotalMs: 20},
		{OK: true, TotalMs: 250}, // > 60ms 但 <= 300ms
	}
	mildSt := netdiag.EvaluateRawPathWindow(linkprobe.PathDirect, false, mildLatSamples, &lowBase)
	if mildSt.RawState != netdiag.LinkPathStateOK {
		t.Fatalf("p95 <= 300ms must remain ok, got %+v", mildSt)
	}

	// 6. A2 proxy_error：窗口内失败全为 proxy -> proxy_error，不发单目标通知；混合错误走正常 D7
	proxyOnlyErrs := []netdiag.LinkSamplePoint{
		{OK: false, ErrorCategory: linkprobe.ErrCatProxy},
		{OK: false, ErrorCategory: linkprobe.ErrCatProxy},
	}
	pErrSt := netdiag.EvaluateRawPathWindow(linkprobe.PathProxy, true, proxyOnlyErrs, nil)
	if pErrSt.RawState != netdiag.LinkPathStateProxyError {
		t.Fatalf("all proxy errors want proxy_error, got %+v", pErrSt)
	}
	var pDeb netdiag.PathDebounceState
	pDeb, _, _, _ = netdiag.AdvanceDebounceState(pDeb, netdiag.LinkPathStateProxyError, t0)
	_, _, st2, n2 = netdiag.AdvanceDebounceState(pDeb, netdiag.LinkPathStateProxyError, t0.Add(time.Minute))
	if st2 != netdiag.LinkPathStateProxyError || n2 != "" {
		t.Fatalf("proxy_error must not emit per-target notify, got st=%q n=%q", st2, n2)
	}
	// 混合 proxy + timeout 必须按正常 D7 判定为 down
	mixedErrs := []netdiag.LinkSamplePoint{
		{OK: false, ErrorCategory: linkprobe.ErrCatProxy},
		{OK: false, ErrorCategory: linkprobe.ErrCatTimeout},
	}
	mixedSt := netdiag.EvaluateRawPathWindow(linkprobe.PathProxy, true, mixedErrs, nil)
	if mixedSt.RawState != netdiag.LinkPathStateDown {
		t.Fatalf("mixed proxy+timeout errors want down (normal D7), got %+v", mixedSt)
	}
}

// TestLinkDiagnosisRulesA1AllPositiveNegativeAndVPSNotMasked 覆盖 §7 #5 与 A1 全部 6 条规则的正反例及「VPS 故障不被 ③ 掩盖」。
func TestLinkDiagnosisRulesA1AllPositiveNegativeAndVPSNotMasked(t *testing.T) {
	mkTarget := func(id, name, kind, addr, region, directSt, proxySt string, frp *netdiag.FrpServerStatus) netdiag.LinkTargetStatus {
		ts := netdiag.LinkTargetStatus{
			Target: netdiag.LinkTarget{
				TargetSpec: linkprobe.TargetSpec{
					ID:      id,
					Name:    name,
					Kind:    kind,
					Address: addr,
					Region:  region,
					Enabled: true,
				},
			},
			FRPStatus: frp,
		}
		if directSt != "" {
			ts.Direct = &netdiag.LinkPathStatus{Path: linkprobe.PathDirect, State: directSt}
		}
		if proxySt != "" {
			ts.Proxy = &netdiag.LinkPathStatus{Path: linkprobe.PathProxy, State: proxySt}
		}
		return ts
	}

	frpErr := &netdiag.FrpServerStatus{ID: "frp1", Name: "vps-frps", Enabled: true, State: "error", LastError: "dial timeout"}

	// 0. 无样本 -> no_data；全部正常 -> healthy
	if d := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateUnknown, "", nil),
	}); d.Code != netdiag.DiagNoData || d.Alert {
		t.Fatalf("all unknown want no_data, got %+v", d)
	}
	if d := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateOK, "", nil),
		mkTarget("t2", "GitHub", linkprobe.KindHTTPS, "https://github.com/", linkprobe.RegionIntl, netdiag.LinkPathStateOK, netdiag.LinkPathStateOK, nil),
	}); d.Code != netdiag.DiagHealthy || d.Alert {
		t.Fatalf("all ok want healthy, got %+v", d)
	}

	// 1. 规则 ① 正例：所有 direct down（含 intl）-> local_egress_down
	d1 := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateDown, "", nil),
		mkTarget("t2", "Google", linkprobe.KindHTTPS, "https://www.google.com/generate_204", linkprobe.RegionIntl, netdiag.LinkPathStateDown, netdiag.LinkPathStateDown, nil),
	})
	if d1.Code != netdiag.DiagLocalEgressDown || d1.Rule != 1 || !d1.Alert {
		t.Fatalf("rule 1 positive failed: %+v", d1)
	}
	// 规则 ① 反例：intl 正常而 cn down -> 不命中 ①
	d1Neg := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateDown, "", nil),
		mkTarget("t2", "CF", linkprobe.KindDNS, "1.1.1.1", linkprobe.RegionIntl, netdiag.LinkPathStateOK, "", nil),
	})
	if d1Neg.Code == netdiag.DiagLocalEgressDown {
		t.Fatalf("rule 1 negative should not trigger when any direct target is ok: %+v", d1Neg)
	}

	// 2. 规则 ② 正例：所有 direct DNS down，但直连 IP 字面量 TCP/HTTPS 正常 -> dns_failure
	d2 := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateDown, "", nil),
		mkTarget("t2", "CF", linkprobe.KindDNS, "1.1.1.1", linkprobe.RegionIntl, netdiag.LinkPathStateDown, "", nil),
		mkTarget("t3", "VPS", linkprobe.KindTCP, "1.1.1.1:443", linkprobe.RegionVPS, netdiag.LinkPathStateOK, "", nil),
	})
	if d2.Code != netdiag.DiagDNSFailure || d2.Rule != 2 || !d2.Alert {
		t.Fatalf("rule 2 positive failed: %+v", d2)
	}
	// 规则 ② 反例：没有 IP 字面量 TCP/HTTPS 目标（只有域名 HTTPS）-> 不命中 ②
	d2Neg := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateDown, "", nil),
		mkTarget("t2", "Baidu", linkprobe.KindHTTPS, "https://www.baidu.com/", linkprobe.RegionCN, netdiag.LinkPathStateOK, "", nil),
	})
	if d2Neg.Code == netdiag.DiagDNSFailure {
		t.Fatalf("rule 2 negative should not trigger without IP-literal TCP/HTTPS target: %+v", d2Neg)
	}

	// 3. 规则 ④ 正例 + 关键场景「VPS 故障不被 ③ 掩盖」（规格 §0 / qa.md A1）：
	//    cn direct 正常、intl direct（Google 204）down、intl proxy 正常、vps direct down（带 frp 关联）。
	d4Masked := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateOK, "", nil),
		mkTarget("t2", "Baidu", linkprobe.KindHTTPS, "https://www.baidu.com/", linkprobe.RegionCN, netdiag.LinkPathStateOK, "", nil),
		mkTarget("t3", "Google 204", linkprobe.KindHTTPS, "https://www.google.com/generate_204", linkprobe.RegionIntl, netdiag.LinkPathStateDown, netdiag.LinkPathStateOK, nil),
		mkTarget("t4", "GitHub", linkprobe.KindHTTPS, "https://github.com/", linkprobe.RegionIntl, netdiag.LinkPathStateDown, netdiag.LinkPathStateOK, nil),
		mkTarget("t5", "MyVPS", linkprobe.KindTCP, "1.1.1.1:443", linkprobe.RegionVPS, netdiag.LinkPathStateDown, "", frpErr),
	})
	if d4Masked.Code != netdiag.DiagVPSFailure || d4Masked.Rule != 4 || !d4Masked.Alert {
		t.Fatalf("A1 critical: VPS outage must trigger rule 4 and NEVER be masked by rule 3, got %+v", d4Masked)
	}
	if len(d4Masked.AffectedFRP) != 1 || d4Masked.AffectedFRP[0].ID != "frp1" || d4Masked.AffectedFRP[0].State != "error" {
		t.Fatalf("rule 4 must attach linked FrpServerStatus, got %+v", d4Masked.AffectedFRP)
	}
	// 规则 ④ 反例：cn direct 基准也 down -> 不命中 ④
	d4Neg := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateDown, "", nil),
		mkTarget("t2", "Google 204", linkprobe.KindHTTPS, "https://www.google.com/generate_204", linkprobe.RegionIntl, netdiag.LinkPathStateDown, netdiag.LinkPathStateOK, nil),
		mkTarget("t3", "MyVPS", linkprobe.KindTCP, "1.1.1.1:443", linkprobe.RegionVPS, netdiag.LinkPathStateDown, "", frpErr),
	})
	if d4Neg.Code == netdiag.DiagVPSFailure {
		t.Fatalf("rule 4 negative should not trigger when cn baseline is down: %+v", d4Neg)
	}

	// 4. 规则 ⑤ 正例：cn 正常、intl direct down、全部 proxy 为 proxy_error/down -> proxy_error
	d5 := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateOK, "", nil),
		mkTarget("t2", "Google 204", linkprobe.KindHTTPS, "https://www.google.com/generate_204", linkprobe.RegionIntl, netdiag.LinkPathStateDown, netdiag.LinkPathStateProxyError, nil),
		mkTarget("t3", "GitHub", linkprobe.KindHTTPS, "https://github.com/", linkprobe.RegionIntl, netdiag.LinkPathStateDown, netdiag.LinkPathStateDown, nil),
	})
	if d5.Code != netdiag.DiagProxyError || d5.Rule != 5 || !d5.Alert {
		t.Fatalf("rule 5 positive failed: %+v", d5)
	}
	// 规则 ⑤ 反例：其中一个 proxy 正常 -> 不命中 ⑤
	d5Neg := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateOK, "", nil),
		mkTarget("t2", "Google 204", linkprobe.KindHTTPS, "https://www.google.com/generate_204", linkprobe.RegionIntl, netdiag.LinkPathStateDown, netdiag.LinkPathStateOK, nil),
		mkTarget("t3", "GitHub", linkprobe.KindHTTPS, "https://github.com/", linkprobe.RegionIntl, netdiag.LinkPathStateDown, netdiag.LinkPathStateProxyError, nil),
	})
	if d5Neg.Code == netdiag.DiagProxyError {
		t.Fatalf("rule 5 negative should not trigger when one proxy path is ok: %+v", d5Neg)
	}

	// 5. 规则 ③ 正例：cn 正常、vps 正常、intl direct 失败、proxy 正常 -> intl_direct_restricted（不告警）
	d3 := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateOK, "", nil),
		mkTarget("t2", "Baidu", linkprobe.KindHTTPS, "https://www.baidu.com/", linkprobe.RegionCN, netdiag.LinkPathStateOK, "", nil),
		mkTarget("t3", "Google 204", linkprobe.KindHTTPS, "https://www.google.com/generate_204", linkprobe.RegionIntl, netdiag.LinkPathStateDown, netdiag.LinkPathStateOK, nil),
		mkTarget("t4", "MyVPS", linkprobe.KindTCP, "1.1.1.1:443", linkprobe.RegionVPS, netdiag.LinkPathStateOK, "", nil),
	})
	if d3.Code != netdiag.DiagIntlDirectRestricted || d3.Rule != 3 || d3.Alert {
		t.Fatalf("rule 3 positive failed: %+v", d3)
	}
	// 规则 ③ 反例：vps 劣化（degraded）时不能归为「正常（国外直连受限）」，须落入规则 ⑥
	d3Neg := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateOK, "", nil),
		mkTarget("t2", "Google 204", linkprobe.KindHTTPS, "https://www.google.com/generate_204", linkprobe.RegionIntl, netdiag.LinkPathStateDown, netdiag.LinkPathStateOK, nil),
		mkTarget("t3", "MyVPS", linkprobe.KindTCP, "1.1.1.1:443", linkprobe.RegionVPS, netdiag.LinkPathStateDegraded, "", nil),
	})
	if d3Neg.Code != netdiag.DiagPartialFailure || d3Neg.Rule != 6 || !d3Neg.Alert {
		t.Fatalf("rule 3 negative (degraded VPS) must fall through to rule 6 partial_failure, got %+v", d3Neg)
	}

	// 6. M3 正例：未配置代理（proxy 为 unconfigured，无任何 proxy 路径参与评估），
	//    cn 与 vps direct 正常、仅 intl direct 异常 -> 仍命中 ③，标注「未配置代理，无法对比」，Alert=false。
	d3NoProxy := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateOK, "", nil),
		mkTarget("t2", "Baidu", linkprobe.KindHTTPS, "https://www.baidu.com/", linkprobe.RegionCN, netdiag.LinkPathStateOK, "", nil),
		mkTarget("t3", "Google 204", linkprobe.KindHTTPS, "https://www.google.com/generate_204", linkprobe.RegionIntl, netdiag.LinkPathStateDown, netdiag.LinkPathStateUnconfigured, nil),
		mkTarget("t4", "MyVPS", linkprobe.KindTCP, "1.1.1.1:443", linkprobe.RegionVPS, netdiag.LinkPathStateOK, "", nil),
	})
	if d3NoProxy.Code != netdiag.DiagIntlDirectRestricted || d3NoProxy.Rule != 3 || d3NoProxy.Alert || !d3NoProxy.ProxyUncompared {
		t.Fatalf("M3 positive (no proxy configured) want rule 3 with Alert=false & ProxyUncompared=true, got %+v", d3NoProxy)
	}
	if !strings.Contains(d3NoProxy.Summary, "未配置代理") {
		t.Fatalf("M3 positive summary should note proxy not configured, got %q", d3NoProxy.Summary)
	}

	// M3 反例 1：未配置代理且 VPS direct down -> 命中规则 ④（绝不被 ③ 掩盖）
	d3NoProxyVPSDown := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateOK, "", nil),
		mkTarget("t2", "Google 204", linkprobe.KindHTTPS, "https://www.google.com/generate_204", linkprobe.RegionIntl, netdiag.LinkPathStateDown, netdiag.LinkPathStateUnconfigured, nil),
		mkTarget("t3", "MyVPS", linkprobe.KindTCP, "1.1.1.1:443", linkprobe.RegionVPS, netdiag.LinkPathStateDown, "", frpErr),
	})
	if d3NoProxyVPSDown.Code != netdiag.DiagVPSFailure || d3NoProxyVPSDown.Rule != 4 || !d3NoProxyVPSDown.Alert {
		t.Fatalf("M3 negative (no proxy + VPS down) want rule 4 vps_failure, got %+v", d3NoProxyVPSDown)
	}

	// M3 反例 2：未配置代理且无 cn 目标、仅 intl direct down -> 命中规则 ①，不命中 ③
	d3NoProxyNoCN := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "Google 204", linkprobe.KindHTTPS, "https://www.google.com/generate_204", linkprobe.RegionIntl, netdiag.LinkPathStateDown, netdiag.LinkPathStateUnconfigured, nil),
	})
	if d3NoProxyNoCN.Code != netdiag.DiagLocalEgressDown || d3NoProxyNoCN.Rule != 1 || !d3NoProxyNoCN.Alert {
		t.Fatalf("M3 negative (no proxy + no cn targets) want rule 1 local_egress_down, got %+v", d3NoProxyNoCN)
	}

	// M3 反例 3：已配置代理且某 proxy 路径劣化 -> 不能命中 ③，落入规则 ⑥ 告警
	d3ProxyDeg := netdiag.EvaluateDiagnosis([]netdiag.LinkTargetStatus{
		mkTarget("t1", "AliDNS", linkprobe.KindDNS, "223.5.5.5", linkprobe.RegionCN, netdiag.LinkPathStateOK, "", nil),
		mkTarget("t2", "Google 204", linkprobe.KindHTTPS, "https://www.google.com/generate_204", linkprobe.RegionIntl, netdiag.LinkPathStateDown, netdiag.LinkPathStateDegraded, nil),
	})
	if d3ProxyDeg.Code != netdiag.DiagPartialFailure || d3ProxyDeg.Rule != 6 || !d3ProxyDeg.Alert {
		t.Fatalf("M3 negative (configured proxy degraded) want rule 6 partial_failure, got %+v", d3ProxyDeg)
	}
}

// TestLinkSchedulerFrequencyCooldownConcurrencyAndDisabled 覆盖 §7 #4 / D3 / D12 / M2。
func TestLinkSchedulerFrequencyCooldownConcurrencyAndDisabled(t *testing.T) {
	app := newTestApp(t)
	clk := newFakeClock(time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC))
	prober := &fakeLinkProber{delay: 25 * time.Millisecond}

	svc := netdiag.NewService(netdiag.ServiceConfig{
		App:          app,
		NetMgr:       netx.NewManager(netx.Config{}),
		Audit:        audit.NewService(app, nil),
		LinkProber:   prober,
		Now:          clk.Now,
		LinkJitterFn: func() float64 { return -1.0 }, // 最大负向偏移 -10%，用于验证 60s 硬下限钳位
	})

	// 创建 8 个不同地址的目标（间隔 60s）以测试并发上限 4，并遵守 S1 去重约束。
	targets := make([]*netdiag.LinkTarget, 0, 8)
	for i := 0; i < 8; i++ {
		tr, err := svc.CreateLinkTarget(context.Background(), "admin1", "127.0.0.1", linkprobe.TargetSpec{
			Name:        fmt.Sprintf("Target-%d", i),
			Kind:        linkprobe.KindHTTPS,
			Address:     fmt.Sprintf("https://target-%d.example.com/", i),
			Paths:       []string{linkprobe.PathDirect},
			Region:      linkprobe.RegionIntl,
			Enabled:     true,
			IntervalSec: 60,
		})
		if err != nil {
			t.Fatalf("create target %d: %v", i, err)
		}
		targets = append(targets, tr)
	}
	disabledTarget, err := svc.CreateLinkTarget(context.Background(), "admin1", "127.0.0.1", linkprobe.TargetSpec{
		Name:        "Disabled-Target",
		Kind:        linkprobe.KindHTTPS,
		Address:     "https://disabled.example.com/",
		Paths:       []string{linkprobe.PathDirect},
		Region:      linkprobe.RegionIntl,
		Enabled:     false,
		IntervalSec: 60,
	})
	if err != nil {
		t.Fatalf("create disabled target: %v", err)
	}

	// 1. 默认关闭（enabled=false）时调度器与手动触发均发送 0 报文（D12 / M2）。
	if ran := svc.RunLinkSchedulerTick(context.Background()); ran != 0 {
		t.Fatalf("disabled scheduler must execute 0 targets, got %d", ran)
	}
	if _, err := svc.RunLinkProbes(context.Background(), "admin1", "127.0.0.1", netdiag.LinkRunRequest{}); !errors.Is(err, netdiag.ErrLinkProbeDisabled) {
		t.Fatalf("M2: manual RunLinkProbes when globally disabled want ErrLinkProbeDisabled, got %v", err)
	}
	if calls := atomic.LoadInt64(&prober.calls); calls != 0 {
		t.Fatalf("disabled scheduler and manual run must send 0 probes, got %d", calls)
	}

	// 2. 开启总开关后，显式指定禁用目标仍被拒绝且 0 报文（M2）。
	enableLinkSettings(t, svc, true, "", 6, false)
	if _, err := svc.RunLinkProbes(context.Background(), "admin1", "127.0.0.1", netdiag.LinkRunRequest{
		TargetIDs: []string{disabledTarget.ID},
	}); !errors.Is(err, netdiag.ErrLinkTargetDisabled) {
		t.Fatalf("M2: manual RunLinkProbes on disabled target want ErrLinkTargetDisabled, got %v", err)
	}
	if calls := atomic.LoadInt64(&prober.calls); calls != 0 {
		t.Fatalf("M2: rejected disabled target run must send 0 probes, got %d", calls)
	}

	// 3. 调度器：8 个启用目标并发执行但峰值并发不超过 4（D3），禁用目标不执行。
	if ran := svc.RunLinkSchedulerTick(context.Background()); ran != 8 {
		t.Fatalf("enabled first tick should run 8 targets, got %d", ran)
	}
	if peak := atomic.LoadInt64(&prober.maxActive); peak > netdiag.MaxConcurrentLinkTargets || peak < 2 {
		t.Fatalf("peak concurrent targets = %d, want in [2, %d]", peak, netdiag.MaxConcurrentLinkTargets)
	}
	if calls := atomic.LoadInt64(&prober.calls); calls != 8 {
		t.Fatalf("first round calls = %d, want 8", calls)
	}

	// 3. 即使 jitter=-10%（60s*0.9=54s），钳位后 59s 内仍绝不再发探测（每分钟最多 1 轮）。
	clk.Advance(59 * time.Second)
	if ran := svc.RunLinkSchedulerTick(context.Background()); ran != 0 {
		t.Fatalf("at +59s must not re-probe any target, got %d", ran)
	}
	if calls := atomic.LoadInt64(&prober.calls); calls != 8 {
		t.Fatalf("at +59s calls = %d, want 8", calls)
	}

	// 4. 手动「立即探测」在冷却期内返回最近一轮缓存结果（0 新增探测）。
	runRes, err := svc.RunLinkProbes(context.Background(), "admin1", "127.0.0.1", netdiag.LinkRunRequest{
		TargetIDs: []string{targets[0].ID},
	})
	if err != nil {
		t.Fatalf("manual RunLinkProbes during cooldown: %v", err)
	}
	if len(runRes.Executed) != 0 || len(runRes.Cached) != 1 || runRes.Cached[0] != targets[0].ID || len(runRes.Results) != 1 {
		t.Fatalf("cooldown manual run should return cached result, got %+v", runRes)
	}
	if calls := atomic.LoadInt64(&prober.calls); calls != 8 {
		t.Fatalf("cooldown manual run must send 0 probes, got total %d", calls)
	}

	// 5. 推进至 +60s 后，单目标再次允许探测。
	clk.Advance(1 * time.Second)
	runRes2, err := svc.RunLinkProbes(context.Background(), "admin1", "127.0.0.1", netdiag.LinkRunRequest{
		TargetIDs: []string{targets[0].ID},
	})
	if err != nil {
		t.Fatalf("manual RunLinkProbes after cooldown: %v", err)
	}
	if len(runRes2.Executed) != 1 || runRes2.Executed[0] != targets[0].ID || len(runRes2.Cached) != 0 {
		t.Fatalf("post-cooldown manual run should execute target, got %+v", runRes2)
	}
	if calls := atomic.LoadInt64(&prober.calls); calls != 9 {
		t.Fatalf("post-cooldown calls = %d, want 9", calls)
	}
}

// TestLinkNotificationsDedupAndRule3Suppression 覆盖 §7 #6 / D11 / A1（规则 ③ 抑制）/ A2（proxy_error 抑制）。
func TestLinkNotificationsDedupAndRule3Suppression(t *testing.T) {
	app := newTestApp(t)
	clk := newFakeClock(time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))
	notifier := &captureNotifier{}

	var (
		mu       sync.Mutex
		outcomes = map[string]struct {
			ok  bool
			cat string
		}{
			"cn:direct":   {ok: true},
			"intl:direct": {ok: true},
			"intl:proxy":  {ok: true},
			"vps:direct":  {ok: true},
		}
	)
	prober := &fakeLinkProber{
		fn: func(req linkprobe.ProbeRequest) linkprobe.ProbeResult {
			mu.Lock()
			o := outcomes[req.Target.Name+":"+req.Path]
			mu.Unlock()
			return linkprobe.ProbeResult{
				TargetID:       req.Target.ID,
				Path:           req.Path,
				At:             clk.Now(),
				OK:             o.ok,
				ErrorCategory:  o.cat,
				TotalMs:        25,
				RemoteIPFamily: 4,
			}
		},
	}

	svc := netdiag.NewService(netdiag.ServiceConfig{
		App:             app,
		NetMgr:          netx.NewManager(netx.Config{}),
		Audit:           audit.NewService(app, nil),
		Notifier:        notifier,
		LinkProber:      prober,
		FrpStatusReader: &fakeFRPReader{statuses: []netdiag.FrpServerStatus{{ID: "f1", Name: "vps-frp", Enabled: true, State: "error"}}},
		Now:             clk.Now,
		LinkJitterFn:    func() float64 { return 0 },
	})
	enableLinkSettings(t, svc, true, "http://127.0.0.1:17890", 3, true)

	mustCreate := func(spec linkprobe.TargetSpec) *netdiag.LinkTarget {
		tr, err := svc.CreateLinkTarget(context.Background(), "admin1", "127.0.0.1", spec)
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	mustCreate(linkprobe.TargetSpec{Name: "cn", Kind: linkprobe.KindDNS, Address: "223.5.5.5", Paths: []string{linkprobe.PathDirect}, Region: linkprobe.RegionCN, Enabled: true, IntervalSec: 60})
	mustCreate(linkprobe.TargetSpec{Name: "intl", Kind: linkprobe.KindHTTPS, Address: "https://www.google.com/generate_204", Paths: []string{linkprobe.PathDirect, linkprobe.PathProxy}, Region: linkprobe.RegionIntl, Enabled: true, IntervalSec: 60})
	mustCreate(linkprobe.TargetSpec{Name: "vps", Kind: linkprobe.KindTCP, Address: "1.1.1.1:443", Paths: []string{linkprobe.PathDirect}, Region: linkprobe.RegionVPS, FRPServer: "f1", Enabled: true, IntervalSec: 60})

	runRound := func() {
		clk.Advance(65 * time.Second)
		if ran := svc.RunLinkSchedulerTick(context.Background()); ran != 3 {
			t.Fatalf("expected 3 targets probed, got %d", ran)
		}
	}

	// 冷启动 1 轮全部 ok -> 立即 ok，不发任何通知（A2）
	runRound()
	if evs := notifier.Events(); len(evs) != 0 {
		t.Fatalf("cold-start unknown->ok must send 0 notifications, got %+v", evs)
	}

	// 1. 规则 ③ 抑制：intl direct 连续失败进入 down（window=3，需填满 3 轮全败 + 去抖 2 轮 = 4 轮），
	//    综合结论进入 intl_direct_restricted -> 0 诊断通知，且 intl direct 单目标通知也被抑制（A1 / D11）！
	mu.Lock()
	outcomes["intl:direct"] = struct {
		ok  bool
		cat string
	}{ok: false, cat: linkprobe.ErrCatTimeout}
	mu.Unlock()
	for i := 0; i < 4; i++ {
		runRound()
	}
	st, err := svc.GetLinkStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Diagnosis.Code != netdiag.DiagIntlDirectRestricted {
		t.Fatalf("expected rule 3 intl_direct_restricted, got %+v", st.Diagnosis)
	}
	if evs := notifier.Events(); len(evs) != 0 {
		t.Fatalf("rule 3 must suppress both diagnosis and intl/direct notifications, got %+v", evs)
	}

	// 2. VPS direct 故障 -> 即使 intl direct 仍然失败，仍触发规则 ④ + VPS 单目标 down 通知（不被 ③ 掩盖）！
	mu.Lock()
	outcomes["vps:direct"] = struct {
		ok  bool
		cat string
	}{ok: false, cat: linkprobe.ErrCatTimeout}
	mu.Unlock()
	for i := 0; i < 4; i++ {
		runRound()
	}
	evs := notifier.Events()
	hasVPSDown := false
	hasDiagVPS := false
	for _, e := range evs {
		if e.Event == "link_target_down" && e.TargetName == "vps" {
			hasVPSDown = true
		}
		if e.Event == "link_diagnosis_changed" && e.Detail["code"] == netdiag.DiagVPSFailure {
			hasDiagVPS = true
		}
	}
	if !hasVPSDown || !hasDiagVPS {
		t.Fatalf("expected vps down + vps_failure diagnosis notify, got %+v", evs)
	}

	// 3. VPS 恢复 -> 发出恢复通知；紧接着 30 分钟内再次 down -> 30 分钟去重抑制重复的 link_target_down！
	notifier.Reset()
	mu.Lock()
	outcomes["vps:direct"] = struct {
		ok  bool
		cat string
	}{ok: true}
	mu.Unlock()
	for i := 0; i < 4; i++ {
		runRound()
	}
	hasVPSRecovered := false
	for _, e := range notifier.Events() {
		if e.Event == "link_target_recovered" && e.TargetName == "vps" {
			hasVPSRecovered = true
		}
	}
	if !hasVPSRecovered {
		t.Fatalf("expected vps recovery notification, got %+v", notifier.Events())
	}

	// 30 分钟窗口内再次故障：同一目标的 link_target_down 必须被去重抑制
	notifier.Reset()
	mu.Lock()
	outcomes["vps:direct"] = struct {
		ok  bool
		cat string
	}{ok: false, cat: linkprobe.ErrCatTimeout}
	mu.Unlock()
	for i := 0; i < 4; i++ {
		runRound()
	}
	for _, e := range notifier.Events() {
		if e.Event == "link_target_down" && e.TargetName == "vps" {
			t.Fatalf("duplicate link_target_down within 30m should be suppressed, got %+v", notifier.Events())
		}
	}

	// 恢复后推进超过 30 分钟，再次故障应允许发出新的 link_target_down
	mu.Lock()
	outcomes["vps:direct"] = struct {
		ok  bool
		cat string
	}{ok: true}
	mu.Unlock()
	for i := 0; i < 4; i++ {
		runRound()
	}
	clk.Advance(31 * time.Minute)
	notifier.Reset()
	mu.Lock()
	outcomes["vps:direct"] = struct {
		ok  bool
		cat string
	}{ok: false, cat: linkprobe.ErrCatTimeout}
	mu.Unlock()
	for i := 0; i < 4; i++ {
		runRound()
	}
	gotAfter30m := false
	for _, e := range notifier.Events() {
		if e.Event == "link_target_down" && e.TargetName == "vps" {
			gotAfter30m = true
		}
	}
	if !gotAfter30m {
		t.Fatalf("expected link_target_down after 30m dedup window, got %+v", notifier.Events())
	}

	// 4. A2：代理自身失败（error_category="proxy"）-> 0 单目标通知，仅通过综合定位 rule 5 (proxy_error) 通知一次。
	mu.Lock()
	outcomes["vps:direct"] = struct {
		ok  bool
		cat string
	}{ok: true}
	outcomes["intl:proxy"] = struct {
		ok  bool
		cat string
	}{ok: false, cat: linkprobe.ErrCatProxy}
	mu.Unlock()
	notifier.Reset()
	for i := 0; i < 4; i++ {
		runRound()
	}
	gotProxyDiag := false
	for _, e := range notifier.Events() {
		if e.TargetName == "intl" && (e.Event == "link_target_down" || e.Event == "link_target_degraded") {
			t.Fatalf("proxy_error must NOT emit per-target notification, got %+v", e)
		}
		if e.Event == "link_diagnosis_changed" && e.Detail["code"] == netdiag.DiagProxyError {
			gotProxyDiag = true
		}
	}
	if !gotProxyDiag {
		t.Fatalf("expected diagnosis change notification for rule 5 proxy_error, got %+v", notifier.Events())
	}
}

// TestLinkRetentionAndHourlyAggregation 覆盖 §7 #7 / D9：
// 验证精确的 p50 / p95 / 抖动计算、7 天原始样本清理、90 天小时聚合清理与重复执行幂等性。
func TestLinkRetentionAndHourlyAggregation(t *testing.T) {
	app := newTestApp(t)
	now := time.Date(2026, 12, 12, 12, 30, 0, 0, time.UTC)
	clk := newFakeClock(now)

	svc := netdiag.NewService(netdiag.ServiceConfig{
		App:        app,
		NetMgr:     netx.NewManager(netx.Config{}),
		LinkProber: &fakeLinkProber{},
		Now:        clk.Now,
	})

	tr, err := svc.CreateLinkTarget(context.Background(), "admin1", "127.0.0.1", linkprobe.TargetSpec{
		Name:    "AliDNS",
		Kind:    linkprobe.KindDNS,
		Address: "223.5.5.5",
		Paths:   []string{linkprobe.PathDirect},
		Region:  linkprobe.RegionCN,
		Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 小时桶 H0（1 小时前）：成功耗时按时间顺序为 [10, 30, 15, 35] + 1 条失败样本。
	// 排序后 [10, 15, 30, 35] -> p50=22.5, p95=34.25；相邻差 [20, 15, 20] -> jitter=18.33。
	h0 := now.Truncate(time.Hour).Add(-time.Hour)
	seed := []struct {
		offset time.Duration
		ok     bool
		ms     float64
		cat    string
	}{
		{5 * time.Minute, true, 10, ""},
		{10 * time.Minute, true, 30, ""},
		{15 * time.Minute, false, 3000, linkprobe.ErrCatTimeout},
		{20 * time.Minute, true, 15, ""},
		{25 * time.Minute, true, 35, ""},
	}
	for _, s := range seed {
		if err := svc.InsertLinkSample(linkprobe.ProbeResult{
			TargetID:      tr.ID,
			Path:          linkprobe.PathDirect,
			At:            h0.Add(s.offset),
			OK:            s.ok,
			ErrorCategory: s.cat,
			TotalMs:       s.ms,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 插入 1 条 8 天前过期原始样本（应被 7 天清理删除）
	if err := svc.InsertLinkSample(linkprobe.ProbeResult{
		TargetID: tr.ID,
		Path:     linkprobe.PathDirect,
		At:       now.Add(-8 * 24 * time.Hour),
		OK:       true,
		TotalMs:  50,
	}); err != nil {
		t.Fatal(err)
	}

	// 直接写入 1 条 91 天前过期小时聚合与 1 条 10 天前有效小时聚合
	hourlyCol, err := app.FindCollectionByNameOrId(collections.CollectionLinkProbeHourly)
	if err != nil {
		t.Fatal(err)
	}
	insertHourly := func(hour time.Time) {
		r := core.NewRecord(hourlyCol)
		r.Set("target", tr.ID)
		r.Set("path", linkprobe.PathDirect)
		r.Set("hour", hour.Truncate(time.Hour))
		r.Set("count", 12)
		r.Set("ok_count", 12)
		r.Set("p50_ms", 20)
		r.Set("p95_ms", 30)
		r.Set("jitter_ms", 2)
		if err := app.Save(r); err != nil {
			t.Fatal(err)
		}
	}
	insertHourly(now.Add(-91 * 24 * time.Hour))
	insertHourly(now.Add(-10 * 24 * time.Hour))

	// 执行两次以验证聚合幂等性
	if err := svc.RunLinkRetentionAndAggregation(context.Background()); err != nil {
		t.Fatalf("first retention/aggregation: %v", err)
	}
	if err := svc.RunLinkRetentionAndAggregation(context.Background()); err != nil {
		t.Fatalf("second retention/aggregation: %v", err)
	}

	// 验证原始样本只剩 H0 的 5 条（8 天前样本已删）
	var rawCount int
	if err := app.DB().Select("COUNT(*)").From(collections.CollectionLinkProbeSamples).Row(&rawCount); err != nil {
		t.Fatal(err)
	}
	if rawCount != 5 {
		t.Fatalf("expected 5 retained raw samples, got %d", rawCount)
	}

	// 验证小时聚合：91 天前已删，保留 10 天前、8 天前聚合（刚聚合入库在 90 天内）和 H0 共 3 条
	hourlyResp, err := svc.QueryLinkSamples(context.Background(), tr.ID, linkprobe.PathDirect, now.Add(-100*24*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if hourlyResp.Resolution != "hourly" {
		t.Fatalf("span > 48h want hourly resolution, got %q", hourlyResp.Resolution)
	}
	if len(hourlyResp.Hourly) != 3 {
		t.Fatalf("expected 3 hourly buckets (10d, 8d, H0; 91d pruned), got %d: %+v", len(hourlyResp.Hourly), hourlyResp.Hourly)
	}
	gotH0 := hourlyResp.Hourly[len(hourlyResp.Hourly)-1]
	if gotH0.Count != 5 || gotH0.OKCount != 4 {
		t.Fatalf("H0 count/ok_count = %d/%d, want 5/4", gotH0.Count, gotH0.OKCount)
	}
	if math.Abs(gotH0.P50Ms-22.5) > 0.01 || math.Abs(gotH0.P95Ms-34.25) > 0.01 || math.Abs(gotH0.JitterMs-18.33) > 0.02 {
		t.Fatalf("H0 metrics mismatch: p50=%.2f p95=%.2f jitter=%.2f, want 22.50 / 34.25 / 18.33",
			gotH0.P50Ms, gotH0.P95Ms, gotH0.JitterMs)
	}
}
