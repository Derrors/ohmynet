package netdiag

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/netx/ipclass"
)

const (
	// EchoStatusOK 表示至少 2 个回显源返回一致的合法 IP。
	EchoStatusOK = "ok"
	// EchoStatusInconsistent 表示多个回显源全部成功但互不一致，无法给出确定结论。
	EchoStatusInconsistent = "inconsistent"
	// EchoStatusUnavailable 表示成功返回的回显源不足 2 个，无法形成多数决。
	EchoStatusUnavailable = "unavailable"

	echoSourceTimeout  = 5 * time.Second
	echoMaxBodyBytes   = 4096
	echoTargetSuccess  = 3
	echoConsensusVotes = 2
)

// EchoClient 定义多源公网 IP 回显客户端接口，供 netdiag 与 ddns/ipsource 复用。
type EchoClient interface {
	QueryPublicIP(ctx context.Context, family int, sources []string, srcV4, srcV6 netip.Addr, dnsUpstreams []string) EchoSummary
}

// MultiSourceEchoClient 通过 netx 绑定物理出口源地址并发查询多源公网回显服务并执行多数决。
type MultiSourceEchoClient struct {
	netMgr  *netx.Manager
	timeout time.Duration

	// 仅限 *_test.go 在测试本地回环桩服务时覆盖目标 IP 校验，生产代码始终使用 ipclass.CheckPublic。
	testCheckTargetIP func(netip.Addr) error
}

// NewMultiSourceEchoClient 创建多源回显客户端。
func NewMultiSourceEchoClient(netMgr *netx.Manager) *MultiSourceEchoClient {
	return &MultiSourceEchoClient{
		netMgr:  netMgr,
		timeout: echoSourceTimeout,
	}
}

func (c *MultiSourceEchoClient) ipChecker() func(netip.Addr) error {
	if c.testCheckTargetIP != nil {
		return c.testCheckTargetIP
	}
	return ipclass.CheckPublic
}

// QueryPublicIP 查询指定地址族（FamilyV4 / FamilyV6）的公网出口地址：
//   - 单源超时 5s，响应体严格限制在 4KB 内，只接受去掉空白后恰好为一个合法 IP 且匹配请求地址族的响应；
//   - 按可用性优先收集前 3 个成功结果，至少 2 个一致才算确定；
//   - 全部不一致时列出各个回显源结果并标记为 inconsistent，不输出结论 IP。
func (c *MultiSourceEchoClient) QueryPublicIP(
	ctx context.Context,
	family int,
	sources []string,
	srcV4, srcV6 netip.Addr,
	dnsUpstreams []string,
) EchoSummary {
	if len(sources) == 0 {
		return EchoSummary{Status: EchoStatusUnavailable}
	}

	timeout := c.timeout
	if timeout <= 0 {
		timeout = echoSourceTimeout
	}

	// 公网 IP 回显客户端禁用重定向并强制校验目标 IP 为公网单播地址，
	// 防止自定义或被劫持的回显源借助 3xx 跳转或 DNS 重绑定访问内网/回环/云元数据。
	client := c.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:         timeout,
		Family:          family,
		SourceV4:        srcV4,
		SourceV6:        srcV6,
		DNSUpstreams:    dnsUpstreams,
		DisableRedirect: true,
		CheckTargetIP:   c.ipChecker(),
	})

	// 第一批最多并发请求前 3 个源；若不足 3 个成功，再按顺序补查剩余备选源，减少对第三方回显服务的冗余请求。
	results := make([]EchoResult, 0, len(sources))
	successes := make([]EchoResult, 0, echoTargetSuccess)

	firstBatch := min(len(sources), echoTargetSuccess)
	batchRes := make([]EchoResult, firstBatch)
	var wg sync.WaitGroup
	for i := 0; i < firstBatch; i++ {
		wg.Add(1)
		go func(idx int, rawURL string) {
			defer wg.Done()
			batchRes[idx] = c.queryOne(ctx, client, rawURL, family, timeout)
		}(i, sources[i])
	}
	wg.Wait()

	for _, r := range batchRes {
		results = append(results, r)
		if r.Error == "" && r.IP != "" {
			successes = append(successes, r)
		}
	}

	for i := firstBatch; i < len(sources) && len(successes) < echoTargetSuccess; i++ {
		if ctx.Err() != nil {
			break
		}
		r := c.queryOne(ctx, client, sources[i], family, timeout)
		results = append(results, r)
		if r.Error == "" && r.IP != "" {
			successes = append(successes, r)
		}
	}

	return EvaluateEchoConsensus(results)
}

func (c *MultiSourceEchoClient) queryOne(
	ctx context.Context,
	client *http.Client,
	rawURL string,
	family int,
	timeout time.Duration,
) EchoResult {
	start := time.Now()
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return EchoResult{Source: rawURL, LatencyMS: time.Since(start).Milliseconds(), Error: err.Error()}
	}
	req.Header.Set("User-Agent", "ohmynet-netdiag/0.1")
	req.Header.Set("Accept", "text/plain")

	resp, err := client.Do(req)
	if err != nil {
		return EchoResult{Source: rawURL, LatencyMS: time.Since(start).Milliseconds(), Error: err.Error()}
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, echoMaxBodyBytes+1))
	_ = resp.Body.Close()

	latency := time.Since(start).Milliseconds()
	if readErr != nil {
		return EchoResult{Source: rawURL, LatencyMS: latency, Error: readErr.Error()}
	}
	if resp.StatusCode != http.StatusOK {
		return EchoResult{Source: rawURL, LatencyMS: latency, Error: fmt.Sprintf("HTTP status %d", resp.StatusCode)}
	}
	if len(body) > echoMaxBodyBytes {
		return EchoResult{Source: rawURL, LatencyMS: latency, Error: "response body exceeds 4KB limit"}
	}

	ip, err := ParseEchoIP(string(body), family)
	if err != nil {
		return EchoResult{Source: rawURL, LatencyMS: latency, Error: err.Error()}
	}

	return EchoResult{
		Source:    rawURL,
		IP:        ip.String(),
		LatencyMS: latency,
	}
}

// ParseEchoIP 校验回显响应体（去掉首尾空白后必须恰好为一个合法 IP，匹配请求地址族，且非 fake-ip）。
func ParseEchoIP(body string, family int) (netip.Addr, error) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return netip.Addr{}, errors.New("empty echo response")
	}
	ip, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP in echo response")
	}
	ip = ip.Unmap()
	if family == netx.FamilyV4 && !ip.Is4() {
		return netip.Addr{}, fmt.Errorf("expected IPv4 echo response, got %s", ip)
	}
	if family == netx.FamilyV6 && !ip.Is6() {
		return netip.Addr{}, fmt.Errorf("expected IPv6 echo response, got %s", ip)
	}
	if netx.IsFakeIP(ip) {
		return netip.Addr{}, netx.ErrDNSFakeIPHijack
	}
	return ip, nil
}

// EvaluateEchoConsensus 对一组回显结果执行多数决：
// 取前 3 个成功结果，至少 2 个一致才确定结论；若 >=2 个成功但互不一致则标记 inconsistent 且不给 IP。
func EvaluateEchoConsensus(results []EchoResult) EchoSummary {
	summary := EchoSummary{
		Status:  EchoStatusUnavailable,
		Results: results,
	}

	successes := make([]string, 0, echoTargetSuccess)
	for _, r := range results {
		if r.Error == "" && r.IP != "" {
			successes = append(successes, r.IP)
			if len(successes) == echoTargetSuccess {
				break
			}
		}
	}

	if len(successes) < echoConsensusVotes {
		summary.Status = EchoStatusUnavailable
		return summary
	}

	counts := make(map[string]int, len(successes))
	for _, ip := range successes {
		counts[ip]++
	}

	type vote struct {
		ip    string
		count int
	}
	votes := make([]vote, 0, len(counts))
	for ip, cnt := range counts {
		votes = append(votes, vote{ip: ip, count: cnt})
	}
	sort.Slice(votes, func(i, j int) bool {
		if votes[i].count != votes[j].count {
			return votes[i].count > votes[j].count
		}
		return votes[i].ip < votes[j].ip
	})

	if votes[0].count >= echoConsensusVotes {
		summary.Status = EchoStatusOK
		summary.IP = votes[0].ip
		summary.Consistent = votes[0].count == len(successes)
		return summary
	}

	summary.Status = EchoStatusInconsistent
	summary.Consistent = false
	summary.IP = ""
	return summary
}
