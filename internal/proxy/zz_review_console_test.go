package proxy_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/proxy"
)

// 审阅探针：测速失败路径必须释放并发槽与同组去重标记（预期通过）。
func TestReviewDelaySlotReleasedOnError(t *testing.T) {
	t.Parallel()
	h := newConsoleTestHarness(t)
	ctx := context.Background()
	h.console.mu.Lock()
	h.console.delayGroupFn = func(context.Context, string, string, string, int) (map[string]int, error) {
		return nil, errors.New("upstream boom")
	}
	h.console.delayProxyFn = func(context.Context, string, string, string, int) (int, error) {
		return 0, errors.New("upstream boom")
	}
	h.console.mu.Unlock()
	for i := 0; i < 5; i++ {
		if _, err := h.svc.ConsoleDelayGroup(ctx, "admin-x", h.instanceID, "PROXY", "", 1000); err == nil || errors.Is(err, proxy.ErrRateLimited) || errors.Is(err, proxy.ErrConflict) {
			t.Fatalf("iteration %d: expected upstream error, got %v (slot leaked?)", i, err)
		}
		if _, err := h.svc.ConsoleDelayProxy(ctx, "admin-x", h.instanceID, "Node-A", "", 1000); err == nil || errors.Is(err, proxy.ErrRateLimited) {
			t.Fatalf("iteration %d: expected upstream error, got %v (slot leaked?)", i, err)
		}
	}
	// 取消的 ctx 同样释放
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	h.console.mu.Lock()
	h.console.delayProxyFn = func(c context.Context, _, _, _ string, _ int) (int, error) { return 0, c.Err() }
	h.console.mu.Unlock()
	for i := 0; i < 3; i++ {
		_, _ = h.svc.ConsoleDelayProxy(cctx, "admin-y", h.instanceID, "Node-A", "", 1000)
	}
	h.console.mu.Lock()
	h.console.delayProxyFn = nil
	h.console.mu.Unlock()
	if _, err := h.svc.ConsoleDelayProxy(ctx, "admin-y", h.instanceID, "Node-A", "", 1000); err != nil {
		t.Fatalf("slot leaked after cancelled requests: %v", err)
	}
}

// 审阅探针：测速 URL 的 host 校验。`http://:80/x` 的 Hostname 为空，应与“空 host”同样被拒绝。
func TestReviewSpeedtestURLEmptyHostname(t *testing.T) {
	for _, u := range []string{"http://:80/generate_204", "https://:443"} {
		if _, err := mihomo.ValidateSpeedtestURL(u, false); err == nil {
			t.Errorf("ValidateSpeedtestURL(%q) accepted URL with empty hostname", u)
		}
	}
	// 以下应拒绝（预期通过）
	for _, u := range []string{"file:///etc/passwd", "HTTP//example.com", "http:example.com", "http://", "javascript://x", "http://u@example.com/", "http://example.com/\x00"} {
		if _, err := mihomo.ValidateSpeedtestURL(u, false); err == nil {
			t.Errorf("ValidateSpeedtestURL(%q) should be rejected", u)
		}
	}
	// 大写 scheme 被规范化（预期通过）
	if got, err := mihomo.ValidateSpeedtestURL("HTTP://example.com/204", false); err != nil || !strings.HasPrefix(got, "http://") {
		t.Errorf("uppercase scheme: got %q err %v", got, err)
	}
}

// 审阅探针：整组测速未传 url 时回退到 proxy_groups 中组的 url。M4a 规则下带 query 的组 url 在 API 中脱敏，
// 但控制台测速响应的 url 字段与 debug 日志原样返回该 URL（含 query 中的凭据）。
func TestReviewGroupSpeedtestURLQueryEchoed(t *testing.T) {
	t.Parallel()
	h := newConsoleTestHarness(t)
	ctx := context.Background()
	const tok = "SENTINELGROUPURLTOKEN"
	if _, err := h.svc.CreateGroup(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.GroupInput{
		Name:    "Auto",
		Type:    proxy.GroupTypeURLTest,
		Members: []string{"DIRECT"},
		Options: map[string]any{"url": "http://example.com/204?token=" + tok},
	}); err != nil {
		t.Fatalf("create group: %v", err)
	}
	res, err := h.svc.ConsoleDelayGroup(ctx, "admin1", h.instanceID, "Auto", "", 2000)
	if err != nil {
		t.Fatalf("delay group: %v", err)
	}
	if strings.Contains(res.URL, tok) {
		t.Errorf("console delay response echoes group url query token: %q", res.URL)
	}
	if strings.Contains(h.logBuf.String(), tok) {
		t.Errorf("debug log contains group url query token")
	}
}
