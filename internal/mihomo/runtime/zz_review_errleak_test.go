package runtime_test

import (
	"context"
	"strings"
	"testing"

	mruntime "github.com/Derrors/ohmynet/internal/mihomo/runtime"
	"github.com/Derrors/ohmynet/internal/netx"
)

// 审阅探针：传输层错误把 controller 地址（含其 query）写进 error 文本；adapter 的 translateRuntimeError 原样包进 ErrUpstream，
// proxy.writeError 以 502 的 message 返回给浏览器（GET /console/proxies 仅需登录）。D3 要求浏览器拿不到 controller 地址。
func TestReviewRuntimeErrorEchoesControllerAddress(t *testing.T) {
	c := mruntime.NewClient(netx.NewManager(netx.Config{}))
	ctrl := "http://127.0.0.1:1/?k=CTRLQUERYSENTINEL" // 端口 1 无监听，必然连接失败
	_, err := c.GetProxies(context.Background(), ctrl, "SECRETSENTINEL")
	if err == nil {
		t.Fatal("expected dial error")
	}
	if strings.Contains(err.Error(), "SECRETSENTINEL") {
		t.Errorf("controller secret leaked in error: %v", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1:1") || strings.Contains(err.Error(), "CTRLQUERYSENTINEL") {
		t.Errorf("controller address leaked in error text: %v", err)
	}
}
