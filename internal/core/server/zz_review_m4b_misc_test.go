package server_test

// 审阅探针（M4b 后端预审）：限速器淘汰被封禁的键；切出 full、重新导入、切回 full 后下发旧记录。

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/proxy"
)

// 探针 M1：IP A 被封禁（429）后，另外 4096 个来源 IP 各失败一次，把 A 的封禁条目挤出限速表，A 立刻解封。
func TestZZReviewM4bRateLimiterEvictsBannedKey(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	h := server.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)
	hit := func(ip string) int {
		req := httptest.NewRequest(http.MethodGet, "/sub/zz-unknown-token", nil)
		req.RemoteAddr = ip + ":40000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < 11; i++ {
		hit("192.168.1.66")
	}
	if c := hit("192.168.1.66"); c != http.StatusTooManyRequests {
		t.Fatalf("expected A banned, got %d", c)
	}
	for i := 0; i < 4096; i++ {
		hit(fmt.Sprintf("2001:db8::%x", i+1))
	}
	if c := hit("192.168.1.66"); c != http.StatusTooManyRequests {
		t.Errorf("§3.4: banned IP unbanned by key-table churn from other source IPs; got %d (keys=%d)", c, e.svcs.Proxy.SubRateLimiterKeyCount())
	}
}

// 探针 M2：full -> off -> 修改 NAS 配置并重新导入 -> 切回 full（未 Apply）。
// deployed_ref 没有失效，/sub 下发的是上一次 full 期间的记录，而不是重新导入后 NAS 实际运行的内容。
func TestZZReviewM4bReimportKeepsStaleDeployedArtifact(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	sub, err := e.svcs.Proxy.CreateDeviceSubscription(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.DeviceSubscriptionInput{Name: "zz-reimport"})
	if err != nil {
		t.Fatal(err)
	}
	h := server.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)
	if _, err := e.svcs.Proxy.SwitchProxyMode(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ProxyModeOff); err != nil {
		t.Fatal(err)
	}
	cfg, _ := os.ReadFile(e.cfgPath)
	const marker = "zz-reimport-marker.example.com"
	edited := strings.Replace(string(cfg), "rules:\n", "rules:\n  - DOMAIN-SUFFIX,"+marker+",DIRECT\n", 1)
	if edited == string(cfg) {
		t.Fatal("could not edit rules section")
	}
	if err := os.WriteFile(e.cfgPath, []byte(edited), 0o640); err != nil {
		t.Fatal(err)
	}
	if imp, err := e.svcs.Proxy.ImportInstanceConfig(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ImportOptions{}); err != nil || !imp.RoundTripOK {
		t.Fatalf("reimport: %v", err)
	}
	if _, err := e.svcs.Proxy.SwitchProxyMode(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.ProxyModeFull); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/sub/"+sub.Token, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	t.Logf("status=%d containsMarker=%v", rec.Code, strings.Contains(rec.Body.String(), marker))
	if rec.Code == http.StatusOK && !strings.Contains(rec.Body.String(), marker) {
		t.Errorf("A3: after re-import + switch to full, /sub serves the pre-import deployed record (NAS runs rule %q, device does not get it)", marker)
	}
}
