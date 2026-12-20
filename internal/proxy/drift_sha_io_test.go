package proxy_test

import (
	"context"
	"testing"

	"github.com/Derrors/ohmynet/internal/proxy"
)

func TestDriftCheckUsesSHAOnlyWithoutFullRead(t *testing.T) {
	t.Parallel()
	const baseCfg = `mixed-port: 7890
proxies:
  - name: Manual-01
    type: ss
    server: 192.0.2.10
    port: 8388
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - Manual-01
      - DIRECT
rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - MATCH,DIRECT
`
	h := newTestProxyHarness(t, baseCfg)
	ctx := context.Background()

	imp, err := h.svc.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
	if err != nil || !imp.RoundTripOK {
		t.Fatalf("ImportInstanceConfig failed: imp=%+v err=%v", imp, err)
	}

	// 1. SwitchProxyMode(full) 校验磁盘配置 SHA，不应读取完整文件内容。
	h.bridge.resetReadCounts()
	if _, err := h.svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ProxyModeFull); err != nil {
		t.Fatalf("SwitchProxyMode(full) failed: %v", err)
	}
	if full, sha := h.bridge.readCounts(); full != 0 || sha == 0 {
		t.Fatalf("SwitchProxyMode should use SHA-only read: got full=%d sha=%d", full, sha)
	}

	// 执行一次 Apply 生成已部署加密记录
	prev, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("PreviewApply failed: %v", err)
	}
	if _, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, prev.PlanID); err != nil {
		t.Fatalf("ApplyPlan failed: %v", err)
	}

	// 2. GetInstanceStatus 仅需要 SHA 判定漂移与待应用状态，不应读取完整内容。
	h.bridge.resetReadCounts()
	st, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("GetInstanceStatus failed: %v", err)
	}
	if st.CurrentConfigSHA256 == "" || st.ExternallyModified {
		t.Fatalf("unexpected status after apply: %+v", st)
	}
	if full, sha := h.bridge.readCounts(); full != 0 || sha == 0 {
		t.Fatalf("GetInstanceStatus should use SHA-only read: got full=%d sha=%d", full, sha)
	}

	// 3. LoadOrBackfillDeployedArtifact 在已有 deployed_ref 时仅校验 SHA，不应读取完整内容。
	h.bridge.resetReadCounts()
	art, drifted, err := h.svc.LoadOrBackfillDeployedArtifact(ctx, h.instanceID)
	if err != nil || art == nil || drifted {
		t.Fatalf("LoadOrBackfillDeployedArtifact failed: art=%v drifted=%v err=%v", art, drifted, err)
	}
	if full, sha := h.bridge.readCounts(); full != 0 || sha == 0 {
		t.Fatalf("LoadOrBackfillDeployedArtifact should use SHA-only read: got full=%d sha=%d", full, sha)
	}
}
