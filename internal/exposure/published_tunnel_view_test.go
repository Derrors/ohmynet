package exposure_test

import (
	"context"
	"testing"

	"github.com/Derrors/ohmynet/internal/agent"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/exposure"
	"github.com/Derrors/ohmynet/internal/tunnel"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestExposureUsesPublishedTunnelServerView 验证 Exposure 仅依据 frp_servers 的已发布（applied）状态
// 读取关联 Agent、启用状态并生成外部 DNS/策略计划，不因未发布的期望修改指向错误的 VPS，并拒绝从未发布的服务器。
func TestExposureUsesPublishedTunnelServerView(t *testing.T) {
	ctx := context.Background()
	env := newExposureTestEnv(t)

	// 准备两个 Agent（A 与 B），拥有不同公网 IPv4。
	agentCol, err := env.app.FindCollectionByNameOrId(collections.CollectionAgents)
	if err != nil {
		t.Fatal(err)
	}
	createAgentRec := func(name, url string) string {
		rec := core.NewRecord(agentCol)
		rec.Set("name", name)
		rec.Set("url", url)
		rec.Set("spki_sha256", "sha256:0000000000000000000000000000000000000000000000000000000000000000")
		rec.Set("enabled", true)
		rec.Set("status", "online")
		if err := env.app.Save(rec); err != nil {
			t.Fatalf("save agent %s: %v", name, err)
		}
		return rec.Id
	}
	agentAID := createAgentRec("agent-a", "https://198.51.100.10:7443")
	agentBID := createAgentRec("agent-b", "https://203.0.113.20:7443")
	env.agentStub.configs[agentAID] = &agent.LinkedFRPSServerConfig{
		AgentID:        agentAID,
		ServerAddr:     "198.51.100.10",
		ServerPort:     7000,
		VhostHTTPSPort: 443,
		VhostHTTPPort:  80,
		PublicIPv4:     []string{"198.51.100.10"},
	}
	env.agentStub.configs[agentBID] = &agent.LinkedFRPSServerConfig{
		AgentID:        agentBID,
		ServerAddr:     "203.0.113.20",
		ServerPort:     7000,
		VhostHTTPSPort: 443,
		VhostHTTPPort:  80,
		PublicIPv4:     []string{"203.0.113.20"},
	}

	// 准备 DNS provider 与内网服务。
	zones := []string{"example.com"}
	enTrue := true
	prov, err := env.ddnsSvc.CreateProvider(ctx, "admin", "127.0.0.1", ddns.ProviderInput{
		Name: "fake-dns-pubview", Type: "fake", Zones: &zones, Enabled: &enTrue,
	})
	if err != nil {
		t.Fatalf("CreateProvider: %v", err)
	}
	svcDTO, err := env.expSvc.CreateService(ctx, "admin", "127.0.0.1", exposure.ServiceInput{
		Name: "app-pubview", Scheme: "http", Host: "192.168.1.50", Port: 8080,
	})
	if err != nil {
		t.Fatalf("CreateService: %v", err)
	}

	// 1. 从未发布的 frp_server 必须被 Exposure 拒绝。
	unpubSrv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       "unpub-vps",
		ServerAddr: "198.51.100.10",
		ServerPort: 7000,
		AuthMethod: "none",
		Enabled:    &enTrue,
	})
	if err != nil {
		t.Fatalf("CreateServer unpub: %v", err)
	}
	httpsPort := 443
	if _, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service:           svcDTO.ID,
		Hostname:          "unpub.example.com",
		DNSProvider:       prov.ID,
		Strategy:          exposure.StrategyFRP,
		TLSMode:           exposure.TLSModeNone,
		FRPServer:         unpubSrv.ID,
		FRPPublicIPv4:     "198.51.100.10",
		FRPVhostHTTPPort:  &httpsPort,
		FRPVhostHTTPSPort: &httpsPort,
	}); err == nil {
		t.Fatal("expected CreateExposure to reject unpublished frp_server, got nil")
	}

	// 2. 发布服务器（绑定 agent-a、enabled=true），随后仅修改期望字段把 agent 改为 agent-b（未发布）。
	srvCol, err := env.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		t.Fatal(err)
	}
	pubSrv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       "pub-vps",
		ServerAddr: "198.51.100.10",
		ServerPort: 7000,
		AuthMethod: "none",
		Enabled:    &enTrue,
	})
	if err != nil {
		t.Fatalf("CreateServer pub: %v", err)
	}
	// 直接写入已发布为 agent-a、期望已切换为 agent-b 且 enabled=false（待发布）的状态。
	rec, err := env.app.FindRecordById(srvCol.Name, pubSrv.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec.Set("agent", agentAID)
	rec.Set("enabled", true)
	if err := env.app.Save(rec); err != nil {
		t.Fatal(err)
	}
	prevPub, err := env.tunnelSvc.PreviewPendingChanges(ctx, "admin", pubSrv.ID)
	if err != nil {
		t.Fatalf("PreviewPendingChanges: %v", err)
	}
	if _, err := env.tunnelSvc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prevPub.PlanID); err != nil {
		t.Fatalf("ApplyPendingPlan: %v", err)
	}
	env.tunnelWrap.setRunning(pubSrv.ID, true)

	// 仅改期望列为 agent-b、enabled=false（不发布）。
	rec2, err := env.app.FindRecordById(srvCol.Name, pubSrv.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec2.Set("agent", agentBID)
	rec2.Set("enabled", false)
	if err := env.app.Save(rec2); err != nil {
		t.Fatal(err)
	}

	// 基于该服务器创建 Exposure 并预览，DNS 必须指向已发布的 agent-a（198.51.100.10），绝不能指向未发布的 agent-b（203.0.113.20）。
	expDTO, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service:     svcDTO.ID,
		Hostname:    "pubview.example.com",
		DNSProvider: prov.ID,
		Strategy:    exposure.StrategyFRP,
		TLSMode:     exposure.TLSModeNone,
		FRPServer:   pubSrv.ID,
	})
	if err != nil {
		t.Fatalf("CreateExposure with published server: %v", err)
	}
	planResp, err := env.expSvc.PreviewPlan(ctx, "admin", expDTO.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatalf("PreviewPlan: %v", err)
	}
	foundAgentA := false
	for _, ch := range planResp.Plan.Changes {
		if ch.Module == ddns.ModuleName {
			st, ok := ch.After.(*ddns.ChangeState)
			if !ok || st == nil {
				continue
			}
			if st.Value == "203.0.113.20" {
				t.Fatalf("Exposure DNS plan targets unpublished agent-b IP 203.0.113.20")
			}
			if st.Value == "198.51.100.10" {
				foundAgentA = true
			}
		}
	}
	if !foundAgentA {
		t.Fatalf("expected Exposure DNS plan targeting published agent-a IP 198.51.100.10, changes=%+v", planResp.Plan.Changes)
	}

	// 3. 标记该服务器 pending_delete 后（尚未发布），Exposure 视图应视为不可用。
	rec3, err := env.app.FindRecordById(srvCol.Name, pubSrv.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec3.Set("pending_delete", true)
	if err := env.app.Save(rec3); err != nil {
		t.Fatal(err)
	}
	if _, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service:     svcDTO.ID,
		Hostname:    "pendingdel.example.com",
		DNSProvider: prov.ID,
		Strategy:    exposure.StrategyFRP,
		TLSMode:     exposure.TLSModeNone,
		FRPServer:   pubSrv.ID,
	}); err == nil {
		t.Fatal("expected CreateExposure to reject pending_delete frp_server, got nil")
	}
}
