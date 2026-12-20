package tunnel_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"
)

// TestListServerStatusesReadOnlyRedactsErrorAndTracksChangeTime 验证：
// ListServerStatuses 只读返回 frp_servers 的状态、脱敏后的 last_error 与状态变化时间，绝不发起额外网络连接。
func TestListServerStatusesReadOnlyRedactsErrorAndTracksChangeTime(t *testing.T) {
	t.Parallel()
	env := setupTunnelTestEnv(t)

	tok, err := env.secretSvc.Create(context.Background(), "admin1", "127.0.0.1", secret.CreateInput{
		Name:  "frp-token-test",
		Kind:  secret.KindFRP,
		Value: "super-secret-frp-token",
	})
	if err != nil {
		t.Fatalf("create secret: %v", err)
	}

	disabled := false
	srv, err := env.tunnelSvc.CreateServer(context.Background(), "admin1", "127.0.0.1", tunnel.ServerInput{
		Name:       "vps-hk",
		ServerAddr: "198.51.100.20",
		ServerPort: 7000,
		AuthMethod: "token",
		AuthSecret: tok.ID,
		Transport:  frpengine.TransportSpec{Protocol: "tcp"},
		Enabled:    &disabled, // 禁用状态不发起任何网络连接
		AutoStart:  &disabled,
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	publishTunnelChanges(t, env.tunnelSvc, srv.ID)

	// 模拟 frpc 状态变更为 error 并包含含凭据的 URL 错误文本。
	env.tunnelSvc.OnServerState(srv.ID, frpengine.ServerStateError, "198.51.100.2", "dial https://admin:topsecret@198.51.100.20:7000/auth?token=leak123 failed: timeout")

	list, err := env.tunnelSvc.ListServerStatuses(context.Background())
	if err != nil {
		t.Fatalf("ListServerStatuses: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("expected 1 server status, got %d", len(list))
	}
	got := list[0]
	if got.ID != srv.ID || got.Name != "vps-hk" || got.State != "error" {
		t.Fatalf("unexpected server status: %+v", got)
	}
	if got.LastStateChangeAt == "" {
		t.Fatalf("expected non-empty LastStateChangeAt, got %+v", got)
	}
	if strings.Contains(got.LastError, "topsecret") || strings.Contains(got.LastError, "leak123") {
		t.Fatalf("ListServerStatuses must redact credentials/query in last_error, got %q", got.LastError)
	}

	// 状态切换为 running 时清空 last_error 并更新状态。
	env.tunnelSvc.OnServerState(srv.ID, frpengine.ServerStateRunning, "198.51.100.2", "")
	list2, err := env.tunnelSvc.ListServerStatuses(context.Background())
	if err != nil {
		t.Fatalf("ListServerStatuses after running: %v", err)
	}
	if list2[0].State != "running" || list2[0].LastError != "" {
		t.Fatalf("expected running with empty error, got %+v", list2[0])
	}
}
