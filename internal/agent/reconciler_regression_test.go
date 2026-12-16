package agent_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/agent"
	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/tunnel"
)

// TestFailedApplyNeverRevertsUntouchedAgentAndSnapshotsTrackAppliedToken 回归验证 B3 与 M1：
//  1. 过期计划（If-Match 冲突）失败时，agent 与关联 frp_server 均不被误回滚到更旧快照；
//  2. 新配置在 agent 侧启动失败并由 agent 自行回退时，执行器 RevertChange 确认版本未变后不做二次回滚；
//  3. 连续 Apply -> 失败 -> Revert -> 再 Apply 后，每条加密快照记录的 (version, bind_port, token, secret_id)
//     均严格等于 agent 当时实际生效的配置与密钥。
func TestFailedApplyNeverRevertsUntouchedAgentAndSnapshotsTrackAppliedToken(t *testing.T) {
	ctx := context.Background()
	env := setupAgentTestEnv(t, nil, nil)
	agSrv := startLocalAgentD(t, t.TempDir(), "127.0.0.1:0", nil, false)
	apiAddr := agSrv.Addr()

	dto, err := env.agentSvc.PairAgent(ctx, "admin", "127.0.0.1", agent.PairInput{
		Name:       "b3-m1-vps",
		URL:        "https://" + apiAddr,
		SPKISHA256: agSrv.SPKIFingerprint(),
		PairCode:   agSrv.InitialPairCode(),
	})
	if err != nil {
		t.Fatal(err)
	}

	sec1, err := env.secretRaw.Create(ctx, "admin", "", secret.CreateInput{Name: "t1", Kind: secret.KindFRP, Value: "token-one-111111"})
	if err != nil {
		t.Fatal(err)
	}
	sec2, err := env.secretRaw.Create(ctx, "admin", "", secret.CreateInput{Name: "t2", Kind: secret.KindFRP, Value: "token-two-222222"})
	if err != nil {
		t.Fatal(err)
	}
	sec3, err := env.secretRaw.Create(ctx, "admin", "", secret.CreateInput{Name: "t3", Kind: secret.KindFRP, Value: "token-three-333333"})
	if err != nil {
		t.Fatal(err)
	}
	heldPorts := reserveHeldLoopbackPorts(t, 3)
	port1, port2, port4 := heldPorts[0].Port, heldPorts[1].Port, heldPorts[2].Port

	previewPlan := func(port int, secID string) string {
		if _, err := env.agentSvc.SaveDesiredFRPSConfig(ctx, "admin", "", dto.ID, agent.DesiredFRPSConfigInput{
			Config:            agentproto.FRPSConfig{BindPort: port, LogLevel: "info"},
			AuthTokenSecretID: secID,
		}); err != nil {
			t.Fatal(err)
		}
		p, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID)
		if err != nil {
			t.Fatal(err)
		}
		return p.PlanID
	}

	// Step 1: Apply v1 (port1, sec1) 并关联 frp_server（应用前才释放占位监听）
	v1PlanID := previewPlan(port1, sec1.ID)
	heldPorts[0].Release()
	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "", dto.ID, v1PlanID); err != nil {
		t.Fatalf("apply v1: %v", err)
	}
	srvDTO, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:    "linked-b3-srv",
		AgentID: dto.ID,
	})
	if err != nil {
		t.Fatalf("create linked frp_server: %v", err)
	}
	if srvDTO.ServerPort != port1 || srvDTO.AuthSecret != sec1.ID {
		t.Fatalf("expected linked server at port1=%d sec1=%s, got port=%d sec=%s", port1, sec1.ID, srvDTO.ServerPort, srvDTO.AuthSecret)
	}

	// Step 2: 准备两个基于 v1 的计划：先应用 fresh -> v2 (port2, sec2)，再执行过期计划 stale
	stalePlanID := previewPlan(port2, sec2.ID)
	freshPreview, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	heldPorts[1].Release()
	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "", dto.ID, freshPreview.PlanID); err != nil {
		t.Fatalf("apply v2: %v", err)
	}

	// Step 3 (B3 场景 1): 执行过期计划（If-Match 冲突）-> 必须失败，但 agent 与 frp_server 必须保持 v2 (port2, sec2)
	_, staleErr := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "", dto.ID, stalePlanID)
	if !errors.Is(staleErr, agent.ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict on stale plan, got %v", staleErr)
	}
	_, liveVer, liveCfg, liveTok := agSrv.Store().SnapshotFRPS()
	if liveVer != "2" || liveCfg.BindPort != port2 || liveTok != "token-two-222222" {
		t.Fatalf("B3 violated on If-Match conflict: agent mutated to ver=%s port=%d tok=%q (want ver=2 port=%d)", liveVer, liveCfg.BindPort, liveTok, port2)
	}
	srvAfterStale, err := env.tunnelSvc.GetServer(ctx, srvDTO.ID)
	if err != nil {
		t.Fatal(err)
	}
	if srvAfterStale.ServerPort != port2 || srvAfterStale.AuthSecret != sec2.ID {
		t.Fatalf("B3 violated: linked frp_server mutated after stale Apply: port=%d sec=%s", srvAfterStale.ServerPort, srvAfterStale.AuthSecret)
	}

	// Step 4 (B3 场景 2): 占用一个本地端口，令 agent 侧新 frps 启动失败并自行回退到 v2 -> ohmynet 绝不能二次回滚到 v1
	busyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyLn.Close()
	busyPort := busyLn.Addr().(*net.TCPAddr).Port

	badPlanID := previewPlan(busyPort, sec3.ID)
	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "", dto.ID, badPlanID); err == nil {
		t.Fatalf("expected Apply with occupied bind_port=%d to fail", busyPort)
	}
	_, liveVer, liveCfg, liveTok = agSrv.Store().SnapshotFRPS()
	if liveVer != "2" || liveCfg.BindPort != port2 || liveTok != "token-two-222222" {
		t.Fatalf("B3 violated on agent startup failure rollback: agent mutated to ver=%s port=%d tok=%q (want ver=2 port=%d)", liveVer, liveCfg.BindPort, liveTok, port2)
	}
	srvAfterBad, err := env.tunnelSvc.GetServer(ctx, srvDTO.ID)
	if err != nil {
		t.Fatal(err)
	}
	if srvAfterBad.ServerPort != port2 || srvAfterBad.AuthSecret != sec2.ID {
		t.Fatalf("B3 violated: linked frp_server mutated after agent startup failure: port=%d sec=%s", srvAfterBad.ServerPort, srvAfterBad.AuthSecret)
	}

	// Step 5 (M1): 从 v1 加密快照手动 Revert -> agent 变为 v3 (port1, token-one)，再 Apply v4 (port4, token-three)
	snapsBeforeRev, err := env.snapshotSvc.List(ctx, "agent_frps:"+dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	v1SnapID := ""
	for _, sn := range snapsBeforeRev {
		_, raw, _ := env.snapshotSvc.GetDecrypted(ctx, sn.ID)
		var p struct {
			Version string `json:"version"`
		}
		if json.Unmarshal([]byte(raw), &p) == nil && p.Version == "1" {
			v1SnapID = sn.ID
			break
		}
	}
	if v1SnapID == "" {
		t.Fatalf("missing v1 snapshot")
	}
	revPrev, err := env.agentSvc.PreviewRevertFRPSConfig(ctx, dto.ID, v1SnapID)
	if err != nil {
		t.Fatalf("PreviewRevertFRPSConfig: %v", err)
	}
	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "", dto.ID, revPrev.PlanID); err != nil {
		t.Fatalf("Apply revert to v1: %v", err)
	}
	v4PlanID := previewPlan(port4, sec3.ID)
	heldPorts[2].Release()
	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "", dto.ID, v4PlanID); err != nil {
		t.Fatalf("Apply v4: %v", err)
	}

	// 核对全部加密快照：每个版本号对应的 port、token、secret_id 必须完全一致（M1）。
	expectedByVer := map[string]struct {
		port  int
		token string
		secID string
	}{
		"1": {port: port1, token: "token-one-111111", secID: sec1.ID},
		"2": {port: port2, token: "token-two-222222", secID: sec2.ID},
		"3": {port: port1, token: "token-one-111111", secID: sec1.ID},
		"4": {port: port4, token: "token-three-333333", secID: sec3.ID},
	}
	allSnaps, err := env.snapshotSvc.List(ctx, "agent_frps:"+dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	seenVer := make(map[string]bool)
	for _, sn := range allSnaps {
		_, raw, err := env.snapshotSvc.GetDecrypted(ctx, sn.ID)
		if err != nil {
			t.Fatalf("decrypt snapshot %s: %v", sn.ID, err)
		}
		var p struct {
			Version      string `json:"version"`
			AuthToken    string `json:"auth_token"`
			AuthSecretID string `json:"auth_secret_id"`
			Config       struct {
				BindPort int `json:"bind_port"`
			} `json:"config"`
		}
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			t.Fatal(err)
		}
		want, ok := expectedByVer[p.Version]
		if !ok {
			t.Fatalf("unexpected snapshot version %q (note=%q)", p.Version, sn.Note)
		}
		seenVer[p.Version] = true
		if p.Config.BindPort != want.port || p.AuthToken != want.token || p.AuthSecretID != want.secID {
			t.Fatalf("M1 violated on snap %q (v%s): got port=%d token=%q sec=%q; want port=%d token=%q sec=%q",
				sn.Note, p.Version, p.Config.BindPort, p.AuthToken, p.AuthSecretID, want.port, want.token, want.secID)
		}
	}
	for v := range expectedByVer {
		if !seenVer[v] {
			t.Fatalf("expected snapshot recorded for v%s", v)
		}
	}
}

// TestFailedApplyNetworkDropRevertsOnlyIfAgentMutated 回归验证 B3 场景 3（网络中断/超时，agent 状态未知）：
// - 子测试 A：PUT 断连但 agent 实际未修改（仍为 v1）-> RevertChange 读到 v1 后不回推，0 次额外 PUT；
// - 子测试 B：PUT 已在 agent 落盘为 v2 但响应丢失 -> RevertChange 读到 v2 != v1 后精确恢复 v1 快照并同步 frp_server。
func TestFailedApplyNetworkDropRevertsOnlyIfAgentMutated(t *testing.T) {
	for _, tc := range []struct {
		name               string
		mutateBeforeDrop   bool
		wantFinalVersion   string
		wantFinalPort      int
		wantExtraRevertPut int
	}{
		{
			name:               "drop_before_agent_mutation_no_revert",
			mutateBeforeDrop:   false,
			wantFinalVersion:   "1",
			wantFinalPort:      17001,
			wantExtraRevertPut: 0,
		},
		{
			name:               "drop_after_agent_mutation_exact_v1_revert",
			mutateBeforeDrop:   true,
			wantFinalVersion:   "3",
			wantFinalPort:      17001,
			wantExtraRevertPut: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			env := setupAgentTestEnv(t, nil, nil)

			var mu sync.Mutex
			curVer := 0
			curCfg := agentproto.FRPSConfig{}
			curTok := ""
			configured := false
			putCalls := 0
			dropNextPut := false

			cert := generateSelfSignedTLS(t)
			caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
			writeJSON := func(w http.ResponseWriter, code int, v any) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(code)
				_ = json.NewEncoder(w).Encode(v)
			}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == agentproto.PathPair:
					writeJSON(w, 200, agentproto.PairResponse{
						Token:    "netdrop-tok",
						ClientID: "c1",
						AgentInfo: agentproto.InfoResponse{
							Version:       "fake",
							FRPSCACertPEM: caPEM,
						},
					})
				case r.URL.Path == agentproto.PathInfo:
					writeJSON(w, 200, agentproto.InfoResponse{
						Version:       "fake",
						FRPSCACertPEM: caPEM,
					})
				case r.URL.Path == agentproto.PathFRPSStatus:
					writeJSON(w, 200, agentproto.FRPSStatusResponse{Running: configured})
				case r.URL.Path == agentproto.PathFRPSConfig && r.Method == http.MethodGet:
					mu.Lock()
					resp := agentproto.GetFRPSConfigResponse{
						Version:      fmt.Sprintf("%d", curVer),
						Configured:   configured,
						Config:       curCfg,
						AuthTokenSet: curTok != "",
					}
					mu.Unlock()
					writeJSON(w, 200, resp)
				case r.URL.Path == agentproto.PathFRPSConfig && r.Method == http.MethodPut:
					var req agentproto.PutFRPSConfigRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					mu.Lock()
					putCalls++
					shouldDrop := dropNextPut
					if shouldDrop {
						dropNextPut = false
						if tc.mutateBeforeDrop {
							curVer++
							curCfg = req.Config
							if req.AuthToken != nil {
								curTok = *req.AuthToken
							}
							configured = true
						}
						mu.Unlock()
						// 模拟网络中断：劫持并直接关闭连接，使客户端收到 EOF/ErrUnreachable。
						if hj, ok := w.(http.Hijacker); ok {
							if conn, _, err := hj.Hijack(); err == nil {
								_ = conn.Close()
								return
							}
						}
						w.WriteHeader(http.StatusBadGateway)
						return
					}
					curVer++
					curCfg = req.Config
					if req.AuthToken != nil {
						curTok = *req.AuthToken
					}
					configured = true
					resp := agentproto.PutFRPSConfigResponse{
						Version:      fmt.Sprintf("%d", curVer),
						Config:       curCfg,
						AuthTokenSet: curTok != "",
						Status:       agentproto.FRPSStatusResponse{Running: true, BindPort: curCfg.BindPort},
					}
					mu.Unlock()
					writeJSON(w, 200, resp)
				default:
					writeJSON(w, 200, map[string]any{})
				}
			}))
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
			srv.StartTLS()
			defer srv.Close()
			spki, _ := agentproto.ComputeSPKISHA256FromDER(cert.Certificate[0])

			dto, err := env.agentSvc.PairAgent(ctx, "admin", "", agent.PairInput{
				Name: "netdrop-ag", URL: srv.URL, SPKISHA256: spki, PairCode: "code",
			})
			if err != nil {
				t.Fatal(err)
			}
			sec1, _ := env.secretRaw.Create(ctx, "admin", "", secret.CreateInput{Name: "s1", Kind: secret.KindFRP, Value: "frp-tok-v1"})
			sec2, _ := env.secretRaw.Create(ctx, "admin", "", secret.CreateInput{Name: "s2", Kind: secret.KindFRP, Value: "frp-tok-v2"})

			// Apply v1 (17001, sec1)
			_, _ = env.agentSvc.SaveDesiredFRPSConfig(ctx, "admin", "", dto.ID, agent.DesiredFRPSConfigInput{
				Config: agentproto.FRPSConfig{BindPort: 17001, LogLevel: "info"}, AuthTokenSecretID: sec1.ID,
			})
			p1, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "", dto.ID, p1.PlanID); err != nil {
				t.Fatalf("apply v1: %v", err)
			}
			srvDTO, err := env.tunnelSvc.CreateServer(ctx, "admin", "", tunnel.ServerInput{
				Name: "netdrop-frp", AgentID: dto.ID,
			})
			if err != nil {
				t.Fatal(err)
			}

			// 准备 v2 (17002, sec2) 并在 PUT 时制造连接断开
			_, _ = env.agentSvc.SaveDesiredFRPSConfig(ctx, "admin", "", dto.ID, agent.DesiredFRPSConfigInput{
				Config: agentproto.FRPSConfig{BindPort: 17002, LogLevel: "info"}, AuthTokenSecretID: sec2.ID,
			})
			p2, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID)
			if err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			putBeforeV2 := putCalls
			dropNextPut = true
			mu.Unlock()

			if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "", dto.ID, p2.PlanID); err == nil {
				t.Fatalf("expected v2 apply to fail on dropped connection")
			}

			mu.Lock()
			gotVer := fmt.Sprintf("%d", curVer)
			gotPort := curCfg.BindPort
			gotTok := curTok
			extraRevertPuts := (putCalls - putBeforeV2) - 1 // 减去失败的那次 PUT
			mu.Unlock()

			if gotVer != tc.wantFinalVersion || gotPort != tc.wantFinalPort || gotTok != "frp-tok-v1" {
				t.Fatalf("unexpected final agent state: ver=%s port=%d tok=%q (want ver=%s port=%d tok=frp-tok-v1)",
					gotVer, gotPort, gotTok, tc.wantFinalVersion, tc.wantFinalPort)
			}
			if extraRevertPuts != tc.wantExtraRevertPut {
				t.Fatalf("expected %d revert PUT calls, got %d", tc.wantExtraRevertPut, extraRevertPuts)
			}
			gotSrv, err := env.tunnelSvc.GetServer(ctx, srvDTO.ID)
			if err != nil {
				t.Fatal(err)
			}
			if gotSrv.ServerPort != tc.wantFinalPort || gotSrv.AuthSecret != sec1.ID {
				t.Fatalf("linked frp_server mismatch after network-drop rollback: port=%d sec=%s", gotSrv.ServerPort, gotSrv.AuthSecret)
			}
		})
	}
}

// TestPreviewTokenRecoverySerializedWithPollAndRotate 回归验证 S1：
// PreviewFRPSConfig 持有 per-agent 锁后再执行 pending_token 自动恢复，与并发 PollAgent / RotateToken 串行化，
// 既不误删正式 token，也不会清掉第二次换发产生的 pending_token 造成孤儿密钥。
func TestPreviewTokenRecoverySerializedWithPollAndRotate(t *testing.T) {
	ctx := context.Background()
	env := setupAgentTestEnv(t, nil, nil)

	var confirmN atomic.Int64
	var rotateN atomic.Int64
	previewConfirmStarted := make(chan struct{})
	releasePreviewConfirm := make(chan struct{})

	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case agentproto.PathPair:
			writeJSON(w, 200, agentproto.PairResponse{Token: "T0-token", ClientID: "c1", AgentInfo: agentproto.InfoResponse{Version: "fake"}})
		case agentproto.PathInfo:
			writeJSON(w, 200, agentproto.InfoResponse{Version: "fake"})
		case agentproto.PathFRPSStatus:
			writeJSON(w, 200, map[string]any{})
		case agentproto.PathFRPSConfig:
			writeJSON(w, 200, agentproto.GetFRPSConfigResponse{Version: "1"})
		case agentproto.PathTokenRotate:
			n := rotateN.Add(1)
			writeJSON(w, 200, agentproto.TokenRotateResponse{Token: map[int64]string{1: "P1-token", 2: "P2-token"}[n]})
		case agentproto.PathTokenConfirm:
			switch confirmN.Add(1) {
			case 1: // rotate#1 confirm: 暂时 503，保留 P1 为 pending
				writeJSON(w, 503, agentproto.ErrorResponse{Code: "x", Message: "temporarily unavailable"})
			case 2: // PreviewFRPSConfig（持有 agent 锁）的 confirm P1：先挂起，随后返回成功
				close(previewConfirmStarted)
				<-releasePreviewConfirm
				writeJSON(w, 200, map[string]any{"confirmed": true})
			default: // rotate#2 confirm P2: 503，保留 P2 为 pending
				writeJSON(w, 503, agentproto.ErrorResponse{Code: "x", Message: "temporarily unavailable"})
			}
		default:
			writeJSON(w, 200, map[string]any{})
		}
	}))
	cert := generateSelfSignedTLS(t)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	spki, _ := agentproto.ComputeSPKISHA256FromDER(cert.Certificate[0])

	dto, err := env.agentSvc.PairAgent(ctx, "admin", "", agent.PairInput{
		Name: "s1-race", URL: srv.URL, SPKISHA256: spki, PairCode: "code",
	})
	if err != nil {
		t.Fatal(err)
	}
	frpSec, _ := env.secretRaw.Create(ctx, "admin", "", secret.CreateInput{Name: "f", Kind: secret.KindFRP, Value: "frp-tok"})
	if _, err := env.agentSvc.SaveDesiredFRPSConfig(ctx, "admin", "", dto.ID, agent.DesiredFRPSConfigInput{
		Config: agentproto.FRPSConfig{BindPort: 7000, LogLevel: "info"}, AuthTokenSecretID: frpSec.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.agentSvc.RotateToken(ctx, "admin", "", dto.ID); err == nil {
		t.Fatal("expected rotate#1 confirm failure")
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID); err != nil {
			t.Errorf("preview failed: %v", err)
		}
	}()
	select {
	case <-previewConfirmStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("preview confirm never started")
	}

	// Poll 必须被 Preview 持有的 agent 锁阻塞，待 Preview 完成后才推进，避免竞态。
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		if _, err := env.agentSvc.PollAgent(ctx, dto.ID); err != nil {
			t.Errorf("poll failed: %v", err)
		}
	}()
	select {
	case <-pollDone:
		t.Fatalf("S1 violated: PollAgent completed while PreviewFRPSConfig was still running confirm")
	case <-time.After(100 * time.Millisecond):
	}

	close(releasePreviewConfirm)
	wg.Wait()
	<-pollDone

	// 再发起 rotate#2（confirm 503），验证 P2 pending 指针完好且正式 token P1 完好。
	_, _ = env.agentSvc.RotateToken(ctx, "admin", "", dto.ID)
	rec, err := env.app.FindRecordById(collections.CollectionAgents, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	tokID := strings.TrimSpace(rec.GetString("token"))
	pendID := strings.TrimSpace(rec.GetString("pending_token"))
	tokPlain, tokErr := env.secretRaw.Resolve(secret.WithCaller(ctx, agent.ModuleName), tokID)
	pendPlain, pendErr := env.secretRaw.Resolve(secret.WithCaller(ctx, agent.ModuleName), pendID)
	if tokErr != nil || tokPlain != "P1-token" {
		t.Fatalf("expected active token P1-token, got %q (err=%v)", tokPlain, tokErr)
	}
	if pendErr != nil || pendPlain != "P2-token" {
		t.Fatalf("expected pending token P2-token preserved, got %q (err=%v)", pendPlain, pendErr)
	}
}

// TestPairInvalidFRPSCACertRevokesTokenAndLinkDeleteSerialization 回归验证 S2 与 S4：
// 1. S2: PairAgent 收到非法 frps_ca_cert_pem 时立即调用 /v1/token/revoke，不残留孤儿客户端；
// 2. S4: DeleteAgent 与并发 tunnel.CreateServer 经 LockAgentLink 串行化，绝不出现「删除成功且关联也成功」的竞态。
func TestPairInvalidFRPSCACertRevokesTokenAndLinkDeleteSerialization(t *testing.T) {
	ctx := context.Background()
	env := setupAgentTestEnv(t, nil, nil)

	// S2: mock agent 返回包含 PRIVATE KEY 的非法 frps_ca_cert_pem，断言 /v1/token/revoke 被调用。
	var revoked atomic.Bool
	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	badCASrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case agentproto.PathPair:
			writeJSON(w, 200, agentproto.PairResponse{
				Token:    "s2-ephemeral-tok",
				ClientID: "c-badca",
				AgentInfo: agentproto.InfoResponse{
					Version:       "fake",
					FRPSCACertPEM: "-----BEGIN PRIVATE KEY-----\nINVALID\n-----END PRIVATE KEY-----",
				},
			})
		case agentproto.PathTokenRevoke:
			if r.Header.Get("Authorization") == "Bearer s2-ephemeral-tok" {
				revoked.Store(true)
			}
			writeJSON(w, 200, agentproto.TokenRevokeResponse{Revoked: true})
		default:
			writeJSON(w, 200, map[string]any{})
		}
	}))
	cert := generateSelfSignedTLS(t)
	badCASrv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	badCASrv.StartTLS()
	defer badCASrv.Close()
	spki, _ := agentproto.ComputeSPKISHA256FromDER(cert.Certificate[0])

	if _, err := env.agentSvc.PairAgent(ctx, "admin", "", agent.PairInput{
		Name: "bad-ca-agent", URL: badCASrv.URL, SPKISHA256: spki, PairCode: "code",
	}); err == nil {
		t.Fatalf("expected PairAgent to fail on invalid frps_ca_cert_pem")
	}
	if !revoked.Load() {
		t.Fatalf("S2 violated: PairAgent did not revoke token after rejecting invalid frps CA certificate")
	}

	// S4: 并发 DeleteAgent 与 CreateServer(agent_id) 互斥校验
	agSrv := startLocalAgentD(t, t.TempDir(), "127.0.0.1:0", nil, false)
	apiAddr := agSrv.Addr()
	dto, err := env.agentSvc.PairAgent(ctx, "admin", "", agent.PairInput{
		Name: "s4-ag", URL: "https://" + apiAddr, SPKISHA256: agSrv.SPKIFingerprint(), PairCode: agSrv.InitialPairCode(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sec, _ := env.secretRaw.Create(ctx, "admin", "", secret.CreateInput{Name: "s4-frp", Kind: secret.KindFRP, Value: "s4-frp-token"})
	_, _ = env.agentSvc.SaveDesiredFRPSConfig(ctx, "admin", "", dto.ID, agent.DesiredFRPSConfigInput{
		Config: agentproto.FRPSConfig{BindPort: reserveFreeLoopbackPort(t), LogLevel: "info"}, AuthTokenSecretID: sec.ID,
	})
	prev, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "", dto.ID, prev.PlanID); err != nil {
		t.Fatal(err)
	}

	startCh := make(chan struct{})
	var delErr, createErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-startCh
		delErr = env.agentSvc.DeleteAgent(ctx, "admin", "", dto.ID, false)
	}()
	go func() {
		defer wg.Done()
		<-startCh
		_, createErr = env.tunnelSvc.CreateServer(ctx, "admin", "", tunnel.ServerInput{
			Name: "s4-concurrent-srv", AgentID: dto.ID,
		})
	}()
	close(startCh)
	wg.Wait()

	if delErr == nil && createErr == nil {
		t.Fatalf("S4 violated: both DeleteAgent and CreateServer succeeded concurrently, leaving dangling frp_server.agent")
	}
	if createErr == nil && !errors.Is(delErr, agent.ErrInUse) {
		t.Fatalf("S4: CreateServer succeeded so DeleteAgent must return ErrInUse, got %v", delErr)
	}
}
