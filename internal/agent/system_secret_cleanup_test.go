package agent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/agent"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/testutil/netxguard"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestDeleteAgentCleansOnlyUnreferencedSystemGeneratedFRPSecrets(t *testing.T) {
	ctx := context.Background()
	dialStats, restoreGuard := netxguard.InstallLoopbackOnlyDialGuardForTest()
	defer restoreGuard()
	t.Cleanup(func() {
		if dialStats.Count() != 0 {
			t.Errorf("expected 0 non-loopback outbound dials during test, got %d: %v", dialStats.Count(), dialStats.BlockedAddrs())
		}
	})
	// 强制删除路径会先尝试远端吊销；使用即时返回失败的假解析器避免等待真实黑洞地址超时或发任何出网 DNS 查询。
	env := setupAgentTestEnv(t, nil, func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("agent offline in unit test")
	})

	// 创建用户自建 frp 密钥（无 system_owner）
	userSec, err := env.secretRaw.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "user-managed-frp-tok",
		Kind:  secret.KindFRP,
		Value: "user-frp-token-value",
	})
	if err != nil {
		t.Fatalf("create user frp secret: %v", err)
	}

	// 准备两个 agent 记录（使用占位 token 密钥，直接测试 DeleteAgent 清理逻辑）
	createDummyAgent := func(name string) *core.Record {
		tokSec, err := env.secretRaw.Create(ctx, agent.SystemActorAgent, "", secret.CreateInput{
			Name:  "agent-tok-" + name,
			Kind:  secret.KindAgent,
			Value: "bearer-" + name,
		})
		if err != nil {
			t.Fatalf("create agent tok: %v", err)
		}
		col, err := env.app.FindCollectionByNameOrId(collections.CollectionAgents)
		if err != nil {
			t.Fatal(err)
		}
		rec := core.NewRecord(col)
		rec.Set("name", name)
		rec.Set("url", "https://offline.example.test:9443")
		rec.Set("spki_sha256", "sha256:0000000000000000000000000000000000000000000000000000000000000000")
		rec.Set("token", tokSec.ID)
		rec.Set("enabled", true)
		if err := env.app.Save(rec); err != nil {
			t.Fatal(err)
		}
		return rec
	}

	ag1 := createDummyAgent("vps-clean-1")
	ag2 := createDummyAgent("vps-clean-2")

	// 系统为 ag1 生成的两个 frp 密钥：
	// - sysUnrefSec：仅被 ag1 的 applied_auth_token 引用 -> 删除 ag1 后应被自动清理
	// - sysSharedSec：被 ag1 的 auth_token 引用，同时被 ag2 引用 -> 删除 ag1 后遇 ErrInUse 保留并记 Info
	sysUnrefSec, err := env.secretRaw.Create(ctx, agent.SystemActorAgent, "", secret.CreateInput{
		Name:        "agent-vps-clean-1-frps-token-1111aaaa",
		Kind:        secret.KindFRP,
		Description: "Restored by agent frps rollback",
		Value:       "sys-unref-token",
		SystemOwner: "agent:" + ag1.Id,
	})
	if err != nil {
		t.Fatalf("create sysUnrefSec: %v", err)
	}
	sysSharedSec, err := env.secretRaw.Create(ctx, agent.SystemActorAgent, "", secret.CreateInput{
		Name:        "agent-vps-clean-1-frps-token-2222bbbb",
		Kind:        secret.KindFRP,
		Description: "Restored by agent frps snapshot revert",
		Value:       "sys-shared-token",
		SystemOwner: "agent:" + ag1.Id,
	})
	if err != nil {
		t.Fatalf("create sysSharedSec: %v", err)
	}
	// 系统为 ag1 更早回滚创建的孤立系统密钥（已不在 cfgRec 字段中，但 system_owner == agent:<ag1.Id>）
	sysEarlierSec, err := env.secretRaw.Create(ctx, agent.SystemActorAgent, "", secret.CreateInput{
		Name:        "agent-vps-clean-1-frps-token-3333cccc",
		Kind:        secret.KindFRP,
		Description: "Restored by agent frps rollback",
		Value:       "sys-earlier-token",
		SystemOwner: "agent:" + ag1.Id,
	})
	if err != nil {
		t.Fatalf("create sysEarlierSec: %v", err)
	}

	cfgCol, err := env.app.FindCollectionByNameOrId(collections.CollectionAgentFRPSConfigs)
	if err != nil {
		t.Fatal(err)
	}
	cfg1 := core.NewRecord(cfgCol)
	cfg1.Set("agent", ag1.Id)
	cfg1.Set("auth_token", sysSharedSec.ID)
	cfg1.Set("applied_auth_token", sysUnrefSec.ID)
	if err := env.app.Save(cfg1); err != nil {
		t.Fatal(err)
	}
	cfg2 := core.NewRecord(cfgCol)
	cfg2.Set("agent", ag2.Id)
	cfg2.Set("auth_token", userSec.ID)
	cfg2.Set("applied_auth_token", sysSharedSec.ID)
	if err := env.app.Save(cfg2); err != nil {
		t.Fatal(err)
	}

	// 强制删除 ag1（跳过远端连接）
	if err := env.agentSvc.DeleteAgent(ctx, "admin", "127.0.0.1", ag1.Id, true); err != nil {
		t.Fatalf("DeleteAgent ag1: %v", err)
	}

	// 1. 仅属于 ag1 且无外部引用的系统密钥均被清理
	if _, err := env.secretRaw.Get(ctx, sysUnrefSec.ID); !errors.Is(err, secret.ErrNotFound) {
		t.Fatalf("expected sysUnrefSec deleted, got err=%v", err)
	}
	if _, err := env.secretRaw.Get(ctx, sysEarlierSec.ID); !errors.Is(err, secret.ErrNotFound) {
		t.Fatalf("expected sysEarlierSec deleted, got err=%v", err)
	}
	// 2. 仍被 ag2 引用的系统密钥遇 ErrInUse 保留并记 Info 日志
	if meta, err := env.secretRaw.Get(ctx, sysSharedSec.ID); err != nil || meta.SystemOwner != "agent:"+ag1.Id {
		t.Fatalf("expected sysSharedSec retained with system_owner intact, got meta=%+v err=%v", meta, err)
	}
	if !strings.Contains(env.logBuf.String(), "retained system-generated agent frp secret still in use") {
		t.Fatalf("expected Info log for retained in-use system secret, got logs:\n%s", env.logBuf.String())
	}

	// 3. 删除 ag2（引用了 userSec 和 sysSharedSec）：用户密钥必须保留，其他 agent 的系统密钥也不应被 ag2 删除
	if err := env.agentSvc.DeleteAgent(ctx, "admin", "127.0.0.1", ag2.Id, true); err != nil {
		t.Fatalf("DeleteAgent ag2: %v", err)
	}
	if _, err := env.secretRaw.Get(ctx, userSec.ID); err != nil {
		t.Fatalf("user-created frp secret must NEVER be auto-deleted on DeleteAgent: %v", err)
	}
	if _, err := env.secretRaw.Get(ctx, sysSharedSec.ID); err != nil {
		t.Fatalf("system secret owned by ag1 must not be deleted by ag2: %v", err)
	}
}

func TestSecretAPICannotSetOrModifySystemOwner(t *testing.T) {
	ctx := context.Background()
	env := setupAgentTestEnv(t, nil, nil)

	// 构建带 admin token 的密钥 HTTP 路由
	usersCol, err := env.app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatal(err)
	}
	admin := core.NewRecord(usersCol)
	admin.SetEmail("admin-sec@example.com")
	admin.SetPassword("StrongPass123!")
	admin.Set("role", "admin")
	if err := env.app.Save(admin); err != nil {
		t.Fatal(err)
	}
	tok, err := admin.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	pbRouter, err := apis.NewRouter(env.app)
	if err != nil {
		t.Fatal(err)
	}
	env.secretRaw.RegisterRoutes(&core.ServeEvent{App: env.app, Router: pbRouter})
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	// 通过 POST /api/secrets 试图注入 system_owner 必须被忽略
	reqBody := `{"name":"api-frp-secret","kind":"frp","value":"v1","system_owner":"agent:forged"}`
	req := httptest.NewRequest(http.MethodPost, "/api/secrets", bytes.NewBufferString(reqBody))
	req.Header.Set("Authorization", tok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/secrets: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created secret.Metadata
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.SystemOwner != "" {
		t.Fatalf("API must not allow setting system_owner, got %q", created.SystemOwner)
	}

	// 内部路径创建的系统密钥通过 GET 可读到 system_owner，通过 PATCH 不得改写或清空 system_owner
	sysMeta, err := env.secretRaw.Create(ctx, agent.SystemActorAgent, "", secret.CreateInput{
		Name:        "internal-sys-frp-secret",
		Kind:        secret.KindFRP,
		Value:       "v-sys",
		SystemOwner: "agent:real-agent",
	})
	if err != nil {
		t.Fatal(err)
	}
	patchBody := `{"description":"updated note","system_owner":""}`
	pReq := httptest.NewRequest(http.MethodPatch, "/api/secrets/"+sysMeta.ID, bytes.NewBufferString(patchBody))
	pReq.Header.Set("Authorization", tok)
	pReq.Header.Set("Content-Type", "application/json")
	pRec := httptest.NewRecorder()
	mux.ServeHTTP(pRec, pReq)
	if pRec.Code != http.StatusOK {
		t.Fatalf("PATCH /api/secrets: status=%d body=%s", pRec.Code, pRec.Body.String())
	}
	var updated secret.Metadata
	if err := json.Unmarshal(pRec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.SystemOwner != "agent:real-agent" {
		t.Fatalf("PATCH API must not clear/alter system_owner, got %q", updated.SystemOwner)
	}
}
