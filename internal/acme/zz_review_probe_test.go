package acme_test

// 审阅探针（M3d 后端预审，审阅者 A）。

import (
	"context"
	"crypto"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns/provider"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// 第二个 Apply 的 acme OpCreate 命中「已 valid」幂等分支（本步什么都没改），其后步骤失败回滚时 RevertChange 仍删除该证书。
func TestZZReviewOwnedCertRevertDeletesCertThisStepDidNotCreate(t *testing.T) {
	ctx := context.Background()
	env := newACMETestEnv(t, nil)
	provCol, _ := env.app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	provRec := core.NewRecord(provCol)
	provRec.Set("name", "fake-acme")
	provRec.Set("type", provider.TypeFake)
	provRec.Set("enabled", true)
	if err := env.app.Save(provRec); err != nil {
		t.Fatal(err)
	}
	issues := 0
	svc, err := acme.NewService(acme.ServiceConfig{
		App: env.app, NetMgr: env.netMgr, Secrets: env.secrets, Audit: env.auditSvc, Reconciler: env.reconciler,
		Registry: env.registry, DNSProviders: dbTestDNSProviderReader{app: env.app}, IngressHostnames: dbTestIngressHostnameReader{app: env.app}, Now: func() time.Time { return env.now },
		OnCertUpdated: func(context.Context) error { return nil },
		RegisterAccountFunc: func(context.Context, string, string, string, crypto.PrivateKey) (string, error) {
			return "https://acme.test/acct/1", nil
		},
		IssueFunc: func(_ context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			issues++
			c, k := makeTestLeafPEM(t, req.Domains, env.now.Add(-time.Hour), env.now.Add(90*24*time.Hour))
			return &acme.IssueResult{CertPEM: c, KeyPEM: k}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{CA: acme.CACustom, DirectoryURL: "https://127.0.0.1:14000/dir", Email: "test@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	mk := func() reconcile.Change {
		return reconcile.Change{Module: acme.ModuleName, Target: "acme:app.example.com", Op: reconcile.OpCreate, Reversible: true,
			After: &acme.OwnedCertChangeState{Owner: "exposure:e1", Domains: []string{"app.example.com"}, AccountID: acc.ID, DNSProviderID: provRec.Id}}
	}
	if err := svc.ApplyChange(ctx, mk()); err != nil { // Apply #1 成功签发
		t.Fatal(err)
	}
	ch2 := mk()
	if err := svc.ApplyChange(ctx, ch2); err != nil { // Apply #2：已 valid，不签发
		t.Fatal(err)
	}
	t.Logf("issues=%d", issues)
	_ = svc.RevertChange(ctx, ch2) // Apply #2 后续步骤失败 → 回滚本步
	if owned, _ := svc.ListOwned(ctx, "exposure:e1"); len(owned) == 0 {
		t.Fatalf("BUG: RevertChange deleted the valid owned cert although this step did not create or issue it")
	}
}
