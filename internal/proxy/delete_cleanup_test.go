package proxy_test

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type failingDeleteSecretStore struct {
	proxy.SecretStore
	failDelete atomic.Bool
}

func (f *failingDeleteSecretStore) Delete(ctx context.Context, actor, ip, id string) error {
	if f.failDelete.Load() {
		return errors.New("injected secret delete failure https://u:SECRET_DEL_PW@vault.internal/k?token=SECRET_DEL_TOK")
	}
	return f.SecretStore.Delete(ctx, actor, ip, id)
}

func TestOnAfterDeleteInstanceReportsFailureAuditsErrorAndRecoversOnStartup(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(tmpDir, "pb_data"))
	logBuf := &syncLogBuf{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    tmpDir,
		UseExplicitEnv: true,
		Logger:         logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	auditSvc := audit.NewService(app, logger)
	baseSecretSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	secStore := &failingDeleteSecretStore{SecretStore: baseSecretSvc}

	svc, err := proxy.NewService(proxy.ServiceConfig{
		App:             app,
		MasterKey:       mk,
		NetMgr:          newFakeProxyTestNetMgr(),
		Secrets:         secStore,
		Audit:           auditSvc,
		MihomoInstances: newTestMihomoService(t, app),
		UserLookup:      func(string) (string, bool, error) { return "", true, nil },
		DeviceLookup:    func(context.Context, string) (string, bool, error) { return "", false, nil },
		Logger:          logger,
	})
	if err != nil {
		t.Fatal(err)
	}

	createInstanceWithData := func(name string) (instID string, secID string) {
		t.Helper()
		instCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
		if err != nil {
			t.Fatal(err)
		}
		inst := core.NewRecord(instCol)
		inst.Set("name", name)
		inst.Set("controller_url", "http://127.0.0.1:9090")
		inst.Set("enabled", true)
		if err := app.Save(inst); err != nil {
			t.Fatal(err)
		}

		ruleCol, err := app.FindCollectionByNameOrId(collections.CollectionProxyRules)
		if err != nil {
			t.Fatal(err)
		}
		rule := core.NewRecord(ruleCol)
		rule.Set("instance", inst.Id)
		rule.Set("raw", "DOMAIN-SUFFIX,example.com,DIRECT")
		rule.Set("type", "DOMAIN-SUFFIX")
		rule.Set("match", "example.com")
		rule.Set("target", "DIRECT")
		rule.Set("position", 1)
		rule.Set("enabled", true)
		if err := app.Save(rule); err != nil {
			t.Fatal(err)
		}

		grpCol, err := app.FindCollectionByNameOrId(collections.CollectionProxyGroups)
		if err != nil {
			t.Fatal(err)
		}
		grp := core.NewRecord(grpCol)
		grp.Set("instance", inst.Id)
		grp.Set("name", "Proxy")
		grp.Set("type", "select")
		grp.Set("position", 1)
		if err := app.Save(grp); err != nil {
			t.Fatal(err)
		}

		meta, err := baseSecretSvc.Create(context.Background(), "admin", "127.0.0.1", secret.CreateInput{
			Name:  "proxy-deployed-" + inst.Id,
			Kind:  secret.KindProxy,
			Value: `{"version":1}`,
		})
		if err != nil {
			t.Fatal(err)
		}
		return inst.Id, meta.ID
	}

	ctx := context.Background()

	// 1. 删除中止（OnBeforeDelete -> OnDeleteAborted）应清除待清理标记并保留数据。
	liveID, liveSecID := createInstanceWithData("live-inst")
	if err := svc.OnBeforeDeleteInstance(ctx, liveID, false); err != nil {
		t.Fatalf("OnBeforeDeleteInstance: %v", err)
	}
	svc.OnDeleteAbortedInstance(mihomo.InstanceDTO{ID: liveID})
	pending, _, _ := settings.Get[[]string](app, "ohmynet.proxy.pending_instance_cleanups")
	if len(pending) != 0 {
		t.Fatalf("expected aborted delete to clear pending marker, got %v", pending)
	}

	// 2. 若进程在 OnBeforeDelete 之后、app.Delete 之前崩溃，启动恢复发现实例仍在时应只清标记、不删业务数据。
	if err := svc.OnBeforeDeleteInstance(ctx, liveID, false); err != nil {
		t.Fatalf("OnBeforeDeleteInstance(live): %v", err)
	}
	if err := svc.RecoverPendingInstanceCleanups(ctx); err != nil {
		t.Fatalf("RecoverPendingInstanceCleanups(live): %v", err)
	}
	var liveRules []*core.Record
	ruleCol, _ := app.FindCollectionByNameOrId(collections.CollectionProxyRules)
	if err := app.RecordQuery(ruleCol).Where(dbx.HashExp{"instance": liveID}).All(&liveRules); err != nil || len(liveRules) != 1 {
		t.Fatalf("expected live instance rule preserved after stale marker recovery, got %d (err=%v)", len(liveRules), err)
	}
	if _, err := baseSecretSvc.Get(ctx, liveSecID); err != nil {
		t.Fatalf("expected live instance secret preserved, got err=%v", err)
	}

	// 3. 删除实例后注入 proxy_rules 删除失败与密钥删除失败：
	//    - OnAfterDeleteInstance 必须返回非空错误，不得静默吞错；
	//    - 审计日志必须记录 ResultError 且脱敏凭据；
	//    - 其余未受阻表（proxy_groups）仍尽力清理，受阻项与待清理标记保留。
	delID, delSecID := createInstanceWithData("delete-fail-inst")
	if err := svc.OnBeforeDeleteInstance(ctx, delID, false); err != nil {
		t.Fatalf("OnBeforeDeleteInstance(del): %v", err)
	}
	instRec, err := app.FindRecordById(collections.CollectionMihomoInstances, delID)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Delete(instRec); err != nil {
		t.Fatal(err)
	}

	var failRuleDelete atomic.Bool
	failRuleDelete.Store(true)
	secStore.failDelete.Store(true)
	app.OnRecordDelete(collections.CollectionProxyRules).BindFunc(func(e *core.RecordEvent) error {
		if failRuleDelete.Load() && e.Record.GetString("instance") == delID {
			return errors.New("injected proxy_rules delete failure")
		}
		return e.Next()
	})

	cleanupErr := svc.OnAfterDeleteInstance(ctx, delID, false)
	if cleanupErr == nil {
		t.Fatal("expected OnAfterDeleteInstance to return error when proxy_rules and secret deletes fail")
	}
	if !strings.Contains(cleanupErr.Error(), "injected proxy_rules delete failure") ||
		!strings.Contains(cleanupErr.Error(), "injected secret delete failure") {
		t.Fatalf("expected joined error to include both failures, got: %v", cleanupErr)
	}

	// 审计日志必须包含 ResultError 且脱敏了凭据。
	audRecs, err := app.FindAllRecords(collections.CollectionAuditLogs)
	if err != nil {
		t.Fatal(err)
	}
	var sawCleanupErrAudit bool
	for _, ar := range audRecs {
		if ar.GetString("action") == "proxy.instance.cleanup" && ar.GetString("target") == delID {
			if ar.GetString("result") != audit.ResultError {
				t.Fatalf("expected audit result %q on failed cleanup, got %q", audit.ResultError, ar.GetString("result"))
			}
			detail := ar.GetString("detail")
			if strings.Contains(detail, "SECRET_DEL_PW") || strings.Contains(detail, "SECRET_DEL_TOK") {
				t.Fatalf("cleanup error audit leaked secret: %s", detail)
			}
			sawCleanupErrAudit = true
		}
	}
	if !sawCleanupErrAudit {
		t.Fatal("expected proxy.instance.cleanup ResultError audit record")
	}

	// proxy_groups 已被尽力清理，proxy_rules 仍残留，待清理标记必须保留。
	grpCol, _ := app.FindCollectionByNameOrId(collections.CollectionProxyGroups)
	var remGroups []*core.Record
	if err := app.RecordQuery(grpCol).Where(dbx.HashExp{"instance": delID}).All(&remGroups); err != nil || len(remGroups) != 0 {
		t.Fatalf("expected proxy_groups cleaned despite proxy_rules failure, got %d (err=%v)", len(remGroups), err)
	}
	var remRules []*core.Record
	if err := app.RecordQuery(ruleCol).Where(dbx.HashExp{"instance": delID}).All(&remRules); err != nil || len(remRules) != 1 {
		t.Fatalf("expected blocked proxy_rule still present before recovery, got %d (err=%v)", len(remRules), err)
	}
	pending, _, _ = settings.Get[[]string](app, "ohmynet.proxy.pending_instance_cleanups")
	if len(pending) != 1 || pending[0] != delID {
		t.Fatalf("expected pending cleanup marker %q retained, got %v", delID, pending)
	}

	// 4. 故障恢复后通过 StartScheduler 触发启动补清理：残留规则与密钥全部清除，标记清空，并记 ResultOK 审计。
	failRuleDelete.Store(false)
	secStore.failDelete.Store(false)
	schedCtx, cancel := context.WithCancel(ctx)
	svc.StartScheduler(schedCtx)
	cancel()
	svc.Stop()

	remRules = nil
	if err := app.RecordQuery(ruleCol).Where(dbx.HashExp{"instance": delID}).All(&remRules); err != nil || len(remRules) != 0 {
		t.Fatalf("expected startup recovery to delete remaining proxy_rules, got %d (err=%v)", len(remRules), err)
	}
	if _, err := baseSecretSvc.Get(ctx, delSecID); !errors.Is(err, secret.ErrNotFound) {
		t.Fatalf("expected startup recovery to delete deployed artifact secret, got err=%v", err)
	}
	pending, _, _ = settings.Get[[]string](app, "ohmynet.proxy.pending_instance_cleanups")
	if len(pending) != 0 {
		t.Fatalf("expected pending cleanup marker cleared after startup recovery, got %v", pending)
	}

	audRecs, err = app.FindAllRecords(collections.CollectionAuditLogs)
	if err != nil {
		t.Fatal(err)
	}
	var sawRecoveryOK bool
	for _, ar := range audRecs {
		if ar.GetString("action") == "proxy.instance.cleanup" &&
			ar.GetString("target") == delID &&
			ar.GetString("result") == audit.ResultOK &&
			strings.Contains(ar.GetString("detail"), "startup_recovery") {
			sawRecoveryOK = true
		}
	}
	if !sawRecoveryOK {
		t.Fatal("expected startup_recovery proxy.instance.cleanup ResultOK audit record")
	}
}
