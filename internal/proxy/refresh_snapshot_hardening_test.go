package proxy_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/proxy"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func countSourceSnapshots(t *testing.T, app core.App, sourceID string) int {
	t.Helper()
	var n int
	if err := app.DB().Select("COUNT(*)").
		From(collections.CollectionProxySnapshots).
		Where(dbx.HashExp{"source": sourceID}).
		Row(&n); err != nil {
		t.Fatalf("count snapshots for %s: %v", sourceID, err)
	}
	return n
}

func countProxyAuditActions(t *testing.T, app core.App, targetID string, actions ...string) int {
	t.Helper()
	vals := make([]any, 0, len(actions))
	for _, a := range actions {
		vals = append(vals, a)
	}
	var n int
	if err := app.DB().Select("COUNT(*)").
		From(collections.CollectionAuditLogs).
		Where(dbx.And(dbx.HashExp{"target": targetID}, dbx.In("action", vals...))).
		Row(&n); err != nil {
		t.Fatalf("count audit logs: %v", err)
	}
	return n
}

func TestRefreshSourceDoesNotHoldInstanceLockDuringSlowFetch(t *testing.T) {
	t.Parallel()

	fetchEntered := make(chan struct{})
	releaseFetch := make(chan struct{})
	var enterOnce sync.Once
	var body atomic.Value
	body.Store(buildFixtureNodesYAML(4, ""))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			enterOnce.Do(func() { close(fetchEntered) })
			<-releaseFetch
		}
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer srv.Close()

	h := newTestProxyHarness(t, autoApplyBaseCfg)
	ids := setupFullAutoApplyHarness(t, h, map[string]string{
		"subSlow":  srv.URL + "/fast-init",
		"subOther": srv.URL + "/other",
	})
	ctx := context.Background()

	// 将 subSlow 切换至 /slow 屏障 URL，并准备变更内容（4 -> 5 节点，满足自动应用条件）。
	slowURL := srv.URL + "/slow"
	if _, err := h.svc.UpdateSource(ctx, "admin1", "192.0.2.1", ids["subSlow"], proxy.SourceInput{
		Name:         "subSlow",
		Kind:         proxy.SourceKindSubscription,
		URL:          &slowURL,
		AllowPrivate: boolPtr(true),
	}); err != nil {
		t.Fatalf("UpdateSource slow url: %v", err)
	}
	body.Store(buildFixtureNodesYAML(5, "-v2"))

	refreshDone := make(chan struct {
		res *proxy.RefreshResult
		err error
	}, 1)
	go func() {
		res, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", ids["subSlow"])
		refreshDone <- struct {
			res *proxy.RefreshResult
			err error
		}{res: res, err: err}
	}()

	select {
	case <-fetchEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for slow fetch to enter barrier")
	}

	// 下载阻塞期间，同实例的预览、设置变更与其他来源更新必须立即完成，不得被实例锁阻塞。
	opDone := make(chan error, 1)
	go func() {
		if _, err := h.svc.PreviewApply(ctx, h.instanceID); err != nil {
			opDone <- fmt.Errorf("PreviewApply blocked/failed: %w", err)
			return
		}
		autoOff := false
		if _, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
			AutoApplySubscriptions: &autoOff,
		}); err != nil {
			opDone <- fmt.Errorf("ApplyInstanceSettings blocked/failed: %w", err)
			return
		}
		if _, err := h.svc.UpdateSource(ctx, "admin1", "192.0.2.1", ids["subOther"], proxy.SourceInput{
			Name:         "subOther",
			Kind:         proxy.SourceKindSubscription,
			NamePrefix:   "Other-",
			AllowPrivate: boolPtr(true),
		}); err != nil {
			opDone <- fmt.Errorf("UpdateSource other blocked/failed: %w", err)
			return
		}
		opDone <- nil
	}()

	select {
	case err := <-opDone:
		if err != nil {
			close(releaseFetch)
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		close(releaseFetch)
		t.Fatal("same-instance operations blocked while subscription fetch was in progress")
	}

	// 放行慢下载：提交阶段必须采用最新设置（auto_apply_subscriptions=false），不触发自动应用。
	applyBefore := h.bridge.applyCount
	close(releaseFetch)
	select {
	case r := <-refreshDone:
		if r.err != nil {
			t.Fatalf("RefreshSource failed: %v", r.err)
		}
		if r.res == nil || r.res.Status != proxy.SnapshotStatusOK || r.res.NodeCount != 5 {
			t.Fatalf("unexpected refresh result: %+v", r.res)
		}
		if r.res.AutoApply == nil || r.res.AutoApply.Enabled || r.res.AutoApply.Applied {
			t.Fatalf("expected auto-apply to observe latest disabled setting, got %+v", r.res.AutoApply)
		}
		if h.bridge.applyCount != applyBefore {
			t.Fatalf("auto-apply executed despite disabled setting during fetch: before=%d after=%d", applyBefore, h.bridge.applyCount)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RefreshSource completion")
	}
}

func TestRefreshSourceRejectsStaleResultsOnSourceMutationSecretUpdateAndDelete(t *testing.T) {
	t.Parallel()

	type caseSpec struct {
		name           string
		fetchStatus    int
		mutate         func(t *testing.T, ctx context.Context, h *testProxyHarness, src *proxy.SourceDTO, newURL string)
		wantErr        error
		expectDeleted  bool
		failStreakSeed int
	}

	cases := []caseSpec{
		{
			name:        "source_filter_changed_on_success",
			fetchStatus: http.StatusOK,
			mutate: func(t *testing.T, ctx context.Context, h *testProxyHarness, src *proxy.SourceDTO, _ string) {
				if _, err := h.svc.UpdateSource(ctx, "admin1", "192.0.2.1", src.ID, proxy.SourceInput{
					Name:         src.Name,
					Kind:         src.Kind,
					Filter:       "N-1",
					AllowPrivate: boolPtr(true),
				}); err != nil {
					t.Fatalf("UpdateSource filter: %v", err)
				}
			},
			wantErr: proxy.ErrConflict,
		},
		{
			name:           "source_filter_changed_on_failure",
			fetchStatus:    http.StatusInternalServerError,
			failStreakSeed: 2, // 若错误写入失败将恰好触发第 3 次失败通知，验证零副作用
			mutate: func(t *testing.T, ctx context.Context, h *testProxyHarness, src *proxy.SourceDTO, _ string) {
				if _, err := h.svc.UpdateSource(ctx, "admin1", "192.0.2.1", src.ID, proxy.SourceInput{
					Name:         src.Name,
					Kind:         src.Kind,
					NamePrefix:   "Changed-",
					AllowPrivate: boolPtr(true),
				}); err != nil {
					t.Fatalf("UpdateSource name_prefix: %v", err)
				}
			},
			wantErr: proxy.ErrConflict,
		},
		{
			name:        "url_secret_updated_in_place_same_id_on_success",
			fetchStatus: http.StatusOK,
			mutate: func(t *testing.T, ctx context.Context, h *testProxyHarness, src *proxy.SourceDTO, newURL string) {
				// 保持 url_secret ID 完全不变，仅原地替换密钥值。
				val := newURL + "?rotated=1"
				if _, err := h.secretSvc.Update(ctx, "admin1", "192.0.2.1", src.URLSecret, secret.UpdateInput{
					Value: &val,
				}); err != nil {
					t.Fatalf("in-place secret update: %v", err)
				}
			},
			wantErr: proxy.ErrConflict,
		},
		{
			name:           "headers_secret_updated_in_place_same_id_on_failure",
			fetchStatus:    http.StatusInternalServerError,
			failStreakSeed: 2,
			mutate: func(t *testing.T, ctx context.Context, h *testProxyHarness, src *proxy.SourceDTO, _ string) {
				val := `{"X-Test":"rotated-header"}`
				if _, err := h.secretSvc.Update(ctx, "admin1", "192.0.2.1", src.HeadersSecret, secret.UpdateInput{
					Value: &val,
				}); err != nil {
					t.Fatalf("in-place headers secret update: %v", err)
				}
			},
			wantErr: proxy.ErrConflict,
		},
		{
			name:          "source_deleted_on_success",
			fetchStatus:   http.StatusOK,
			expectDeleted: true,
			mutate: func(t *testing.T, ctx context.Context, h *testProxyHarness, src *proxy.SourceDTO, _ string) {
				if err := h.svc.DeleteSource(ctx, "admin1", "192.0.2.1", src.ID); err != nil {
					t.Fatalf("DeleteSource: %v", err)
				}
			},
			wantErr: proxy.ErrNotFound,
		},
		{
			name:           "source_deleted_on_failure",
			fetchStatus:    http.StatusInternalServerError,
			failStreakSeed: 2,
			expectDeleted:  true,
			mutate: func(t *testing.T, ctx context.Context, h *testProxyHarness, src *proxy.SourceDTO, _ string) {
				if err := h.svc.DeleteSource(ctx, "admin1", "192.0.2.1", src.ID); err != nil {
					t.Fatalf("DeleteSource: %v", err)
				}
			},
			wantErr: proxy.ErrNotFound,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()

			var blockNext atomic.Bool
			fetchEntered := make(chan struct{})
			releaseFetch := make(chan struct{})
			var enterOnce sync.Once
			var statusCode atomic.Int32
			statusCode.Store(http.StatusOK)

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if blockNext.Load() {
					enterOnce.Do(func() { close(fetchEntered) })
					<-releaseFetch
				}
				code := int(statusCode.Load())
				if code != http.StatusOK {
					w.WriteHeader(code)
					_, _ = w.Write([]byte("upstream error"))
					return
				}
				_, _ = w.Write([]byte(buildFixtureNodesYAML(3, "")))
			}))
			defer srv.Close()

			h := newTestProxyHarness(t, autoApplyBaseCfg)
			src, err := h.svc.CreateSource(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.SourceInput{
				Name:         "stale-sub",
				Kind:         proxy.SourceKindSubscription,
				URL:          strPtr(srv.URL + "/sub"),
				Headers:      map[string]any{"X-Test": "initial"},
				AllowPrivate: boolPtr(true),
			})
			if err != nil {
				t.Fatalf("CreateSource: %v", err)
			}

			// 先建立一份初始成功快照；如需测试失败恢复/通知副作用，再预置连续失败次数。
			initRes, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
			if err != nil || initRes.Status != proxy.SnapshotStatusOK {
				t.Fatalf("initial RefreshSource: res=%+v err=%v", initRes, err)
			}
			if tc.failStreakSeed > 0 {
				rec, err := h.app.FindRecordById(collections.CollectionProxySources, src.ID)
				if err != nil {
					t.Fatal(err)
				}
				rec.Set("consecutive_failures", tc.failStreakSeed)
				if err := h.app.Save(rec); err != nil {
					t.Fatal(err)
				}
			}

			snapCountBefore := countSourceSnapshots(t, h.app, src.ID)
			auditCountBefore := countProxyAuditActions(t, h.app, src.ID, "proxy.source.refresh", "proxy.source.fetch_recovered")
			notifyBefore := h.notifier.Count()
			applyBefore := h.bridge.applyCount

			statusCode.Store(int32(tc.fetchStatus))
			blockNext.Store(true)

			errCh := make(chan error, 1)
			go func() {
				_, rErr := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
				errCh <- rErr
			}()

			select {
			case <-fetchEntered:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for fetch barrier")
			}

			tc.mutate(t, ctx, h, src, srv.URL+"/sub-new")
			close(releaseFetch)

			select {
			case gotErr := <-errCh:
				if !errors.Is(gotErr, tc.wantErr) {
					t.Fatalf("expected error %v, got %v", tc.wantErr, gotErr)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for RefreshSource")
			}

			if tc.expectDeleted {
				if got := countSourceSnapshots(t, h.app, src.ID); got != 0 {
					t.Fatalf("deleted source must have 0 orphan snapshots, got %d", got)
				}
			} else {
				if got := countSourceSnapshots(t, h.app, src.ID); got != snapCountBefore {
					t.Fatalf("stale refresh wrote snapshot: before=%d after=%d", snapCountBefore, got)
				}
				rec, err := h.app.FindRecordById(collections.CollectionProxySources, src.ID)
				if err != nil {
					t.Fatal(err)
				}
				if rec.GetString("last_success_snapshot") != initRes.SnapshotID {
					t.Fatalf("last_success_snapshot changed: got %q, want %q", rec.GetString("last_success_snapshot"), initRes.SnapshotID)
				}
				if rec.GetInt("consecutive_failures") != tc.failStreakSeed {
					t.Fatalf("consecutive_failures changed: got %d, want %d", rec.GetInt("consecutive_failures"), tc.failStreakSeed)
				}
			}

			if got := countProxyAuditActions(t, h.app, src.ID, "proxy.source.refresh", "proxy.source.fetch_recovered"); got != auditCountBefore {
				t.Fatalf("stale refresh emitted audit events: before=%d after=%d", auditCountBefore, got)
			}
			if h.notifier.Count() != notifyBefore {
				t.Fatalf("stale refresh triggered notification: before=%d after=%d", notifyBefore, h.notifier.Count())
			}
			if h.bridge.applyCount != applyBefore {
				t.Fatalf("stale refresh triggered auto-apply: before=%d after=%d", applyBefore, h.bridge.applyCount)
			}
		})
	}
}

func TestRefreshSourceSameSourceConcurrentCallsSerializeDeterministically(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var reqSeq atomic.Int32
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := reqSeq.Add(1)
		if n == 1 {
			close(firstEntered)
			<-releaseFirst
			_, _ = w.Write([]byte(buildFixtureNodesYAML(3, "-v1")))
			return
		}
		_, _ = w.Write([]byte(buildFixtureNodesYAML(5, "-v2")))
	}))
	defer srv.Close()

	h := newTestProxyHarness(t, autoApplyBaseCfg)
	src, err := h.svc.CreateSource(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.SourceInput{
		Name:         "serial-sub",
		Kind:         proxy.SourceKindSubscription,
		URL:          strPtr(srv.URL + "/sub"),
		AllowPrivate: boolPtr(true),
	})
	if err != nil {
		t.Fatal(err)
	}

	type refreshOut struct {
		res *proxy.RefreshResult
		err error
	}
	ch1 := make(chan refreshOut, 1)
	go func() {
		res, rErr := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
		ch1 <- refreshOut{res: res, err: rErr}
	}()

	select {
	case <-firstEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first refresh")
	}

	// 启动第二个同源并发刷新（模拟定时任务与手工刷新撞车），同时再启动一个会被取消的等待者验证 ctx 取消不被卡死。
	ch2 := make(chan refreshOut, 1)
	go func() {
		res, rErr := h.svc.RefreshSource(ctx, "system:proxy", "127.0.0.1", src.ID)
		ch2 <- refreshOut{res: res, err: rErr}
	}()

	cancelCtx, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer cancel()
	_, cancelErr := h.svc.RefreshSource(cancelCtx, "admin2", "192.0.2.2", src.ID)
	if !errors.Is(cancelErr, context.DeadlineExceeded) {
		close(releaseFirst)
		t.Fatalf("expected waiting refresh to respect context deadline, got %v", cancelErr)
	}

	// 在第一个请求仍暂停期间，服务端仅收到 1 次请求，证明同源刷新被严格串行化。
	if got := reqSeq.Load(); got != 1 {
		close(releaseFirst)
		t.Fatalf("expected second same-source refresh to wait for first, got %d upstream fetches", got)
	}

	close(releaseFirst)

	out1 := <-ch1
	out2 := <-ch2
	if out1.err != nil || out1.res == nil || out1.res.NodeCount != 3 {
		t.Fatalf("first refresh unexpected result: res=%+v err=%v", out1.res, out1.err)
	}
	if out2.err != nil || out2.res == nil || out2.res.NodeCount != 5 {
		t.Fatalf("second refresh unexpected result: res=%+v err=%v", out2.res, out2.err)
	}
	// 最终来源指针必须稳定指向第二次更新的 5 节点快照，绝不被第一次旧结果反超覆写。
	rec, err := h.app.FindRecordById(collections.CollectionProxySources, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.GetString("last_success_snapshot") != out2.res.SnapshotID {
		t.Fatalf("final last_success_snapshot mismatch: got %q, want %q", rec.GetString("last_success_snapshot"), out2.res.SnapshotID)
	}
}

func TestRefreshSourceAtomicCommitRollbackOnSecondPersistFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for _, failUpstream := range []bool{false, true} {
		failUpstream := failUpstream
		name := "success_path_rolls_back_snapshot"
		if failUpstream {
			name = "failure_path_rolls_back_failed_snapshot"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var statusCode atomic.Int32
			statusCode.Store(http.StatusOK)

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if statusCode.Load() != http.StatusOK {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				_, _ = w.Write([]byte(buildFixtureNodesYAML(4, "-tx")))
			}))
			defer srv.Close()

			h := newTestProxyHarness(t, autoApplyBaseCfg)
			src, err := h.svc.CreateSource(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.SourceInput{
				Name:         "tx-sub",
				Kind:         proxy.SourceKindSubscription,
				URL:          strPtr(srv.URL + "/sub"),
				AllowPrivate: boolPtr(true),
			})
			if err != nil {
				t.Fatal(err)
			}
			initRes, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
			if err != nil {
				t.Fatal(err)
			}

			// 预置 2 次失败：若失败路径半提交或泄漏副作用，将错误推进到 3 次并触发通知。
			rec, err := h.app.FindRecordById(collections.CollectionProxySources, src.ID)
			if err != nil {
				t.Fatal(err)
			}
			rec.Set("consecutive_failures", 2)
			if err := h.app.Save(rec); err != nil {
				t.Fatal(err)
			}

			snapCountBefore := countSourceSnapshots(t, h.app, src.ID)
			auditBefore := countProxyAuditActions(t, h.app, src.ID, "proxy.source.refresh", "proxy.source.fetch_recovered")
			notifyBefore := h.notifier.Count()

			// 注入第二步（保存 proxy_sources）失败。
			var injectOnce atomic.Bool
			injectOnce.Store(true)
			h.app.OnRecordUpdate(collections.CollectionProxySources).BindFunc(func(e *core.RecordEvent) error {
				if e.Record.Id == src.ID && injectOnce.CompareAndSwap(true, false) {
					return errors.New("injected source update failure")
				}
				return e.Next()
			})

			if failUpstream {
				statusCode.Store(http.StatusBadGateway)
			}
			_, rErr := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
			if rErr == nil || !strings.Contains(rErr.Error(), "injected source update failure") {
				t.Fatalf("expected injected persistence error, got %v", rErr)
			}

			// 事务回滚：快照表、来源记录、审计和通知均不得产生半提交或副作用。
			if got := countSourceSnapshots(t, h.app, src.ID); got != snapCountBefore {
				t.Fatalf("snapshot insert was not rolled back: before=%d after=%d", snapCountBefore, got)
			}
			afterRec, err := h.app.FindRecordById(collections.CollectionProxySources, src.ID)
			if err != nil {
				t.Fatal(err)
			}
			if afterRec.GetString("last_success_snapshot") != initRes.SnapshotID || afterRec.GetInt("consecutive_failures") != 2 {
				t.Fatalf("source record mutated on rollback: snap=%q failures=%d", afterRec.GetString("last_success_snapshot"), afterRec.GetInt("consecutive_failures"))
			}
			if got := countProxyAuditActions(t, h.app, src.ID, "proxy.source.refresh", "proxy.source.fetch_recovered"); got != auditBefore {
				t.Fatalf("rolled-back refresh emitted audit events: before=%d after=%d", auditBefore, got)
			}
			if h.notifier.Count() != notifyBefore {
				t.Fatalf("rolled-back refresh emitted notification: before=%d after=%d", notifyBefore, h.notifier.Count())
			}
		})
	}
}

func TestProxySnapshotMetadataQueriesOmitEncryptedBodyAndEnforceRetention(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(buildFixtureNodesYAML(6, "-fresh")))
	}))
	defer srv.Close()

	h := newTestProxyHarness(t, autoApplyBaseCfg)
	baseNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	h.nowMu.Lock()
	h.curTime = baseNow
	h.nowMu.Unlock()

	srcA, err := h.svc.CreateSource(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.SourceInput{
		Name:         "srcA",
		Kind:         proxy.SourceKindSubscription,
		URL:          strPtr(srv.URL + "/a"),
		AllowPrivate: boolPtr(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	srcB, err := h.svc.CreateSource(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.SourceInput{
		Name:         "srcB",
		Kind:         proxy.SourceKindSubscription,
		URL:          strPtr(srv.URL + "/b"),
		AllowPrivate: boolPtr(true),
	})
	if err != nil {
		t.Fatal(err)
	}

	snapCol, err := h.app.FindCollectionByNameOrId(collections.CollectionProxySnapshots)
	if err != nil {
		t.Fatal(err)
	}

	insertSnap := func(id, sourceID, status string, fetchedAt time.Time, nodeCount int) {
		t.Helper()
		rec := core.NewRecord(snapCol)
		rec.Id = id
		rec.Set("source", sourceID)
		rec.Set("fetched_at", fetchedAt.UTC().Format(time.RFC3339))
		rec.Set("status", status)
		rec.Set("content", "ENCRYPTED-BODY-SENTINEL-"+strings.Repeat("x", 2048))
		rec.Set("nonce", "nonce-sentinel")
		rec.Set("key_version", 1)
		rec.Set("sha256", "sha-"+id)
		rec.Set("node_count", nodeCount)
		rec.Set("parse_warnings", []string{"warn-" + id})
		if status == proxy.SnapshotStatusFailed {
			rec.Set("error", "err-"+id)
		}
		if err := h.app.Save(rec); err != nil {
			t.Fatalf("insert snapshot %s: %v", id, err)
		}
	}

	// srcA: 构造 12 份成功快照（含两条同 fetched_at 测试确定性排序）+ 42 份非过期失败快照 + 边界/过期失败快照。
	// 将较旧的 snap01pinned001 设为 last_success_snapshot，验证清理绝不让指针悬空。
	const (
		idPinned     = "snap01pinned001"
		idDrop02     = "snap02drop00001"
		idDrop03     = "snap03drop00001"
		idTieA       = "snap11tieaaaaaa"
		idTieZ       = "snap12tiezzzzzz"
		idFailBefore = "snapfailbef0001"
		idFailExact  = "snapfailext0001"
		idFailAfter  = "snapfailaft0001"
		idBOk        = "snapb01ok000001"
		idBFail      = "snapb02fail0001"
	)
	tiedTime := baseNow.Add(-2 * time.Hour)
	insertSnap(idPinned, srcA.ID, proxy.SnapshotStatusOK, baseNow.Add(-20*time.Hour), 11)
	insertSnap(idDrop02, srcA.ID, proxy.SnapshotStatusOK, baseNow.Add(-19*time.Hour), 12)
	insertSnap(idDrop03, srcA.ID, proxy.SnapshotStatusOK, baseNow.Add(-18*time.Hour), 13)
	for i := 4; i <= 10; i++ {
		insertSnap(fmt.Sprintf("snap%02dokkeep001", i), srcA.ID, proxy.SnapshotStatusOK, baseNow.Add(-time.Duration(16-i)*time.Hour), i)
	}
	insertSnap(idTieA, srcA.ID, proxy.SnapshotStatusOK, tiedTime, 21)
	insertSnap(idTieZ, srcA.ID, proxy.SnapshotStatusOK, tiedTime, 22)

	cutoff := baseNow.Add(-proxy.FailedSnapshotRetention)
	insertSnap(idFailBefore, srcA.ID, proxy.SnapshotStatusFailed, cutoff.Add(-time.Second), 0)
	insertSnap(idFailExact, srcA.ID, proxy.SnapshotStatusFailed, cutoff, 0)
	insertSnap(idFailAfter, srcA.ID, proxy.SnapshotStatusFailed, cutoff.Add(time.Second), 0)
	for i := 1; i <= 42; i++ {
		insertSnap(fmt.Sprintf("snapfailrec%04d", i), srcA.ID, proxy.SnapshotStatusFailed, baseNow.Add(-time.Duration(i)*time.Minute), 0)
	}
	// 使两条同 fetched_at 成功快照的 created 也一致，验证 id DESC 确定性平手裁决。
	if _, err := h.app.DB().NewQuery("UPDATE proxy_snapshots SET created = {:c} WHERE id IN ({:a}, {:z})").
		Bind(dbx.Params{"c": "2026-12-18 10:00:00.000Z", "a": idTieA, "z": idTieZ}).Execute(); err != nil {
		t.Fatalf("normalize tied created: %v", err)
	}

	// srcB: 独立来源的旧快照与失败快照，验证对 srcA 的保留清理绝不波及 srcB。
	insertSnap(idBOk, srcB.ID, proxy.SnapshotStatusOK, baseNow.Add(-24*time.Hour), 7)
	insertSnap(idBFail, srcB.ID, proxy.SnapshotStatusFailed, cutoff.Add(-48*time.Hour), 0)

	// 将 srcA.last_success_snapshot 指向较旧的 idPinned，并验证先在失败刷新时触发保留清理不会令其悬空。
	srcARec, err := h.app.FindRecordById(collections.CollectionProxySources, srcA.ID)
	if err != nil {
		t.Fatal(err)
	}
	srcARec.Set("last_success_snapshot", idPinned)
	if err := h.app.Save(srcARec); err != nil {
		t.Fatal(err)
	}

	// 捕获数据库引擎实际执行的全部 proxy_snapshots SELECT 语句，直接证明元数据/列表/清理/删除路径绝不读取正文列。
	var sqlMu sync.Mutex
	var executedSnapSQLs []string
	hookDB := func(b dbx.Builder) func() {
		db, ok := b.(*dbx.DB)
		if !ok || db == nil {
			return func() {}
		}
		prev := db.QueryLogFunc
		db.QueryLogFunc = func(qCtx context.Context, d time.Duration, q string, rows *sql.Rows, qErr error) {
			if strings.Contains(strings.ToLower(q), "proxy_snapshots") {
				sqlMu.Lock()
				executedSnapSQLs = append(executedSnapSQLs, q)
				sqlMu.Unlock()
			}
			if prev != nil {
				prev(qCtx, d, q, rows, qErr)
			}
		}
		return func() { db.QueryLogFunc = prev }
	}
	restoreC := hookDB(h.app.ConcurrentDB())
	restoreNC := hookDB(h.app.NonconcurrentDB())

	// 1. ListSources 仅批量查询 node_count，不读正文。
	sources, err := h.svc.ListSources(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("ListSources: %v", err)
	}
	foundA := false
	for _, s := range sources {
		if s.ID == srcA.ID {
			foundA = true
			if s.NodeCount != 11 {
				t.Fatalf("expected srcA NodeCount=11 from minimal query, got %d", s.NodeCount)
			}
		}
	}
	if !foundA {
		t.Fatal("srcA missing from ListSources")
	}

	// 2. ListSourceSnapshots 硬上限 50，且按 (fetched_at DESC, created DESC, id DESC) 确定性排序。
	listed, err := h.svc.ListSourceSnapshots(ctx, srcA.ID)
	if err != nil {
		t.Fatalf("ListSourceSnapshots: %v", err)
	}
	if len(listed) != 50 {
		t.Fatalf("expected ListSourceSnapshots cap 50, got %d", len(listed))
	}
	posTieZ, posTieA := -1, -1
	for i := 0; i < len(listed); i++ {
		if listed[i].ID == idTieZ {
			posTieZ = i
		}
		if listed[i].ID == idTieA {
			posTieA = i
		}
	}
	if posTieZ < 0 || posTieA < 0 || posTieZ >= posTieA {
		t.Fatalf("expected deterministic id DESC tie-break (%s before %s), got posZ=%d posA=%d", idTieZ, idTieA, posTieZ, posTieA)
	}
	for i := 1; i < len(listed); i++ {
		prev, cur := listed[i-1], listed[i]
		if prev.FetchedAt < cur.FetchedAt ||
			(prev.FetchedAt == cur.FetchedAt && prev.Created < cur.Created) ||
			(prev.FetchedAt == cur.FetchedAt && prev.Created == cur.Created && prev.ID < cur.ID) {
			t.Fatalf("ListSourceSnapshots out of deterministic order at %d: prev=%+v cur=%+v", i, prev, cur)
		}
	}

	// 3. 触发一次失败刷新（不覆盖 last_success_snapshot），验证：
	//    - srcA 仅保留 10 份成功快照，且较旧的 idPinned 受保护不悬空；
	//    - idFailBefore（严格早于 7 天）被删除，idFailExact 与 idFailAfter 保留；
	//    - srcB 的两条快照丝毫不受影响。
	h.app.OnRecordDelete(collections.CollectionProxySnapshots).BindFunc(func(e *core.RecordEvent) error {
		return e.Next()
	})
	var delHookCount atomic.Int32
	h.app.OnRecordAfterDeleteSuccess(collections.CollectionProxySnapshots).BindFunc(func(e *core.RecordEvent) error {
		delHookCount.Add(1)
		return e.Next()
	})

	// 临时指向返回 503 的测试上游触发正常业务失败路径。
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	badURL := badSrv.URL + "/down"
	if _, err := h.svc.UpdateSource(ctx, "admin1", "192.0.2.1", srcA.ID, proxy.SourceInput{
		Name:         "srcA",
		Kind:         proxy.SourceKindSubscription,
		URL:          &badURL,
		AllowPrivate: boolPtr(true),
	}); err != nil {
		badSrv.Close()
		t.Fatal(err)
	}
	failRes, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", srcA.ID)
	badSrv.Close()
	if err != nil || failRes.Status != proxy.SnapshotStatusFailed {
		t.Fatalf("expected failed refresh result, got res=%+v err=%v", failRes, err)
	}

	// 检查 srcA 成功快照总数精确为 10，且 idPinned 仍存在、idDrop02 与 idDrop03 已清理。
	var okIDs []struct {
		ID string `db:"id"`
	}
	if err := h.app.DB().Select("id").From(collections.CollectionProxySnapshots).
		Where(dbx.HashExp{"source": srcA.ID, "status": proxy.SnapshotStatusOK}).All(&okIDs); err != nil {
		t.Fatal(err)
	}
	if len(okIDs) != proxy.MaxSuccessSnapshotsPerSrc {
		t.Fatalf("expected exactly %d OK snapshots for srcA, got %d (%+v)", proxy.MaxSuccessSnapshotsPerSrc, len(okIDs), okIDs)
	}
	okSet := map[string]bool{}
	for _, r := range okIDs {
		okSet[r.ID] = true
	}
	if !okSet[idPinned] {
		t.Fatalf("pinned last_success_snapshot %s was pruned and left dangling: %+v", idPinned, okSet)
	}
	if okSet[idDrop02] || okSet[idDrop03] {
		t.Fatalf("expected oldest unpinned OK snapshots dropped, remaining=%+v", okSet)
	}

	// 检查失败快照 7 天严格边界。
	snapExists := func(id string) bool {
		var c int
		_ = h.app.DB().Select("COUNT(*)").From(collections.CollectionProxySnapshots).Where(dbx.HashExp{"id": id}).Row(&c)
		return c > 0
	}
	if snapExists(idFailBefore) {
		t.Fatal("failed snapshot strictly older than 7d must be pruned")
	}
	if !snapExists(idFailExact) {
		t.Fatal("failed snapshot at exact 7d cutoff boundary must be retained")
	}
	if !snapExists(idFailAfter) {
		t.Fatal("failed snapshot newer than 7d cutoff must be retained")
	}
	// 检查 srcB 未受 srcA 清理影响。
	if !snapExists(idBOk) || !snapExists(idBFail) {
		t.Fatal("srcA retention must not delete srcB snapshots")
	}

	// 4. 再进行一次成功刷新（指向正常上游）并验证 DeleteSource 对 srcB 的分批删除与删除钩子触发。
	goodURL := srv.URL + "/a"
	if _, err := h.svc.UpdateSource(ctx, "admin1", "192.0.2.1", srcA.ID, proxy.SourceInput{
		Name:         "srcA",
		Kind:         proxy.SourceKindSubscription,
		URL:          &goodURL,
		AllowPrivate: boolPtr(true),
	}); err != nil {
		t.Fatal(err)
	}
	h.advanceTime(time.Minute)
	okRes, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", srcA.ID)
	if err != nil || okRes.Status != proxy.SnapshotStatusOK || okRes.NodeCount != 6 {
		t.Fatalf("expected successful refresh with 6 nodes, got res=%+v err=%v", okRes, err)
	}
	if err := h.svc.DeleteSource(ctx, "admin1", "192.0.2.1", srcB.ID); err != nil {
		t.Fatalf("DeleteSource srcB: %v", err)
	}
	if countSourceSnapshots(t, h.app, srcB.ID) != 0 {
		t.Fatalf("expected all srcB snapshots deleted")
	}
	if delHookCount.Load() < 5 {
		t.Fatalf("expected PocketBase delete hooks to execute for pruned/deleted snapshots, got %d", delHookCount.Load())
	}

	// 停止 SQL 记录，校验此前所有元数据/列表/刷新/清理/删除查询绝未选中 content/nonce/key_version、裸 * 或限定通配符 table.*。
	restoreC()
	restoreNC()

	sqlMu.Lock()
	captured := append([]string(nil), executedSnapSQLs...)
	sqlMu.Unlock()

	selectCount := 0
	for _, q := range captured {
		isSnapSelect, checkErr := inspectProxySnapshotSelectSQL(q)
		if checkErr != nil {
			t.Fatalf("metadata/list/retention/delete path violated narrow column guard: %v (SQL: %s)", checkErr, q)
		}
		if isSnapSelect {
			selectCount++
		}
	}
	if selectCount == 0 {
		t.Fatal("expected executed SELECT queries against proxy_snapshots to be captured")
	}

	// 5. 真正需要导出节点（ListSourceNodes）时仍能按 ID 解密读取正文并返回准确节点。
	nodes, err := h.svc.ListSourceNodes(ctx, srcA.ID)
	if err != nil {
		t.Fatalf("ListSourceNodes: %v", err)
	}
	if len(nodes) != 6 {
		t.Fatalf("expected 6 decrypted nodes from ListSourceNodes, got %d", len(nodes))
	}
}

var (
	reProxySnapshotsTableRef = regexp.MustCompile(`\b(?:from|join)\s+[\x60"\[\{]*proxy_snapshots[\x60"\]\}]*\b`)
	reSelectCountStar        = regexp.MustCompile(`\bcount\s*\(\s*\*\s*\)`)
	reForbiddenBodyColumn    = regexp.MustCompile(`\b(?:content|nonce|key_version)\b`)
	reFromBoundary           = regexp.MustCompile(`\s+from\s+`)
)

// inspectProxySnapshotSelectSQL 检查针对 proxy_snapshots 的 SELECT 语句是否携带正文列或任何通配符（含 table.* / alias.*）。
// 仅命中真实以 proxy_snapshots 为查询表的语句，不会误报针对 _collections 的元数据查询。
func inspectProxySnapshotSelectSQL(q string) (bool, error) {
	low := strings.ToLower(strings.TrimSpace(q))
	if !strings.HasPrefix(low, "select ") && !strings.HasPrefix(low, "select\t") && !strings.HasPrefix(low, "select\n") {
		return false, nil
	}
	loc := reFromBoundary.FindStringIndex(low)
	if loc == nil {
		return false, nil
	}
	proj := strings.TrimSpace(low[len("select"):loc[0]])
	fromClause := low[loc[0]:]
	if !reProxySnapshotsTableRef.MatchString(fromClause) {
		return false, nil
	}
	// 跳过测试辅助函数发出的单纯 SELECT COUNT(*)。
	if strings.TrimSpace(reSelectCountStar.ReplaceAllString(proj, "")) == "" {
		return false, nil
	}
	if m := reForbiddenBodyColumn.FindString(proj); m != "" {
		return true, fmt.Errorf("selected forbidden body column %q", m)
	}
	projNoCount := reSelectCountStar.ReplaceAllString(proj, "")
	if strings.Contains(projNoCount, "*") {
		return true, fmt.Errorf("selected wildcard projection in %q", proj)
	}
	return true, nil
}

func TestProxySnapshotSelectSQLGuardDetectsQualifiedWildcards(t *testing.T) {
	t.Parallel()

	rejected := []string{
		"SELECT * FROM proxy_snapshots WHERE source = 's1'",
		"SELECT proxy_snapshots.* FROM proxy_snapshots WHERE source = 's1'",
		"SELECT `proxy_snapshots`.* FROM `proxy_snapshots` WHERE source = 's1'",
		`SELECT "proxy_snapshots".* FROM "proxy_snapshots" WHERE source = 's1'`,
		"SELECT {{proxy_snapshots}}.* FROM {{proxy_snapshots}} WHERE source = 's1'",
		"SELECT ps.* FROM proxy_snapshots ps WHERE ps.source = 's1'",
		"SELECT id, ps.* FROM proxy_snapshots AS ps",
		"SELECT id, content FROM proxy_snapshots WHERE id = 'x'",
		"SELECT id, nonce FROM proxy_snapshots WHERE id = 'x'",
		"SELECT id, key_version FROM proxy_snapshots WHERE id = 'x'",
	}
	for _, q := range rejected {
		isSnap, err := inspectProxySnapshotSelectSQL(q)
		if !isSnap || err == nil {
			t.Fatalf("expected SQL guard to reject %q, got isSnap=%v err=%v", q, isSnap, err)
		}
	}

	allowed := []struct {
		sql    string
		isSnap bool
	}{
		{"SELECT `_collections`.* FROM `_collections` WHERE name = 'proxy_snapshots'", false},
		{"SELECT COUNT(*) FROM `proxy_snapshots` WHERE `source` = 's1'", false},
		{"SELECT `id`, `source`, `fetched_at`, `status`, `sha256`, `node_count`, `parse_warnings`, `error`, `created` FROM `proxy_snapshots` WHERE `source` = 's1'", true},
	}
	for _, tc := range allowed {
		isSnap, err := inspectProxySnapshotSelectSQL(tc.sql)
		if err != nil || isSnap != tc.isSnap {
			t.Fatalf("unexpected guard result for %q: isSnap=%v (want %v) err=%v", tc.sql, isSnap, tc.isSnap, err)
		}
	}
}

type hookSecretStore struct {
	proxy.SecretStore
	resolveWithRevCalls   atomic.Int32
	getCalls              atomic.Int32
	onResolveWithRevision func(ctx context.Context, id string) (string, secret.ValueRevision, error, bool)
	onValueRevisionInApp  func(app core.App, id string) (secret.ValueRevision, error, bool)
}

func (h *hookSecretStore) Get(ctx context.Context, id string) (*secret.Metadata, error) {
	h.getCalls.Add(1)
	return h.SecretStore.Get(ctx, id)
}

func (h *hookSecretStore) ResolveWithRevision(ctx context.Context, id string) (string, secret.ValueRevision, error) {
	h.resolveWithRevCalls.Add(1)
	if h.onResolveWithRevision != nil {
		if val, rev, err, handled := h.onResolveWithRevision(ctx, id); handled {
			return val, rev, err
		}
	}
	return h.SecretStore.ResolveWithRevision(ctx, id)
}

func (h *hookSecretStore) ValueRevisionInApp(app core.App, id string) (secret.ValueRevision, error) {
	if h.onValueRevisionInApp != nil {
		if rev, err, handled := h.onValueRevisionInApp(app, id); handled {
			return rev, err
		}
	}
	return h.SecretStore.ValueRevisionInApp(app, id)
}

// TestRefreshSourceRejectsInPlaceSecretUpdateAtCommitWithSameTimestamp 验证：
//   - 即使同一 secret ID 在提交复核屏障内原地改值、且 updated 时间戳保持同一毫秒、key_version 不变，
//     成功分支（含开启 auto_apply_subscriptions）与失败分支（含已累积 2 次失败）都必须返回 ErrConflict 且无任何副作用；
//   - 事务内读取密钥修订标记遇到真实 DB 读错误时，直接返回该错误而非误判为缺失或静默通过；
//   - 错误信息与审计日志中绝不暴露密钥明文或内部修订摘要字节。
func TestRefreshSourceRejectsInPlaceSecretUpdateAtCommitWithSameTimestamp(t *testing.T) {
	t.Parallel()

	for _, failUpstream := range []bool{false, true} {
		failUpstream := failUpstream
		name := "success_fetch_same_ms_secret_update"
		if failUpstream {
			name = "failed_fetch_same_ms_secret_update"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()

			var blockNext atomic.Bool
			fetchEntered := make(chan struct{})
			releaseFetch := make(chan struct{})
			var enterOnce sync.Once
			var statusCode atomic.Int32
			statusCode.Store(http.StatusOK)

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if blockNext.Load() {
					enterOnce.Do(func() { close(fetchEntered) })
					<-releaseFetch
				}
				if code := int(statusCode.Load()); code != http.StatusOK {
					w.WriteHeader(code)
					_, _ = w.Write([]byte("upstream down"))
					return
				}
				if strings.HasSuffix(r.URL.Path, "/v2") {
					_, _ = w.Write([]byte(buildFixtureNodesYAML(5, "-v2")))
					return
				}
				_, _ = w.Write([]byte(buildFixtureNodesYAML(4, "-v1")))
			}))
			defer srv.Close()

			h := newTestProxyHarness(t, autoApplyBaseCfg)
			ids := setupFullAutoApplyHarness(t, h, map[string]string{
				"subRev": srv.URL + "/v1",
			})
			srcID := ids["subRev"]

			// 开启自动应用，确保如果成功分支误提交会立即触发 Plan/Apply 副作用，从而被本测试捕获。
			autoOn := true
			if _, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
				AutoApplySubscriptions: &autoOn,
			}); err != nil {
				t.Fatalf("enable auto_apply_subscriptions: %v", err)
			}

			srcRecBefore, err := h.app.FindRecordById(collections.CollectionProxySources, srcID)
			if err != nil {
				t.Fatal(err)
			}
			urlSecretID := strings.TrimSpace(srcRecBefore.GetString("url_secret"))
			if urlSecretID == "" {
				t.Fatal("expected url_secret to be populated")
			}
			if failUpstream {
				srcRecBefore.Set("consecutive_failures", 2)
				if err := h.app.Save(srcRecBefore); err != nil {
					t.Fatal(err)
				}
			}

			var origUpdated string
			var origKeyVer int
			if err := h.app.DB().Select("updated", "key_version").
				From(collections.CollectionSecrets).
				Where(dbx.HashExp{"id": urlSecretID}).
				Row(&origUpdated, &origKeyVer); err != nil {
				t.Fatalf("read secret metadata: %v", err)
			}

			snapBefore := countSourceSnapshots(t, h.app, srcID)
			auditBefore := countProxyAuditActions(t, h.app, srcID, "proxy.source.refresh", "proxy.source.fetch_recovered")
			notifyBefore := h.notifier.Count()
			applyBefore := h.bridge.applyCount
			lastSnapBefore := srcRecBefore.GetString("last_success_snapshot")
			failStreakBefore := srcRecBefore.GetInt("consecutive_failures")

			if failUpstream {
				statusCode.Store(http.StatusServiceUnavailable)
			}
			blockNext.Store(true)

			errCh := make(chan error, 1)
			go func() {
				_, rErr := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", srcID)
				errCh <- rErr
			}()

			select {
			case <-fetchEntered:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for fetch barrier")
			}

			// 直接经密钥服务原地更新同一 secret ID 的密文，并将 updated 钉回与更新前逐字节相同的毫秒值。
			rotatedURL := srv.URL + "/v2?secret_sentinel=rotated-token-xyz"
			if _, err := h.secretSvc.Update(ctx, "admin1", "192.0.2.1", urlSecretID, secret.UpdateInput{
				Value: &rotatedURL,
			}); err != nil {
				t.Fatalf("in-place secret update: %v", err)
			}
			if _, err := h.app.DB().NewQuery("UPDATE secrets SET updated = {:u}, key_version = {:kv} WHERE id = {:id}").
				Bind(dbx.Params{"u": origUpdated, "kv": origKeyVer, "id": urlSecretID}).Execute(); err != nil {
				t.Fatalf("pin secret updated timestamp: %v", err)
			}

			close(releaseFetch)

			var gotErr error
			select {
			case gotErr = <-errCh:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for RefreshSource")
			}
			if !errors.Is(gotErr, proxy.ErrConflict) {
				t.Fatalf("expected ErrConflict on same-ms in-place secret value update, got %v", gotErr)
			}
			if strings.Contains(gotErr.Error(), "rotated-token-xyz") || strings.Contains(gotErr.Error(), srv.URL) {
				t.Fatalf("error message leaked secret plaintext: %v", gotErr)
			}
			if strings.Contains(h.logBuf.String(), "rotated-token-xyz") {
				t.Fatalf("log output leaked secret plaintext: %s", h.logBuf.String())
			}

			if got := countSourceSnapshots(t, h.app, srcID); got != snapBefore {
				t.Fatalf("stale refresh wrote snapshot: before=%d after=%d", snapBefore, got)
			}
			srcRecAfter, err := h.app.FindRecordById(collections.CollectionProxySources, srcID)
			if err != nil {
				t.Fatal(err)
			}
			if srcRecAfter.GetString("last_success_snapshot") != lastSnapBefore || srcRecAfter.GetInt("consecutive_failures") != failStreakBefore {
				t.Fatalf("source record mutated on conflict: snap=%q (want %q) failures=%d (want %d)",
					srcRecAfter.GetString("last_success_snapshot"), lastSnapBefore,
					srcRecAfter.GetInt("consecutive_failures"), failStreakBefore)
			}
			if got := countProxyAuditActions(t, h.app, srcID, "proxy.source.refresh", "proxy.source.fetch_recovered"); got != auditBefore {
				t.Fatalf("conflict refresh emitted audit: before=%d after=%d", auditBefore, got)
			}
			if h.notifier.Count() != notifyBefore {
				t.Fatalf("conflict refresh emitted notification: before=%d after=%d", notifyBefore, h.notifier.Count())
			}
			if h.bridge.applyCount != applyBefore {
				t.Fatalf("conflict refresh triggered auto-apply: before=%d after=%d", applyBefore, h.bridge.applyCount)
			}
		})
	}
}

func TestRefreshSourceSurfacesSecretRevisionReadErrorInTx(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(buildFixtureNodesYAML(3, "-dberr")))
	}))
	defer srv.Close()

	h := newTestProxyHarness(t, autoApplyBaseCfg)
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: t.TempDir()})
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	sentinelErr := errors.New("injected secrets table io error")
	var failNext atomic.Bool
	wrappedSecrets := &hookSecretStore{
		SecretStore: h.secretSvc,
		onValueRevisionInApp: func(_ core.App, _ string) (secret.ValueRevision, error, bool) {
			if failNext.CompareAndSwap(true, false) {
				return secret.ValueRevision{}, sentinelErr, true
			}
			return secret.ValueRevision{}, nil, false
		},
	}
	svc, err := proxy.NewService(proxy.ServiceConfig{
		App:             h.app,
		MasterKey:       mk,
		NetMgr:          newFakeProxyTestNetMgr(),
		Secrets:         wrappedSecrets,
		Audit:           h.auditSvc,
		MihomoInstances: newTestMihomoService(t, h.app),
		MihomoConfig:    h.bridge,
		UserLookup:      func(string) (string, bool, error) { return "", true, nil },
		Notifier:        h.notifier,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	src, err := svc.CreateSource(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.SourceInput{
		Name:         "rev-dberr",
		Kind:         proxy.SourceKindSubscription,
		URL:          strPtr(srv.URL + "/sub"),
		AllowPrivate: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("CreateSource: %v", err)
	}

	failNext.Store(true)
	_, rErr := svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
	if !errors.Is(rErr, sentinelErr) || errors.Is(rErr, proxy.ErrConflict) || errors.Is(rErr, proxy.ErrNotFound) {
		t.Fatalf("expected raw DB read error to surface without being misclassified, got %v", rErr)
	}
	if got := countSourceSnapshots(t, h.app, src.ID); got != 0 {
		t.Fatalf("expected 0 snapshots committed when revision read fails, got %d", got)
	}

	// 正常刷新只调用一次 ResolveWithRevision（解析与修订绑定到同一条读取），且提交复核不再调用 Get。
	wrappedSecrets.resolveWithRevCalls.Store(0)
	wrappedSecrets.getCalls.Store(0)
	okRes, err := svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
	if err != nil || okRes.Status != proxy.SnapshotStatusOK {
		t.Fatalf("expected clean refresh after transient error, got res=%+v err=%v", okRes, err)
	}
	if got := wrappedSecrets.resolveWithRevCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 ResolveWithRevision call per url_secret refresh, got %d", got)
	}
	if got := wrappedSecrets.getCalls.Load(); got != 0 {
		t.Fatalf("expected 0 secret Get calls during RefreshSource commit verification, got %d", got)
	}
}

// TestRefreshSourceCommitBoundaryAtomicSecretCheckAndErrorSemantics 完整覆盖：
//  1. 首次读取密钥（url_secret 与 headers_secret）发生暂时 DB 读取故障（非 ErrNotFound、空修订）时，
//     直接返回原始读错误而非 ErrConflict，且不写快照、不增加 consecutive_failures、不触发自动部署或通知；
//  2. 记录存在但作用域/解密失败（带非空修订）时，未变更则按普通失败落库，变更则返回 ErrConflict；
//  3. 真实缺失（secret.ErrNotFound）时，仍缺失则按普通失败落库，提交前若被重建则返回 ErrConflict；
//  4. 在阶段 2 抓取完成之后、阶段 3 RunInTransaction 入口的真实提交复核边界上原地更新同毫秒密文
//     （涵盖成功分支含 auto_apply 与失败分支），事务内原子修订校验必须全部拦截为 ErrConflict 且零副作用、无明文泄漏、审计不在写事务内。
func TestRefreshSourceCommitBoundaryAtomicSecretCheckAndErrorSemantics(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("initial_transient_read_error_not_misclassified_as_conflict", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(buildFixtureNodesYAML(2, "-initerr")))
		}))
		defer srv.Close()

		h := newTestProxyHarness(t, autoApplyBaseCfg)
		mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		transientURL := errors.New("transient secrets table busy on url read")
		transientHdr := errors.New("transient secrets table busy on headers read")
		var injectErrForID atomic.Value
		injectErrForID.Store("")
		var injectErr atomic.Value

		wrapped := &hookSecretStore{
			SecretStore: h.secretSvc,
			onResolveWithRevision: func(_ context.Context, id string) (string, secret.ValueRevision, error, bool) {
				if target, _ := injectErrForID.Load().(string); target != "" && id == target {
					injectErrForID.Store("")
					e, _ := injectErr.Load().(error)
					return "", secret.ValueRevision{}, e, true
				}
				return "", secret.ValueRevision{}, nil, false
			},
		}
		svc, err := proxy.NewService(proxy.ServiceConfig{
			App:             h.app,
			MasterKey:       mk,
			NetMgr:          newFakeProxyTestNetMgr(),
			Secrets:         wrapped,
			Audit:           h.auditSvc,
			MihomoInstances: newTestMihomoService(t, h.app),
			MihomoConfig:    h.bridge,
			UserLookup:      func(string) (string, bool, error) { return "", true, nil },
			Notifier:        h.notifier,
		})
		if err != nil {
			t.Fatal(err)
		}
		src, err := svc.CreateSource(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.SourceInput{
			Name:         "transient-init",
			Kind:         proxy.SourceKindSubscription,
			URL:          strPtr(srv.URL + "/sub"),
			Headers:      map[string]any{"X-Test": "v1"},
			AllowPrivate: boolPtr(true),
		})
		if err != nil {
			t.Fatal(err)
		}
		srcRec, err := h.app.FindRecordById(collections.CollectionProxySources, src.ID)
		if err != nil {
			t.Fatal(err)
		}
		urlSecretID := srcRec.GetString("url_secret")
		hdrSecretID := srcRec.GetString("headers_secret")

		for _, tc := range []struct {
			name string
			sid  string
			want error
		}{
			{name: "url_secret_transient_read_error", sid: urlSecretID, want: transientURL},
			{name: "headers_secret_transient_read_error", sid: hdrSecretID, want: transientHdr},
		} {
			t.Run(tc.name, func(t *testing.T) {
				snapBefore := countSourceSnapshots(t, h.app, src.ID)
				applyBefore := h.bridge.applyCount
				notifyBefore := h.notifier.Count()
				beforeRec, err := h.app.FindRecordById(collections.CollectionProxySources, src.ID)
				if err != nil {
					t.Fatal(err)
				}

				injectErr.Store(tc.want)
				injectErrForID.Store(tc.sid)

				_, rErr := svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
				if !errors.Is(rErr, tc.want) {
					t.Fatalf("expected original transient read error %v, got %v", tc.want, rErr)
				}
				if errors.Is(rErr, proxy.ErrConflict) || errors.Is(rErr, proxy.ErrNotFound) {
					t.Fatalf("transient read error must not be misclassified as conflict/not-found: %v", rErr)
				}
				if got := countSourceSnapshots(t, h.app, src.ID); got != snapBefore {
					t.Fatalf("transient read error must not write snapshot: before=%d after=%d", snapBefore, got)
				}
				afterRec, err := h.app.FindRecordById(collections.CollectionProxySources, src.ID)
				if err != nil {
					t.Fatal(err)
				}
				if afterRec.GetInt("consecutive_failures") != beforeRec.GetInt("consecutive_failures") ||
					afterRec.GetString("last_error") != beforeRec.GetString("last_error") ||
					afterRec.GetString("last_success_snapshot") != beforeRec.GetString("last_success_snapshot") {
					t.Fatalf("transient read error mutated source state: before=(fail=%d err=%q snap=%q) after=(fail=%d err=%q snap=%q)",
						beforeRec.GetInt("consecutive_failures"), beforeRec.GetString("last_error"), beforeRec.GetString("last_success_snapshot"),
						afterRec.GetInt("consecutive_failures"), afterRec.GetString("last_error"), afterRec.GetString("last_success_snapshot"))
				}
				if h.bridge.applyCount != applyBefore || h.notifier.Count() != notifyBefore {
					t.Fatalf("transient read error triggered deploy/notify side effects")
				}
			})
		}
	})

	t.Run("existing_decrypt_error_and_true_missing_semantics", func(t *testing.T) {
		h := newTestProxyHarness(t, autoApplyBaseCfg)
		mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		var mode atomic.Value
		mode.Store("normal")

		wrapped := &hookSecretStore{
			SecretStore: h.secretSvc,
			onResolveWithRevision: func(rCtx context.Context, id string) (string, secret.ValueRevision, error, bool) {
				m, _ := mode.Load().(string)
				switch m {
				case "decrypt_with_rev":
					_, rev, _ := h.secretSvc.ResolveWithRevision(rCtx, id)
					return "", rev, secret.ErrDecryptFailed, true
				case "missing":
					return "", secret.ValueRevision{}, secret.ErrNotFound, true
				default:
					return "", secret.ValueRevision{}, nil, false
				}
			},
			onValueRevisionInApp: func(app core.App, id string) (secret.ValueRevision, error, bool) {
				if m, _ := mode.Load().(string); m == "missing" {
					return secret.ValueRevision{}, secret.ErrNotFound, true
				}
				return secret.ValueRevision{}, nil, false
			},
		}
		svc, err := proxy.NewService(proxy.ServiceConfig{
			App:             h.app,
			MasterKey:       mk,
			NetMgr:          newFakeProxyTestNetMgr(),
			Secrets:         wrapped,
			Audit:           h.auditSvc,
			MihomoInstances: newTestMihomoService(t, h.app),
			MihomoConfig:    h.bridge,
			UserLookup:      func(string) (string, bool, error) { return "", true, nil },
			Notifier:        h.notifier,
		})
		if err != nil {
			t.Fatal(err)
		}
		src, err := svc.CreateSource(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.SourceInput{
			Name:         "decrypt-missing",
			Kind:         proxy.SourceKindSubscription,
			URL:          strPtr("https://198.51.100.10/sub"),
			AllowPrivate: boolPtr(true),
		})
		if err != nil {
			t.Fatal(err)
		}
		srcRec, err := h.app.FindRecordById(collections.CollectionProxySources, src.ID)
		if err != nil {
			t.Fatal(err)
		}
		urlSecretID := srcRec.GetString("url_secret")

		// (a) 存在记录且解密失败（带非空修订）且提交前未修改 -> 按普通失败落库（consecutive_failures == 1）。
		mode.Store("decrypt_with_rev")
		resFail, err := svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
		if err != nil || resFail.Status != proxy.SnapshotStatusFailed {
			t.Fatalf("expected normal failed snapshot on unchanged decrypt error, res=%+v err=%v", resFail, err)
		}
		rec1, _ := h.app.FindRecordById(collections.CollectionProxySources, src.ID)
		if rec1.GetInt("consecutive_failures") != 1 {
			t.Fatalf("expected consecutive_failures=1, got %d", rec1.GetInt("consecutive_failures"))
		}

		// (b) 存在记录且解密失败，但提交事务前原地更新修复了密钥 -> 返回 ErrConflict，不增加失败计数。
		svc.SetBeforeRefreshCommitTxForTest(func() {
			svc.SetBeforeRefreshCommitTxForTest(nil)
			newURL := "https://198.51.100.20/repaired"
			if _, uErr := h.secretSvc.Update(ctx, "admin1", "192.0.2.1", urlSecretID, secret.UpdateInput{Value: &newURL}); uErr != nil {
				t.Errorf("update secret at commit boundary: %v", uErr)
			}
		})
		_, conflictErr := svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
		if !errors.Is(conflictErr, proxy.ErrConflict) {
			t.Fatalf("expected ErrConflict when decrypt-failed secret updated before commit, got %v", conflictErr)
		}
		rec2, _ := h.app.FindRecordById(collections.CollectionProxySources, src.ID)
		if rec2.GetInt("consecutive_failures") != 1 {
			t.Fatalf("conflict must not increment consecutive_failures, got %d", rec2.GetInt("consecutive_failures"))
		}

		// (c) 真实缺失（ErrNotFound）且提交事务内仍缺失 -> 按普通失败落库（consecutive_failures == 2）。
		mode.Store("missing")
		resMiss, err := svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
		if err != nil || resMiss.Status != proxy.SnapshotStatusFailed {
			t.Fatalf("expected normal failed snapshot when secret remains missing, res=%+v err=%v", resMiss, err)
		}
		rec3, _ := h.app.FindRecordById(collections.CollectionProxySources, src.ID)
		if rec3.GetInt("consecutive_failures") != 2 {
			t.Fatalf("expected consecutive_failures=2 after missing secret failure, got %d", rec3.GetInt("consecutive_failures"))
		}

		// (d) 初读缺失，但提交事务内密钥已重新存在 -> 返回 ErrConflict，不增加失败计数。
		svc.SetBeforeRefreshCommitTxForTest(func() {
			svc.SetBeforeRefreshCommitTxForTest(nil)
			mode.Store("normal") // 模拟事务内重新可见真实存在的密钥修订
		})
		_, recreateConflict := svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
		if !errors.Is(recreateConflict, proxy.ErrConflict) {
			t.Fatalf("expected ErrConflict when missing secret reappears before commit, got %v", recreateConflict)
		}
		rec4, _ := h.app.FindRecordById(collections.CollectionProxySources, src.ID)
		if rec4.GetInt("consecutive_failures") != 2 {
			t.Fatalf("reappear conflict must not increment consecutive_failures, got %d", rec4.GetInt("consecutive_failures"))
		}
	})

	t.Run("commit_tx_boundary_same_ms_secret_update_rejected_for_success_and_failure", func(t *testing.T) {
		for _, failUpstream := range []bool{false, true} {
			failUpstream := failUpstream
			subName := "success_branch"
			if failUpstream {
				subName = "failure_branch"
			}
			t.Run(subName, func(t *testing.T) {
				var statusCode atomic.Int32
				statusCode.Store(http.StatusOK)
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					if code := int(statusCode.Load()); code != http.StatusOK {
						w.WriteHeader(code)
						_, _ = w.Write([]byte("upstream down"))
						return
					}
					_, _ = w.Write([]byte(buildFixtureNodesYAML(2, "-boundary")))
				}))
				defer srv.Close()

				h := newTestProxyHarness(t, autoApplyBaseCfg)
				ids := setupFullAutoApplyHarness(t, h, map[string]string{
					"commitBoundary": srv.URL + "/v1?token=boundary-v1",
				})
				srcID := ids["commitBoundary"]
				autoOn := true
				if _, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
					AutoApplySubscriptions: &autoOn,
				}); err != nil {
					t.Fatalf("enable auto_apply: %v", err)
				}
				srcBefore, err := h.app.FindRecordById(collections.CollectionProxySources, srcID)
				if err != nil {
					t.Fatal(err)
				}
				urlSecretID := srcBefore.GetString("url_secret")
				var origUpdated string
				var origKeyVer int
				if err := h.app.DB().Select("updated", "key_version").
					From(collections.CollectionSecrets).
					Where(dbx.HashExp{"id": urlSecretID}).
					Row(&origUpdated, &origKeyVer); err != nil {
					t.Fatal(err)
				}

				snapBefore := countSourceSnapshots(t, h.app, srcID)
				applyBefore := h.bridge.applyCount
				notifyBefore := h.notifier.Count()
				resolveAuditsBefore := countProxyAuditActions(t, h.app, urlSecretID, "secret.resolve")
				if failUpstream {
					statusCode.Store(http.StatusServiceUnavailable)
				}

				// 在阶段 2 抓取完成之后、阶段 3 RunInTransaction 入口正前方执行同毫秒原地密文更新：
				// 若实现依赖事务外预解析/元数据对比，此边界会漏检并提交过期快照；事务内原子修订校验必返 ErrConflict。
				h.svc.SetBeforeRefreshCommitTxForTest(func() {
					h.svc.SetBeforeRefreshCommitTxForTest(nil)
					rotated := srv.URL + "/v2?token=boundary-rotated-secret-val"
					if _, uErr := h.secretSvc.Update(ctx, "admin1", "192.0.2.1", urlSecretID, secret.UpdateInput{
						Value: &rotated,
					}); uErr != nil {
						t.Errorf("in-place secret update at commit boundary: %v", uErr)
						return
					}
					if _, pErr := h.app.DB().NewQuery("UPDATE secrets SET updated = {:u}, key_version = {:kv} WHERE id = {:id}").
						Bind(dbx.Params{"u": origUpdated, "kv": origKeyVer, "id": urlSecretID}).Execute(); pErr != nil {
						t.Errorf("pin secret updated timestamp: %v", pErr)
					}
				})

				_, rErr := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", srcID)
				if !errors.Is(rErr, proxy.ErrConflict) {
					t.Fatalf("expected ErrConflict at commit tx boundary, got %v", rErr)
				}
				if strings.Contains(rErr.Error(), "boundary-rotated-secret-val") || strings.Contains(h.logBuf.String(), "boundary-rotated-secret-val") {
					t.Fatalf("secret plaintext leaked in error or logs")
				}
				if got := countSourceSnapshots(t, h.app, srcID); got != snapBefore {
					t.Fatalf("stale refresh wrote snapshot across commit boundary: before=%d after=%d", snapBefore, got)
				}
				srcAfter, err := h.app.FindRecordById(collections.CollectionProxySources, srcID)
				if err != nil {
					t.Fatal(err)
				}
				if srcAfter.GetString("last_success_snapshot") != srcBefore.GetString("last_success_snapshot") ||
					srcAfter.GetInt("consecutive_failures") != srcBefore.GetInt("consecutive_failures") {
					t.Fatalf("source record mutated across commit boundary")
				}
				if h.bridge.applyCount != applyBefore || h.notifier.Count() != notifyBefore {
					t.Fatalf("commit-boundary conflict triggered deploy/notify side effects")
				}
				// 整个刷新过程仅发生 1 次事务外 secret.resolve 审计（提交事务内纯只读校验不写审计）。
				if got := countProxyAuditActions(t, h.app, urlSecretID, "secret.resolve") - resolveAuditsBefore; got != 1 {
					t.Fatalf("expected exactly 1 out-of-tx secret.resolve audit per refresh, got %d", got)
				}
			})
		}
	})
}

type hookFindSourceApp struct {
	core.App
	onFindRecordById func(collectionNameOrId any, recordId string) (*core.Record, error, bool)
}

func (a *hookFindSourceApp) FindRecordById(collectionNameOrId any, recordId string, optFilters ...func(q *dbx.SelectQuery) error) (*core.Record, error) {
	if a.onFindRecordById != nil {
		if rec, err, handled := a.onFindRecordById(collectionNameOrId, recordId); handled {
			return rec, err
		}
	}
	return a.App.FindRecordById(collectionNameOrId, recordId, optFilters...)
}

// TestRefreshSourceInitialLoadDistinguishesDBErrorFromMissing 验证订阅刷新首次读取来源记录时：
//   - 仅在确认无记录（sql.ErrNoRows）时映射为 ErrNotFound / HTTP 404；
//   - 数据库临时查询故障必须保留原始错误诊断链且不得误判为 404，不得执行抓取、快照、失败累加或部署，
//     且日志与响应中不得泄露敏感凭据。
func TestRefreshSourceInitialLoadDistinguishesDBErrorFromMissing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var fetchHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetchHits.Add(1)
		_, _ = w.Write([]byte(buildFixtureNodesYAML(2, "-init-load")))
	}))
	defer srv.Close()

	h := newTestProxyHarness(t, autoApplyBaseCfg)
	const secretToken = "init-load-secret-token-9988"
	ids := setupFullAutoApplyHarness(t, h, map[string]string{
		"initLoadSrc": srv.URL + "/sub?token=" + secretToken,
	})
	srcID := ids["initLoadSrc"]

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}

	syntheticDBErr := errors.New("synthetic sqlite busy on initial source read")
	var injectErr atomic.Pointer[error]
	wrappedApp := &hookFindSourceApp{
		App: h.app,
		onFindRecordById: func(collectionNameOrId any, recordId string) (*core.Record, error, bool) {
			if col, ok := collectionNameOrId.(string); ok && col == collections.CollectionProxySources && recordId == srcID {
				if errPtr := injectErr.Load(); errPtr != nil && *errPtr != nil {
					return nil, *errPtr, true
				}
			}
			return nil, nil, false
		},
	}

	svc, err := proxy.NewService(proxy.ServiceConfig{
		App:             wrappedApp,
		MasterKey:       mk,
		NetMgr:          newFakeProxyTestNetMgr(),
		Secrets:         h.secretSvc,
		Audit:           h.auditSvc,
		MihomoInstances: newTestMihomoService(t, h.app),
		MihomoConfig:    h.bridge,
		UserLookup:      func(string) (string, bool, error) { return "", true, nil },
		Notifier:        h.notifier,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 构建带真实鉴权的 HTTP 路由，同步验证服务层错误分类与 HTTP 状态码（404 vs 500）。
	usersCol, err := h.app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatal(err)
	}
	adminRec := core.NewRecord(usersCol)
	adminRec.SetEmail("init-load-admin@example.com")
	adminRec.SetPassword("StrongPass123!")
	adminRec.Set("role", "admin")
	if err := h.app.Save(adminRec); err != nil {
		t.Fatal(err)
	}
	adminTok, err := adminRec.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}
	router, err := apis.NewRouter(h.app)
	if err != nil {
		t.Fatal(err)
	}
	svc.RegisterRoutes(&core.ServeEvent{App: h.app, Router: router})
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	// 1. 真实缺失来源 -> ErrNotFound / HTTP 404，零抓取。
	fetchBefore := fetchHits.Load()
	if _, err := svc.RefreshSource(ctx, "admin1", "192.0.2.1", "nonexistent-source-id"); !errors.Is(err, proxy.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for truly missing source, got %v", err)
	}
	req404 := httptest.NewRequest(http.MethodPost, "/api/proxy/sources/nonexistent-source-id/refresh", nil)
	req404.Header.Set("Authorization", "Bearer "+adminTok)
	rec404 := httptest.NewRecorder()
	mux.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected HTTP 404 for truly missing source, got %d body=%s", rec404.Code, rec404.Body.String())
	}
	if fetchHits.Load() != fetchBefore {
		t.Fatalf("missing source must not fetch upstream")
	}

	// 2. 首次来源读取遭遇合成 DB 查询错误 -> 保留原始错误且绝非 ErrNotFound，HTTP 返回 500，无抓取/快照/失败计数/部署副作用，且不泄露敏感值。
	snapBefore := countSourceSnapshots(t, h.app, srcID)
	applyBefore := h.bridge.applyCount
	notifyBefore := h.notifier.Count()
	recBefore, err := h.app.FindRecordById(collections.CollectionProxySources, srcID)
	if err != nil {
		t.Fatal(err)
	}

	injectErr.Store(&syntheticDBErr)
	defer injectErr.Store(nil)

	res, rErr := svc.RefreshSource(ctx, "admin1", "192.0.2.1", srcID)
	if res != nil {
		t.Fatalf("expected nil RefreshResult on initial DB read error, got %+v", res)
	}
	if !errors.Is(rErr, syntheticDBErr) {
		t.Fatalf("expected original DB read error wrapped, got %v", rErr)
	}
	if errors.Is(rErr, proxy.ErrNotFound) {
		t.Fatalf("initial DB read error must not be mapped to ErrNotFound: %v", rErr)
	}
	if strings.Contains(rErr.Error(), secretToken) || strings.Contains(h.logBuf.String(), secretToken) {
		t.Fatalf("sensitive token leaked in error or logs")
	}

	req500 := httptest.NewRequest(http.MethodPost, "/api/proxy/sources/"+srcID+"/refresh", nil)
	req500.Header.Set("Authorization", "Bearer "+adminTok)
	rec500 := httptest.NewRecorder()
	mux.ServeHTTP(rec500, req500)
	if rec500.Code != http.StatusInternalServerError {
		t.Fatalf("expected HTTP 500 for initial DB read error, got %d body=%s", rec500.Code, rec500.Body.String())
	}
	if strings.Contains(rec500.Body.String(), secretToken) || strings.Contains(rec500.Body.String(), syntheticDBErr.Error()) {
		t.Fatalf("HTTP 500 body leaked internal error or secret: %s", rec500.Body.String())
	}

	if fetchHits.Load() != fetchBefore {
		t.Fatalf("initial DB read error must not call fetcher: before=%d after=%d", fetchBefore, fetchHits.Load())
	}
	if got := countSourceSnapshots(t, h.app, srcID); got != snapBefore {
		t.Fatalf("initial DB read error must not create snapshot: before=%d after=%d", snapBefore, got)
	}
	recAfter, err := h.app.FindRecordById(collections.CollectionProxySources, srcID)
	if err != nil {
		t.Fatal(err)
	}
	if recAfter.GetInt("consecutive_failures") != recBefore.GetInt("consecutive_failures") ||
		recAfter.GetString("last_error") != recBefore.GetString("last_error") ||
		recAfter.GetString("last_success_snapshot") != recBefore.GetString("last_success_snapshot") {
		t.Fatalf("initial DB read error mutated source state")
	}
	if h.bridge.applyCount != applyBefore || h.notifier.Count() != notifyBefore {
		t.Fatalf("initial DB read error triggered deploy or notify side effects")
	}
}
