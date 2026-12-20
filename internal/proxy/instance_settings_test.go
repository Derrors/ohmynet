package proxy_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/proxy"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const instanceSettingsTestBaseYAML = `mixed-port: 7890
proxies:
  - name: Node-1
    type: ss
    server: 198.51.100.1
    port: 443
    cipher: aes-128-gcm
    password: secret-node-password
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - Node-1
      - DIRECT
rules:
  - MATCH,PROXY
`

func setupInstanceSettingsTest(t *testing.T) (*testProxyHarness, *mihomo.Service) {
	t.Helper()
	h := newTestProxyHarness(t, instanceSettingsTestBaseYAML)
	mihomoSvc := newTestMihomoService(t, h.app)
	mihomoSvc.RegisterHooks(mihomo.InstanceHooks{
		OnInstanceUpdatedInTx: h.svc.OnMihomoInstanceUpdatedInTx,
		OnInstanceUpdated:     h.svc.OnMihomoInstanceUpdated,
		OnInstanceChanged:     h.svc.OnMihomoInstanceChanged,
	})
	return h, mihomoSvc
}

func importAndEnableFull(t *testing.T, h *testProxyHarness) {
	t.Helper()
	ctx := context.Background()
	imp, err := h.svc.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
	if err != nil {
		t.Fatalf("ImportInstanceConfig: %v", err)
	}
	if !imp.RoundTripOK {
		t.Fatalf("expected RoundTripOK=true, diffs=%+v", imp.Report.RoundTrip.DisallowedDiffs)
	}
	if _, err := h.svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ProxyModeFull); err != nil {
		t.Fatalf("SwitchProxyMode(full): %v", err)
	}
}

// TestProxyInstanceSettingsDefaultsAndSerializedFirstCreate 验证：
// 1. proxy_instance_settings 记录不存在时按默认值（off、false、空）返回；
// 2. 多个并发首次写入经由 proxy.instanceLock 与 SQLite 单写事务串行收敛，不报错也不丢更新。
func TestProxyInstanceSettingsDefaultsAndSerializedFirstCreate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, _ := setupInstanceSettingsTest(t)

	// 初始无 proxy_instance_settings 记录，GetInstanceStatus 返回默认值。
	if rec, err := h.app.FindFirstRecordByData(collections.CollectionProxyInstanceSettings, "instance", h.instanceID); err == nil && rec != nil {
		t.Fatalf("expected no proxy_instance_settings row initially, got %s", rec.Id)
	}
	st, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("GetInstanceStatus: %v", err)
	}
	if st.ProxyMode != proxy.ProxyModeOff || st.AutoApplySubscriptions || st.SpeedtestURL != "" || st.LastProxyApplySHA256 != "" {
		t.Fatalf("unexpected default status: %+v", st)
	}

	// 并发首次写入 speedtest_url 与关闭 auto_apply_subscriptions（两者同时触发首次创建）。
	url1 := "http://example.com/probe-a"
	autoOff := false
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var in proxy.InstanceSettingsInput
			if idx%2 == 0 {
				in.SpeedtestURL = &url1
			} else {
				in.AutoApplySubscriptions = &autoOff
			}
			_, wErr := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, in)
			if wErr != nil {
				errs <- wErr
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent first create failed: %v", e)
	}

	stAfter, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("GetInstanceStatus after concurrent first create: %v", err)
	}
	if stAfter.SpeedtestURL != url1 {
		t.Fatalf("speedtest_url = %q, want %q", stAfter.SpeedtestURL, url1)
	}
}

// TestApplyInstanceSettingsConcurrentWithAutoApplyAndModeSwitch 使用确定性锁竞争钩子验证：
// ApplyInstanceSettings 与 SwitchProxyMode 持实例锁串行化整个读改写过程（不依赖任何 sleep 或超时阈值）；
// 去掉实例锁时，并发模式切换会抢先落库导致设置更新失败并丢失 speedtest_url。
func TestApplyInstanceSettingsConcurrentWithAutoApplyAndModeSwitch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("speedtest_url_concurrent_with_auto_apply_subscriptions", func(t *testing.T) {
		h, _ := setupInstanceSettingsTest(t)
		importAndEnableFull(t, h)

		entered := make(chan struct{})
		release := make(chan struct{})
		contended := make(chan struct{})
		var fired, contendedOnce atomic.Bool
		h.svc.SetBeforeApplySettingsTxHookForTest(func(instID string) {
			if instID == h.instanceID && fired.CompareAndSwap(false, true) {
				close(entered)
				<-release
			}
		})
		defer h.svc.SetBeforeApplySettingsTxHookForTest(nil)
		h.svc.SetOnInstanceLockContendedHookForTest(func(instID string) {
			if instID == h.instanceID && contendedOnce.CompareAndSwap(false, true) {
				close(contended)
			}
		})
		defer h.svc.SetOnInstanceLockContendedHookForTest(nil)

		wantURL := "http://example.com/speed-concurrent"
		autoOn := true

		g1Done := make(chan error, 1)
		go func() {
			_, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
				SpeedtestURL: &wantURL,
			})
			g1Done <- err
		}()

		<-entered
		// goroutine 1 已持实例锁并停在事务写入前；启动 goroutine 2 开启 auto_apply_subscriptions，
		// 必须确定性观察到 goroutine 2 进入实例锁阻塞等待（而非抢先完成）。
		g2Done := make(chan error, 1)
		go func() {
			_, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
				AutoApplySubscriptions: &autoOn,
			})
			g2Done <- err
		}()

		select {
		case <-contended:
		case err := <-g2Done:
			close(release)
			<-g1Done
			t.Fatalf("expected concurrent ApplyInstanceSettings to contend on instance lock, finished early with err=%v", err)
		}

		close(release)
		if err := <-g1Done; err != nil {
			t.Fatalf("goroutine 1 failed: %v", err)
		}
		if err := <-g2Done; err != nil {
			t.Fatalf("goroutine 2 failed: %v", err)
		}

		st, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if st.SpeedtestURL != wantURL || !st.AutoApplySubscriptions {
			t.Fatalf("lost update detected: speedtest_url=%q auto_apply_subscriptions=%v", st.SpeedtestURL, st.AutoApplySubscriptions)
		}
	})

	t.Run("speedtest_url_and_auto_apply_concurrent_with_switch_proxy_mode_off", func(t *testing.T) {
		h, _ := setupInstanceSettingsTest(t)
		importAndEnableFull(t, h)

		entered := make(chan struct{})
		release := make(chan struct{})
		contended := make(chan struct{})
		var fired, contendedOnce atomic.Bool
		h.svc.SetBeforeApplySettingsTxHookForTest(func(instID string) {
			if instID == h.instanceID && fired.CompareAndSwap(false, true) {
				close(entered)
				<-release
			}
		})
		defer h.svc.SetBeforeApplySettingsTxHookForTest(nil)
		h.svc.SetOnInstanceLockContendedHookForTest(func(instID string) {
			if instID == h.instanceID && contendedOnce.CompareAndSwap(false, true) {
				close(contended)
			}
		})
		defer h.svc.SetOnInstanceLockContendedHookForTest(nil)

		wantURL := "http://example.com/speed-before-off"
		autoOn := true
		g1Done := make(chan error, 1)
		go func() {
			_, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
				SpeedtestURL:           &wantURL,
				AutoApplySubscriptions: &autoOn,
			})
			g1Done <- err
		}()

		<-entered
		g2Done := make(chan error, 1)
		go func() {
			_, err := h.svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ProxyModeOff)
			g2Done <- err
		}()

		// 有实例锁时 SwitchProxyMode(off) 必须先阻塞等待 g1 写完 speedtest_url；
		// 若去掉实例锁，SwitchProxyMode(off) 会抢先提交导致 g1 报 ErrReadOnlyMode 并丢失 speedtest_url。
		bypassed := false
		select {
		case <-contended:
		case err := <-g2Done:
			bypassed = true
			close(release)
			g1Err := <-g1Done
			stAfter, _ := h.svc.GetInstanceStatus(ctx, h.instanceID)
			t.Fatalf("SwitchProxyMode bypassed instance lock (g2Err=%v, g1Err=%v, speedtest_url=%q — lost update)", err, g1Err, stAfter.SpeedtestURL)
		}
		_ = bypassed

		close(release)
		if err := <-g1Done; err != nil {
			t.Fatalf("ApplyInstanceSettings failed: %v", err)
		}
		if err := <-g2Done; err != nil {
			t.Fatalf("SwitchProxyMode(off) failed: %v", err)
		}

		st, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if st.ProxyMode != proxy.ProxyModeOff || st.AutoApplySubscriptions || st.SpeedtestURL != wantURL {
			t.Fatalf("lost update or inconsistent status after concurrent settings + mode off: %+v", st)
		}
	})
}

// TestApplyInstanceSettingsConcurrentWithMihomoUpdateReset 使用确定性同步钩子验证：
// 当 ApplyInstanceSettings 持有 proxy 实例锁但尚未进入写事务时，mihomo.UpdateInstance 触发同事务复位：
// 1. 事务内钩子不获取 proxy 实例锁，因此不会发生死锁；
// 2. ApplyInstanceSettings 进入事务重读后，绝不覆盖复位结果。
func TestApplyInstanceSettingsConcurrentWithMihomoUpdateReset(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("auto_apply_rejected_when_reset_commits_first", func(t *testing.T) {
		h, mihomoSvc := setupInstanceSettingsTest(t)
		importAndEnableFull(t, h)

		entered := make(chan struct{})
		release := make(chan struct{})
		var fired atomic.Bool
		h.svc.SetBeforeApplySettingsTxHookForTest(func(instID string) {
			if instID == h.instanceID && fired.CompareAndSwap(false, true) {
				close(entered)
				<-release
			}
		})
		defer h.svc.SetBeforeApplySettingsTxHookForTest(nil)

		autoOn := true
		g1Done := make(chan error, 1)
		go func() {
			_, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
				AutoApplySubscriptions: &autoOn,
			})
			g1Done <- err
		}()

		<-entered
		// 在 ApplyInstanceSettings 持有 proxy 实例锁期间，并发关闭 manage_config；必须不死锁且立即提交复位。
		manageOff := false
		resetDone := make(chan error, 1)
		go func() {
			_, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
				Name:         "test-mihomo",
				ManageConfig: &manageOff,
			})
			resetDone <- err
		}()

		select {
		case err := <-resetDone:
			if err != nil {
				t.Fatalf("UpdateInstance(manage_config=false) failed: %v", err)
			}
		case <-time.After(3 * time.Second):
			close(release)
			t.Fatal("deadlock detected: UpdateInstance blocked on proxy instance lock")
		}

		close(release)
		err := <-g1Done
		if !errors.Is(err, proxy.ErrReadOnlyMode) {
			t.Fatalf("expected ErrReadOnlyMode after concurrent reset, got: %v", err)
		}

		st, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if st.ProxyMode != proxy.ProxyModeOff || st.AutoApplySubscriptions || st.ManageConfig {
			t.Fatalf("reset was overwritten: %+v", st)
		}
	})

	t.Run("speedtest_url_update_does_not_overwrite_path_change_reset", func(t *testing.T) {
		h, mihomoSvc := setupInstanceSettingsTest(t)
		importAndEnableFull(t, h)
		autoOn := true
		if _, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
			AutoApplySubscriptions: &autoOn,
		}); err != nil {
			t.Fatal(err)
		}

		entered := make(chan struct{})
		release := make(chan struct{})
		var fired atomic.Bool
		h.svc.SetBeforeApplySettingsTxHookForTest(func(instID string) {
			if instID == h.instanceID && fired.CompareAndSwap(false, true) {
				close(entered)
				<-release
			}
		})
		defer h.svc.SetBeforeApplySettingsTxHookForTest(nil)

		wantURL := "http://example.com/keep-reset-intact"
		g1Done := make(chan error, 1)
		go func() {
			_, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
				SpeedtestURL: &wantURL,
			})
			g1Done <- err
		}()

		<-entered
		newCfgPath := filepath.Join(t.TempDir(), "other-config.yaml")
		if err := os.WriteFile(newCfgPath, []byte(instanceSettingsTestBaseYAML), 0o640); err != nil {
			t.Fatal(err)
		}
		// 事务内复位不持 proxy 实例锁，会立即提交；提交后 OnMihomoInstanceUpdated 需获取 proxy 实例锁清理孤儿密钥。
		resetTxCommitted := make(chan struct{})
		var txHookFired atomic.Bool
		h.app.OnRecordAfterUpdateSuccess(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
			if e.Record != nil && e.Record.Id == h.instanceID && txHookFired.CompareAndSwap(false, true) {
				close(resetTxCommitted)
			}
			return e.Next()
		})
		resetDone := make(chan error, 1)
		go func() {
			_, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
				Name:       "test-mihomo",
				ConfigPath: mihomo.OptionalString{Set: true, Value: newCfgPath},
			})
			resetDone <- err
		}()

		select {
		case <-resetTxCommitted:
		case <-time.After(3 * time.Second):
			close(release)
			t.Fatal("deadlock detected: UpdateInstance(config_path) tx blocked on proxy instance lock")
		}

		close(release)
		if err := <-g1Done; err != nil {
			t.Fatalf("ApplyInstanceSettings(speedtest_url) failed: %v", err)
		}
		select {
		case err := <-resetDone:
			if err != nil {
				t.Fatalf("UpdateInstance(config_path) failed: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for UpdateInstance(config_path) post-commit hook to finish")
		}

		st, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if st.ProxyMode != proxy.ProxyModeOff || st.AutoApplySubscriptions || st.LastProxyApplySHA256 != "" || st.LatestRoundTripOK {
			t.Fatalf("path-change reset fields were overwritten: %+v", st)
		}
		if st.SpeedtestURL != wantURL {
			t.Fatalf("speedtest_url = %q, want %q", st.SpeedtestURL, wantURL)
		}
		settingsRec, err := h.app.FindFirstRecordByData(collections.CollectionProxyInstanceSettings, "instance", h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if layout := settingsRec.GetString("import_layout"); layout != "" && layout != "null" {
			t.Fatalf("expected import_layout cleared, got %q", layout)
		}
	})
}

// TestMihomoUpdateInTxResetAndRollback 验证修改 config_path/reload_path 与关闭 manage_config 的各项复位，
// 以及事务内复位失败时整个 mihomo_instances 更新回滚。
func TestMihomoUpdateInTxResetAndRollback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("reload_path_change_resets_all_fields_atomically", func(t *testing.T) {
		h, mihomoSvc := setupInstanceSettingsTest(t)
		importAndEnableFull(t, h)
		autoOn := true
		wantURL := "http://example.com/204"
		if _, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
			AutoApplySubscriptions: &autoOn,
			SpeedtestURL:           &wantURL,
		}); err != nil {
			t.Fatal(err)
		}
		prev, err := h.svc.PreviewApply(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, prev.PlanID); err != nil {
			t.Fatal(err)
		}

		if _, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
			Name:       "test-mihomo",
			ReloadPath: mihomo.OptionalString{Set: true, Value: "/etc/mihomo/reloaded.yaml"},
		}); err != nil {
			t.Fatalf("UpdateInstance(reload_path): %v", err)
		}

		st, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if st.ProxyMode != proxy.ProxyModeOff || st.AutoApplySubscriptions || st.LastProxyApplySHA256 != "" || st.LatestRoundTripOK {
			t.Fatalf("expected full reset after reload_path change, got %+v", st)
		}
		if st.SpeedtestURL != wantURL {
			t.Fatalf("expected speedtest_url preserved across reload_path reset, got %q", st.SpeedtestURL)
		}
		settingsRec, err := h.app.FindFirstRecordByData(collections.CollectionProxyInstanceSettings, "instance", h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if raw := settingsRec.GetString("import_layout"); raw != "" && raw != "null" {
			t.Fatalf("expected import_layout cleared, got %q", raw)
		}
		if raw := settingsRec.GetString("last_apply_state"); raw != "" && raw != "null" {
			t.Fatalf("expected last_apply_state cleared, got %q", raw)
		}
	})

	t.Run("hook_error_rolls_back_instance_and_settings_together", func(t *testing.T) {
		h, mihomoSvc := setupInstanceSettingsTest(t)
		importAndEnableFull(t, h)
		autoOn := true
		if _, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
			AutoApplySubscriptions: &autoOn,
		}); err != nil {
			t.Fatal(err)
		}

		// 在 proxy_imports 保存失败时，整个 UpdateInstance 事务（包含 mihomo_instances 与 proxy_instance_settings）必须全部回滚。
		injectErr := errors.New("injected proxy_imports save error")
		var failOnce atomic.Bool
		failOnce.Store(true)
		h.app.OnRecordUpdate(collections.CollectionProxyImports).BindFunc(func(ev *core.RecordEvent) error {
			if failOnce.Load() {
				return injectErr
			}
			return ev.Next()
		})

		newPath := filepath.Join(t.TempDir(), "should-rollback.yaml")
		_, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
			Name:       "test-mihomo",
			ConfigPath: mihomo.OptionalString{Set: true, Value: newPath},
		})
		if !errors.Is(err, injectErr) {
			t.Fatalf("expected injected error, got: %v", err)
		}
		failOnce.Store(false)

		instAfter, err := mihomoSvc.GetInstance(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if instAfter.ConfigPath != h.configPath {
			t.Fatalf("expected config_path rolled back to %q, got %q", h.configPath, instAfter.ConfigPath)
		}
		st, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if st.ProxyMode != proxy.ProxyModeFull || !st.AutoApplySubscriptions || !st.LatestRoundTripOK {
			t.Fatalf("expected proxy settings and import validity rolled back, got %+v", st)
		}
	})
}

// TestAdvanceProxyApplySHAConcurrentWithMihomoReset 验证 CAS 推进语义：
// AdvanceProxyApplySHA 在进入事务前遇到并发路径变更复位（last_apply_sha256 变空且 proxy_mode=off）时，
// 绝不把空状态覆写为推进后的新哈希。
func TestAdvanceProxyApplySHAConcurrentWithMihomoReset(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, mihomoSvc := setupInstanceSettingsTest(t)
	importAndEnableFull(t, h)

	stBefore, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	beforeSHA := stBefore.LastProxyApplySHA256
	if beforeSHA == "" {
		t.Fatal("expected non-empty last_apply_sha256 after switching to full")
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var fired atomic.Bool
	h.svc.SetBeforeAdvanceApplySHAHookForTest(func(instID string) {
		if instID == h.instanceID && fired.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
	})
	defer h.svc.SetBeforeAdvanceApplySHAHookForTest(nil)

	advDone := make(chan error, 1)
	go func() {
		advDone <- h.svc.AdvanceProxyApplySHA(ctx, h.instanceID, beforeSHA, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
	}()

	<-entered
	// 并发修改 config_path 触发复位，清空 last_apply_sha256 并将 proxy_mode 置为 off。
	if _, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
		Name:       "test-mihomo",
		ConfigPath: mihomo.OptionalString{Set: true, Value: filepath.Join(t.TempDir(), "reset.yaml")},
	}); err != nil {
		t.Fatalf("UpdateInstance(config_path): %v", err)
	}

	close(release)
	if err := <-advDone; err != nil {
		t.Fatalf("AdvanceProxyApplySHA returned unexpected error: %v", err)
	}

	stAfter, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if stAfter.ProxyMode != proxy.ProxyModeOff || stAfter.LastProxyApplySHA256 != "" {
		t.Fatalf("AdvanceProxyApplySHA overwrote reset state: %+v", stAfter)
	}
}

// TestImportRoundTripSaveDoesNotClobberConcurrentPathReset 验证导入事务提交后、往返结果写回前
// 发生并发 reload_path 变更复位时，延迟写回不得把 round_trip_ok 覆写回 true，且在未重新导入前禁止开启 full。
func TestImportRoundTripSaveDoesNotClobberConcurrentPathReset(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, mihomoSvc := setupInstanceSettingsTest(t)

	entered := make(chan struct{})
	release := make(chan struct{})
	var fired atomic.Bool
	h.svc.SetBeforeImportRoundTripSaveHookForTest(func(instID string) {
		if instID == h.instanceID && fired.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
	})
	defer h.svc.SetBeforeImportRoundTripSaveHookForTest(nil)

	type impRes struct {
		dto *proxy.ImportRecordDTO
		err error
	}
	impCh := make(chan impRes, 1)
	go func() {
		dto, err := h.svc.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
		impCh <- impRes{dto: dto, err: err}
	}()

	<-entered
	// 并发修改 reload_path 触发同事务复位（清空 import_layout、失效导入记录）；
	// 事务立即提交，随后的 OnMihomoInstanceUpdated 在 ImportInstanceConfig 释放 proxy 实例锁后完成。
	resetTxCommitted := make(chan struct{})
	var txHookFired atomic.Bool
	h.app.OnRecordAfterUpdateSuccess(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil && e.Record.Id == h.instanceID && txHookFired.CompareAndSwap(false, true) {
			close(resetTxCommitted)
		}
		return e.Next()
	})
	updateDone := make(chan error, 1)
	go func() {
		_, uErr := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
			Name:       "test-mihomo",
			ReloadPath: mihomo.OptionalString{Set: true, Value: "/etc/mihomo/reloaded-concurrent.yaml"},
		})
		updateDone <- uErr
	}()
	select {
	case <-resetTxCommitted:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("timed out waiting for UpdateInstance(reload_path) tx commit")
	}

	close(release)
	res := <-impCh
	if !errors.Is(res.err, proxy.ErrConflict) {
		t.Fatalf("expected ErrConflict when path changed before round-trip save, got dto=%+v err=%v", res.dto, res.err)
	}
	if err := <-updateDone; err != nil {
		t.Fatalf("UpdateInstance(reload_path): %v", err)
	}

	// 数据库中导入记录不得被覆写为 round_trip_ok=true，import_layout 仍为空。
	st, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if st.LatestRoundTripOK {
		t.Fatalf("expected LatestRoundTripOK=false after concurrent path reset, got true")
	}
	settingsRec, err := h.app.FindFirstRecordByData(collections.CollectionProxyInstanceSettings, "instance", h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if raw := settingsRec.GetString("import_layout"); raw != "" && raw != "null" {
		t.Fatalf("expected import_layout cleared, got %q", raw)
	}

	// 未重新导入前切换 full 模式必须被拒绝。
	if _, err := h.svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ProxyModeFull); err == nil {
		t.Fatal("expected SwitchProxyMode(full) rejected after concurrent path reset, got nil")
	}

	// ABA 场景：窗口内 reload_path 先改为新值再改回原值，import_layout 已被复位清空，延迟写回同样必须拒绝。
	t.Run("aba_reload_path_change_still_rejected", func(t *testing.T) {
		h2, mihomoSvc2 := setupInstanceSettingsTest(t)
		instOrig, err := mihomoSvc2.GetInstance(ctx, h2.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		entered2 := make(chan struct{})
		release2 := make(chan struct{})
		var fired2 atomic.Bool
		h2.svc.SetBeforeImportRoundTripSaveHookForTest(func(instID string) {
			if instID == h2.instanceID && fired2.CompareAndSwap(false, true) {
				close(entered2)
				<-release2
			}
		})
		defer h2.svc.SetBeforeImportRoundTripSaveHookForTest(nil)

		impCh2 := make(chan error, 1)
		go func() {
			_, iErr := h2.svc.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", h2.instanceID, proxy.ImportOptions{})
			impCh2 <- iErr
		}()
		<-entered2
		tx1Committed := make(chan struct{})
		tx2Committed := make(chan struct{})
		var txCount atomic.Int32
		h2.app.OnRecordAfterUpdateSuccess(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
			if e.Record != nil && e.Record.Id == h2.instanceID {
				switch txCount.Add(1) {
				case 1:
					close(tx1Committed)
				case 2:
					close(tx2Committed)
				}
			}
			return e.Next()
		})
		u1Done := make(chan error, 1)
		go func() {
			_, uErr := mihomoSvc2.UpdateInstance(ctx, "admin1", "192.0.2.1", h2.instanceID, mihomo.InstanceInput{
				Name:       instOrig.Name,
				ReloadPath: mihomo.OptionalString{Set: true, Value: "/etc/mihomo/temp-other.yaml"},
			})
			u1Done <- uErr
		}()
		select {
		case <-tx1Committed:
		case <-time.After(3 * time.Second):
			close(release2)
			t.Fatal("timed out waiting for ABA step 1 tx commit")
		}
		u2Done := make(chan error, 1)
		go func() {
			_, uErr := mihomoSvc2.UpdateInstance(ctx, "admin1", "192.0.2.1", h2.instanceID, mihomo.InstanceInput{
				Name:       instOrig.Name,
				ReloadPath: mihomo.OptionalString{Set: true, Value: instOrig.ReloadPath},
			})
			u2Done <- uErr
		}()
		select {
		case <-tx2Committed:
		case <-time.After(3 * time.Second):
			close(release2)
			t.Fatal("timed out waiting for ABA step 2 tx commit")
		}
		close(release2)
		if err := <-impCh2; !errors.Is(err, proxy.ErrConflict) {
			t.Fatalf("expected ErrConflict on ABA reload_path reset, got: %v", err)
		}
		if err := <-u1Done; err != nil {
			t.Fatalf("ABA step 1 UpdateInstance: %v", err)
		}
		if err := <-u2Done; err != nil {
			t.Fatalf("ABA step 2 UpdateInstance: %v", err)
		}
		st2, err := h2.svc.GetInstanceStatus(ctx, h2.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if st2.LatestRoundTripOK {
			t.Fatal("expected LatestRoundTripOK=false after ABA path reset")
		}
	})
}

// TestPathChangeResetCleansUpOrphanDeployedArtifactSecret 验证修改 config_path 触发复位时，
// 在事务提交后的回调中立即清理已不再被引用的 proxy-deployed-* 密钥，避免成为密钥库孤儿。
func TestPathChangeResetCleansUpOrphanDeployedArtifactSecret(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, mihomoSvc := setupInstanceSettingsTest(t)
	h.secretSvc.RegisterRefCheckerForTest(h.svc.FindSecretReferences)
	importAndEnableFull(t, h)

	prev, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	if _, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, prev.PlanID); err != nil {
		t.Fatalf("ApplyPlan: %v", err)
	}

	snapBefore, err := h.svc.GetProxyInstanceState(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	deployedRef := snapBefore.LastApplyState.DeployedRef
	if deployedRef == "" {
		t.Fatal("expected non-empty DeployedRef after full ApplyPlan")
	}
	if _, err := h.secretSvc.Get(ctx, deployedRef); err != nil {
		t.Fatalf("expected deployed artifact secret %s to exist before path reset: %v", deployedRef, err)
	}

	instOrig, err := mihomoSvc.GetInstance(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	newPath := filepath.Join(filepath.Dir(h.configPath), "config-moved.yaml")
	if err := os.WriteFile(newPath, []byte(instanceSettingsTestBaseYAML), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
		Name:       instOrig.Name,
		ConfigPath: mihomo.OptionalString{Set: true, Value: newPath},
	}); err != nil {
		t.Fatalf("UpdateInstance(config_path): %v", err)
	}

	if _, err := h.secretSvc.Get(ctx, deployedRef); err == nil {
		t.Fatalf("expected orphaned deployed artifact secret %s to be deleted after path reset commit", deployedRef)
	}
}

// TestAdvanceProxyApplySHADoesNotAdvanceWhenHashChangedWhileStillFull 验证 CAS 等值检查：
// 即使实例仍处于 full 模式，若当前 last_apply_sha256 已与 expectedBeforeSHA 不一致，绝不推进哈希。
func TestAdvanceProxyApplySHADoesNotAdvanceWhenHashChangedWhileStillFull(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, _ := setupInstanceSettingsTest(t)
	importAndEnableFull(t, h)

	stBefore, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if stBefore.LastProxyApplySHA256 == "" {
		t.Fatal("expected non-empty LastProxyApplySHA256 in full mode")
	}

	staleBefore := "1111111111111111111111111111111111111111111111111111111111111111"
	wrongNext := "2222222222222222222222222222222222222222222222222222222222222222"
	if err := h.svc.AdvanceProxyApplySHA(ctx, h.instanceID, staleBefore, wrongNext); err != nil {
		t.Fatalf("AdvanceProxyApplySHA: %v", err)
	}

	stAfter, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if stAfter.LastProxyApplySHA256 != stBefore.LastProxyApplySHA256 {
		t.Fatalf("CAS violated while still full: got %q, want unchanged %q", stAfter.LastProxyApplySHA256, stBefore.LastProxyApplySHA256)
	}
}

// TestPathResetTxRollbackDoesNotPolluteSubsequentBenignUpdate 验证路径变更更新在事务内回滚后，
// 不会在进程内存中残留待删除 DeployedRef 队列，从而在随后的良性更新提交时误删活跃密钥或误清有效内存告警。
func TestPathResetTxRollbackDoesNotPolluteSubsequentBenignUpdate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, mihomoSvc := setupInstanceSettingsTest(t)
	importAndEnableFull(t, h)

	prev, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	if _, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, prev.PlanID); err != nil {
		t.Fatalf("ApplyPlan: %v", err)
	}

	snapBefore, err := h.svc.GetProxyInstanceState(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	deployedRef := snapBefore.LastApplyState.DeployedRef
	if deployedRef == "" {
		t.Fatal("expected non-empty DeployedRef after full ApplyPlan")
	}

	// 制造一条仅驻留在内存中的有效告警（模拟写库暂时失败，仅内存保留，使误清内存告警立即可见）。
	var blockSettingsSave atomic.Bool
	blockSettingsSave.Store(true)
	h.app.OnRecordUpdate(collections.CollectionProxyInstanceSettings).BindFunc(func(e *core.RecordEvent) error {
		if blockSettingsSave.Load() {
			return errors.New("simulated settings DB write failure")
		}
		return e.Next()
	})
	_ = h.svc.RecordApplyWarnings(ctx, h.instanceID, []reconcile.StepWarning{
		{Code: "mihomo.proxy_apply_state_save_failed", Params: map[string]any{"error": "transient"}},
	})
	blockSettingsSave.Store(false)

	// 注册后置事务钩子，在 OnMihomoInstanceUpdatedInTx 执行之后触发事务回滚。
	var failUpdateTx atomic.Bool
	mihomoSvc.RegisterHooks(mihomo.InstanceHooks{
		OnInstanceUpdatedInTx: func(_ context.Context, _ core.App, _, _ mihomo.InstanceDTO) error {
			if failUpdateTx.Load() {
				return errors.New("simulated downstream tx failure causing rollback")
			}
			return nil
		},
	})

	instOrig, err := mihomoSvc.GetInstance(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	newPath := filepath.Join(filepath.Dir(h.configPath), "config-rollback.yaml")
	if err := os.WriteFile(newPath, []byte(instanceSettingsTestBaseYAML), 0o640); err != nil {
		t.Fatal(err)
	}

	// 1. 修改 ConfigPath 的更新在事务提交前失败回滚。
	failUpdateTx.Store(true)
	if _, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
		Name:       instOrig.Name,
		ConfigPath: mihomo.OptionalString{Set: true, Value: newPath},
	}); err == nil {
		t.Fatal("expected UpdateInstance(config_path) to fail and roll back")
	}
	failUpdateTx.Store(false)

	// 2. 紧接着执行一次良性更新（仅修改实例名称），提交成功。
	if _, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
		Name: instOrig.Name + "-renamed",
	}); err != nil {
		t.Fatalf("benign UpdateInstance(name): %v", err)
	}

	// 3. 活跃 DeployedRef 密钥与有效内存告警都必须完好无损。
	if _, err := h.secretSvc.Get(ctx, deployedRef); err != nil {
		t.Fatalf("active DeployedRef secret %s was wrongly deleted after rolled-back path update + benign update: %v", deployedRef, err)
	}
	stAfter, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if len(stAfter.LastApplyWarnings) == 0 {
		t.Fatalf("valid in-memory apply warning was wrongly cleared by rolled-back path update + benign update")
	}
}

// TestSaveProxyFullApplyStateConcurrentWithMihomoReset 使用确定性同步钩子验证：
// SaveProxyFullApplyState 进入事务前遭遇并发路径变更复位时，事务内重读发现已退出 full 模式，绝不覆盖复位结果。
func TestSaveProxyFullApplyStateConcurrentWithMihomoReset(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, mihomoSvc := setupInstanceSettingsTest(t)
	importAndEnableFull(t, h)

	entered := make(chan struct{})
	release := make(chan struct{})
	var fired atomic.Bool
	h.svc.SetBeforeSaveFullApplyStateHookForTest(func(instID string) {
		if instID == h.instanceID && fired.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
	})
	defer h.svc.SetBeforeSaveFullApplyStateHookForTest(nil)

	saveDone := make(chan error, 1)
	go func() {
		saveDone <- h.svc.SaveProxyFullApplyState(ctx, h.instanceID, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", &proxy.ProxyApplyState{
			ManagedProviderFiles: []string{"src1.yaml"},
			ProviderNodeCounts:   map[string]int{"src1.yaml": 3},
		})
	}()

	<-entered

	instOrig, err := mihomoSvc.GetInstance(ctx, h.instanceID)
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	newPath := filepath.Join(filepath.Dir(h.configPath), "config-save-race.yaml")
	if err := os.WriteFile(newPath, []byte(instanceSettingsTestBaseYAML), 0o640); err != nil {
		close(release)
		t.Fatal(err)
	}
	if _, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
		Name:       instOrig.Name,
		ConfigPath: mihomo.OptionalString{Set: true, Value: newPath},
	}); err != nil {
		close(release)
		t.Fatal(err)
	}

	close(release)
	if err := <-saveDone; err != nil {
		t.Fatalf("SaveProxyFullApplyState returned unexpected error: %v", err)
	}

	snap, err := h.svc.GetProxyInstanceState(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if snap.ProxyMode != proxy.ProxyModeOff || snap.LastApplySHA256 != "" || len(snap.LastApplyState.ManagedProviderFiles) != 0 {
		t.Fatalf("SaveProxyFullApplyState overwrote concurrent reset state: %+v", snap)
	}
}

// TestManagedDirectRulesAutoApplyPersistsAndClearsWarnings 验证 full 模式下托管直连规则自动应用路径：
// ExecuteProxyFull 返回结构化告警时既回传给调用方，又持久化到 proxy 实例状态，直到下一次无告警应用成功后清除。
func TestManagedDirectRulesAutoApplyPersistsAndClearsWarnings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, _ := setupInstanceSettingsTest(t)
	importAndEnableFull(t, h)

	// 先完成一次全量 Apply 建立基线。
	prev0, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("initial PreviewApply: %v", err)
	}
	if _, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, prev0.PlanID); err != nil {
		t.Fatalf("initial ApplyPlan: %v", err)
	}

	// 新增托管直连规则并在 ExecuteProxyFull 中注入状态保存告警。
	h.bridge.mu.Lock()
	h.bridge.directRules = []proxy.ManagedDirectRule{
		{Value: "DOMAIN,app.example.com", OwnedBy: "exposure:e1"},
	}
	h.bridge.stepWarnings = []reconcile.StepWarning{
		{Code: "mihomo.proxy_apply_state_save_failed", Params: map[string]any{"error": "simulated write err"}},
	}
	h.bridge.mu.Unlock()

	_, hasChanges, autoApplied, skipped, _, planErr, applyErr, warns := h.svc.OnManagedDirectRulesChanged(
		ctx, "system:exposure", h.instanceID, "exposure:e1", true,
	)
	if !autoApplied || hasChanges || skipped || planErr != "" || applyErr != "" {
		t.Fatalf("unexpected OnManagedDirectRulesChanged result: hasChanges=%v autoApplied=%v skipped=%v planErr=%q applyErr=%q",
			hasChanges, autoApplied, skipped, planErr, applyErr)
	}
	if len(warns) != 1 || warns[0].Code != "mihomo.proxy_apply_state_save_failed" {
		t.Fatalf("expected warning code returned by OnManagedDirectRulesChanged, got %+v", warns)
	}

	stWarn, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if len(stWarn.LastApplyWarnings) != 1 || stWarn.LastApplyWarnings[0].Code != "mihomo.proxy_apply_state_save_failed" || stWarn.LastApplyWarningsAt == "" {
		t.Fatalf("expected warning persisted on instance status, got warnings=%+v at=%q", stWarn.LastApplyWarnings, stWarn.LastApplyWarningsAt)
	}

	// 下一次无告警的手动 Apply 成功后，历史告警必须清空。
	h.bridge.mu.Lock()
	h.bridge.stepWarnings = nil
	h.bridge.mu.Unlock()
	prev1, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("second PreviewApply: %v", err)
	}
	if _, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, prev1.PlanID); err != nil {
		t.Fatalf("second ApplyPlan: %v", err)
	}
	stClean, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if len(stClean.LastApplyWarnings) != 0 || stClean.LastApplyWarningsAt != "" {
		t.Fatalf("expected clean ApplyPlan to clear persisted warnings, got warnings=%+v at=%q", stClean.LastApplyWarnings, stClean.LastApplyWarningsAt)
	}
}

// TestSubscriptionAutoApplyWarningClassificationAndPersistence 验证订阅自动应用：
// 1. 按告警码分别构造 reason（非状态保存失败告警不得误写成 deployed state save failed）；
// 2. 告警持久化到实例状态，并在下一次无告警成功应用后清除。
func TestSubscriptionAutoApplyWarningClassificationAndPersistence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	subBody := "proxies:\n  - {name: Sub-1, type: ss, server: 198.51.100.11, port: 443, cipher: aes-128-gcm, password: p1}\n  - {name: Sub-2, type: ss, server: 198.51.100.12, port: 443, cipher: aes-128-gcm, password: p2}\n"
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(subBody))
	}))
	defer subSrv.Close()

	h, _ := setupInstanceSettingsTest(t)
	importAndEnableFull(t, h)

	autoOn := true
	if _, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
		AutoApplySubscriptions: &autoOn,
	}); err != nil {
		t.Fatal(err)
	}
	src, err := h.svc.CreateSource(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.SourceInput{
		Name:         "sub-warn",
		Kind:         proxy.SourceKindSubscription,
		URL:          strPtr(subSrv.URL + "/sub.yaml"),
		AllowPrivate: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("CreateSource: %v", err)
	}
	if _, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID); err != nil {
		t.Fatalf("initial RefreshSource: %v", err)
	}
	// 首次手动 Apply 建立 provider 节点基线。
	prev0, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("PreviewApply baseline: %v", err)
	}
	if _, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, prev0.PlanID); err != nil {
		t.Fatalf("ApplyPlan baseline: %v", err)
	}

	// 更新订阅内容（节点数不变，满足自动应用条件），并注入 selector 恢复告警。
	subBody = "proxies:\n  - {name: Sub-1, type: ss, server: 198.51.100.21, port: 443, cipher: aes-128-gcm, password: p1}\n  - {name: Sub-2, type: ss, server: 198.51.100.22, port: 443, cipher: aes-128-gcm, password: p2}\n"
	h.bridge.mu.Lock()
	h.bridge.stepWarnings = []reconcile.StepWarning{
		{Code: "mihomo.selector_restore_failed", Params: map[string]any{"group": "PROXY"}},
	}
	h.bridge.mu.Unlock()

	refRes, err := h.svc.RefreshSource(ctx, "admin1", "192.0.2.1", src.ID)
	if err != nil {
		t.Fatalf("RefreshSource auto-apply: %v", err)
	}
	if refRes.AutoApply == nil || !refRes.AutoApply.Applied {
		t.Fatalf("expected auto-applied result, got %+v", refRes.AutoApply)
	}
	if strings.Contains(refRes.AutoApply.Reason, "deployed state save failed") {
		t.Fatalf("selector warning must not be misclassified as deployed state save failed, got reason=%q", refRes.AutoApply.Reason)
	}
	if !strings.Contains(refRes.AutoApply.Reason, "mihomo.selector_restore_failed") {
		t.Fatalf("expected reason to identify selector warning code, got %q", refRes.AutoApply.Reason)
	}

	stWarn, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if len(stWarn.LastApplyWarnings) != 1 || stWarn.LastApplyWarnings[0].Code != "mihomo.selector_restore_failed" {
		t.Fatalf("expected persisted selector warning on instance status, got %+v", stWarn.LastApplyWarnings)
	}
}

// TestApplyWarningsLifecycleClearedOnResetModeOffAndDelete 验证告警在全生命周期节点均能同步清除（含 DB 与内存镜像），
// 且实例关闭 manage_config 后迟到的 RecordApplyWarnings 不得重新写回旧告警。
func TestApplyWarningsLifecycleClearedOnResetModeOffAndDelete(t *testing.T) {
	t.Parallel()
	sampleWarn := []reconcile.StepWarning{
		{Code: "mihomo.proxy_apply_state_save_failed", Params: map[string]any{"error": "transient"}},
	}

	t.Run("disable_manage_config_clears_db_and_memory_warnings", func(t *testing.T) {
		ctx := context.Background()
		h, mihomoSvc := setupInstanceSettingsTest(t)
		importAndEnableFull(t, h)

		if err := h.svc.RecordApplyWarnings(ctx, h.instanceID, sampleWarn); err != nil {
			t.Fatalf("RecordApplyWarnings: %v", err)
		}
		instOrig, err := mihomoSvc.GetInstance(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		manageOff := false
		if _, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
			Name:         instOrig.Name,
			ManageConfig: &manageOff,
		}); err != nil {
			t.Fatalf("UpdateInstance(manage_config=false): %v", err)
		}
		st, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if len(st.LastApplyWarnings) != 0 || st.LastApplyWarningsAt != "" {
			t.Fatalf("expected disabling manage_config to clear DB and memory warnings, got warnings=%+v at=%q", st.LastApplyWarnings, st.LastApplyWarningsAt)
		}
	})

	t.Run("switch_mode_off_clears_db_and_memory_warnings", func(t *testing.T) {
		ctx := context.Background()
		h, _ := setupInstanceSettingsTest(t)
		importAndEnableFull(t, h)

		if err := h.svc.RecordApplyWarnings(ctx, h.instanceID, sampleWarn); err != nil {
			t.Fatalf("RecordApplyWarnings: %v", err)
		}
		st, err := h.svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ProxyModeOff)
		if err != nil {
			t.Fatalf("SwitchProxyMode(off): %v", err)
		}
		if len(st.LastApplyWarnings) != 0 || st.LastApplyWarningsAt != "" {
			t.Fatalf("expected SwitchProxyMode(off) to clear DB and memory warnings, got warnings=%+v at=%q", st.LastApplyWarnings, st.LastApplyWarningsAt)
		}
	})

	t.Run("delete_instance_clears_memory_warnings", func(t *testing.T) {
		ctx := context.Background()
		h, _ := setupInstanceSettingsTest(t)
		importAndEnableFull(t, h)

		// 模拟写库失败使告警驻留在内存中，再触发实例级联清理，断言内存告警随之清除。
		var blockSave atomic.Bool
		blockSave.Store(true)
		h.app.OnRecordUpdate(collections.CollectionProxyInstanceSettings).BindFunc(func(e *core.RecordEvent) error {
			if blockSave.Load() {
				return errors.New("simulated db write error")
			}
			return e.Next()
		})
		_ = h.svc.RecordApplyWarnings(ctx, h.instanceID, sampleWarn)
		blockSave.Store(false)

		if err := h.svc.OnAfterDeleteInstance(ctx, h.instanceID, false); err != nil {
			t.Fatalf("OnAfterDeleteInstance: %v", err)
		}
		st, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if len(st.LastApplyWarnings) != 0 {
			t.Fatalf("expected OnAfterDeleteInstance to clear in-memory apply warnings, got %+v", st.LastApplyWarnings)
		}
	})

	t.Run("disabled_manage_config_rejects_stale_record_apply_warnings", func(t *testing.T) {
		ctx := context.Background()
		h, mihomoSvc := setupInstanceSettingsTest(t)
		instOrig, err := mihomoSvc.GetInstance(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		manageOff := false
		if _, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
			Name:         instOrig.Name,
			ManageConfig: &manageOff,
		}); err != nil {
			t.Fatalf("UpdateInstance(manage_config=false): %v", err)
		}
		if err := h.svc.RecordApplyWarnings(ctx, h.instanceID, sampleWarn); err != nil {
			t.Fatalf("RecordApplyWarnings: %v", err)
		}
		st, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if len(st.LastApplyWarnings) != 0 {
			t.Fatalf("stale RecordApplyWarnings must not persist warnings after manage_config disabled, got %+v", st.LastApplyWarnings)
		}
	})

	t.Run("path_reset_without_deployed_ref_clears_memory_warning", func(t *testing.T) {
		ctx := context.Background()
		h, mihomoSvc := setupInstanceSettingsTest(t)
		importAndEnableFull(t, h)

		// 未执行 Apply（DeployedRef 为空）且写库失败使告警仅驻留内存。
		var blockSave atomic.Bool
		blockSave.Store(true)
		h.app.OnRecordUpdate(collections.CollectionProxyInstanceSettings).BindFunc(func(e *core.RecordEvent) error {
			if blockSave.Load() {
				return errors.New("simulated db write error")
			}
			return e.Next()
		})
		_ = h.svc.RecordApplyWarnings(ctx, h.instanceID, sampleWarn)
		blockSave.Store(false)

		instOrig, err := mihomoSvc.GetInstance(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		newPath := filepath.Join(filepath.Dir(h.configPath), "config-path-no-ref.yaml")
		if err := os.WriteFile(newPath, []byte(instanceSettingsTestBaseYAML), 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
			Name:       instOrig.Name,
			ConfigPath: mihomo.OptionalString{Set: true, Value: newPath},
		}); err != nil {
			t.Fatalf("UpdateInstance(config_path): %v", err)
		}
		st, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if len(st.LastApplyWarnings) != 0 {
			t.Fatalf("expected path change without DeployedRef to clear memory warning, got %+v", st.LastApplyWarnings)
		}
	})

	t.Run("concurrent_path_reset_blocks_stale_record_apply_warnings", func(t *testing.T) {
		ctx := context.Background()
		h, mihomoSvc := setupInstanceSettingsTest(t)
		instOrig, err := mihomoSvc.GetInstance(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}

		entered := make(chan struct{})
		release := make(chan struct{})
		var fired atomic.Bool
		h.svc.SetBeforeRecordApplyWarningsTxHookForTest(func(instID string) {
			if instID == h.instanceID && fired.CompareAndSwap(false, true) {
				close(entered)
				<-release
			}
		})
		defer h.svc.SetBeforeRecordApplyWarningsTxHookForTest(nil)

		done := make(chan error, 1)
		go func() {
			done <- h.svc.RecordApplyWarnings(ctx, h.instanceID, sampleWarn, proxy.ApplyWarningsBaseline{
				CheckPaths: true,
				ConfigPath: instOrig.ConfigPath,
				ReloadPath: instOrig.ReloadPath,
			})
		}()

		<-entered

		newPath := filepath.Join(filepath.Dir(h.configPath), "config-warn-race.yaml")
		if err := os.WriteFile(newPath, []byte(instanceSettingsTestBaseYAML), 0o640); err != nil {
			close(release)
			t.Fatal(err)
		}
		if _, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
			Name:       instOrig.Name,
			ConfigPath: mihomo.OptionalString{Set: true, Value: newPath},
		}); err != nil {
			close(release)
			t.Fatalf("concurrent UpdateInstance(config_path): %v", err)
		}

		close(release)
		if err := <-done; err != nil {
			t.Fatalf("RecordApplyWarnings: %v", err)
		}
		st, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if len(st.LastApplyWarnings) != 0 {
			t.Fatalf("stale RecordApplyWarnings overwrote concurrent path reset, got %+v", st.LastApplyWarnings)
		}
	})
}

// TestReImportConflictInRoundTripTxStillCleansSupersededSecrets 验证重导入第一事务已提交删除旧来源、
// 第二事务在写回往返结果前遭遇并发配置变更返回 ErrConflict 时，第一事务替换掉的旧凭据密钥仍会被清理而非永久泄漏。
func TestReImportConflictInRoundTripTxStillCleansSupersededSecrets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, mihomoSvc := setupInstanceSettingsTest(t)

	providerYAML := `mixed-port: 7890
proxy-providers:
  airport-a:
    type: http
    url: "https://sub.example.com/provider-a.yaml?token=secret-token-a"
    path: ./proxy_providers/airport-a.yaml
    interval: 3600
proxy-groups:
  - name: PROXY
    type: select
    use:
      - airport-a
rules:
  - MATCH,PROXY
`
	if err := os.WriteFile(h.configPath, []byte(providerYAML), 0o640); err != nil {
		t.Fatal(err)
	}

	// 首次导入创建带密文 URL 的 proxy_sources 记录。
	if _, err := h.svc.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ImportOptions{}); err != nil {
		t.Fatalf("first ImportInstanceConfig: %v", err)
	}
	srcCol, err := h.app.FindCollectionByNameOrId(collections.CollectionProxySources)
	if err != nil {
		t.Fatal(err)
	}
	var srcs []*core.Record
	if err := h.app.RecordQuery(srcCol).All(&srcs); err != nil {
		t.Fatal(err)
	}
	if len(srcs) != 1 {
		t.Fatalf("expected 1 imported proxy source, got %d", len(srcs))
	}
	oldSecretID := strings.TrimSpace(srcs[0].GetString("url_secret"))
	if oldSecretID == "" {
		t.Fatal("expected non-empty url_secret on imported http proxy-provider")
	}
	if _, err := h.secretSvc.Get(ctx, oldSecretID); err != nil {
		t.Fatalf("expected old secret %s to exist before re-import: %v", oldSecretID, err)
	}

	// 第二次导入：在第一事务提交后、第二事务保存 round_trip_ok 前触发并发关闭 manage_config，使第二事务返回 ErrConflict。
	instOrig, err := mihomoSvc.GetInstance(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	var hookFired atomic.Bool
	h.svc.SetBeforeImportRoundTripSaveHookForTest(func(instID string) {
		if instID != h.instanceID || !hookFired.CompareAndSwap(false, true) {
			return
		}
		manageOff := false
		_, _ = mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
			Name:         instOrig.Name,
			ManageConfig: &manageOff,
		})
	})
	defer h.svc.SetBeforeImportRoundTripSaveHookForTest(nil)

	_, err = h.svc.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
	if !errors.Is(err, proxy.ErrConflict) {
		t.Fatalf("expected ErrConflict from concurrent manage_config disable during import verification, got: %v", err)
	}
	if !hookFired.Load() {
		t.Fatal("expected beforeImportRoundTripSaveHook to fire")
	}

	// 旧来源已在第一事务中被删除，其对应的 supersededSecretID 必须被清理，不能成为孤儿密钥；
	// 同时第一事务新落库的来源凭据密钥必须保持正常可读，不得被误删。
	if _, err := h.secretSvc.Get(ctx, oldSecretID); !errors.Is(err, secret.ErrNotFound) {
		t.Fatalf("superseded source secret %s leaked after second import tx conflict (Get err=%v)", oldSecretID, err)
	}
	var srcsAfter []*core.Record
	if err := h.app.RecordQuery(srcCol).All(&srcsAfter); err != nil {
		t.Fatal(err)
	}
	if len(srcsAfter) != 1 {
		t.Fatalf("expected 1 persisted source after first import tx committed, got %d", len(srcsAfter))
	}
	newSecretID := strings.TrimSpace(srcsAfter[0].GetString("url_secret"))
	if newSecretID == "" || newSecretID == oldSecretID {
		t.Fatalf("expected distinct new url_secret after re-import, got %q (old=%q)", newSecretID, oldSecretID)
	}
	if _, err := h.secretSvc.Get(ctx, newSecretID); err != nil {
		t.Fatalf("newly persisted source secret %s must remain readable after second import tx conflict: %v", newSecretID, err)
	}
}

// TestImportFailureRollsBackPreCreatedSecrets 验证导入第一事务前提前创建的凭据密钥，
// 若第一事务回滚失败必须立即回滚清理，不得在密钥库中残留孤儿 proxy-imp-* 密钥。
func TestImportFailureRollsBackPreCreatedSecrets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, _ := setupInstanceSettingsTest(t)

	providerYAML := `mixed-port: 7890
proxy-providers:
  airport-rollback:
    type: http
    url: "https://sub.example.com/rollback.yaml?token=rollback-secret-tok"
    path: ./proxy_providers/airport-rollback.yaml
    interval: 3600
proxy-groups:
  - name: PROXY
    type: select
    use:
      - airport-rollback
rules:
  - MATCH,PROXY
`
	if err := os.WriteFile(h.configPath, []byte(providerYAML), 0o640); err != nil {
		t.Fatal(err)
	}

	h.app.OnRecordCreate(collections.CollectionProxyImports).BindFunc(func(e *core.RecordEvent) error {
		return errors.New("simulated tx1 failure while saving proxy_imports")
	})

	if _, err := h.svc.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ImportOptions{}); err == nil {
		t.Fatal("expected ImportInstanceConfig to fail when proxy_imports create fails")
	}

	metas, err := h.secretSvc.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range metas {
		if strings.HasPrefix(m.Name, "proxy-imp-") {
			t.Fatalf("pre-created import secret %s (%s) leaked after tx1 rollback", m.ID, m.Name)
		}
	}
}

// TestOnMihomoInstanceUpdatedAcquiresInstanceLockAndProtectsActiveDeployedSecret 验证：
// 路径变更提交后、OnMihomoInstanceUpdated 尚未执行孤儿密钥清理期间，若并发的新路径 ApplyPlan
// 已持有 proxy.instanceLock 创建新密钥但尚未把 deployed_ref 写回数据库，
// OnMihomoInstanceUpdated 必须通过获取 proxy.instanceLock 串行等待，不得物理误删正在创建的新活跃密钥。
func TestOnMihomoInstanceUpdatedAcquiresInstanceLockAndProtectsActiveDeployedSecret(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, mihomoSvc := setupInstanceSettingsTest(t)
	importAndEnableFull(t, h)

	prev1, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("first PreviewApply: %v", err)
	}
	if _, err := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, prev1.PlanID); err != nil {
		t.Fatalf("first ApplyPlan: %v", err)
	}
	st1, err := h.svc.GetProxyInstanceState(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	oldDeployedRef := strings.TrimSpace(st1.LastApplyState.DeployedRef)
	if oldDeployedRef == "" {
		t.Fatal("expected non-empty old deployed_ref after first ApplyPlan")
	}

	instOrig, err := mihomoSvc.GetInstance(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	newPath := filepath.Join(filepath.Dir(h.configPath), "config-moved-deployed-race.yaml")
	if err := os.WriteFile(newPath, []byte(instanceSettingsTestBaseYAML), 0o640); err != nil {
		t.Fatal(err)
	}

	pathTxCommitted := make(chan struct{})
	releasePathNotify := make(chan struct{})
	var pathHookFired atomic.Bool
	h.app.OnRecordAfterUpdateSuccess(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil && e.Record.Id == h.instanceID && pathHookFired.CompareAndSwap(false, true) {
			close(pathTxCommitted)
			<-releasePathNotify
		}
		return e.Next()
	})

	g1Done := make(chan error, 1)
	go func() {
		_, uErr := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
			Name:       instOrig.Name,
			ConfigPath: mihomo.OptionalString{Set: true, Value: newPath},
		})
		g1Done <- uErr
	}()

	select {
	case <-pathTxCommitted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for UpdateInstance(config_path) tx commit")
	}

	// 新路径下重新导入并切回 full 模式，准备执行 ApplyPlan。
	if _, err := h.svc.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ImportOptions{}); err != nil {
		close(releasePathNotify)
		t.Fatalf("re-import on new path: %v", err)
	}
	if _, err := h.svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ProxyModeFull); err != nil {
		close(releasePathNotify)
		t.Fatalf("SwitchProxyMode(full) on new path: %v", err)
	}
	prev2, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		close(releasePathNotify)
		t.Fatalf("second PreviewApply: %v", err)
	}

	// 在 saveDeployedArtifactLocked 创建新密钥后、尚未把 deployed_ref 写回数据库前暂停 G2（此时 G2 持有 proxy.instanceLock）。
	var (
		newSecID         string
		secHookOnce      sync.Once
		contendedOnce    sync.Once
		newSecretCreated = make(chan struct{})
		releaseSaveTx    = make(chan struct{})
		lockContended    = make(chan struct{})
	)
	h.app.OnRecordAfterCreateSuccess(collections.CollectionSecrets).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil && strings.HasPrefix(e.Record.GetString("name"), "proxy-deployed-"+h.instanceID) {
			secHookOnce.Do(func() {
				newSecID = e.Record.Id
				close(newSecretCreated)
				<-releaseSaveTx
			})
		}
		return e.Next()
	})
	h.svc.SetOnInstanceLockContendedHookForTest(func(instID string) {
		if instID == h.instanceID {
			contendedOnce.Do(func() {
				close(lockContended)
			})
		}
	})
	defer h.svc.SetOnInstanceLockContendedHookForTest(nil)

	g2Done := make(chan error, 1)
	go func() {
		_, aErr := h.svc.ApplyPlan(ctx, "admin1", "192.0.2.1", h.instanceID, prev2.PlanID)
		g2Done <- aErr
	}()

	select {
	case <-newSecretCreated:
	case <-time.After(3 * time.Second):
		close(releasePathNotify)
		close(releaseSaveTx)
		t.Fatal("timed out waiting for new deployed artifact secret creation")
	}

	// 放行迟到的路径变更后置回调。
	close(releasePathNotify)

	var (
		g1Err          error
		g1AlreadyDone  bool
		sawLockContend bool
	)
	select {
	case <-lockContended:
		sawLockContend = true
		close(releaseSaveTx)
	case g1Err = <-g1Done:
		g1AlreadyDone = true
		close(releaseSaveTx)
	case <-time.After(3 * time.Second):
		close(releaseSaveTx)
		t.Fatal("timed out waiting for OnMihomoInstanceUpdated to contend on instance lock or complete")
	}

	if err := <-g2Done; err != nil {
		t.Fatalf("second ApplyPlan: %v", err)
	}
	if !g1AlreadyDone {
		g1Err = <-g1Done
	}
	if g1Err != nil {
		t.Fatalf("UpdateInstance(config_path): %v", g1Err)
	}

	if _, err := h.secretSvc.Get(ctx, oldDeployedRef); !errors.Is(err, secret.ErrNotFound) {
		t.Fatalf("expected old orphaned deployed secret %s to be deleted, got err=%v", oldDeployedRef, err)
	}
	if _, err := h.secretSvc.Get(ctx, newSecID); err != nil {
		t.Fatalf("active deployed secret %s was wrongly deleted by concurrent OnMihomoInstanceUpdated (dangling deployed_ref): %v", newSecID, err)
	}
	st2, err := h.svc.GetProxyInstanceState(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if st2.LastApplyState.DeployedRef != newSecID {
		t.Fatalf("deployed_ref = %q, want %q", st2.LastApplyState.DeployedRef, newSecID)
	}
	if art, _, err := h.svc.LoadOrBackfillDeployedArtifact(ctx, h.instanceID); err != nil || art == nil {
		t.Fatalf("LoadOrBackfillDeployedArtifact failed after concurrent path notify: art=%v err=%v", art, err)
	}
	if !sawLockContend {
		t.Fatal("expected OnMihomoInstanceUpdated to contend on proxy.instanceLock while ApplyPlan held it")
	}
}

// TestUpdateInstancePassesExactTxAfterDTOToOnInstanceUpdated 验证：
// mihomo.UpdateInstance 必须向 OnInstanceUpdated 传入本事务精确提交的 (beforeDTO, afterDTO)，
// 而非事务外重读的最新记录：
//  1. 并发依次提交 ManageConfig: true->false（TX1）与 false->true（TX2）时，TX1 仍须清理旧内存告警；
//  2. 仅改名的 TX1 若晚于改路径的 TX2 进入后置通知，不得误判 configPathChanged 清理新路径上的内存告警。
func TestUpdateInstancePassesExactTxAfterDTOToOnInstanceUpdated(t *testing.T) {
	t.Parallel()
	sampleWarn := []reconcile.StepWarning{
		{Code: "mihomo.proxy_apply_state_save_failed", Params: map[string]any{"error": "transient"}},
	}

	t.Run("manage_config_false_then_true_clears_stale_memory_warning", func(t *testing.T) {
		ctx := context.Background()
		h, mihomoSvc := setupInstanceSettingsTest(t)
		importAndEnableFull(t, h)

		// 制造仅驻留内存的旧告警。
		var blockSave atomic.Bool
		blockSave.Store(true)
		h.app.OnRecordUpdate(collections.CollectionProxyInstanceSettings).BindFunc(func(e *core.RecordEvent) error {
			if blockSave.Load() {
				return errors.New("simulated db write error")
			}
			return e.Next()
		})
		_ = h.svc.RecordApplyWarnings(ctx, h.instanceID, sampleWarn)
		blockSave.Store(false)

		stInit, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil || len(stInit.LastApplyWarnings) != 1 {
			t.Fatalf("expected 1 in-memory warning before concurrent updates, got st=%+v err=%v", stInit, err)
		}

		instOrig, err := mihomoSvc.GetInstance(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}

		tx1Committed := make(chan struct{})
		releaseTX1 := make(chan struct{})
		var paused atomic.Bool
		h.app.OnRecordAfterUpdateSuccess(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
			if e.Record != nil && e.Record.Id == h.instanceID && paused.CompareAndSwap(false, true) {
				close(tx1Committed)
				<-releaseTX1
			}
			return e.Next()
		})

		manageOff := false
		tx1Done := make(chan error, 1)
		go func() {
			_, uErr := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
				Name:         instOrig.Name,
				ManageConfig: &manageOff,
			})
			tx1Done <- uErr
		}()

		select {
		case <-tx1Committed:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for TX1 commit")
		}

		// TX2 将 ManageConfig 切回 true 并先完成。
		manageOn := true
		if _, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
			Name:         instOrig.Name,
			ManageConfig: &manageOn,
		}); err != nil {
			close(releaseTX1)
			t.Fatalf("TX2 UpdateInstance(manage_config=true): %v", err)
		}

		close(releaseTX1)
		if err := <-tx1Done; err != nil {
			t.Fatalf("TX1 UpdateInstance(manage_config=false): %v", err)
		}

		stAfter, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if len(stAfter.LastApplyWarnings) != 0 {
			t.Fatalf("TX1 (manage_config true->false) failed to clear stale in-memory warning after TX2 re-enabled manage_config: got %+v", stAfter.LastApplyWarnings)
		}
	})

	t.Run("benign_rename_after_path_change_preserves_new_path_memory_warning", func(t *testing.T) {
		ctx := context.Background()
		h, mihomoSvc := setupInstanceSettingsTest(t)
		importAndEnableFull(t, h)

		instOrig, err := mihomoSvc.GetInstance(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}

		tx1Committed := make(chan struct{})
		releaseTX1 := make(chan struct{})
		var paused atomic.Bool
		h.app.OnRecordAfterUpdateSuccess(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
			if e.Record != nil && e.Record.Id == h.instanceID && paused.CompareAndSwap(false, true) {
				close(tx1Committed)
				<-releaseTX1
			}
			return e.Next()
		})

		// TX1 仅修改实例名称（路径不变）。
		tx1Done := make(chan error, 1)
		go func() {
			_, uErr := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
				Name: instOrig.Name + "-renamed",
			})
			tx1Done <- uErr
		}()

		select {
		case <-tx1Committed:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for rename TX1 commit")
		}

		// TX2 修改配置路径为新路径并先完成。
		newPath := filepath.Join(filepath.Dir(h.configPath), "config-path-b.yaml")
		if err := os.WriteFile(newPath, []byte(instanceSettingsTestBaseYAML), 0o640); err != nil {
			close(releaseTX1)
			t.Fatal(err)
		}
		if _, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
			Name:       instOrig.Name + "-renamed",
			ConfigPath: mihomo.OptionalString{Set: true, Value: newPath},
		}); err != nil {
			close(releaseTX1)
			t.Fatalf("TX2 UpdateInstance(config_path): %v", err)
		}

		// 在新路径上记录新的内存告警。
		var blockSave atomic.Bool
		blockSave.Store(true)
		h.app.OnRecordUpdate(collections.CollectionProxyInstanceSettings).BindFunc(func(e *core.RecordEvent) error {
			if blockSave.Load() {
				return errors.New("simulated db write error")
			}
			return e.Next()
		})
		_ = h.svc.RecordApplyWarnings(ctx, h.instanceID, sampleWarn)
		blockSave.Store(false)

		stNew, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil || len(stNew.LastApplyWarnings) != 1 {
			close(releaseTX1)
			t.Fatalf("expected 1 new-path in-memory warning before releasing TX1, got st=%+v err=%v", stNew, err)
		}

		// 放行仅改名的 TX1 后置通知：不得误判 configPathChanged 而清除新路径上的告警。
		close(releaseTX1)
		if err := <-tx1Done; err != nil {
			t.Fatalf("TX1 UpdateInstance(rename): %v", err)
		}

		stAfter, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if len(stAfter.LastApplyWarnings) != 1 {
			t.Fatalf("benign rename TX1 wrongly cleared new-path in-memory warning: got %+v", stAfter.LastApplyWarnings)
		}
	})
}

func TestRecordApplyWarningsEmptyClearsRespectBaseline(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, mihomoSvc := setupInstanceSettingsTest(t)
	importAndEnableFull(t, h)

	// 切换为 off 模式后先写入一条 DB 告警，验证带 RequireFullMode 或错误路径基线的空清理调用不得抹掉它。
	if _, err := h.svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ProxyModeOff); err != nil {
		t.Fatal(err)
	}
	sampleWarn := []reconcile.StepWarning{{Code: "mihomo.proxy_apply_state_save_failed", Params: map[string]any{"error": "off-mode-warning"}}}
	if err := h.svc.RecordApplyWarnings(ctx, h.instanceID, sampleWarn); err != nil {
		t.Fatal(err)
	}
	inst, err := mihomoSvc.GetInstance(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}

	// 1. 路径基线不匹配：不得清空 DB 告警。
	if err := h.svc.RecordApplyWarnings(ctx, h.instanceID, nil, proxy.ApplyWarningsBaseline{
		CheckPaths: true,
		ConfigPath: filepath.Join(filepath.Dir(h.configPath), "stale-other.yaml"),
		ReloadPath: inst.ReloadPath,
	}); err != nil {
		t.Fatal(err)
	}
	st1, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil || len(st1.LastApplyWarnings) != 1 {
		t.Fatalf("mismatched path baseline wrongly cleared DB warning: st=%+v err=%v", st1, err)
	}

	// 2. RequireFullMode=true 但当前为 off 模式：不得清空 DB 告警。
	if err := h.svc.RecordApplyWarnings(ctx, h.instanceID, nil, proxy.ApplyWarningsBaseline{
		CheckPaths:      true,
		ConfigPath:      inst.ConfigPath,
		ReloadPath:      inst.ReloadPath,
		RequireFullMode: true,
	}); err != nil {
		t.Fatal(err)
	}
	st2, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil || len(st2.LastApplyWarnings) != 1 {
		t.Fatalf("RequireFullMode baseline in off mode wrongly cleared DB warning: st=%+v err=%v", st2, err)
	}

	// 3. 路径匹配且不要求 full 模式：应正常清空。
	if err := h.svc.RecordApplyWarnings(ctx, h.instanceID, nil, proxy.ApplyWarningsBaseline{
		CheckPaths: true,
		ConfigPath: inst.ConfigPath,
		ReloadPath: inst.ReloadPath,
	}); err != nil {
		t.Fatal(err)
	}
	st3, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
	if err != nil || len(st3.LastApplyWarnings) != 0 {
		t.Fatalf("matching baseline clear should remove DB warning: st=%+v err=%v", st3, err)
	}
}

func TestLateResetNotificationDoesNotClearNewerMemoryApplyWarning(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("late_path_change_notification_preserves_new_path_memory_warning", func(t *testing.T) {
		h, mihomoSvc := setupInstanceSettingsTest(t)
		importAndEnableFull(t, h)

		instOrig, err := mihomoSvc.GetInstance(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		newPath := filepath.Join(filepath.Dir(h.configPath), "config-late-b.yaml")
		if err := os.WriteFile(newPath, []byte(instanceSettingsTestBaseYAML), 0o640); err != nil {
			t.Fatal(err)
		}

		// 暂停 TX1（改路径 A->B）在事务提交之后、进入 OnMihomoInstanceUpdated 之前。
		tx1Committed := make(chan struct{})
		releaseTX1 := make(chan struct{})
		var paused atomic.Bool
		h.app.OnRecordAfterUpdateSuccess(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
			if e.Record != nil && e.Record.Id == h.instanceID && paused.CompareAndSwap(false, true) {
				close(tx1Committed)
				<-releaseTX1
			}
			return e.Next()
		})

		tx1Done := make(chan error, 1)
		go func() {
			_, uErr := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
				Name:       instOrig.Name,
				ConfigPath: mihomo.OptionalString{Set: true, Value: newPath},
			})
			tx1Done <- uErr
		}()

		select {
		case <-tx1Committed:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for TX1 path change commit")
		}

		// TX1 提交后、迟到通知尚未执行前，新路径 B 上应用落库失败产生新的内存回退告警。
		var blockSave atomic.Bool
		blockSave.Store(true)
		h.app.OnRecordUpdate(collections.CollectionProxyInstanceSettings).BindFunc(func(e *core.RecordEvent) error {
			if blockSave.Load() {
				return errors.New("simulated transient db error on path B")
			}
			return e.Next()
		})
		newWarnB := []reconcile.StepWarning{{Code: "mihomo.proxy_apply_state_save_failed", Params: map[string]any{"error": "path-B-warning"}}}
		_ = h.svc.RecordApplyWarnings(ctx, h.instanceID, newWarnB, proxy.ApplyWarningsBaseline{
			CheckPaths: true,
			ConfigPath: newPath,
			ReloadPath: instOrig.ReloadPath,
		})
		blockSave.Store(false)

		stBeforeRelease, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil || len(stBeforeRelease.LastApplyWarnings) != 1 {
			close(releaseTX1)
			t.Fatalf("expected new path-B memory warning before releasing TX1, got st=%+v err=%v", stBeforeRelease, err)
		}

		// 放行 TX1 迟到的 OnMihomoInstanceUpdated：其复位序号早于 newWarnB，绝不得误清新告警。
		close(releaseTX1)
		if err := <-tx1Done; err != nil {
			t.Fatalf("TX1 UpdateInstance(config_path): %v", err)
		}

		stAfter, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if len(stAfter.LastApplyWarnings) != 1 || stAfter.LastApplyWarnings[0].Params["error"] != "path-B-warning" {
			t.Fatalf("late path-change notification wrongly cleared newer path-B memory warning: got %+v", stAfter.LastApplyWarnings)
		}
	})

	t.Run("late_manage_disable_notification_preserves_reenabled_memory_warning", func(t *testing.T) {
		h, mihomoSvc := setupInstanceSettingsTest(t)
		importAndEnableFull(t, h)

		instOrig, err := mihomoSvc.GetInstance(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}

		tx1Committed := make(chan struct{})
		releaseTX1 := make(chan struct{})
		var paused atomic.Bool
		h.app.OnRecordAfterUpdateSuccess(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
			if e.Record != nil && e.Record.Id == h.instanceID && paused.CompareAndSwap(false, true) {
				close(tx1Committed)
				<-releaseTX1
			}
			return e.Next()
		})

		manageOff := false
		tx1Done := make(chan error, 1)
		go func() {
			_, uErr := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
				Name:         instOrig.Name,
				ManageConfig: &manageOff,
			})
			tx1Done <- uErr
		}()

		select {
		case <-tx1Committed:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for TX1 manage_config=false commit")
		}

		// TX2 立即重新开启 manage_config=true，随后新状态下应用落库失败写入新的内存告警。
		manageOn := true
		if _, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
			Name:         instOrig.Name,
			ManageConfig: &manageOn,
		}); err != nil {
			close(releaseTX1)
			t.Fatalf("TX2 UpdateInstance(manage_config=true): %v", err)
		}

		var blockSave atomic.Bool
		blockSave.Store(true)
		h.app.OnRecordUpdate(collections.CollectionProxyInstanceSettings).BindFunc(func(e *core.RecordEvent) error {
			if blockSave.Load() {
				return errors.New("simulated transient db error after re-enable")
			}
			return e.Next()
		})
		newWarn := []reconcile.StepWarning{{Code: "mihomo.proxy_apply_state_save_failed", Params: map[string]any{"error": "reenabled-warning"}}}
		_ = h.svc.RecordApplyWarnings(ctx, h.instanceID, newWarn)
		blockSave.Store(false)

		stBeforeRelease, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil || len(stBeforeRelease.LastApplyWarnings) != 1 {
			close(releaseTX1)
			t.Fatalf("expected re-enabled memory warning before releasing TX1, got st=%+v err=%v", stBeforeRelease, err)
		}

		// 放行迟到的 TX1（manage_config=false）通知：绝不得误清 TX2 重开后产生的新内存告警。
		close(releaseTX1)
		if err := <-tx1Done; err != nil {
			t.Fatalf("TX1 UpdateInstance(manage_config=false): %v", err)
		}

		stAfter, err := h.svc.GetInstanceStatus(ctx, h.instanceID)
		if err != nil {
			t.Fatal(err)
		}
		if len(stAfter.LastApplyWarnings) != 1 || stAfter.LastApplyWarnings[0].Params["error"] != "reenabled-warning" {
			t.Fatalf("late manage_config=false notification wrongly cleared newer re-enabled memory warning: got %+v", stAfter.LastApplyWarnings)
		}
	})
}
