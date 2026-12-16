package proxy_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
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

// TestProxyInstanceSettingsDefaultsAndConcurrentFirstCreate 验证：
// 1. proxy_instance_settings 记录不存在时按默认值（off、false、空）返回；
// 2. 多个并发首次写入同时触发创建记录时依赖唯一索引与事务安全收敛，不报错也不丢更新。
func TestProxyInstanceSettingsDefaultsAndConcurrentFirstCreate(t *testing.T) {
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

// TestApplyInstanceSettingsConcurrentWithAutoApplyAndModeSwitch 使用确定性同步钩子验证：
// ApplyInstanceSettings 持实例锁覆盖整个读改写过程，与订阅自动应用开关及接管模式切换并发执行时不丢更新。
func TestApplyInstanceSettingsConcurrentWithAutoApplyAndModeSwitch(t *testing.T) {
	ctx := context.Background()

	t.Run("speedtest_url_concurrent_with_auto_apply_subscriptions", func(t *testing.T) {
		h, _ := setupInstanceSettingsTest(t)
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
		// goroutine 1 已持实例锁并停在事务写入前；此时启动 goroutine 2 开启 auto_apply_subscriptions，
		// 应被实例锁串行阻塞而非并发覆写。
		g2Done := make(chan error, 1)
		go func() {
			_, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
				AutoApplySubscriptions: &autoOn,
			})
			g2Done <- err
		}()

		select {
		case err := <-g2Done:
			t.Fatalf("expected concurrent ApplyInstanceSettings to block on instance lock, finished early with err=%v", err)
		case <-time.After(40 * time.Millisecond):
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

	t.Run("speedtest_url_concurrent_with_switch_proxy_mode_off", func(t *testing.T) {
		h, _ := setupInstanceSettingsTest(t)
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

		wantURL := "http://example.com/speed-before-off"
		g1Done := make(chan error, 1)
		go func() {
			_, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
				SpeedtestURL: &wantURL,
			})
			g1Done <- err
		}()

		<-entered
		g2Done := make(chan error, 1)
		go func() {
			_, err := h.svc.SwitchProxyMode(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.ProxyModeOff)
			g2Done <- err
		}()

		select {
		case err := <-g2Done:
			t.Fatalf("expected SwitchProxyMode to block on instance lock, finished early with err=%v", err)
		case <-time.After(40 * time.Millisecond):
		}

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
			t.Fatalf("unexpected status after concurrent settings + mode off: %+v", st)
		}
	})
}

// TestApplyInstanceSettingsConcurrentWithMihomoUpdateReset 使用确定性同步钩子验证：
// 当 ApplyInstanceSettings 持有 proxy 实例锁但尚未进入写事务时，mihomo.UpdateInstance 触发同事务复位：
// 1. 事务内钩子不获取 proxy 实例锁，因此不会发生死锁；
// 2. ApplyInstanceSettings 进入事务重读后，绝不覆盖复位结果。
func TestApplyInstanceSettingsConcurrentWithMihomoUpdateReset(t *testing.T) {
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
		resetDone := make(chan error, 1)
		go func() {
			_, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
				Name:       "test-mihomo",
				ConfigPath: mihomo.StringOpt(newCfgPath),
			})
			resetDone <- err
		}()

		select {
		case err := <-resetDone:
			if err != nil {
				t.Fatalf("UpdateInstance(config_path) failed: %v", err)
			}
		case <-time.After(3 * time.Second):
			close(release)
			t.Fatal("deadlock detected: UpdateInstance(config_path) blocked on proxy instance lock")
		}

		close(release)
		if err := <-g1Done; err != nil {
			t.Fatalf("ApplyInstanceSettings(speedtest_url) failed: %v", err)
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
			ReloadPath: mihomo.StringOpt("/etc/mihomo/reloaded.yaml"),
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
			ConfigPath: mihomo.StringOpt(newPath),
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
		ConfigPath: mihomo.StringOpt(filepath.Join(t.TempDir(), "reset.yaml")),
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
	// 并发修改 reload_path 触发同事务复位（清空 import_layout、失效导入记录）。
	if _, err := mihomoSvc.UpdateInstance(ctx, "admin1", "192.0.2.1", h.instanceID, mihomo.InstanceInput{
		Name:       "test-mihomo",
		ReloadPath: mihomo.StringOpt("/etc/mihomo/reloaded-concurrent.yaml"),
	}); err != nil {
		close(release)
		t.Fatalf("UpdateInstance(reload_path): %v", err)
	}

	close(release)
	res := <-impCh
	if !errors.Is(res.err, proxy.ErrConflict) {
		t.Fatalf("expected ErrConflict when path changed before round-trip save, got dto=%+v err=%v", res.dto, res.err)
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
		if _, err := mihomoSvc2.UpdateInstance(ctx, "admin1", "192.0.2.1", h2.instanceID, mihomo.InstanceInput{
			Name:       instOrig.Name,
			ReloadPath: mihomo.StringOpt("/etc/mihomo/temp-other.yaml"),
		}); err != nil {
			close(release2)
			t.Fatal(err)
		}
		if _, err := mihomoSvc2.UpdateInstance(ctx, "admin1", "192.0.2.1", h2.instanceID, mihomo.InstanceInput{
			Name:       instOrig.Name,
			ReloadPath: mihomo.StringOpt(instOrig.ReloadPath),
		}); err != nil {
			close(release2)
			t.Fatal(err)
		}
		close(release2)
		if err := <-impCh2; !errors.Is(err, proxy.ErrConflict) {
			t.Fatalf("expected ErrConflict on ABA reload_path reset, got: %v", err)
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
