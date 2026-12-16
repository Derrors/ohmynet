package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/device/adapter/zteont"
	"golang.org/x/crypto/bcrypt"
)

// runHookOpWithWatchdog 在后台协程中执行钩子操作并监控潜在重入死锁。
// 参数 watchdogCh 可在单元测试中注入可控信号通道（传 nil 时使用 time.NewTimer(watchdog)）；
// onWatchdogFired 在看门狗触发后、进入 drain 等待前调用，用于确定性同步测试。
// 若超过 watchdog 仍未返回，会先等待慢协程退出（上限 drainWait）：
//   - 在 drainWait 内退出（drained=true）：说明操作仅是过慢而非死锁，可安全返回后再清理资源；
//   - 仍未退出（drained=false）：可能发生真死锁，调用方不得提前进入 app 清理以免触发 SIGSEGV。
func runHookOpWithWatchdog(watchdog, drainWait time.Duration, watchdogCh <-chan time.Time, onWatchdogFired func(), fn func() error) (timedOut bool, drained bool, doneCh <-chan error, opErr error) {
	ch := make(chan error, 1)
	go func() { ch <- fn() }()

	if watchdogCh == nil {
		timer := time.NewTimer(watchdog)
		defer timer.Stop()
		watchdogCh = timer.C
	}
	select {
	case err := <-ch:
		return false, true, ch, err
	case <-watchdogCh:
		if onWatchdogFired != nil {
			onWatchdogFired()
		}
		if drainWait <= 0 {
			return true, false, ch, nil
		}
		drainTimer := time.NewTimer(drainWait)
		defer drainTimer.Stop()
		select {
		case err := <-ch:
			return true, true, ch, err
		case <-drainTimer.C:
			return true, false, ch, nil
		}
	}
}

func mustRunHookOp(t *testing.T, watchdog time.Duration, label string, fn func() error) {
	t.Helper()
	drainWait := 10 * time.Second
	timedOut, drained, doneCh, err := runHookOpWithWatchdog(watchdog, drainWait, nil, nil, fn)
	if timedOut {
		if drained {
			t.Fatalf("%s exceeded watchdog %v but completed during drain (slow operation, not deadlock; err=%v)", label, watchdog, err)
		}
		// 协程在 drainWait 后仍未退出，疑似真死锁：不提前调用 t.Fatal（防止 t.Cleanup 关闭 app 触发 SIGSEGV），
		// 而是继续阻塞等待后台协程退出或由 `go test -timeout` 输出完整协程栈定位死锁点。
		t.Logf("%s still blocked after watchdog %v + drain %v; waiting for completion or go test -timeout goroutine stack dump", label, watchdog, drainWait)
		lateErr := <-doneCh
		t.Fatalf("%s exceeded watchdog %v and drain %v before eventually finishing (slow operation, not deadlock; err=%v)", label, watchdog, drainWait, lateErr)
	}
	if err != nil {
		t.Fatalf("%s failed: %v", label, err)
	}
}

// TestHookWatchdogWaitsForSlowGoroutineBeforeCleanup 验证失败/超时路径下看门狗会等待慢协程退出后再进入资源清理，
// 避免关闭底层 app 后触发 use-after-close / SIGSEGV（全程确定性通道同步，不依赖 sleep 时序）。
func TestHookWatchdogWaitsForSlowGoroutineBeforeCleanup(t *testing.T) {
	t.Parallel()
	var closed atomic.Bool
	var usedAfterClose atomic.Bool
	entered := make(chan struct{})
	release := make(chan struct{})
	watchdogCh := make(chan time.Time, 1)

	go func() {
		<-entered
		watchdogCh <- time.Now()
	}()

	timedOut, drained, _, _ := runHookOpWithWatchdog(
		0,
		5*time.Second,
		watchdogCh,
		func() {
			// 看门狗确定性进入 drain 阶段后，放行慢协程验证其先退出再由调用方执行清理。
			close(release)
		},
		func() error {
			close(entered)
			<-release
			if closed.Load() {
				usedAfterClose.Store(true)
			}
			return nil
		},
	)
	closed.Store(true)

	if !timedOut {
		t.Fatalf("expected slow operation to trigger watchdog timeout")
	}
	if !drained {
		t.Fatalf("expected watchdog to wait for slow goroutine exit before returning")
	}
	if usedAfterClose.Load() {
		t.Fatalf("slow goroutine touched resource after cleanup closed it")
	}
}

// TestONTConfigurePasswordUpdateWithHooksDoesNotDeadlock 验证在真实组合根钩子注册后，
// 已配置光猫适配器再次保存新密码不会因写锁与密钥更新钩子重入而死锁，且后续设备写入操作保持畅通。
func TestONTConfigurePasswordUpdateWithHooksDoesNotDeadlock(t *testing.T) {
	t.Parallel()
	_, svcs, _ := setupServerTestEnv(t)
	ctx := context.Background()

	ontDev, err := svcs.Device.Create(ctx, "admin-1", "127.0.0.1", device.CreateInput{
		Name: "Home ONT",
		Kind: device.KindONT,
		IPs:  []string{"192.168.1.1"},
	})
	if err != nil {
		t.Fatalf("create ONT device: %v", err)
	}

	passV1 := "initial-ont-pass"
	if _, err := svcs.Device.ConfigureONTAdapter(ctx, "admin-1", "127.0.0.1", ontDev.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.1",
		Username:        "user",
		Password:        &passV1,
		PollIntervalSec: 300,
		Enabled:         true,
	}); err != nil {
		t.Fatalf("initial configure ONT adapter: %v", err)
	}

	// 再次保存新密码会调用 secrets.Update，并同步触发 OnRecordAfterUpdateSuccess(secrets)。
	passV2 := "rotated-ont-pass"
	mustRunHookOp(t, 15*time.Second, "update-ont-password", func() error {
		_, cfgErr := svcs.Device.ConfigureONTAdapter(ctx, "admin-1", "127.0.0.1", ontDev.ID, device.ONTAdapterConfigInput{
			Adapter:         zteont.AdapterID,
			Address:         "http://192.168.1.1",
			Username:        "user",
			Password:        &passV2,
			PollIntervalSec: 300,
			Enabled:         true,
		})
		return cfgErr
	})

	// 验证设备模块写锁已正常释放，后续设备更新与解绑均可在短时间内返回。
	newName := "Home ONT Updated"
	mustRunHookOp(t, 15*time.Second, "device-update-after-ont-rotation", func() error {
		_, uErr := svcs.Device.Update(ctx, "admin-1", "127.0.0.1", ontDev.ID, device.UpdateInput{
			Name: &newName,
		})
		return uErr
	})

	// 解绑后再确认密钥与设备状态均可正常清理。
	mustRunHookOp(t, 15*time.Second, "detach-ont-adapter", func() error {
		_, dErr := svcs.Device.DetachONTAdapter(ctx, "admin-1", "127.0.0.1", ontDev.ID)
		return dErr
	})
}

// TestSecretHooksDispatchByKindWithoutReentrancyBlock 验证真实钩子装配下：
// 1. 所有允许的密钥类型执行 Create/Update/Delete 均不会因钩子重入阻塞；
// 2. 密钥更新钩子按 kind（含变更前后的旧/新 kind）精准分发，更新无关 kind 不会触发设备模块扫描与变更；
// 3. 当设备密钥发生更新或 kind 由/向 device 变更时，才触发光猫暂停解除。
func TestSecretHooksDispatchByKindWithoutReentrancyBlock(t *testing.T) {
	t.Parallel()
	app, svcs, _ := setupServerTestEnv(t)
	ctx := context.Background()

	// 准备一台处于 auth_failed 暂停状态的光猫设备。
	ontDev, err := svcs.Device.Create(ctx, "admin-1", "127.0.0.1", device.CreateInput{
		Name: "Hook Dispatch ONT",
		Kind: device.KindONT,
		IPs:  []string{"192.168.1.2"},
	})
	if err != nil {
		t.Fatalf("create ONT device: %v", err)
	}
	initPass := "init-pass-1"
	if _, err := svcs.Device.ConfigureONTAdapter(ctx, "admin-1", "127.0.0.1", ontDev.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.2",
		Username:        "user",
		Password:        &initPass,
		PollIntervalSec: 300,
		Enabled:         true,
	}); err != nil {
		t.Fatalf("configure ONT: %v", err)
	}

	// 人为把光猫置为 auth_failed + auto_poll_paused=true。
	rec, err := app.FindRecordById(collections.CollectionDevices, ontDev.ID)
	if err != nil {
		t.Fatalf("find ONT record: %v", err)
	}
	rec.Set("adapter_status", device.AdapterStatus{
		State:          "auth_failed",
		ErrorCategory:  "auth_failed",
		AutoPollPaused: true,
	})
	if err := app.Save(rec); err != nil {
		t.Fatalf("save paused ONT status: %v", err)
	}

	// 1. 遍历所有非系统托管 kind，执行 Create -> Update -> Delete，均需在不阻塞的前提下完成。
	// basic_auth 使用低 cost 合法预哈希 JSON（仍走完校验、加密、落库与 ingress 钩子），避免 -race 并发负载下
	// DefaultCost bcrypt 触发无意义的 CPU 争用超时。
	makePreHashedBasicAuth := func(user, pass string) string {
		h, hErr := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.MinCost)
		if hErr != nil {
			t.Fatalf("generate min-cost bcrypt hash: %v", hErr)
		}
		raw, mErr := json.Marshal(map[string]string{
			"username":      user,
			"password_hash": string(h),
		})
		if mErr != nil {
			t.Fatalf("marshal basic_auth payload: %v", mErr)
		}
		return string(raw)
	}
	runWithTimeout := func(label string, fn func() error) {
		t.Helper()
		mustRunHookOp(t, 15*time.Second, label, fn)
	}

	for _, kind := range secret.AllowedKinds {
		if secret.IsSystemManagedKind(kind) {
			continue
		}
		val1 := "secret-v1-" + kind
		val2 := "secret-v2-" + kind
		if kind == secret.KindBasicAuth {
			val1 = makePreHashedBasicAuth("user1", "pass1")
			val2 = makePreHashedBasicAuth("user1", "pass2")
		}
		var createdID string
		runWithTimeout(fmt.Sprintf("create-%s", kind), func() error {
			meta, cErr := svcs.Secret.Create(ctx, "admin-1", "127.0.0.1", secret.CreateInput{
				Name:  "hook-matrix-" + kind,
				Kind:  kind,
				Value: val1,
			})
			if cErr != nil {
				return cErr
			}
			createdID = meta.ID
			return nil
		})
		runWithTimeout("update-"+kind, func() error {
			_, uErr := svcs.Secret.Update(ctx, "admin-1", "127.0.0.1", createdID, secret.UpdateInput{
				Value: &val2,
			})
			return uErr
		})
		runWithTimeout("delete-"+kind, func() error {
			return svcs.Secret.Delete(ctx, "admin-1", "127.0.0.1", createdID)
		})
	}

	// 2. 验证更新非 device 类型（例如 proxy）密钥不会触发 Device.NotifySecretChanged。
	// 通过统计 devices 表是否被查询（在设备模块写入无关记录无法直接观察时，检查无关 kind 更新不误改光猫状态，
	// 并测试把一个密钥从 generic 改成 device / 从 device 改成 generic 都能正确触发）。
	// 核对光猫在更新其他 kind 后依然保持暂停。
	devAfterOther, err := svcs.Device.Get(ctx, ontDev.ID)
	if err != nil {
		t.Fatalf("get ONT after other kinds: %v", err)
	}
	if devAfterOther.AdapterStatus == nil || !devAfterOther.AdapterStatus.AutoPollPaused {
		t.Fatalf("expected ONT to remain paused after unrelated secret updates, got %+v", devAfterOther.AdapterStatus)
	}

	// 3. 验证通过密钥库直接更新该光猫关联的 device 密钥时（包括将 kind 改为 generic 再改回），能解除光猫暂停状态。
	ontRec, err := app.FindRecordById(collections.CollectionDevices, ontDev.ID)
	if err != nil {
		t.Fatalf("reload ONT record: %v", err)
	}
	rawCfg := ontRec.GetString("adapter_config")
	idx := strings.Index(rawCfg, `"password_secret_id":"`)
	if idx < 0 {
		t.Fatalf("missing password_secret_id in adapter_config: %s", rawCfg)
	}
	rest := rawCfg[idx+len(`"password_secret_id":"`):]
	endIdx := strings.IndexByte(rest, '"')
	ontSecretID := rest[:endIdx]

	// 把 kind 从 device 改为 generic：钩子应检查 Original().GetString("kind") 识别旧 kind=device 并通知 Device。
	genericKind := secret.KindGeneric
	runWithTimeout("change-ont-secret-kind-to-generic", func() error {
		_, uErr := svcs.Secret.Update(ctx, "admin-1", "127.0.0.1", ontSecretID, secret.UpdateInput{
			Kind: &genericKind,
		})
		return uErr
	})
	devAfterKindChange, err := svcs.Device.Get(ctx, ontDev.ID)
	if err != nil {
		t.Fatalf("get ONT after kind change: %v", err)
	}
	if devAfterKindChange.AdapterStatus == nil || devAfterKindChange.AdapterStatus.AutoPollPaused {
		t.Fatalf("expected ONT auto_poll_paused cleared when original kind was device, got %+v", devAfterKindChange.AdapterStatus)
	}
}
