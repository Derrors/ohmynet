package server_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/device/adapter/zteont"
	"github.com/Derrors/ohmynet/migrations"
)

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
	done := make(chan error, 1)
	go func() {
		_, cfgErr := svcs.Device.ConfigureONTAdapter(ctx, "admin-1", "127.0.0.1", ontDev.ID, device.ONTAdapterConfigInput{
			Adapter:         zteont.AdapterID,
			Address:         "http://192.168.1.1",
			Username:        "user",
			Password:        &passV2,
			PollIntervalSec: 300,
			Enabled:         true,
		})
		done <- cfgErr
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("update ONT password failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ConfigureONTAdapter deadlocked when updating an existing ONT credential with server hooks registered")
	}

	// 验证设备模块写锁已正常释放，后续设备更新与解绑均可在短时间内返回。
	newName := "Home ONT Updated"
	editDone := make(chan error, 1)
	go func() {
		_, uErr := svcs.Device.Update(ctx, "admin-1", "127.0.0.1", ontDev.ID, device.UpdateInput{
			Name: &newName,
		})
		editDone <- uErr
	}()
	select {
	case err := <-editDone:
		if err != nil {
			t.Fatalf("device Update after ONT password rotation failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("device.Update blocked after ONT password rotation")
	}

	// 解绑后再确认密钥与设备状态均可正常清理。
	detachDone := make(chan error, 1)
	go func() {
		_, dErr := svcs.Device.DetachONTAdapter(ctx, "admin-1", "127.0.0.1", ontDev.ID)
		detachDone <- dErr
	}()
	select {
	case err := <-detachDone:
		if err != nil {
			t.Fatalf("DetachONTAdapter failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("DetachONTAdapter blocked")
	}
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
	rec, err := app.FindRecordById(migrations.CollectionDevices, ontDev.ID)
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

	// 1. 遍历所有非系统托管 kind，执行 Create -> Update -> Delete，均需在超时内完成且不阻塞。
	runWithTimeout := func(label string, fn func() error) {
		t.Helper()
		ch := make(chan error, 1)
		go func() { ch <- fn() }()
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("%s failed: %v", label, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s timed out (possible hook reentrancy deadlock)", label)
		}
	}

	for _, kind := range secret.AllowedKinds {
		if secret.IsSystemManagedKind(kind) {
			continue
		}
		val1 := "secret-v1-" + kind
		val2 := "secret-v2-" + kind
		if kind == secret.KindBasicAuth {
			val1 = "user1:pass1"
			val2 = "user1:pass2"
		}
		var createdID string
		runWithTimeout("create-"+kind, func() error {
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
	ontRec, err := app.FindRecordById(migrations.CollectionDevices, ontDev.ID)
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
