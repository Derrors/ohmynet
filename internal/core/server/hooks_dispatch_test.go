package server

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

type spyMihomoTarget struct {
	mu          sync.Mutex
	notified    []string
	instanceIDs []string
}

func (s *spyMihomoTarget) NotifySecretChanged(id string) {
	s.mu.Lock()
	s.notified = append(s.notified, id)
	s.mu.Unlock()
}

func (s *spyMihomoTarget) InstanceIDsBySecret(string) []string {
	return append([]string(nil), s.instanceIDs...)
}

type spyLogHubTarget struct {
	mu       sync.Mutex
	notified []string
}

func (s *spyLogHubTarget) NotifyInstanceChanged(id string) {
	s.mu.Lock()
	s.notified = append(s.notified, id)
	s.mu.Unlock()
}

type spyIngressTarget struct {
	mu                sync.Mutex
	cacheInvalidated  int
	certReloads       int
	reloadHasDeadline bool
	reloadTimeout     time.Duration
}

func (s *spyIngressTarget) InvalidateSecretCache() {
	s.mu.Lock()
	s.cacheInvalidated++
	s.mu.Unlock()
}

func (s *spyIngressTarget) ReloadCertificates(ctx context.Context) error {
	s.mu.Lock()
	s.certReloads++
	if dl, ok := ctx.Deadline(); ok {
		s.reloadHasDeadline = true
		s.reloadTimeout = time.Until(dl)
	}
	s.mu.Unlock()
	return nil
}

type spyChangeNotifier struct {
	mu       sync.Mutex
	notified []string
}

func (s *spyChangeNotifier) NotifySecretChanged(id string) {
	s.mu.Lock()
	s.notified = append(s.notified, id)
	s.mu.Unlock()
}

type hookSpySet struct {
	mihomo  *spyMihomoTarget
	logHub  *spyLogHubTarget
	ingress *spyIngressTarget
	tunnel  *spyChangeNotifier
	agent   *spyChangeNotifier
	device  *spyChangeNotifier
}

func newHookSpySet() *hookSpySet {
	return &hookSpySet{
		mihomo:  &spyMihomoTarget{instanceIDs: []string{"inst-1"}},
		logHub:  &spyLogHubTarget{},
		ingress: &spyIngressTarget{},
		tunnel:  &spyChangeNotifier{},
		agent:   &spyChangeNotifier{},
		device:  &spyChangeNotifier{},
	}
}

func (h *hookSpySet) reset() {
	h.mihomo.mu.Lock()
	h.mihomo.notified = nil
	h.mihomo.mu.Unlock()
	h.logHub.mu.Lock()
	h.logHub.notified = nil
	h.logHub.mu.Unlock()
	h.ingress.mu.Lock()
	h.ingress.cacheInvalidated = 0
	h.ingress.certReloads = 0
	h.ingress.reloadHasDeadline = false
	h.ingress.reloadTimeout = 0
	h.ingress.mu.Unlock()
	h.tunnel.mu.Lock()
	h.tunnel.notified = nil
	h.tunnel.mu.Unlock()
	h.agent.mu.Lock()
	h.agent.notified = nil
	h.agent.mu.Unlock()
	h.device.mu.Lock()
	h.device.notified = nil
	h.device.mu.Unlock()
}

func (h *hookSpySet) calledModules() []string {
	var got []string
	h.mihomo.mu.Lock()
	if len(h.mihomo.notified) > 0 {
		got = append(got, "mihomo")
	}
	h.mihomo.mu.Unlock()
	h.logHub.mu.Lock()
	if len(h.logHub.notified) > 0 {
		got = append(got, "mihomo_log_hub")
	}
	h.logHub.mu.Unlock()
	h.ingress.mu.Lock()
	if h.ingress.cacheInvalidated > 0 {
		got = append(got, "ingress_cache")
	}
	if h.ingress.certReloads > 0 {
		got = append(got, "ingress_cert")
	}
	h.ingress.mu.Unlock()
	h.tunnel.mu.Lock()
	if len(h.tunnel.notified) > 0 {
		got = append(got, "tunnel")
	}
	h.tunnel.mu.Unlock()
	h.agent.mu.Lock()
	if len(h.agent.notified) > 0 {
		got = append(got, "agent")
	}
	h.agent.mu.Unlock()
	h.device.mu.Lock()
	if len(h.device.notified) > 0 {
		got = append(got, "device")
	}
	h.device.mu.Unlock()
	slices.Sort(got)
	return got
}

// TestSecretHookDispatchMatrixByKind 通过假实现逐 kind 断言密钥更新、删除及 kind 变更事件
// 只分发给订阅对应 kind 的模块，未订阅模块绝不被误触发，且证书重载带有超时上下文。
func TestSecretHookDispatchMatrixByKind(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: tmpDir})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	logger := slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelError}))
	auditSvc := audit.NewService(app, logger)
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: tmpDir, UseExplicitEnv: true, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}

	spies := newHookSpySet()
	registerSecretHooks(app, secretHookTargets{
		mihomo:       spies.mihomo,
		mihomoLogHub: spies.logHub,
		ingress:      spies.ingress,
		tunnel:       spies.tunnel,
		agent:        spies.agent,
		device:       spies.device,
	})

	wantOnUpdate := map[string][]string{
		secret.KindMihomo:      {"mihomo", "mihomo_log_hub"},
		secret.KindGeoIP:       nil,
		secret.KindMaxMind:     nil,
		secret.KindCloudflare:  nil,
		secret.KindAliyun:      nil,
		secret.KindDNSPod:      nil,
		secret.KindACMEAccount: nil,
		secret.KindTLSKey:      {"ingress_cert"},
		secret.KindBasicAuth:   {"ingress_cache"},
		secret.KindFRP:         {"agent", "tunnel"},
		secret.KindAgent:       {"agent"},
		secret.KindProxy:       nil,
		secret.KindDevice:      {"device"},
		secret.KindGeneric:     nil,
	}

	// 覆盖全部 AllowedKinds（含 tls_key、acme_account、agent 等系统托管类型），无遗漏。
	for _, kind := range secret.AllowedKinds {
		if _, ok := wantOnUpdate[kind]; !ok {
			t.Fatalf("secret kind %q missing from expected hook dispatch matrix", kind)
		}
		t.Run("update_and_delete_"+kind, func(t *testing.T) {
			v1 := "val-1-" + kind
			v2 := "val-2-" + kind
			if kind == secret.KindBasicAuth {
				v1 = "admin:pass1"
				v2 = "admin:pass2"
			}
			spies.reset()
			meta, cErr := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
				Name:  "dispatch-" + kind,
				Kind:  kind,
				Value: v1,
			})
			if cErr != nil {
				t.Fatalf("create %s: %v", kind, cErr)
			}
			if got := spies.calledModules(); len(got) != 0 {
				t.Fatalf("create %s should not invoke update/delete hooks, got %v", kind, got)
			}

			// Update：必须精准命中 wantOnUpdate[kind]（系统托管类型更新描述字段，或非托管类型更新密文值，均触发相同更新钩子）
			spies.reset()
			updIn := secret.UpdateInput{Value: &v2}
			if secret.IsSystemManagedKind(kind) {
				desc := "rotated-system-managed-" + kind
				updIn = secret.UpdateInput{Description: &desc}
			}
			if _, uErr := secSvc.Update(ctx, "admin", "127.0.0.1", meta.ID, updIn); uErr != nil {
				t.Fatalf("update %s: %v", kind, uErr)
			}
			want := append([]string(nil), wantOnUpdate[kind]...)
			slices.Sort(want)
			if got := spies.calledModules(); !slices.Equal(got, want) {
				t.Fatalf("update kind=%s: notified modules=%v, want %v", kind, got, want)
			}
			if kind == secret.KindTLSKey {
				spies.ingress.mu.Lock()
				hasDL := spies.ingress.reloadHasDeadline
				timeout := spies.ingress.reloadTimeout
				spies.ingress.mu.Unlock()
				if !hasDL || timeout <= 0 || timeout > hookCertReloadTimeout+time.Second {
					t.Fatalf("tls_key ReloadCertificates expected bounded context deadline <= %v, got hasDeadline=%v remaining=%v",
						hookCertReloadTimeout, hasDL, timeout)
				}
			}

			// Delete：仅 basic_auth 触发 ingress_cache 失效，其余 kind 不触发任何模块
			spies.reset()
			if dErr := secSvc.Delete(ctx, "admin", "127.0.0.1", meta.ID); dErr != nil {
				t.Fatalf("delete %s: %v", kind, dErr)
			}
			var wantDel []string
			if kind == secret.KindBasicAuth {
				wantDel = []string{"ingress_cache"}
			}
			if got := spies.calledModules(); !slices.Equal(got, wantDel) {
				t.Fatalf("delete kind=%s: notified modules=%v, want %v", kind, got, wantDel)
			}
		})
	}

	// 验证修改密钥 kind 时同时按旧 kind（Original）与新 kind 分发
	kindTransitions := []struct {
		name     string
		fromKind string
		toKind   string
		want     []string
	}{
		{
			name:     "device_to_frp",
			fromKind: secret.KindDevice,
			toKind:   secret.KindFRP,
			want:     []string{"agent", "device", "tunnel"},
		},
		{
			name:     "mihomo_to_tls_key",
			fromKind: secret.KindMihomo,
			toKind:   secret.KindTLSKey,
			want:     []string{"ingress_cert", "mihomo", "mihomo_log_hub"},
		},
		{
			name:     "basic_auth_to_generic",
			fromKind: secret.KindBasicAuth,
			toKind:   secret.KindGeneric,
			want:     []string{"ingress_cache"},
		},
		{
			name:     "frp_to_generic",
			fromKind: secret.KindFRP,
			toKind:   secret.KindGeneric,
			want:     []string{"agent", "tunnel"},
		},
	}

	for _, tc := range kindTransitions {
		t.Run("transition_"+tc.name, func(t *testing.T) {
			initVal := "transition-val"
			if tc.fromKind == secret.KindBasicAuth {
				initVal = "u:p"
			}
			meta, cErr := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
				Name:  "transition-" + tc.name,
				Kind:  tc.fromKind,
				Value: initVal,
			})
			if cErr != nil {
				t.Fatalf("create %s: %v", tc.name, cErr)
			}
			spies.reset()
			if secret.IsSystemManagedKind(tc.toKind) {
				rec, fErr := app.FindRecordById(migrations.CollectionSecrets, meta.ID)
				if fErr != nil {
					t.Fatalf("find secret %s: %v", meta.ID, fErr)
				}
				rec.Set("kind", tc.toKind)
				if sErr := app.Save(rec); sErr != nil {
					t.Fatalf("save kind transition %s->%s: %v", tc.fromKind, tc.toKind, sErr)
				}
			} else {
				toKind := tc.toKind
				if _, uErr := secSvc.Update(ctx, "admin", "127.0.0.1", meta.ID, secret.UpdateInput{Kind: &toKind}); uErr != nil {
					t.Fatalf("update kind %s->%s: %v", tc.fromKind, tc.toKind, uErr)
				}
			}
			want := append([]string(nil), tc.want...)
			slices.Sort(want)
			if got := spies.calledModules(); !slices.Equal(got, want) {
				t.Fatalf("kind transition %s->%s: notified=%v, want %v", tc.fromKind, tc.toKind, got, want)
			}
		})
	}
}
