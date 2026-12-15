package server

import (
	"context"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const hookCertReloadTimeout = 10 * time.Second

type mihomoSecretHookTarget interface {
	NotifySecretChanged(secretID string)
	InstanceIDsBySecret(secretID string) []string
}

type mihomoLogHubHookTarget interface {
	NotifyInstanceChanged(instanceID string)
}

type ingressSecretHookTarget interface {
	InvalidateSecretCache()
	ReloadCertificates(ctx context.Context) error
}

type secretChangeNotifier interface {
	NotifySecretChanged(secretID string)
}

type secretHookTargets struct {
	mihomo       mihomoSecretHookTarget
	mihomoLogHub mihomoLogHubHookTarget
	ingress      ingressSecretHookTarget
	tunnel       secretChangeNotifier
	agent        secretChangeNotifier
	device       secretChangeNotifier
}

// secretKindMatches 检查密钥变更前（Original）与变更后的 kind 是否命中目标集合，
// 确保仅将更新/删除通知分发给关心对应 kind 的模块，同时兼容 kind 变更迁移场景。
func secretKindMatches(e *core.RecordEvent, targets ...string) bool {
	if e == nil || e.Record == nil {
		return false
	}
	curKind := strings.ToLower(strings.TrimSpace(e.Record.GetString("kind")))
	origKind := ""
	if orig := e.Record.Original(); orig != nil {
		origKind = strings.ToLower(strings.TrimSpace(orig.GetString("kind")))
	}
	for _, target := range targets {
		if curKind == target || origKind == target {
			return true
		}
	}
	return false
}

// RegisterHooks 注册所有核心服务的 PocketBase 事件钩子（与 svcs.Traffic 是否启用完全解耦）。
func RegisterHooks(svcs *Services) {
	if svcs == nil {
		return
	}
	if svcs.Audit != nil {
		svcs.Audit.RegisterHooks()
	}
	app := svcs.app()
	if app == nil {
		return
	}

	// 用户登出、改密（tokenKey 轮换）或被删除时，立即断开其活跃流量 WS、控制台日志 WS（4003）与隧道日志 SSE 流并作废旧票据。
	app.OnRecordAfterUpdateSuccess(migrations.CollectionUsers).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil {
			if svcs.Traffic != nil {
				svcs.Traffic.RevokeUserIfTokenKeyChanged(e.Record.Id, e.Record.TokenKey())
			}
			if svcs.Proxy != nil {
				svcs.Proxy.RevokeConsoleUserIfTokenKeyChanged(e.Record.Id, e.Record.TokenKey())
			}
			if svcs.Tunnel != nil {
				svcs.Tunnel.RevokeUserIfTokenKeyChanged(e.Record.Id, e.Record.TokenKey())
			}
		}
		return e.Next()
	})
	app.OnRecordAfterDeleteSuccess(migrations.CollectionUsers).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil {
			if svcs.Traffic != nil {
				svcs.Traffic.RevokeUser(e.Record.Id)
			}
			if svcs.Proxy != nil {
				svcs.Proxy.RevokeConsoleUser(e.Record.Id)
			}
			if svcs.Tunnel != nil {
				svcs.Tunnel.RevokeUser(e.Record.Id)
			}
		}
		return e.Next()
	})

	var targets secretHookTargets
	if svcs.Mihomo != nil {
		targets.mihomo = svcs.Mihomo
	}
	if svcs.MihomoLogHub != nil {
		targets.mihomoLogHub = svcs.MihomoLogHub
	}
	if svcs.Ingress != nil {
		targets.ingress = svcs.Ingress
	}
	if svcs.Tunnel != nil {
		targets.tunnel = svcs.Tunnel
	}
	if svcs.Agent != nil {
		targets.agent = svcs.Agent
	}
	if svcs.Device != nil {
		targets.device = svcs.Device
	}
	registerSecretHooks(app, targets)
}

// registerSecretHooks 绑定密钥更新与删除后的按 kind 精准分发钩子。
func registerSecretHooks(app core.App, targets secretHookTargets) {
	app.OnRecordAfterUpdateSuccess(migrations.CollectionSecrets).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil {
			secretID := e.Record.Id
			if targets.mihomo != nil && secretKindMatches(e, secret.KindMihomo) {
				targets.mihomo.NotifySecretChanged(secretID)
				if targets.mihomoLogHub != nil {
					for _, instID := range targets.mihomo.InstanceIDsBySecret(secretID) {
						targets.mihomoLogHub.NotifyInstanceChanged(instID)
					}
				}
			}
			if targets.ingress != nil {
				if secretKindMatches(e, secret.KindBasicAuth) {
					targets.ingress.InvalidateSecretCache()
				}
				if secretKindMatches(e, secret.KindTLSKey) {
					reloadCtx, cancel := context.WithTimeout(context.Background(), hookCertReloadTimeout)
					_ = targets.ingress.ReloadCertificates(reloadCtx)
					cancel()
				}
			}
			if targets.tunnel != nil && secretKindMatches(e, secret.KindFRP) {
				targets.tunnel.NotifySecretChanged(secretID)
			}
			if targets.agent != nil && secretKindMatches(e, secret.KindAgent, secret.KindFRP) {
				targets.agent.NotifySecretChanged(secretID)
			}
			if targets.device != nil && secretKindMatches(e, secret.KindDevice) {
				targets.device.NotifySecretChanged(secretID)
			}
		}
		return e.Next()
	})
	app.OnRecordAfterDeleteSuccess(migrations.CollectionSecrets).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil && targets.ingress != nil && secretKindMatches(e, secret.KindBasicAuth) {
			targets.ingress.InvalidateSecretCache()
		}
		return e.Next()
	})
}
