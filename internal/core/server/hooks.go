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

	// 用户登出、改密（tokenKey 轮换）或被删除时，立即断开其活跃流量 WS 与控制台日志 WS（4003）并作废旧票据。
	app.OnRecordAfterUpdateSuccess(migrations.CollectionUsers).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil {
			if svcs.Traffic != nil {
				svcs.Traffic.RevokeUserIfTokenKeyChanged(e.Record.Id, e.Record.TokenKey())
			}
			if svcs.Proxy != nil {
				svcs.Proxy.RevokeConsoleUserIfTokenKeyChanged(e.Record.Id, e.Record.TokenKey())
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
		}
		return e.Next()
	})

	// 密钥元数据或密文更新后，按新旧 kind 精准通知关心该类型的依赖方，避免无关密钥变更引发跨模块锁竞争与全表扫描。
	app.OnRecordAfterUpdateSuccess(migrations.CollectionSecrets).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil {
			secretID := e.Record.Id
			if svcs.Mihomo != nil && secretKindMatches(e, secret.KindMihomo) {
				svcs.Mihomo.NotifySecretChanged(secretID)
				if svcs.MihomoLogHub != nil {
					for _, instID := range svcs.Mihomo.InstanceIDsBySecret(secretID) {
						svcs.MihomoLogHub.NotifyInstanceChanged(instID)
					}
				}
			}
			if svcs.Ingress != nil {
				if secretKindMatches(e, secret.KindBasicAuth) {
					svcs.Ingress.InvalidateSecretCache()
				}
				if secretKindMatches(e, secret.KindTLSKey) {
					reloadCtx, cancel := context.WithTimeout(context.Background(), hookCertReloadTimeout)
					_ = svcs.Ingress.ReloadCertificates(reloadCtx)
					cancel()
				}
			}
			if svcs.Tunnel != nil && secretKindMatches(e, secret.KindFRP) {
				svcs.Tunnel.NotifySecretChanged(secretID)
			}
			if svcs.Agent != nil && secretKindMatches(e, secret.KindAgent, secret.KindFRP) {
				svcs.Agent.NotifySecretChanged(secretID)
			}
			if svcs.Device != nil && secretKindMatches(e, secret.KindDevice) {
				svcs.Device.NotifySecretChanged(secretID)
			}
		}
		return e.Next()
	})
	app.OnRecordAfterDeleteSuccess(migrations.CollectionSecrets).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil && svcs.Ingress != nil && secretKindMatches(e, secret.KindBasicAuth) {
			svcs.Ingress.InvalidateSecretCache()
		}
		return e.Next()
	})
}
