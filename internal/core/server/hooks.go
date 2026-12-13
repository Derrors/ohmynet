package server

import (
	"context"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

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

	// B3 / M4b：用户登出、改密（tokenKey 轮换）或被删除时，立即断开其活跃流量 WS 与控制台日志 WS（4003）并作废旧票据。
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

	// R2 / M3a / M4b / M9：密钥元数据或密文更新后，通知所有依赖方刷新缓存、重连或恢复被凭据错误暂停的轮询。
	app.OnRecordAfterUpdateSuccess(migrations.CollectionSecrets).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil {
			secretID := e.Record.Id
			kind := e.Record.GetString("kind")
			if svcs.Mihomo != nil {
				svcs.Mihomo.NotifySecretChanged(secretID)
				if svcs.MihomoLogHub != nil {
					for _, instID := range svcs.Mihomo.InstanceIDsBySecret(secretID) {
						svcs.MihomoLogHub.NotifyInstanceChanged(instID)
					}
				}
			}
			if svcs.Ingress != nil {
				svcs.Ingress.InvalidateSecretCache()
				if kind == secret.KindTLSKey {
					_ = svcs.Ingress.ReloadCertificates(context.Background())
				}
			}
			if svcs.Tunnel != nil && kind == secret.KindFRP {
				svcs.Tunnel.NotifySecretChanged(secretID)
			}
			if svcs.Agent != nil {
				svcs.Agent.NotifySecretChanged(secretID)
			}
			if svcs.Device != nil {
				svcs.Device.NotifySecretChanged(secretID)
			}
		}
		return e.Next()
	})
	app.OnRecordAfterDeleteSuccess(migrations.CollectionSecrets).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil && svcs.Ingress != nil {
			svcs.Ingress.InvalidateSecretCache()
		}
		return e.Next()
	})
}
