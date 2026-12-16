package auth

import (
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ActorFromEvent 从已认证的 HTTP 请求事件中提取当前操作者用户 ID；未认证时返回空字符串。
// 供所有业务模块的 HTTP 处理器复用，避免各模块重复实现 actorID / requestActor。
func ActorFromEvent(e *core.RequestEvent) string {
	if e == nil || e.Auth == nil {
		return ""
	}
	return e.Auth.Id
}

// IsAuthenticatedUser 判断当前请求是否已通过 ohmynet users 集合完成认证（不区分角色，排除 superuser 等其他集合）。
func IsAuthenticatedUser(e *core.RequestEvent) bool {
	if e == nil || e.Auth == nil || e.Auth.Collection() == nil {
		return false
	}
	return e.Auth.Collection().Name == collections.CollectionUsers
}

// IsAdmin 判断当前请求的认证主体是否为具有 admin 角色的业务用户。
func IsAdmin(e *core.RequestEvent) bool {
	if !IsAuthenticatedUser(e) {
		return false
	}
	return UserRole(e.Auth) == RoleAdmin
}
