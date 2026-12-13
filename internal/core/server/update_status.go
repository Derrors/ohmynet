package server

import (
	"net/http"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/update"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// registerUpdateStatusRoutes 注册只读版本与更新状态接口 GET /api/system/update-status（M8 D7 / R1 M2）。
// 该接口受 RequireUser 保护（admin 与 viewer 均可访问），严格只读：不发起对外请求、不写库、不触发审计排空。
func registerUpdateStatusRoutes(se *core.ServeEvent, svcs *Services) {
	if se == nil || svcs == nil {
		return
	}
	se.Router.GET("/api/system/update-status", func(e *core.RequestEvent) error {
		summary := update.ReadOnlyStatus(svcs.DataRootDir, update.DefaultEnvFile)
		return e.JSON(http.StatusOK, summary)
	}).Bind(auth.RequireUser())
}
