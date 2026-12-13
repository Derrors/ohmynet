package server

import (
	"net/http"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/update"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// registerUpdateStatusRoutes 注册只读版本与更新状态接口 GET /api/system/update-status（M8 D7）。
// 该接口受 RequireUser 保护（admin 与 viewer 均可访问），严格只读，不发起任何对外网络请求或提权操作。
func registerUpdateStatusRoutes(se *core.ServeEvent, svcs *Services) {
	if se == nil || svcs == nil {
		return
	}
	se.Router.GET("/api/system/update-status", func(e *core.RequestEvent) error {
		if svcs.DataRootDir != "" && svcs.Audit != nil {
			update.DrainPendingAudits(e.Request.Context(), svcs.DataRootDir, svcs.Audit, nil)
		}
		summary := update.ReadOnlyStatus(svcs.DataRootDir, update.DefaultEnvFile)
		return e.JSON(http.StatusOK, summary)
	}).Bind(auth.RequireUser())
}
