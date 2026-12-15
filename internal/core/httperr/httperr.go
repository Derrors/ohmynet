// Package httperr 提供全仓共享的 HTTP 5xx 错误响应辅助函数。
// 所有 5xx 响应一律只向客户端返回通用错误码与文案（包含管理员角色），绝不透传底层 err.Error()；
// 原始错误经统一脱敏后记入服务端日志，供运维排查。
package httperr

import (
	"log/slog"
	"net/http"

	"github.com/Derrors/ohmynet/internal/core/redact"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	// CodeInternalError 表示未分类的服务端内部错误（500）。
	CodeInternalError = "internal_error"
	// CodeBadGateway 表示上游或远端代理请求失败（502）。
	CodeBadGateway = "bad_gateway"
	// CodeServiceUnavailable 表示服务或依赖暂时不可用（503）。
	CodeServiceUnavailable = "service_unavailable"
)

// WriteInternal 将脱敏后的原始错误记入服务端日志，并返回不含内部细节的 500 JSON 响应。
func WriteInternal(e *core.RequestEvent, logger *slog.Logger, err error) error {
	return Write5xx(e, logger, http.StatusInternalServerError, CodeInternalError, "internal server error", err, nil)
}

// WriteBadGateway 将脱敏后的原始错误记入服务端日志，并返回不含内部细节的 502 JSON 响应。
func WriteBadGateway(e *core.RequestEvent, logger *slog.Logger, code, message string, err error) error {
	if code == "" {
		code = CodeBadGateway
	}
	if message == "" {
		message = "upstream service request failed"
	}
	return Write5xx(e, logger, http.StatusBadGateway, code, message, err, nil)
}

// Write5xx 将脱敏后的原始错误记入服务端日志，并返回指定 5xx 状态码的通用错误响应。
// extra 可附加已受控的结构化字段（如 error_code、error_params、result 等），但核心 code/message/error 字段始终由通用值覆盖。
func Write5xx(e *core.RequestEvent, logger *slog.Logger, status int, code, message string, err error, extra map[string]any) error {
	if status < http.StatusInternalServerError || status > 599 {
		status = http.StatusInternalServerError
	}
	if code == "" {
		switch status {
		case http.StatusBadGateway:
			code = CodeBadGateway
		case http.StatusServiceUnavailable:
			code = CodeServiceUnavailable
		default:
			code = CodeInternalError
		}
	}
	if message == "" {
		switch status {
		case http.StatusBadGateway:
			message = "upstream service request failed"
		case http.StatusServiceUnavailable:
			message = "service temporarily unavailable"
		default:
			message = "internal server error"
		}
	}

	if logger == nil {
		logger = slog.Default()
	}
	method := ""
	path := ""
	if e != nil && e.Request != nil {
		method = e.Request.Method
		if e.Request.URL != nil {
			path = redact.SanitizeSubRequestPath(e.Request)
		}
	}
	errText := ""
	if err != nil {
		errText = redact.TextWithKey(nil, err.Error())
	}
	logger.Error("http 5xx error",
		"status", status,
		"code", code,
		"method", method,
		"path", path,
		"error", errText,
	)

	body := make(map[string]any, 3+len(extra))
	for k, v := range extra {
		body[k] = v
	}
	body["code"] = code
	body["message"] = message
	body["error"] = message
	return e.JSON(status, body)
}

// WriteStd5xx 为标准 net/http Handler 提供与 Write5xx 一致的脱敏日志与通用 5xx 文本响应。
func WriteStd5xx(w http.ResponseWriter, r *http.Request, logger *slog.Logger, status int, message string, err error) {
	if status < http.StatusInternalServerError || status > 599 {
		status = http.StatusInternalServerError
	}
	if message == "" {
		switch status {
		case http.StatusBadGateway:
			message = "upstream service request failed"
		case http.StatusServiceUnavailable:
			message = "service temporarily unavailable"
		default:
			message = "internal server error"
		}
	}
	if logger == nil {
		logger = slog.Default()
	}
	method := ""
	path := ""
	if r != nil {
		method = r.Method
		if r.URL != nil {
			path = redact.SanitizeSubRequestPath(r)
		}
	}
	errText := ""
	if err != nil {
		errText = redact.TextWithKey(nil, err.Error())
	}
	logger.Error("http 5xx error",
		"status", status,
		"method", method,
		"path", path,
		"error", errText,
	)
	http.Error(w, message, status)
}
