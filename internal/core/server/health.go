package server

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/Derrors/ohmynet/internal/core/version"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/hook"
)

const healthEnrichMiddlewareID = "ohmynetHealthEnrich"

// healthEnrichMiddleware 包装 PocketBase 内置 GET /api/health 响应，
// 在保持 {code, message, data} 结构及 superuser 原有字段（canBackup、realIP、possibleProxyHeader）不变的前提下，
// 向 data 增量注入 version、commit、build_time 以及主密钥不匹配标记 secrets_key_mismatch，
// 同时避免重复注册路由引发 panic。
func healthEnrichMiddleware(keyMismatch func() bool) *hook.Handler[*core.RequestEvent] {
	return &hook.Handler[*core.RequestEvent]{
		Id:       healthEnrichMiddlewareID,
		Priority: apis.DefaultLoadAuthTokenMiddlewarePriority + 1,
		Func: func(e *core.RequestEvent) error {
			if e.Request.Method != http.MethodGet || e.Request.URL.Path != "/api/health" {
				return e.Next()
			}

			origWriter := e.Response
			capWriter := &responseBuffer{
				header: make(http.Header),
				status: http.StatusOK,
			}
			e.Response = capWriter

			err := e.Next()
			e.Response = origWriter
			if err != nil {
				return err
			}

			copyHeaders(origWriter.Header(), capWriter.header)

			if capWriter.status != http.StatusOK {
				origWriter.WriteHeader(capWriter.status)
				_, _ = origWriter.Write(capWriter.body.Bytes())
				return nil
			}

			var payload map[string]any
			if unmarshalErr := json.Unmarshal(capWriter.body.Bytes(), &payload); unmarshalErr != nil {
				origWriter.WriteHeader(capWriter.status)
				_, _ = origWriter.Write(capWriter.body.Bytes())
				return nil
			}

			dataMap, ok := payload["data"].(map[string]any)
			if !ok || dataMap == nil {
				dataMap = map[string]any{}
			}
			info := version.Current()
			dataMap["version"] = info.Version
			dataMap["commit"] = info.Commit
			dataMap["build_time"] = info.BuildTime
			if keyMismatch != nil && keyMismatch() {
				dataMap["secrets_key_mismatch"] = true
			}
			payload["data"] = dataMap

			out, marshalErr := json.Marshal(payload)
			if marshalErr != nil {
				origWriter.WriteHeader(capWriter.status)
				_, _ = origWriter.Write(capWriter.body.Bytes())
				return nil
			}

			origWriter.Header().Del("Content-Length")
			origWriter.Header().Set("Content-Type", "application/json; charset=utf-8")
			origWriter.WriteHeader(http.StatusOK)
			_, _ = origWriter.Write(out)
			return nil
		},
	}
}

type responseBuffer struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *responseBuffer) Header() http.Header         { return b.header }
func (b *responseBuffer) WriteHeader(code int)        { b.status = code }
func (b *responseBuffer) Write(p []byte) (int, error) { return b.body.Write(p) }

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		dst.Del(k)
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}
