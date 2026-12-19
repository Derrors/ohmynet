package tunnel

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// 导出 frpc.toml & 日志查询/SSE 票据
// -----------------------------------------------------------------------------

// ExportServerToml 导出指定服务器的 frpc.toml；默认脱敏（includeSecrets=false），
// 勾选 includeSecrets=true 时需由 HTTP 层校验管理员身份，并在此写入审计日志。
func (s *Service) ExportServerToml(ctx context.Context, actor, ip, serverID string, includeSecrets bool) (*ExportResponse, error) {
	rec, err := s.findServerRecord(serverID)
	if err != nil {
		return nil, err
	}

	authSpec, _, err := s.buildAuthSpec(ctx, rec, includeSecrets)
	if err != nil {
		return nil, err
	}
	tlsKeyPEM := ""
	if keyID := strings.TrimSpace(rec.GetString("tls_client_key")); keyID != "" {
		if includeSecrets {
			val, err := s.resolveFRPSecret(ctx, keyID)
			if err != nil {
				return nil, fmt.Errorf("resolve tls_client_key: %w", err)
			}
			tlsKeyPEM = val
		} else {
			tlsKeyPEM = frpengine.RedactedValue
		}
	}

	srvSpec := frpengine.ServerSpec{
		OriginalAddr:          strings.TrimSpace(rec.GetString("server_addr")),
		ServerPort:            rec.GetInt("server_port"),
		User:                  strings.TrimSpace(rec.GetString("user")),
		Auth:                  authSpec,
		Transport:             decodeTransportSpec(rec),
		Log:                   decodeLogSpec(rec),
		Metadatas:             decodeStringMap(rec, "metadatas"),
		TLSClientCert:         rec.GetString("tls_client_cert"),
		TLSClientKey:          tlsKeyPEM,
		TLSTrustedCA:          rec.GetString("tls_trusted_ca"),
		TLSInsecureSkipVerify: rec.GetBool("tls_insecure_skip_verify"),
		ForExport:             true,
	}

	proxyRecs, err := s.listProxyRecords(serverID)
	if err != nil {
		return nil, err
	}
	proxySpecs := make([]frpengine.ProxySpec, 0, len(proxyRecs))
	for _, p := range proxyRecs {
		if p.GetBool("pending_delete") {
			continue
		}
		spec, _, err := s.buildProxySpec(ctx, p, includeSecrets, true)
		if err != nil {
			return nil, err
		}
		proxySpecs = append(proxySpecs, spec)
	}

	visitorRecs, err := s.listVisitorRecords(serverID)
	if err != nil {
		return nil, err
	}
	visitorNameByID := make(map[string]string, len(visitorRecs))
	for _, v := range visitorRecs {
		if !v.GetBool("pending_delete") {
			visitorNameByID[v.Id] = strings.TrimSpace(v.GetString("name"))
		}
	}
	visitorSpecs := make([]frpengine.VisitorSpec, 0, len(visitorRecs))
	for _, v := range visitorRecs {
		if v.GetBool("pending_delete") {
			continue
		}
		spec, _, err := s.buildVisitorSpec(ctx, v, visitorNameByID, includeSecrets, true)
		if err != nil {
			return nil, err
		}
		visitorSpecs = append(visitorSpecs, spec)
	}

	out, err := frpengine.ExportToml(frpengine.ExportInput{
		Server:         srvSpec,
		Proxies:        proxySpecs,
		Visitors:       visitorSpecs,
		IncludeSecrets: includeSecrets,
	})
	if err != nil {
		return nil, err
	}

	// 导出带凭据时强制记录审计日志
	if includeSecrets {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "tunnel.server.export_with_secrets",
			Target: rec.Id,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"name":            rec.GetString("name"),
				"include_secrets": true,
				"proxy_count":     len(proxySpecs),
				"visitor_count":   len(visitorSpecs),
			},
			IP: ip,
		})
	}

	return &ExportResponse{
		ServerID:       rec.Id,
		ServerName:     rec.GetString("name"),
		IncludeSecrets: includeSecrets,
		TOML:           string(out.TOML),
		CertFiles:      out.CertFiles,
	}, nil
}

// TailLogs 返回指定服务器（或 "all"）的最近日志行。
func (s *Service) TailLogs(_ context.Context, serverID, minLevel string, limit int) (*LogsResponse, error) {
	if serverID != frpengine.AllServers {
		if _, err := s.findServerRecord(serverID); err != nil {
			return nil, err
		}
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	entries, err := s.engine.TailLogEntries(serverID, minLevel, s.serverNameMap(), limit)
	if err != nil {
		if errors.Is(err, frpengine.ErrLogNotFound) {
			return &LogsResponse{ServerID: serverID, Lines: []string{}, Entries: []frpengine.LogEntry{}}, nil
		}
		return nil, err
	}
	lines := make([]string, len(entries))
	for i, ent := range entries {
		lines[i] = ent.Line
	}
	return &LogsResponse{
		ServerID: serverID,
		Lines:    lines,
		Entries:  entries,
	}, nil
}

// SetStreamIngressToken 设置本机 ingress 转发协议校验令牌。
func (s *Service) SetStreamIngressToken(token string) {
	if s.streamGuard != nil {
		s.streamGuard.SetIngressToken(token)
	}
}

// SetSSEHeartbeatInterval 配置隧道日志 SSE 注释心跳保活间隔。
func (s *Service) SetSSEHeartbeatInterval(d time.Duration) {
	if s.streamGuard != nil {
		s.streamGuard.SetSSEHeartbeatInterval(d)
	}
	if s.engine != nil {
		s.engine.SetSSEHeartbeatInterval(d)
	}
}

func (s *Service) sseWriteTimeoutValue() time.Duration {
	if s != nil {
		if d := time.Duration(s.sseWriteTimeout.Load()); d > 0 {
			return d
		}
	}
	return streamguard.DefaultSSEWriteTimeout
}

// ActiveLogStreamCount 返回当前活跃的隧道日志 SSE 连接数。
func (s *Service) ActiveLogStreamCount() int {
	if s == nil || s.streamGuard == nil {
		return 0
	}
	return s.streamGuard.ActiveConnCount()
}

// IssueLogTicket 为当前登录用户签发 30 秒有效、绑定登录会话 tokenKey 的一次性 SSE 日志流票据。
func (s *Service) IssueLogTicket(userID, tokenKey string) (*LogTicketResponse, error) {
	res, err := s.streamGuard.IssueTicket(userID, tokenKey, "")
	if err != nil {
		return nil, err
	}
	return &LogTicketResponse{
		Ticket:           res.Ticket,
		ExpiresInSeconds: res.ExpiresIn,
	}, nil
}

// RevokeUser 断开指定用户的全部活跃隧道日志 SSE 流并作废其所有待用票据（如删除用户时调用）。
func (s *Service) RevokeUser(userID string) int {
	if s == nil || s.streamGuard == nil {
		return 0
	}
	return s.streamGuard.RevokeUser(userID)
}

// RevokeUserIfTokenKeyChanged 在用户登出或改密导致 tokenKey 变更时，断开旧会话 SSE 流并作废旧票据。
func (s *Service) RevokeUserIfTokenKeyChanged(userID, currentTokenKey string) int {
	if s == nil || s.streamGuard == nil {
		return 0
	}
	return s.streamGuard.RevokeUserIfTokenKeyChanged(userID, currentTokenKey)
}

func (s *Service) serverNameMap() map[string]string {
	out := make(map[string]string)
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return out
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).All(&recs); err != nil {
		return out
	}
	for _, r := range recs {
		out[r.Id] = r.GetString("name")
	}
	return out
}
