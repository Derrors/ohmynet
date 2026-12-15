package mcp

import (
	"context"
	"log/slog"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/redact"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ServiceConfig 配置 M6c MCP 服务端。
type ServiceConfig struct {
	App                core.App
	Audit              audit.Recorder
	Logger             *slog.Logger
	RedactKey          []byte
	Readers            Readers
	RateLimitPerMinute int
	MaxResultBytes     int
	Now                func() time.Time
}

// Service 提供 MCP token 生命周期管理、只读工具注册表、/api/mcp/v1/* 执行与审计能力。
type Service struct {
	app               core.App
	audit             audit.Recorder
	logger            *slog.Logger
	redactKey         []byte
	readers           Readers
	rateLimiter       *tokenRateLimiter
	authFailDedupe    *auditEventDeduper
	rejectAuditDedupe *auditEventDeduper
	maxResultBytes    int
	now               func() time.Time
	tools             []registeredTool
	toolsByName       map[string]registeredTool
}

// NewService 初始化 M6c MCP 服务。
func NewService(cfg ServiceConfig) (*Service, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	redactKey := cfg.RedactKey
	if len(redactKey) == 0 {
		redactKey = redact.DefaultHMACKey()
	}
	maxBytes := cfg.MaxResultBytes
	if maxBytes <= 0 {
		maxBytes = MaxResultBytes
	}

	s := &Service{
		app:               cfg.App,
		audit:             cfg.Audit,
		logger:            logger,
		redactKey:         redactKey,
		readers:           cfg.Readers,
		rateLimiter:       newTokenRateLimiter(cfg.RateLimitPerMinute, time.Minute),
		authFailDedupe:    newAuditEventDeduper(time.Minute),
		rejectAuditDedupe: newAuditEventDeduper(time.Minute),
		maxResultBytes:    maxBytes,
		now:               nowFn,
	}
	s.registerAllTools()
	return s, nil
}

func (s *Service) shouldLogRejectAudit(reason, tokenID, sourceIP string) bool {
	if sourceIP == "" {
		sourceIP = "unknown"
	}
	return s.rejectAuditDedupe.ShouldLog(reason+":"+tokenID+"|"+sourceIP, s.now())
}

// RegisteredTools 返回全量已注册的只读工具元数据副本（用于测试与自省）。
func (s *Service) RegisteredTools() []ToolDescriptor {
	out := make([]ToolDescriptor, 0, len(s.tools))
	for _, t := range s.tools {
		out = append(out, t.descriptor)
	}
	return out
}

func (s *Service) recordAudit(ctx context.Context, ev audit.Event) {
	if s.audit == nil {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = s.now().UTC()
	}
	if err := s.audit.Record(ctx, ev); err != nil {
		s.logger.Warn("failed to record mcp audit log", "action", ev.Action, "error", err)
	}
}
