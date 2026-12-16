// Package notify 提供控制面统一告警与恢复通知接口（docs/design.md §9），
// 默认实现将通知写入结构化日志与不可变审计表，便于后续无缝扩展外部渠道。
package notify

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
)

const (
	// SeverityInfo 表示恢复或一般信息通知。
	SeverityInfo = "info"
	// SeverityWarn 表示需要关注的告警通知。
	SeverityWarn = "warn"
	// SeverityCritical 表示严重告警通知。
	SeverityCritical = "critical"
)

// Event 表示一次业务告警或恢复通知事件（绝不包含明文凭据、Cookie 或会话令牌）。
type Event struct {
	Module     string         `json:"module"`
	Event      string         `json:"event"`
	Severity   string         `json:"severity"`
	TargetID   string         `json:"target_id"`
	TargetName string         `json:"target_name,omitempty"`
	Title      string         `json:"title"`
	Message    string         `json:"message"`
	Detail     map[string]any `json:"detail,omitempty"`
	OccurredAt time.Time      `json:"occurred_at"`
}

// Notifier 定义统一的通知下发接口，便于业务模块注入与单元测试替身断言。
type Notifier interface {
	Notify(ctx context.Context, ev Event) error
}

// AuditLogNotifier 是默认的最小通知实现：记录结构化日志并写入不可变审计日志。
type AuditLogNotifier struct {
	audit  audit.Recorder
	logger *slog.Logger
}

// NewAuditLogNotifier 创建默认审计日志通知器。
func NewAuditLogNotifier(recorder audit.Recorder, logger *slog.Logger) *AuditLogNotifier {
	if logger == nil {
		logger = slog.Default()
	}
	return &AuditLogNotifier{
		audit:  recorder,
		logger: logger,
	}
}

// Notify 发送一条通知事件。
func (n *AuditLogNotifier) Notify(ctx context.Context, ev Event) error {
	mod := strings.TrimSpace(ev.Module)
	if mod == "" {
		mod = "system"
	}
	sev := strings.TrimSpace(ev.Severity)
	if sev == "" {
		sev = SeverityWarn
	}
	if n.logger != nil {
		attrs := []any{
			"module", mod,
			"event", ev.Event,
			"severity", sev,
			"target_id", ev.TargetID,
			"target_name", ev.TargetName,
			"title", ev.Title,
			"message", ev.Message,
		}
		if sev == SeverityInfo {
			n.logger.Info("ohmynet notification", attrs...)
		} else {
			n.logger.Warn("ohmynet notification", attrs...)
		}
	}
	if n.audit != nil {
		detail := map[string]any{
			"event":       ev.Event,
			"severity":    sev,
			"target_name": ev.TargetName,
			"title":       ev.Title,
			"message":     ev.Message,
		}
		for k, v := range ev.Detail {
			detail[k] = v
		}
		action := mod + ".notification"
		if name := strings.TrimSpace(ev.Event); name != "" {
			action = mod + ".notification." + name
		}
		audit.RecordOrWarn(ctx, n.audit, n.logger, audit.Event{
			Actor:  audit.SystemActor(mod),
			Action: action,
			Target: ev.TargetID,
			Result: audit.ResultOK,
			Detail: detail,
			IP:     "127.0.0.1",
		})
	}
	return nil
}
