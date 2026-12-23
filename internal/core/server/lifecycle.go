package server

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/agent"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/core/update"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/exposure"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/mcp"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	mihomoruntime "github.com/Derrors/ohmynet/internal/mihomo/runtime"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/tunnel"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const slowStopWarnAfter = 10 * time.Second

// Services 聚合核心子服务与业务模块，供路由注册与生命周期调度使用。
type Services struct {
	App               core.App
	DataRootDir       string
	Notify            notify.Notifier
	Audit             *audit.Service
	Auth              *auth.Service
	Secret            *secret.Service
	Snapshot          *snapshot.Service
	Reconciler        *reconcile.Executor
	Netx              *netx.Manager
	Netdiag           *netdiag.Service
	DDNS              *ddns.Service
	Device            *device.Service
	Mihomo            *mihomo.Service
	MihomoManaged     *managed.Service
	MihomoRuntime     *mihomoruntime.Client
	MihomoLogHub      *mihomoruntime.LogHub
	Proxy             *proxy.Service
	ACME              *acme.Service
	Ingress           *ingress.Service
	Tunnel            *tunnel.Service
	Agent             *agent.Service
	Exposure          *exposure.Service
	Traffic           *traffic.Service
	MCP               *mcp.Service
	IngressProtoToken string

	logger      *slog.Logger
	schedMu     sync.Mutex
	schedCancel context.CancelFunc
	auditDrain  schedule.Runner
}

const (
	refModMihomo   = "mihomo"
	refModDDNS     = "ddns"
	refModACME     = "acme"
	refModIngress  = "ingress"
	refModTunnel   = "tunnel"
	refModAgent    = "agent"
	refModExposure = "exposure"
	refModProxy    = "proxy"
	refModDevice   = "device"
	refModTraffic  = "traffic"
)

var (
	requiredSecretRefModules = []string{
		refModMihomo,
		refModDDNS,
		refModACME,
		refModIngress,
		refModTunnel,
		refModAgent,
		refModExposure,
		refModProxy,
		refModDevice,
		refModTraffic,
	}
	requiredDDNSProviderRefModules = []string{
		refModACME,
		refModExposure,
	}
)

// ValidateRequiredDeps 校验全部依赖延迟注入或引用检查器注册的子服务均已完成必需依赖装配。
func (s *Services) ValidateRequiredDeps() error {
	if s == nil {
		return nil
	}
	var errs []error
	if s.Secret != nil {
		if err := s.Secret.ValidateNamedRefCheckers(requiredSecretRefModules...); err != nil {
			errs = append(errs, err)
		}
	}
	if s.DDNS != nil {
		if err := s.DDNS.ValidateNamedProviderRefCheckers(requiredDDNSProviderRefModules...); err != nil {
			errs = append(errs, err)
		}
		if err := s.DDNS.ValidateIPSourceRefChecker(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.ACME != nil {
		if err := s.ACME.ValidateRequiredDeps(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.Ingress != nil {
		if err := s.Ingress.ValidateRequiredDeps(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.Tunnel != nil {
		if err := s.Tunnel.ValidateRequiredDeps(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.Agent != nil {
		if err := s.Agent.ValidateRequiredDeps(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.MihomoManaged != nil {
		if err := s.MihomoManaged.ValidateRequiredDeps(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.Proxy != nil {
		if err := s.Proxy.ValidateRequiredDeps(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.Traffic != nil {
		if err := s.Traffic.ValidateRequiredDeps(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Start 校验必需依赖并按依赖顺序启动全部后台调度服务及自更新待补写审计恢复/排空协程。
func (s *Services) Start(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if err := s.ValidateRequiredDeps(); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	s.schedMu.Lock()
	if s.schedCancel != nil {
		s.schedMu.Unlock()
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.schedCancel = cancel
	s.schedMu.Unlock()

	if s.Audit != nil {
		s.Audit.Start(runCtx)
	}
	if s.Netdiag != nil {
		s.Netdiag.Start(runCtx)
	}
	if s.DDNS != nil {
		if err := s.DDNS.Start(runCtx); err != nil {
			s.Stop()
			return err
		}
	}
	if s.Traffic != nil {
		if err := s.Traffic.Start(runCtx); err != nil {
			s.Stop()
			return err
		}
	}
	if s.ACME != nil {
		if err := s.ACME.Start(runCtx); err != nil {
			s.Stop()
			return err
		}
	}
	if s.Ingress != nil {
		if startErr := s.Ingress.Start(runCtx); startErr != nil {
			s.Stop()
			return startErr
		}
	}
	if s.Tunnel != nil {
		if err := s.Tunnel.Start(runCtx); err != nil {
			s.Stop()
			return err
		}
	}
	if s.Agent != nil {
		if err := s.Agent.Start(runCtx); err != nil {
			s.Stop()
			return err
		}
	}
	if s.Exposure != nil {
		s.Exposure.Start(runCtx)
	}
	if s.Proxy != nil {
		if err := s.Proxy.StartScheduler(runCtx); err != nil {
			s.Stop()
			return err
		}
	}
	if s.Device != nil {
		s.Device.Start(runCtx)
	}

	s.StartAuditDrain(runCtx)
	return nil
}

// StartAuditDrain 在服务启动后恢复意外崩溃残留的 .draining-* 更新审计文件并受控周期排空待补写队列。
func (s *Services) StartAuditDrain(ctx context.Context) {
	if s == nil || s.Audit == nil || s.DataRootDir == "" {
		return
	}
	logger := s.log()
	dataDir := s.DataRootDir

	// 先回收上次进程异常崩溃残留的孤儿 .draining-<pid>-* 文件，再立即执行首次排空。
	update.RecoverOrphanDrainingAudits(dataDir, 0, logger)
	update.DrainPendingAudits(ctx, dataDir, s.Audit, logger)

	s.auditDrain.Start(ctx, "update.audit_drain", logger, func(drainCtx context.Context) {
		for _, d := range []time.Duration{1 * time.Second, 2 * time.Second, 5 * time.Second} {
			timer := time.NewTimer(d)
			select {
			case <-drainCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
				update.DrainPendingAudits(drainCtx, dataDir, s.Audit, logger)
			}
		}
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-drainCtx.Done():
				return
			case <-ticker.C:
				update.DrainPendingAudits(drainCtx, dataDir, s.Audit, logger)
			}
		}
	})
}

// Stop 按依赖分层优雅停止全部业务子服务：
//  1. 先完成 Exposure 停止（允许在途扩张 Apply 在依赖模块仍存活时逆序回滚，收缩任务直接中止）；
//  2. 取消共享调度上下文并排空更新审计补写；
//  3. 并发停止上层编排与入站/连接生产者（Proxy/LogHub/Tunnel/Ingress/Device），确保入站计数器不再产生新流量；
//  4. 并发停止 Traffic（最终刷盘关闭 traffic.db）与其余独立网络/定时服务（ACME/Agent/DDNS/Netdiag）；
//  5. 关闭底层共享连接池（Mihomo/Netx）。
func (s *Services) Stop() {
	if s == nil {
		return
	}
	logger := s.log()

	// 1. 必须先于依赖模块（tunnel、ingress、device 端口映射、acme、ddns）完成 Exposure 停止，
	//    确保在途扩张 Apply 的逆序回滚不会撞上正在关闭的下游模块。
	if s.Exposure != nil {
		stopParallel(logger, stopTask{name: "exposure", fn: s.Exposure.Stop})
	}

	// 2. 取消共享调度上下文，并排空受控更新审计补写协程（防止与 DB 关闭竞态）。
	s.schedMu.Lock()
	cancel := s.schedCancel
	s.schedCancel = nil
	s.schedMu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.auditDrain.Stop()
	if s.Audit != nil {
		s.Audit.Stop()
	}

	// 3. 并发停止连接/入站生产者（Proxy/LogHub/Tunnel/Ingress/Device），
	//    确保入站计数器在 Traffic 最终刷盘前不再产生新流量。
	stopParallel(logger,
		stopTask{name: "proxy", fn: func() {
			if s.Proxy != nil {
				s.Proxy.Stop()
			}
		}},
		stopTask{name: "mihomo_log_hub", fn: func() {
			if s.MihomoLogHub != nil {
				s.MihomoLogHub.Close()
			}
		}},
		stopTask{name: "tunnel", fn: func() {
			if s.Tunnel != nil {
				s.Tunnel.Stop()
			}
		}},
		stopTask{name: "ingress", fn: func() {
			if s.Ingress != nil {
				s.Ingress.Stop()
			}
		}},
		stopTask{name: "device", fn: func() {
			if s.Device != nil {
				s.Device.Stop()
			}
		}},
	)

	// 4. 并发停止 Traffic（最终刷盘并关闭 traffic.db）与其余独立网络/定时服务（ACME/Agent/DDNS/Netdiag），
	//    避免单个长耗时远端任务阻塞流量库落盘。
	stopParallel(logger,
		stopTask{name: "traffic", fn: func() {
			if s.Traffic != nil {
				s.Traffic.Stop()
			}
		}},
		stopTask{name: "acme", fn: func() {
			if s.ACME != nil {
				s.ACME.Stop()
			}
		}},
		stopTask{name: "agent", fn: func() {
			if s.Agent != nil {
				s.Agent.Stop()
			}
		}},
		stopTask{name: "ddns", fn: func() {
			if s.DDNS != nil {
				s.DDNS.Stop()
			}
		}},
		stopTask{name: "netdiag", fn: func() {
			if s.Netdiag != nil {
				s.Netdiag.Stop()
			}
		}},
	)

	// 5. 所有订阅方与客户端已退出后，关闭 mihomo 共享连接 Hub 与 netx 复用的 HTTP 连接池。
	if s.Mihomo != nil {
		s.Mihomo.Stop()
	}
	if s.Netx != nil {
		s.Netx.CloseIdleConnections()
	}
}

func (s *Services) log() *slog.Logger {
	if s != nil && s.logger != nil {
		return s.logger
	}
	return slog.Default()
}

func (s *Services) app() core.App {
	if s == nil {
		return nil
	}
	if s.App != nil {
		return s.App
	}
	if s.Traffic != nil {
		return s.Traffic.App()
	}
	return nil
}

type stopTask struct {
	name string
	fn   func()
}

func stopParallel(logger *slog.Logger, tasks ...stopTask) {
	var wg sync.WaitGroup
	for _, t := range tasks {
		if t.fn == nil {
			continue
		}
		wg.Add(1)
		go func(task stopTask) {
			defer wg.Done()
			done := make(chan struct{})
			go func() {
				defer close(done)
				task.fn()
			}()
			warnTimer := time.NewTimer(slowStopWarnAfter)
			defer warnTimer.Stop()
			select {
			case <-done:
			case <-warnTimer.C:
				if logger != nil {
					logger.Warn("service shutdown taking longer than expected", "service", task.name, "elapsed", slowStopWarnAfter.String())
				}
				<-done
			}
		}(t)
	}
	wg.Wait()
}
