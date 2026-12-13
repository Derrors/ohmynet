// Package server 负责装配 ohmynet 控制面 CLI、核心服务、HTTP 路由与嵌入前端静态资源。
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/agent"
	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/core/update"
	"github.com/Derrors/ohmynet/internal/core/version"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"
	"github.com/Derrors/ohmynet/internal/device/discovery"
	"github.com/Derrors/ohmynet/internal/device/oui"
	"github.com/Derrors/ohmynet/internal/exposure"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/mcp"
	"github.com/Derrors/ohmynet/internal/mcp/stdio"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	mihomoruntime "github.com/Derrors/ohmynet/internal/mihomo/runtime"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/traffic/importer"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	pbcmd "ganigeorgiev.com/pocketbase/pocketbase/cmd"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/list"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/routine"
	"github.com/spf13/cobra"
)

const (
	// DefaultHTTPAddr 为控制面默认监听地址（仅回环接口，遵循安全默认原则）。
	DefaultHTTPAddr = "127.0.0.1:8787"
	// DefaultDataDir 为 ohmynet 默认数据根目录。
	DefaultDataDir = "./data"
	// EnvEnableFakeDNS 控制是否在非 --dev 模式下启用内存模拟 DDNS 服务商（默认关闭）。
	EnvEnableFakeDNS = "OHMYNET_ENABLE_FAKE_DNS"
	// EnvFakeChalltestsrvURL 为 fake DNS 服务商同步 TXT 到 pebble-challtestsrv 的默认管理地址（仅隔离测试使用）。
	EnvFakeChalltestsrvURL = "OHMYNET_FAKE_DNS_CHALLTESTSRV_URL"
	// EnvACMEAuthDNS 为 ACME DNS-01 传播检查的权威 DNS 覆盖地址（IP:port，仅隔离 Pebble/challtestsrv 测试使用）。
	EnvACMEAuthDNS = "OHMYNET_ACME_AUTH_DNS"
)

// Services 聚合核心子服务与业务模块，供路由注册与生命周期调度使用。
type Services struct {
	DataRootDir   string
	Audit         *audit.Service
	Auth          *auth.Service
	Secret        *secret.Service
	Snapshot      *snapshot.Service
	Reconciler    *reconcile.Executor
	Netx          *netx.Manager
	Netdiag       *netdiag.Service
	DDNS          *ddns.Service
	Device        *device.Service
	Mihomo        *mihomo.Service
	MihomoManaged *managed.Service
	MihomoRuntime *mihomoruntime.Client
	MihomoLogHub  *mihomoruntime.LogHub
	Proxy         *proxy.Service
	ACME          *acme.Service
	Ingress       *ingress.Service
	Tunnel        *tunnel.Service
	Agent         *agent.Service
	Exposure      *exposure.Service
	Traffic       *traffic.Service
	MCP           *mcp.Service
}

// Stop 按依赖逆序优雅停止全部业务子服务。
func (s *Services) Stop() {
	if s == nil {
		return
	}
	if s.Exposure != nil {
		s.Exposure.Stop()
	}
	if s.Proxy != nil {
		s.Proxy.Stop()
	}
	if s.MihomoLogHub != nil {
		s.MihomoLogHub.Close()
	}
	if s.Tunnel != nil {
		s.Tunnel.Stop()
	}
	if s.Agent != nil {
		s.Agent.Stop()
	}
	if s.Ingress != nil {
		s.Ingress.Stop()
	}
	if s.ACME != nil {
		s.ACME.Stop()
	}
	if s.Traffic != nil {
		s.Traffic.Stop()
	}
	if s.Device != nil {
		s.Device.Stop()
	}
	if s.Mihomo != nil {
		s.Mihomo.Stop()
	}
	if s.DDNS != nil {
		s.DDNS.Stop()
	}
	if s.Netdiag != nil {
		s.Netdiag.Stop()
	}
}

// ServiceOptions 控制业务模块初始化选项（如测试/演示开关）。
type ServiceOptions struct {
	DataRootDir   string
	AdminHTTPAddr string
	EnableFakeDNS bool
	SysNet        netx.SysNet
	NetTracer     *netx.Tracer
}

// Runtime 封装 ohmynet 应用实例与命令行入口。
type Runtime struct {
	App         core.App
	RootCmd     *cobra.Command
	DataRootDir string
	Logger      *slog.Logger

	webFS   fs.FS
	devMode bool
}

// NewRuntime 解析基础全局参数并构建 ohmynet 命令行运行时。
// 仅注册唯一一个 --dir 持久参数作为数据根目录：
// - PocketBase 数据位于 <dir>/pb_data
// - 主密钥文件默认位于 <dir>/master.key
// - 后续流量库将位于 <dir>/traffic.db
func NewRuntime(args []string, webFS fs.FS) *Runtime {
	var (
		dataRootDir   = DefaultDataDir
		encryptionEnv = ""
		devFlag       = false
		queryTimeout  = int(core.DefaultQueryTimeout.Seconds())
	)

	rootCmd := &cobra.Command{
		Use:     "ohmynet",
		Short:   "ohmynet home network unified control plane",
		Version: version.Version,
		FParseErrWhitelist: cobra.FParseErrWhitelist{
			UnknownFlags: true,
		},
		CompletionOptions: cobra.CompletionOptions{
			DisableDefaultCmd: true,
		},
	}
	rootCmd.SetHelpCommand(&cobra.Command{Hidden: true})

	rootCmd.PersistentFlags().StringVar(
		&dataRootDir,
		"dir",
		DefaultDataDir,
		"ohmynet data root directory (PocketBase data in <dir>/pb_data, master key in <dir>/master.key)",
	)
	rootCmd.PersistentFlags().StringVar(
		&encryptionEnv,
		"encryptionEnv",
		"",
		"env variable with 32-char key for PocketBase app settings encryption (optional)",
	)
	rootCmd.PersistentFlags().BoolVar(
		&devFlag,
		"dev",
		false,
		"enable development mode (human-readable logs and verbose PocketBase output)",
	)
	rootCmd.PersistentFlags().IntVar(
		&queryTimeout,
		"queryTimeout",
		int(core.DefaultQueryTimeout.Seconds()),
		"default SQL SELECT query timeout in seconds",
	)

	// 预先解析基础全局参数以确定 PocketBase 的 DataDir（完整校验在 Execute 阶段执行）。
	_ = rootCmd.ParseFlags(args)

	logger := newLogger(devFlag, os.Stderr)
	pbDataDir := filepath.Join(dataRootDir, "pb_data")

	app := core.NewBaseApp(core.BaseAppConfig{
		IsDev:         devFlag,
		DataDir:       pbDataDir,
		EncryptionEnv: encryptionEnv,
		QueryTimeout:  time.Duration(queryTimeout) * time.Second,
	})

	rt := &Runtime{
		App:         app,
		RootCmd:     rootCmd,
		DataRootDir: dataRootDir,
		Logger:      logger,
		webFS:       webFS,
		devMode:     devFlag,
	}

	rootCmd.AddCommand(pbcmd.NewSuperuserCommand(app))
	rootCmd.AddCommand(rt.newServeCommand())
	rootCmd.AddCommand(rt.newTrafficCommand())
	rootCmd.AddCommand(stdio.NewCommand(logger))
	rootCmd.AddCommand(update.NewCommand(func(_ *cobra.Command) string {
		if rootCmd.PersistentFlags().Changed("dir") {
			return dataRootDir
		}
		return update.DefaultDataDir
	}))

	return rt
}

// Execute 执行命令行并在收到中断信号时优雅退出。
func (rt *Runtime) Execute(args []string) error {
	rt.RootCmd.SetArgs(args)

	if !rt.skipBootstrap(args) {
		if err := os.MkdirAll(rt.App.DataDir(), 0o700); err != nil {
			return fmt.Errorf("create data directory %q: %w", rt.App.DataDir(), err)
		}
		if err := rt.App.Bootstrap(); err != nil {
			return err
		}
	}

	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()

	execCh := make(chan error, 1)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	go func() {
		execCh <- routine.SafeWrap(func() error {
			return rt.RootCmd.ExecuteContext(runCtx)
		})()
	}()

	var execErr error
	select {
	case <-sigCh:
		cancelRun()
	case execErr = <-execCh:
	}

	signal.Stop(sigCh)

	if !rt.App.IsBootstrapped() {
		return execErr
	}

	event := new(core.TerminateEvent)
	event.App = rt.App
	return rt.App.OnTerminate().Trigger(event, func(e *core.TerminateEvent) error {
		return errors.Join(e.App.ClearBootstrap(), execErr)
	})
}

func (rt *Runtime) newServeCommand() *cobra.Command {
	var (
		allowedOrigins []string
		httpAddr       string
	)

	cmd := &cobra.Command{
		Use:          "serve",
		Args:         cobra.NoArgs,
		Short:        fmt.Sprintf("Start the ohmynet control plane server (default %s)", DefaultHTTPAddr),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if httpAddr == "" {
				httpAddr = DefaultHTTPAddr
			}

			// 获取数据根目录进程锁，供离线命令（如 traffic import-neko）检测服务是否仍在运行（S10）。
			releaseServeLock, err := storage.AcquireServeLock(rt.DataRootDir)
			if err != nil {
				return fmt.Errorf("acquire data directory lock: %w", err)
			}
			defer releaseServeLock()

			// 必须先运行迁移，再初始化依赖集合的服务与主密钥。
			if err := rt.App.RunAllMigrations(); err != nil {
				return fmt.Errorf("run migrations: %w", err)
			}

			masterKey, err := secret.LoadMasterKeyForApp(rt.App, secret.KeyConfig{
				DataRootDir: rt.DataRootDir,
				Logger:      rt.Logger,
			})
			if err != nil {
				return fmt.Errorf("load master key: %w", err)
			}

			enableFakeDNS := rt.devMode || envTruthy(EnvEnableFakeDNS)
			svcs, err := NewServicesWithOptions(rt.App, masterKey, rt.Logger, ServiceOptions{
				DataRootDir:   rt.DataRootDir,
				AdminHTTPAddr: httpAddr,
				EnableFakeDNS: enableFakeDNS,
			})
			if err != nil {
				return err
			}
			RegisterHooks(svcs)

			if _, _, err := svcs.Auth.EnsureSetupToken(cmd.Context(), rt.DataRootDir, httpAddr, rt.Logger); err != nil {
				return fmt.Errorf("prepare setup token: %w", err)
			}

			schedCtx, schedCancel := context.WithCancel(context.Background())
			rt.App.OnTerminate().BindFunc(func(te *core.TerminateEvent) error {
				schedCancel()
				svcs.Stop()
				return te.Next()
			})

			rt.App.OnServe().BindFunc(func(se *core.ServeEvent) error {
				RegisterRoutesWithOptions(se, svcs, rt.webFS, RouteOptions{
					AllowedOrigins: allowedOrigins,
				})
				svcs.Netdiag.Start(schedCtx)
				svcs.DDNS.Start(schedCtx)
				svcs.Traffic.Start(schedCtx)
				svcs.ACME.Start(schedCtx)
				if startErr := svcs.Ingress.Start(schedCtx); startErr != nil {
					rt.Logger.Warn("ingress startup encountered error", "error", startErr)
				}
				if svcs.Tunnel != nil {
					svcs.Tunnel.Start(schedCtx)
				}
				if svcs.Agent != nil {
					svcs.Agent.Start(schedCtx)
				}
				if svcs.Exposure != nil {
					svcs.Exposure.Start(schedCtx)
				}
				if svcs.Proxy != nil {
					svcs.Proxy.StartScheduler(schedCtx)
				}
				if svcs.Device != nil {
					svcs.Device.Start(schedCtx)
				}
				// M8 D4: 服务重启后将自更新产生的待写入审计记录补写进 audit_logs（含启动后短窗口重试，覆盖健康检查通过后瞬间落盘的记录）。
				update.DrainPendingAudits(schedCtx, rt.DataRootDir, svcs.Audit, rt.Logger)
				go func(ctx context.Context, dataDir string) {
					for _, d := range []time.Duration{1 * time.Second, 2 * time.Second, 5 * time.Second} {
						select {
						case <-ctx.Done():
							return
						case <-time.After(d):
							update.DrainPendingAudits(ctx, dataDir, svcs.Audit, rt.Logger)
						}
					}
					ticker := time.NewTicker(60 * time.Second)
					defer ticker.Stop()
					for {
						select {
						case <-ctx.Done():
							return
						case <-ticker.C:
							update.DrainPendingAudits(ctx, dataDir, svcs.Audit, rt.Logger)
						}
					}
				}(schedCtx, rt.DataRootDir)
				rt.Logger.Info("ohmynet server listening",
					"http", httpAddr,
					"data_dir", rt.DataRootDir,
					"pb_data", rt.App.DataDir(),
					"cors_enabled", len(cleanOrigins(allowedOrigins)) > 0,
					"fake_dns_enabled", enableFakeDNS,
					"net_trace_enabled", netx.TraceEnabledFromEnv(),
					"version", version.Version,
				)
				ontCaptureDir := strings.TrimSpace(os.Getenv("OHMYNET_ZTEONT_CAPTURE_DIR"))
				rt.Logger.Info("zte-ont scrubbed capture config",
					"enabled", ontCaptureDir != "",
					"dir", ontCaptureDir,
				)
				if err := se.Next(); err != nil {
					return err
				}
				// M4b §3.4 / A4：在 PocketBase Server.Handler 外层拦截 /sub/*，
				// 使订阅 token 绝不进入 PocketBase 路由、_logs 表或默认 panic 日志。
				if se.Server != nil && se.Server.Handler != nil && svcs.Proxy != nil {
					se.Server.Handler = WrapSubHTTPHandler(se.Server.Handler, svcs.Proxy, rt.Logger)
				}
				return nil
			})

			// 管理面禁止自动绑定 0.0.0.0:80/443 或启用 autocert；
			// TLS 与公网入口由后续 M3 ingress 模块负责。
			err = apis.Serve(rt.App, apis.ServeConfig{
				HttpAddr:        httpAddr,
				ShowStartBanner: rt.devMode,
			})
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		},
	}

	cmd.Flags().StringSliceVar(
		&allowedOrigins,
		"origins",
		nil,
		"explicitly enable CORS for the listed origins (disabled by default)",
	)
	cmd.Flags().StringVar(
		&httpAddr,
		"http",
		DefaultHTTPAddr,
		"TCP address to listen for the HTTP server",
	)

	return cmd
}

func (rt *Runtime) newTrafficCommand() *cobra.Command {
	trafficCmd := &cobra.Command{
		Use:   "traffic",
		Short: "Traffic database management commands",
	}

	var (
		fromPath   string
		backendID  int64
		instanceID string
		force      bool
	)

	importCmd := &cobra.Command{
		Use:   "import-neko",
		Short: "Import historical traffic data from a copied neko-master stats.db (read-only)",
		Long: "Import time-series, dimension tables, and geoip/asn caches from a static COPIED neko-master stats.db into <dir>/traffic.db.\n" +
			"IMPORTANT: Stop neko-master first, or copy stats.db, stats.db-wal, and stats.db-shm together to a static snapshot directory with cp before importing.\n" +
			"Do NOT point --from at a live running neko-master database; ohmynet serve must also be stopped during import.",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// R3：导入全过程持有 <dir>/.ohmynet.lock 排他锁，防止 ohmynet serve 在导入中途启动。
			releaseLock, err := storage.AcquireServeLock(rt.DataRootDir)
			if err != nil {
				return err
			}
			defer releaseLock()

			dbPath := filepath.Join(rt.DataRootDir, "traffic.db")
			dstDB, err := storage.Open(dbPath)
			if err != nil {
				return fmt.Errorf("open target traffic.db: %w", err)
			}
			defer dstDB.Close()

			rep, err := importer.ImportNeko(cmd.Context(), dstDB, importer.Options{
				FromPath:        fromPath,
				BackendID:       backendID,
				InstanceID:      instanceID,
				Force:           force,
				SkipDataDirLock: true, // CLI 已在打开 traffic.db 前持有排他锁
			})
			if err != nil {
				return err
			}
			_, _ = fmt.Fprint(cmd.OutOrStdout(), rep.FormatSummary())
			return nil
		},
	}

	importCmd.Flags().StringVar(&fromPath, "from", "", "path to a copied neko-master stats.db file (required)")
	importCmd.Flags().Int64Var(&backendID, "backend-id", 0, "source backend_id in neko-master stats.db (required)")
	importCmd.Flags().StringVar(&instanceID, "instance", "", "target ohmynet mihomo instance ID (required)")
	importCmd.Flags().BoolVar(&force, "force", false, "overwrite existing traffic rows for the target instance")

	trafficCmd.AddCommand(importCmd)
	return trafficCmd
}

// NewServices 使用默认选项（关闭 fake DNS 服务商）初始化核心与业务服务。
func NewServices(app core.App, masterKey *secret.MasterKey, logger *slog.Logger) (*Services, error) {
	return NewServicesWithOptions(app, masterKey, logger, ServiceOptions{})
}

// NewServicesWithOptions 初始化核心与业务服务（netx、netdiag、ddns、mihomo、traffic）。
func NewServicesWithOptions(app core.App, masterKey *secret.MasterKey, logger *slog.Logger, opts ServiceOptions) (*Services, error) {
	if logger == nil {
		logger = slog.Default()
	}
	dataRootDir := strings.TrimSpace(opts.DataRootDir)
	if dataRootDir == "" && app != nil && app.DataDir() != "" {
		dataRootDir = filepath.Dir(app.DataDir())
	}

	auditSvc := audit.NewService(app, logger)
	authSvc := auth.NewService(app, auditSvc, nil)
	secretSvc, err := secret.NewService(app, masterKey, auditSvc)
	if err != nil {
		return nil, fmt.Errorf("init secret service: %w", err)
	}
	snapshotSvc := snapshot.NewServiceWithKey(app, masterKey)
	reconciler := reconcile.NewExecutor(auditSvc)

	tracer := opts.NetTracer
	if tracer == nil {
		tracer = netx.NewTracer(netx.TraceEnabledFromEnv(), logger, nil)
	}
	netMgr := netx.NewManager(netx.Config{
		Sys:    opts.SysNet,
		Tracer: tracer,
	})
	netdiagSvc := netdiag.NewService(netdiag.ServiceConfig{
		App:      app,
		NetMgr:   netMgr,
		Audit:    auditSvc,
		Notifier: notify.NewAuditLogNotifier(auditSvc, logger),
		Logger:   logger,
	})

	ddnsReg := provider.NewRegistry(provider.RegistryConfig{
		NetMgr:              netMgr,
		EnableFake:          opts.EnableFakeDNS,
		FakeChalltestsrvURL: strings.TrimSpace(os.Getenv(EnvFakeChalltestsrvURL)),
	})
	ipRes := ipsource.NewResolver(netMgr, netdiagSvc.UPnPClient(), netdiagSvc)
	ddnsSvc, err := ddns.NewService(ddns.ServiceConfig{
		App:        app,
		NetMgr:     netMgr,
		Secrets:    secretSvc,
		Audit:      auditSvc,
		Reconciler: reconciler,
		Registry:   ddnsReg,
		IPResolver: ipRes,
		Logger:     logger,
	})
	if err != nil {
		return nil, fmt.Errorf("init ddns service: %w", err)
	}

	deviceSvc, err := device.NewService(device.ServiceConfig{
		App:        app,
		Audit:      auditSvc,
		Secrets:    secretSvc,
		Notifier:   notify.NewAuditLogNotifier(auditSvc, logger),
		NetMgr:     netMgr,
		Reconciler: reconciler,
		OUILookup:  oui.Lookup,
		Netdiag:    &deviceNetdiagAdapter{svc: netdiagSvc},
		Logger:     logger,
	})
	if err != nil {
		return nil, fmt.Errorf("init device service: %w", err)
	}

	var masterKeyBytes []byte
	if masterKey != nil {
		masterKeyBytes = masterKey.Bytes
	}
	// M4b review-1 B1：由安装级主密钥派生唯一脱敏 HMAC 密钥，统一注入只读/配置写/运行时三类 mihomo 客户端与日志 Hub。
	redactKey := redact.DeriveHMACKey(masterKeyBytes, redact.DomainProxyPreview)

	mihomoSvc, err := mihomo.NewService(mihomo.ServiceConfig{
		App:       app,
		NetMgr:    netMgr,
		Secrets:   secretSvc,
		Audit:     auditSvc,
		Logger:    logger,
		RedactKey: redactKey,
	})
	if err != nil {
		return nil, fmt.Errorf("init mihomo service: %w", err)
	}

	mihomoManagedSvc, err := managed.NewService(managed.ServiceConfig{
		App:        app,
		NetMgr:     netMgr,
		Secrets:    secretSvc,
		Snapshots:  snapshotSvc,
		Audit:      auditSvc,
		Reconciler: reconciler,
		Logger:     logger,
		RedactKey:  redactKey,
	})
	if err != nil {
		mihomoSvc.Stop()
		return nil, fmt.Errorf("init mihomo managed service: %w", err)
	}

	ingressSvc, err := ingress.NewService(ingress.ServiceConfig{
		App:           app,
		NetMgr:        netMgr,
		Secrets:       secretSvc,
		Audit:         auditSvc,
		Reconciler:    reconciler,
		AdminHTTPAddr: opts.AdminHTTPAddr,
		Logger:        logger,
	})
	if err != nil {
		mihomoSvc.Stop()
		return nil, fmt.Errorf("init ingress service: %w", err)
	}

	// M6b §3 #2 / D1 / D6：全生产代码唯一一处构造 IGDLocator（完全复用 netdiag 只读客户端的 SSDP 发现与默认网关校验）。
	var upnpLocator upnpigd.IGDLocator
	if roUPnP, ok := netdiagSvc.UPnPClient().(*netdiag.ReadOnlyUPnPClient); ok && roUPnP != nil {
		upnpLocator = upnpigd.NewNetdiagIGDLocator(roUPnP)
	}
	upnpPortMapper := upnpigd.NewClient(upnpigd.ClientConfig{
		NetMgr:       netMgr,
		Locator:      upnpLocator,
		EnabledCheck: deviceSvc.IsPortMappingEnabled,
		AdminPort:    ingressSvc.AdminHTTPPort,
		Logger:       logger,
	})
	deviceSvc.SetPortMapper(upnpPortMapper)
	deviceSvc.SetAdminPortFunc(ingressSvc.AdminHTTPPort)

	acmeSvc, err := acme.NewService(acme.ServiceConfig{
		App:                      app,
		NetMgr:                   netMgr,
		Secrets:                  secretSvc,
		Audit:                    auditSvc,
		Reconciler:               reconciler,
		Registry:                 ddnsReg,
		Logger:                   logger,
		AuthoritativeDNSOverride: strings.TrimSpace(os.Getenv(EnvACMEAuthDNS)),
		OnCertUpdated:            ingressSvc.ReloadCertificates,
	})
	if err != nil {
		mihomoSvc.Stop()
		return nil, fmt.Errorf("init acme service: %w", err)
	}

	tunnelSvc, err := tunnel.NewService(tunnel.ServiceConfig{
		App:           app,
		DataRootDir:   dataRootDir,
		NetMgr:        netMgr,
		Secrets:       secretSvc,
		MihomoManaged: mihomoManagedSvc,
		Reconciler:    reconciler,
		Audit:         auditSvc,
		Logger:        logger,
	})
	if err != nil {
		mihomoSvc.Stop()
		return nil, fmt.Errorf("init tunnel service: %w", err)
	}

	agentSvc, err := agent.NewService(agent.ServiceConfig{
		App:           app,
		NetMgr:        netMgr,
		Secrets:       secretSvc,
		Snapshots:     snapshotSvc,
		Executor:      reconciler,
		MihomoManaged: mihomoManagedSvc,
		Audit:         auditSvc,
		Logger:        logger,
	})
	if err != nil {
		tunnelSvc.Stop()
		mihomoSvc.Stop()
		return nil, fmt.Errorf("init agent service: %w", err)
	}
	if err := reconciler.Register(agentSvc); err != nil {
		tunnelSvc.Stop()
		mihomoSvc.Stop()
		return nil, fmt.Errorf("register agent_frps reconciler module: %w", err)
	}
	tunnelSvc.SetAgentProvider(&tunnelAgentAdapter{svc: agentSvc})
	agentSvc.SetFRPServerRefChecker(tunnelSvc.CheckAgentReferences)
	agentSvc.SetOnFRPSConfigApplied(tunnelSvc.OnAgentFRPSConfigApplied)
	tunnelAdapter := &netdiagTunnelAdapter{svc: tunnelSvc}
	netdiagSvc.SetInboundDeps(
		&netdiagAgentAdapter{svc: agentSvc},
		&netdiagIngressAdapter{svc: ingressSvc},
		tunnelAdapter,
	)
	netdiagSvc.SetFrpStatusReader(tunnelAdapter)

	trafficSvc, err := traffic.NewService(traffic.ServiceConfig{
		App:         app,
		DataRootDir: dataRootDir,
		Mihomo:      mihomoSvc,
		NetMgr:      netMgr,
		Secrets:     secretSvc,
		Audit:       auditSvc,
		Logger:      logger,
	})
	if err != nil {
		agentSvc.Stop()
		tunnelSvc.Stop()
		mihomoSvc.Stop()
		return nil, fmt.Errorf("init traffic service: %w", err)
	}

	exposureSvc, err := exposure.NewService(exposure.ServiceConfig{
		App:           app,
		Reconciler:    reconciler,
		Audit:         auditSvc,
		Logger:        logger,
		Secrets:       secretSvc,
		Devices:       deviceSvc,
		PortMappings:  deviceSvc,
		DDNS:          ddnsSvc,
		ACME:          acmeSvc,
		Ingress:       ingressSvc,
		Tunnel:        tunnelSvc,
		Agent:         agentSvc,
		Netdiag:       netdiagSvc,
		MihomoManaged: mihomoManagedSvc,
	})
	if err != nil {
		trafficSvc.Stop()
		agentSvc.Stop()
		tunnelSvc.Stop()
		mihomoSvc.Stop()
		return nil, fmt.Errorf("init exposure service: %w", err)
	}

	// M3d §3：将 Exposure 已启用域名集合接入 traffic 自有服务标注缓存，并在 Exposure 变更时失效缓存。
	trafficSvc.SetOwnDomainSource(exposureSvc)
	exposureSvc.SetOnOwnDomainsChanged(trafficSvc.InvalidateOwnDomains)

	// M7 D2/D3/D4/D5：接入 ingress 与 frpc 原子入站计数交换源及纯本地展示标签解析器（遵守 design §9 模块边界）。
	trafficSvc.SetInboundSources(
		&trafficIngressInboundAdapter{svc: ingressSvc},
		&trafficTunnelInboundAdapter{svc: tunnelSvc},
	)
	trafficSvc.SetInboundLabelResolver(&trafficInboundLabelResolver{
		ingressSvc:  ingressSvc,
		exposureSvc: exposureSvc,
		tunnelSvc:   tunnelSvc,
	})

	// M5 §3.1 / D10：接入设备发现全部来源（邻居表、mDNS、SSDP、traffic 只读源 IP 接口）。
	deviceSvc.SetDiscoveryDeps(discovery.NewRunnerDeps(netMgr, trafficSvc))

	// M4b D2 / review-1 B1：初始化受端点白名单保护的 mihomo 运行时客户端与实时日志共享 Hub（共用安装级 core/redact HMAC 密钥）。
	mihomoRuntimeClient := mihomoruntime.NewClient(netMgr)
	mihomoRuntimeClient.SetRedactKey(redactKey)
	mihomoLogHub := mihomoruntime.NewLogHub(mihomoruntime.LogHubOptions{
		Client:   mihomoRuntimeClient,
		Resolver: mihomoSvc,
		Logger:   logger,
		RedactPayload: func(line string) string {
			return redact.StringURLsWithKey(redactKey, line)
		},
	})

	// M4a/M4b：初始化代理配置接管与实时控制台服务，经由适配器桥接 mihomo_config 与 mihomo/runtime（D2、A4 #3、A5）。
	proxySvc, err := proxy.NewService(proxy.ServiceConfig{
		App:          app,
		MasterKey:    masterKey,
		NetMgr:       netMgr,
		Secrets:      secretSvc,
		Audit:        auditSvc,
		MihomoConfig: &proxyMihomoConfigAdapter{svc: mihomoManagedSvc},
		RuntimeConsole: &proxyRuntimeConsoleAdapter{
			mihomoSvc: mihomoSvc,
			client:    mihomoRuntimeClient,
			logHub:    mihomoLogHub,
			logger:    logger,
		},
		UserLookup: func(userID string) (string, bool) {
			rec, err := app.FindRecordById(migrations.CollectionUsers, userID)
			if err != nil || rec == nil {
				return "", false
			}
			return rec.TokenKey(), true
		},
		DeviceLookup: func(_ context.Context, deviceID string) (string, bool, error) {
			rec, err := app.FindRecordById(migrations.CollectionDevices, deviceID)
			if err != nil || rec == nil {
				return "", false, nil
			}
			return rec.GetString("name"), true, nil
		},
		Logger: logger,
	})
	if err != nil {
		mihomoLogHub.Close()
		exposureSvc.Stop()
		trafficSvc.Stop()
		agentSvc.Stop()
		tunnelSvc.Stop()
		mihomoSvc.Stop()
		return nil, fmt.Errorf("init proxy service: %w", err)
	}
	mihomoManagedSvc.SetFullModeProxyBridge(&managedFullModeProxyAdapter{svc: proxySvc})

	// M3a M3 / 建议 3 / M4a / M4b：删除 mihomo 实例成功后再经由 InstanceHooks 级联清理该实例的托管条目、加密快照、日志流与代理接管配置。
	// M3b Q4 / M3c D7 / M3d D3：当 mihomo 实例 manage_config 切换为 true 时，自动补齐所有已启用 frp 服务器、VPS agent 与 Exposure 的托管条目（仅生成 Plan）。
	mihomoSvc.RegisterHooks(mihomo.InstanceHooks{
		OnInstanceChanged: func(dto mihomo.InstanceDTO) {
			mihomoLogHub.NotifyInstanceChanged(dto.ID)
			tunnelSvc.OnMihomoInstanceChanged(dto)
			agentSvc.OnMihomoInstanceChanged(context.Background())
			exposureSvc.OnMihomoInstanceChanged(dto)
		},
		OnConfigPathChanged: proxySvc.OnInstanceConfigPathChanged,
		OnAfterDelete: func(ctx context.Context, instanceID string, managed bool) error {
			mihomoLogHub.DisconnectInstance(instanceID)
			err1 := mihomoManagedSvc.OnAfterDeleteInstance(ctx, instanceID, managed)
			err2 := proxySvc.OnAfterDeleteInstance(ctx, instanceID, managed)
			return errors.Join(err1, err2)
		},
	})

	// M3a M12 / M3d：删除 DNS 服务商、IP 来源、ACME 账户、frp_server 前通过注入接口检查跨模块引用（遵守 design §9 模块边界）。
	ddnsSvc.RegisterProviderRefChecker(func(ctx context.Context, providerID string) ([]ddns.RefRecord, error) {
		acmeRefs, err := acmeSvc.FindDNSProviderReferences(ctx, providerID)
		if err != nil {
			return nil, err
		}
		out := make([]ddns.RefRecord, 0, len(acmeRefs))
		for _, r := range acmeRefs {
			out = append(out, ddns.RefRecord{
				ID:   r.ID,
				Zone: r.Zone,
				Name: r.Name,
				Type: r.Type,
			})
		}
		return out, nil
	})
	ddnsSvc.RegisterProviderRefChecker(exposureSvc.CheckDNSProviderReferences)
	ddnsSvc.RegisterIPSourceRefChecker(exposureSvc.CheckIPSourceReferences)
	acmeSvc.RegisterAccountRefChecker(exposureSvc.CheckACMEAccountReferences)
	tunnelSvc.RegisterServerRefChecker(exposureSvc.CheckFRPServerReferences)

	// M3a S13 / M3b Q3 / M3c §5.1 / M3d / M4a：删除密钥前检查所有业务模块的引用关系，有引用时返回 409。
	secretSvc.RegisterRefChecker(mihomoSvc.FindSecretReferences)
	secretSvc.RegisterRefChecker(ddnsSvc.FindSecretReferences)
	secretSvc.RegisterRefChecker(acmeSvc.FindSecretReferences)
	secretSvc.RegisterRefChecker(ingressSvc.FindSecretReferences)
	secretSvc.RegisterRefChecker(tunnelSvc.FindSecretReferences)
	secretSvc.RegisterRefChecker(agentSvc.CheckSecretReferences)
	secretSvc.RegisterRefChecker(exposureSvc.FindSecretReferences)
	secretSvc.RegisterRefChecker(proxySvc.FindSecretReferences)
	secretSvc.RegisterRefChecker(deviceSvc.CheckSecretReferences)

	mcpSvc, err := mcp.NewService(mcp.ServiceConfig{
		App:       app,
		Audit:     auditSvc,
		Logger:    logger,
		RedactKey: redactKey,
		Readers:   buildMCPReaders(netdiagSvc, trafficSvc, deviceSvc, exposureSvc, tunnelSvc, auditSvc),
	})
	if err != nil {
		proxySvc.Stop()
		mihomoLogHub.Close()
		exposureSvc.Stop()
		trafficSvc.Stop()
		agentSvc.Stop()
		tunnelSvc.Stop()
		mihomoSvc.Stop()
		return nil, fmt.Errorf("init mcp service: %w", err)
	}

	return &Services{
		DataRootDir:   dataRootDir,
		Audit:         auditSvc,
		Auth:          authSvc,
		Secret:        secretSvc,
		Snapshot:      snapshotSvc,
		Reconciler:    reconciler,
		Netx:          netMgr,
		Netdiag:       netdiagSvc,
		DDNS:          ddnsSvc,
		Device:        deviceSvc,
		Mihomo:        mihomoSvc,
		MihomoManaged: mihomoManagedSvc,
		MihomoRuntime: mihomoRuntimeClient,
		MihomoLogHub:  mihomoLogHub,
		Proxy:         proxySvc,
		ACME:          acmeSvc,
		Ingress:       ingressSvc,
		Tunnel:        tunnelSvc,
		Agent:         agentSvc,
		Exposure:      exposureSvc,
		Traffic:       trafficSvc,
		MCP:           mcpSvc,
	}, nil
}

// RegisterHooks 注册所有核心服务的 PocketBase 事件钩子。
func RegisterHooks(svcs *Services) {
	svcs.Audit.RegisterHooks()
	if svcs.Traffic != nil && svcs.Traffic.App() != nil {
		app := svcs.Traffic.App()
		// B3 / M4b：用户登出、改密（tokenKey 轮换）或被删除时，立即断开其活跃流量 WS 与控制台日志 WS（4003）并作废旧票据。
		app.OnRecordAfterUpdateSuccess(migrations.CollectionUsers).BindFunc(func(e *core.RecordEvent) error {
			if e.Record != nil {
				svcs.Traffic.RevokeUserIfTokenKeyChanged(e.Record.Id, e.Record.TokenKey())
				if svcs.Proxy != nil {
					svcs.Proxy.RevokeConsoleUserIfTokenKeyChanged(e.Record.Id, e.Record.TokenKey())
				}
			}
			return e.Next()
		})
		app.OnRecordAfterDeleteSuccess(migrations.CollectionUsers).BindFunc(func(e *core.RecordEvent) error {
			if e.Record != nil {
				svcs.Traffic.RevokeUser(e.Record.Id)
				if svcs.Proxy != nil {
					svcs.Proxy.RevokeConsoleUser(e.Record.Id)
				}
			}
			return e.Next()
		})
		// R2 / M3a / M4b：修复密钥 kind 或轮换密文后，立即通知引用该密钥的 mihomo 实例（连接 Hub 与日志 Hub）重连并刷新 ingress 凭据/证书缓存。
		app.OnRecordAfterUpdateSuccess(migrations.CollectionSecrets).BindFunc(func(e *core.RecordEvent) error {
			if e.Record != nil {
				if svcs.Mihomo != nil {
					svcs.Mihomo.NotifySecretChanged(e.Record.Id)
				}
				if svcs.MihomoLogHub != nil {
					if col, err := app.FindCollectionByNameOrId(migrations.CollectionMihomoInstances); err == nil {
						var insts []*core.Record
						if err := app.RecordQuery(col).All(&insts); err == nil {
							for _, inst := range insts {
								if inst.GetString("secret") == e.Record.Id {
									svcs.MihomoLogHub.NotifyInstanceChanged(inst.Id)
								}
							}
						}
					}
				}
				if svcs.Ingress != nil {
					svcs.Ingress.InvalidateSecretCache()
					if e.Record.GetString("kind") == secret.KindTLSKey {
						_ = svcs.Ingress.ReloadCertificates(context.Background())
					}
				}
				if svcs.Tunnel != nil && e.Record.GetString("kind") == secret.KindFRP {
					svcs.Tunnel.NotifySecretChanged(e.Record.Id)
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
}

// RouteOptions 控制路由注册时的可选行为（如显式开启 CORS）。
type RouteOptions struct {
	AllowedOrigins []string
}

// RegisterRoutes 使用默认选项（不启用 CORS）注册健康检查增强、核心业务路由与嵌入式 SPA 静态资源。
func RegisterRoutes(se *core.ServeEvent, svcs *Services, webFS fs.FS) {
	RegisterRoutesWithOptions(se, svcs, webFS, RouteOptions{})
}

// RegisterRoutesWithOptions 注册路由并根据选项配置 CORS：
// 先卸载 PocketBase apis.Serve 默认绑定的通配 CORS 中间件，仅在显式配置非空 AllowedOrigins 时启用 CORS。
func RegisterRoutesWithOptions(se *core.ServeEvent, svcs *Services, webFS fs.FS, opts RouteOptions) {
	se.Router.Unbind(apis.DefaultCorsMiddlewareId)
	if origins := cleanOrigins(opts.AllowedOrigins); len(origins) > 0 {
		se.Router.Bind(apis.CORS(apis.CORSConfig{
			AllowOrigins: origins,
			AllowMethods: []string{
				http.MethodGet,
				http.MethodHead,
				http.MethodPut,
				http.MethodPatch,
				http.MethodPost,
				http.MethodDelete,
			},
		}))
	}

	se.Router.Bind(subLogsScrubMiddleware())
	se.Router.Bind(healthEnrichMiddleware(svcs.Secret.KeyMismatch))

	svcs.Auth.RegisterRoutes(se)
	svcs.Secret.RegisterRoutes(se)
	svcs.Audit.RegisterRoutes(se)
	if svcs.Netdiag != nil {
		svcs.Netdiag.RegisterRoutes(se)
	}
	if svcs.DDNS != nil {
		svcs.DDNS.RegisterRoutes(se)
	}
	if svcs.Device != nil {
		svcs.Device.RegisterRoutes(se)
	}
	if svcs.Mihomo != nil {
		svcs.Mihomo.RegisterRoutes(se)
	}
	if svcs.MihomoManaged != nil {
		svcs.MihomoManaged.RegisterRoutes(se)
	}
	if svcs.Proxy != nil {
		svcs.Proxy.RegisterRoutes(se)
	}
	if svcs.ACME != nil {
		svcs.ACME.RegisterRoutes(se)
	}
	if svcs.Ingress != nil {
		svcs.Ingress.RegisterRoutes(se)
	}
	if svcs.Tunnel != nil {
		svcs.Tunnel.RegisterRoutes(se)
	}
	if svcs.Agent != nil {
		svcs.Agent.RegisterRoutes(se)
	}
	if svcs.Exposure != nil {
		svcs.Exposure.RegisterRoutes(se)
	}
	if svcs.Traffic != nil {
		svcs.Traffic.RegisterRoutes(se)
	}
	if svcs.MCP != nil {
		svcs.MCP.RegisterRoutes(se)
	}
	registerUpdateStatusRoutes(se, svcs)

	if webFS != nil {
		se.Router.GET("/{path...}", spaHandler(webFS))
	}
}

// M3c 跨模块轻量只读适配器（遵循 design §9，避免模块之间直接查询彼此的数据库表）。

type tunnelAgentAdapter struct {
	svc *agent.Service
}

func (a *tunnelAgentAdapter) ResolveLinkedServerConfig(ctx context.Context, agentID string) (*tunnel.AgentLinkedServerSpec, error) {
	cfg, err := a.svc.ResolveLinkedServerConfig(ctx, agentID)
	if err != nil {
		return nil, err
	}
	return &tunnel.AgentLinkedServerSpec{
		AgentID:         cfg.AgentID,
		AgentName:       cfg.AgentName,
		ServerAddr:      cfg.ServerAddr,
		ServerPort:      cfg.ServerPort,
		VhostHTTPSPort:  cfg.VhostHTTPSPort,
		VhostHTTPPort:   cfg.VhostHTTPPort,
		PublicIPv4:      cfg.PublicIPv4,
		PublicIPv6:      cfg.PublicIPv6,
		AuthSecretID:    cfg.AuthSecretID,
		FRPSCACertPEM:   cfg.FRPSCACertPEM,
		FRPSServerName:  cfg.FRPSServerName,
		FRPSCAChangedAt: cfg.FRPSCAChangedAt,
	}, nil
}

func (a *tunnelAgentAdapter) LockAgentLink(agentID string) func() {
	return a.svc.LockAgentLink(agentID)
}

type netdiagAgentAdapter struct {
	svc *agent.Service
}

func (a *netdiagAgentAdapter) ListProbeAgents(ctx context.Context) ([]netdiag.InboundAgentInfo, error) {
	list, err := a.svc.ListProbeAgents(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]netdiag.InboundAgentInfo, 0, len(list))
	for _, item := range list {
		out = append(out, netdiag.InboundAgentInfo{
			ID:                       item.ID,
			Name:                     item.Name,
			Status:                   item.Status,
			AllowPrivateProbeTargets: item.AllowPrivateProbeTargets,
		})
	}
	return out, nil
}

func (a *netdiagAgentAdapter) ProbeTargets(ctx context.Context, agentID string, targets []agentproto.ProbeTarget) (*agentproto.ProbeResponse, error) {
	return a.svc.ProbeTargets(ctx, agentID, targets)
}

type netdiagIngressAdapter struct {
	svc *ingress.Service
}

func (a *netdiagIngressAdapter) ActiveDirectTLSInfo() []netdiag.InboundDirectTLSInfo {
	infos := a.svc.ActiveDirectTLSInfo()
	out := make([]netdiag.InboundDirectTLSInfo, 0, len(infos))
	for _, i := range infos {
		out = append(out, netdiag.InboundDirectTLSInfo{
			ListenAddr: i.ListenAddr,
			Port:       i.Port,
			SNI:        i.SNI,
			CertSHA256: i.CertSHA256,
		})
	}
	return out
}

type netdiagTunnelAdapter struct {
	svc *tunnel.Service
}

func (a *netdiagTunnelAdapter) ListAgentTCPProxyTargets(ctx context.Context) ([]netdiag.InboundFRPSProxyTarget, error) {
	targets, err := a.svc.ListAgentTCPProxyTargets(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]netdiag.InboundFRPSProxyTarget, 0, len(targets))
	for _, t := range targets {
		out = append(out, netdiag.InboundFRPSProxyTarget{
			AgentID:    t.AgentID,
			ServerID:   t.ServerID,
			ServerName: t.ServerName,
			ProxyID:    t.ProxyID,
			ProxyName:  t.ProxyName,
			RemotePort: t.RemotePort,
		})
	}
	return out, nil
}

func (a *netdiagTunnelAdapter) ListServerStatuses(ctx context.Context) ([]netdiag.FrpServerStatus, error) {
	list, err := a.svc.ListServerStatuses(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]netdiag.FrpServerStatus, 0, len(list))
	for _, s := range list {
		out = append(out, netdiag.FrpServerStatus{
			ID:                s.ID,
			Name:              s.Name,
			Enabled:           s.Enabled,
			State:             s.State,
			LastError:         s.LastError,
			LastStateChangeAt: s.LastStateChangeAt,
		})
	}
	return out, nil
}

func envTruthy(name string) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(name)))
	return v == "1" || v == "true"
}

func cleanOrigins(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, o := range raw {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// spaHandler 提供前端静态文件与 SPA 路由回退，同时显式排除 /api/* 与 /_/* 避免被回退覆盖，
// 并对所有 HTML 响应附加严格 Content-Security-Policy 头（M2b §3.3）。
func spaHandler(webFS fs.FS) func(*core.RequestEvent) error {
	staticHandler := apis.Static(webFS, true)
	return func(e *core.RequestEvent) error {
		p := e.Request.URL.Path
		if p == "/api" || strings.HasPrefix(p, "/api/") || p == "/_" || strings.HasPrefix(p, "/_/") {
			return e.NotFoundError("The requested resource wasn't found.", nil)
		}
		if _, err := fs.Stat(webFS, "index.html"); err != nil {
			return e.NotFoundError("Frontend assets are not bundled in this build.", nil)
		}
		e.Response.Header().Set("X-Content-Type-Options", "nosniff")
		if servesHTML(webFS, p) {
			e.Response.Header().Set("Content-Security-Policy", buildFrontendCSP(e.Request))
			e.Response.Header().Set("Referrer-Policy", "no-referrer")
		}
		return staticHandler(e)
	}
}

func servesHTML(webFS fs.FS, rawPath string) bool {
	cleaned := strings.TrimPrefix(path.Clean("/"+rawPath), "/")
	if cleaned == "" || cleaned == "." || strings.HasSuffix(strings.ToLower(cleaned), ".html") {
		return true
	}
	st, err := fs.Stat(webFS, cleaned)
	if err != nil || st.IsDir() {
		// 不存在或目录路径会由 apis.Static 回退到 index.html
		return true
	}
	return false
}

// buildFrontendCSP 构造前端 HTML 的 Content-Security-Policy 头：
// 禁用第三方资源与 unsafe-eval，并按当前请求的 Host 动态补齐同源 ws:/wss: 连接白名单。
func buildFrontendCSP(r *http.Request) string {
	connectSrc := "'self'"
	if host := sanitizeCSPHost(r.Host); host != "" {
		isHTTPS := r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
		if isHTTPS {
			connectSrc = fmt.Sprintf("'self' wss://%s", host)
		} else {
			connectSrc = fmt.Sprintf("'self' ws://%s wss://%s", host, host)
		}
	}
	return fmt.Sprintf(
		"default-src 'self'; img-src 'self' data:; connect-src %s; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
		connectSrc,
	)
}

func sanitizeCSPHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" || len(h) > 255 {
		return ""
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == ':' || c == '[' || c == ']'
		if !ok {
			return ""
		}
	}
	return h
}

func (rt *Runtime) skipBootstrap(args []string) bool {
	if rt.App.IsBootstrapped() {
		return true
	}
	if len(args) == 0 {
		return true
	}
	flags := []string{"-h", "--help", "-v", "--version"}
	cmd, _, err := rt.RootCmd.Find(args)
	if err != nil {
		return true
	}
	if cmd != nil && (cmd.Name() == "traffic" || (cmd.Parent() != nil && cmd.Parent().Name() == "traffic") || cmd.Name() == "mcp" || cmd.Name() == "update" || (cmd.Parent() != nil && cmd.Parent().Name() == "update")) {
		return true
	}
	for _, arg := range args {
		if !list.ExistInSlice(arg, flags) {
			continue
		}
		trimmed := strings.TrimLeft(arg, "-")
		if len(trimmed) > 1 && cmd.Flags().Lookup(trimmed) == nil {
			return true
		}
		if len(trimmed) == 1 && cmd.Flags().ShorthandLookup(trimmed) == nil {
			return true
		}
	}
	return false
}

func newLogger(dev bool, w io.Writer) *slog.Logger {
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	if dev {
		opts.Level = slog.LevelDebug
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

// deviceNetdiagAdapter 为 device 逻辑拓扑提供只读 netdiag 环境画像（遵循 design §9 模块边界）。
type deviceNetdiagAdapter struct {
	svc *netdiag.Service
}

func (a *deviceNetdiagAdapter) LatestTopologySnapshot(ctx context.Context) (*device.NetdiagTopologySnapshot, error) {
	if a == nil || a.svc == nil {
		return nil, nil
	}
	prof, err := a.svc.Latest(ctx)
	if err != nil || prof == nil {
		return nil, err
	}
	var (
		pfAvail  bool
		pfCode   string
		pfReason string
	)
	for _, p := range prof.ExposurePaths {
		if p.Path == netdiag.PathPortForward {
			pfAvail = p.Available
			pfCode = p.ReasonCode
			pfReason = p.Reason
			break
		}
	}
	return &device.NetdiagTopologySnapshot{
		Available:             true,
		GeneratedAt:           prof.GeneratedAt,
		Interface:             prof.Egress.Interface,
		NASIPv4:               prof.Egress.IPv4,
		NASIPv4Prefix:         prof.Egress.IPv4Prefix,
		GatewayV4:             prof.Egress.GatewayV4,
		NASIPv6:               prof.Egress.IPv6,
		GatewayV6:             prof.Egress.GatewayV6,
		NATType:               prof.NAT.Type,
		HasPublicIPv4:         prof.NAT.HasPublicIPv4,
		PublicIPv4:            prof.PublicIPv4.IP,
		PublicIPv4Consistent:  prof.PublicIPv4.Consistent,
		PortForwardAvailable:  pfAvail,
		PortForwardReasonCode: pfCode,
		PortForwardReason:     pfReason,
		RouterFound:           prof.Router.Discovered,
		RouterModel:           prof.Router.ModelName,
		RouterVendor:          prof.Router.Manufacturer,
		RouterFriendly:        prof.Router.FriendlyName,
		RouterWANIPv4:         prof.Router.WANIPv4,
		RouterIsGW:            prof.Router.IsDefaultGateway,
	}, nil
}
