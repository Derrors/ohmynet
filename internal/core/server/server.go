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
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/core/datalock"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/core/update"
	"github.com/Derrors/ohmynet/internal/core/version"
	"github.com/Derrors/ohmynet/internal/mcp/stdio"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/traffic/importer"
	"github.com/Derrors/ohmynet/internal/traffic/storage"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	pbcmd "ganigeorgiev.com/pocketbase/pocketbase/cmd"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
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
	// EnvTrustedProxies 为可信外部反向代理的 IP/CIDR 列表（逗号分隔），仅命中该白名单的直连对端可采信 X-Forwarded-Proto。
	EnvTrustedProxies = "OHMYNET_TRUSTED_PROXIES"
	// EnvEnablePBAdmin 控制是否开启 PocketBase 内置 /_/ 管理后台与首次超管安装器（默认关闭，仅调试按需开启）。
	EnvEnablePBAdmin = "OHMYNET_ENABLE_PB_ADMIN"
)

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
// - 独立流量库位于 <dir>/traffic.db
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
	rootCmd.AddCommand(rt.newHealthcheckCommand())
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
		releaseAdminLock, err := datalock.Acquire(rt.DataRootDir)
		if err != nil {
			return fmt.Errorf("acquire data directory lock: %w", err)
		}
		defer releaseAdminLock()

		if update.HasRestoreJournal(rt.DataRootDir) {
			return fmt.Errorf("unrecovered snapshot restore journal detected in %q; start ohmynet serve or run recovery before executing administrative database commands", rt.DataRootDir)
		}
		if err := update.CheckOrphanPreRestoreBackups(rt.DataRootDir); err != nil {
			return err
		}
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
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	go func() {
		execCh <- routine.SafeWrap(func() error {
			return rt.RootCmd.ExecuteContext(runCtx)
		})()
	}()

	var (
		execErr     error
		interrupted bool
	)
	select {
	case <-sigCh:
		interrupted = true
		cancelRun()
	case execErr = <-execCh:
	}

	if !rt.App.IsBootstrapped() {
		if interrupted {
			// 对未走 Bootstrap 的子命令（如 update、traffic、mcp），收到首个信号后等待命令完成回滚与清理，
			// 以命令自身返回值为准（避免信号恰好落在命令成功完成之后被误报失败）；
			// 若再次收到信号则允许立即强制退出并返回非零错误。
			select {
			case execErr = <-execCh:
			case sig2 := <-sigCh:
				return fmt.Errorf("command forcefully terminated by second signal %s", sig2)
			}
		}
		return execErr
	}

	signal.Stop(sigCh)

	event := new(core.TerminateEvent)
	event.App = rt.App
	return rt.App.OnTerminate().Trigger(event, func(e *core.TerminateEvent) error {
		return errors.Join(e.App.ClearBootstrap(), execErr)
	})
}

func (rt *Runtime) newServeCommand() *cobra.Command {
	var (
		allowedOrigins []string
		trustedProxies []string
		httpAddr       string
		enablePBAdmin  bool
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

			pbAdminEnabled := enablePBAdmin
			if !cmd.Flags().Changed("enable-pb-admin") && envTruthy(EnvEnablePBAdmin) {
				pbAdminEnabled = true
			}

			var trustedProxyRaw []string
			if cmd.Flags().Changed("trusted-proxies") {
				trustedProxyRaw = trustedProxies
			} else if envVal := strings.TrimSpace(os.Getenv(EnvTrustedProxies)); envVal != "" {
				trustedProxyRaw = []string{envVal}
			}
			parsedTrustedProxies, err := streamguard.ParseTrustedProxies(trustedProxyRaw)
			if err != nil {
				return fmt.Errorf("parse trusted proxies: %w", err)
			}

			// 获取数据根目录进程锁，与 traffic import-neko、update apply 及独立快照恢复互斥。
			// 必须在 Bootstrap 打开 pb_data 之前持锁并恢复可能因崩溃残留的快照恢复日志，避免以空库或混搭库启动。
			releaseServeLock, err := datalock.Acquire(rt.DataRootDir)
			if err != nil {
				return fmt.Errorf("acquire data directory lock: %w", err)
			}
			defer releaseServeLock()

			if err := update.RecoverRestoreJournalLocked(rt.DataRootDir, rt.Logger); err != nil {
				return fmt.Errorf("recover interrupted snapshot restore: %w", err)
			}
			if err := cmd.Context().Err(); err != nil {
				return err
			}

			if !rt.App.IsBootstrapped() {
				if err := os.MkdirAll(rt.App.DataDir(), 0o700); err != nil {
					return fmt.Errorf("create data directory %q: %w", rt.App.DataDir(), err)
				}
				if err := rt.App.Bootstrap(); err != nil {
					return err
				}
			}
			defer func() {
				if rt.App.IsBootstrapped() {
					event := new(core.TerminateEvent)
					event.App = rt.App
					_ = rt.App.OnTerminate().Trigger(event, func(e *core.TerminateEvent) error {
						return e.App.ClearBootstrap()
					})
				}
			}()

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
				svcs.Stop()
				return fmt.Errorf("prepare setup token: %w", err)
			}

			schedCtx, schedCancel := context.WithCancel(context.Background())
			rt.App.OnTerminate().BindFunc(func(te *core.TerminateEvent) error {
				schedCancel()
				svcs.Stop()
				return te.Next()
			})

			rt.App.OnServe().BindFunc(func(se *core.ServeEvent) error {
				if !pbAdminEnabled {
					// 禁用 PocketBase 默认的首次超管安装链接（/_/#/pbinstall/...），避免每次启动打印临时 JWT。
					se.InstallerFunc = nil
				}
				RegisterRoutesWithOptions(se, svcs, rt.webFS, RouteOptions{
					AllowedOrigins: allowedOrigins,
					TrustedProxies: parsedTrustedProxies,
					EnablePBAdmin:  pbAdminEnabled,
				})
				if err := svcs.Start(schedCtx); err != nil {
					return fmt.Errorf("start services: %w", err)
				}
				rt.Logger.Info("ohmynet server listening",
					"http", httpAddr,
					"data_dir", rt.DataRootDir,
					"pb_data", rt.App.DataDir(),
					"cors_enabled", len(cleanOrigins(allowedOrigins)) > 0,
					"trusted_proxies_count", len(parsedTrustedProxies),
					"pb_admin_enabled", pbAdminEnabled,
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
				// 在 PocketBase Server.Handler 外层拦截 /sub/*，
				// 使订阅 token 绝不进入 PocketBase 路由、_logs 表或默认 panic 日志。
				if se.Server != nil && se.Server.Handler != nil && svcs.Proxy != nil {
					se.Server.Handler = proxy.WrapSubHTTPHandler(se.Server.Handler, svcs.Proxy, rt.Logger)
				}
				return nil
			})

			if err := cmd.Context().Err(); err != nil {
				return err
			}

			// 管理面禁止自动绑定 0.0.0.0:80/443 或启用 autocert；TLS 与公网入口由 ingress 模块负责。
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
	cmd.Flags().StringSliceVar(
		&trustedProxies,
		"trusted-proxies",
		nil,
		"trusted reverse proxy IPs/CIDRs allowed to supply X-Forwarded-Proto for stream same-origin checks (or set OHMYNET_TRUSTED_PROXIES)",
	)
	cmd.Flags().StringVar(
		&httpAddr,
		"http",
		DefaultHTTPAddr,
		"TCP address to listen for the HTTP server",
	)
	cmd.Flags().BoolVar(
		&enablePBAdmin,
		"enable-pb-admin",
		false,
		"enable the built-in PocketBase /_/ admin UI and installer (disabled by default; or set OHMYNET_ENABLE_PB_ADMIN=1)",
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
			// 导入全过程持有 <dir>/.ohmynet.lock 排他锁，防止 ohmynet serve 或更新任务中途启动。
			releaseLock, err := datalock.Acquire(rt.DataRootDir)
			if err != nil {
				return err
			}
			defer releaseLock()

			if err := update.RecoverRestoreJournalLocked(rt.DataRootDir, rt.Logger); err != nil {
				return fmt.Errorf("recover interrupted snapshot restore: %w", err)
			}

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
	if cmd != nil && (cmd.Name() == "serve" || cmd.Name() == "healthcheck" || cmd.Name() == "traffic" || (cmd.Parent() != nil && cmd.Parent().Name() == "traffic") || cmd.Name() == "mcp" || cmd.Name() == "update" || (cmd.Parent() != nil && cmd.Parent().Name() == "update")) {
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

func envTruthy(name string) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(name)))
	return v == "1" || v == "true"
}
