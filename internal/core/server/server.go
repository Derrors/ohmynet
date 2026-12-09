// Package server 负责装配 ohmynet 控制面 CLI、核心服务、HTTP 路由与嵌入前端静态资源。
package server

import (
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

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/core/version"
	_ "github.com/Derrors/ohmynet/migrations"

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
)

// Services 聚合 M0 核心子服务，供路由注册与后续业务模块装配使用。
type Services struct {
	Audit      *audit.Service
	Auth       *auth.Service
	Secret     *secret.Service
	Snapshot   *snapshot.Service
	Reconciler *reconcile.Executor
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

	execCh := make(chan error, 1)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	go func() {
		execCh <- routine.SafeWrap(rt.RootCmd.Execute)()
	}()

	var execErr error
	select {
	case <-sigCh:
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
		httpsAddr      string
	)

	cmd := &cobra.Command{
		Use:          "serve [domain(s)]",
		Args:         cobra.ArbitraryArgs,
		Short:        fmt.Sprintf("Start the ohmynet control plane server (default %s)", DefaultHTTPAddr),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				if !cmd.Flags().Changed("http") {
					httpAddr = "0.0.0.0:80"
				}
				if httpsAddr == "" {
					httpsAddr = "0.0.0.0:443"
				}
			} else if httpAddr == "" {
				httpAddr = DefaultHTTPAddr
			}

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

			svcs, err := NewServices(rt.App, masterKey, rt.Logger)
			if err != nil {
				return err
			}
			RegisterHooks(svcs)

			if _, _, err := svcs.Auth.EnsureSetupToken(cmd.Context(), rt.DataRootDir, httpAddr, rt.Logger); err != nil {
				return fmt.Errorf("prepare setup token: %w", err)
			}

			rt.App.OnServe().BindFunc(func(se *core.ServeEvent) error {
				RegisterRoutes(se, svcs, rt.webFS)
				rt.Logger.Info("ohmynet server listening",
					"http", httpAddr,
					"data_dir", rt.DataRootDir,
					"pb_data", rt.App.DataDir(),
					"version", version.Version,
				)
				return se.Next()
			})

			err = apis.Serve(rt.App, apis.ServeConfig{
				HttpAddr:           httpAddr,
				HttpsAddr:          httpsAddr,
				ShowStartBanner:    rt.devMode,
				AllowedOrigins:     allowedOrigins,
				CertificateDomains: args,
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
		[]string{"*"},
		"CORS allowed domain origins list",
	)
	cmd.Flags().StringVar(
		&httpAddr,
		"http",
		DefaultHTTPAddr,
		"TCP address to listen for the HTTP server",
	)
	cmd.Flags().StringVar(
		&httpsAddr,
		"https",
		"",
		"TCP address to listen for the HTTPS server (optional)",
	)

	return cmd
}

// NewServices 初始化 M0 核心服务集合。
func NewServices(app core.App, masterKey *secret.MasterKey, logger *slog.Logger) (*Services, error) {
	if logger == nil {
		logger = slog.Default()
	}
	auditSvc := audit.NewService(app, logger)
	authSvc := auth.NewService(app, auditSvc, nil)
	secretSvc, err := secret.NewService(app, masterKey, auditSvc)
	if err != nil {
		return nil, fmt.Errorf("init secret service: %w", err)
	}
	snapshotSvc := snapshot.NewService(app)
	reconciler := reconcile.NewExecutor(auditSvc)

	return &Services{
		Audit:      auditSvc,
		Auth:       authSvc,
		Secret:     secretSvc,
		Snapshot:   snapshotSvc,
		Reconciler: reconciler,
	}, nil
}

// RegisterHooks 注册所有核心服务的 PocketBase 事件钩子。
func RegisterHooks(svcs *Services) {
	svcs.Audit.RegisterHooks()
}

// RegisterRoutes 注册健康检查增强、核心业务路由与嵌入式 SPA 静态资源。
func RegisterRoutes(se *core.ServeEvent, svcs *Services, webFS fs.FS) {
	se.Router.Bind(healthEnrichMiddleware(svcs.Secret.KeyMismatch))

	svcs.Auth.RegisterRoutes(se)
	svcs.Secret.RegisterRoutes(se)
	svcs.Audit.RegisterRoutes(se)

	if webFS != nil {
		se.Router.GET("/{path...}", spaHandler(webFS))
	}
}

// spaHandler 提供前端静态文件与 SPA 路由回退，同时显式排除 /api/* 与 /_/* 避免被回退覆盖。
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
		return staticHandler(e)
	}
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
