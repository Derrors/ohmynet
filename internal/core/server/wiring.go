package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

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
	"github.com/Derrors/ohmynet/internal/core/streamguard"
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
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	mihomoruntime "github.com/Derrors/ohmynet/internal/mihomo/runtime"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/upnp"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ServiceOptions 控制业务模块初始化选项（如测试/演示开关）。
type ServiceOptions struct {
	DataRootDir   string
	AdminHTTPAddr string
	EnableFakeDNS bool
	SysNet        netx.SysNet
	NetTracer     *netx.Tracer
}

// NewServices 使用默认选项（关闭 fake DNS 服务商）初始化核心与业务服务。
func NewServices(app core.App, masterKey *secret.MasterKey, logger *slog.Logger) (*Services, error) {
	return NewServicesWithOptions(app, masterKey, logger, ServiceOptions{})
}

// NewServicesWithOptions 初始化并装配全部核心与业务服务（带失败时 LIFO 自动回滚清理栈）。
func NewServicesWithOptions(app core.App, masterKey *secret.MasterKey, logger *slog.Logger, opts ServiceOptions) (*Services, error) {
	if logger == nil {
		logger = slog.Default()
	}
	dataRootDir := strings.TrimSpace(opts.DataRootDir)
	if dataRootDir == "" && app != nil && app.DataDir() != "" {
		dataRootDir = filepath.Dir(app.DataDir())
	}

	var cleanups []func()
	ok := false
	defer func() {
		if ok {
			return
		}
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}()
	addCleanup := func(fn func()) {
		cleanups = append(cleanups, fn)
	}

	var masterKeyBytes []byte
	if masterKey != nil {
		masterKeyBytes = masterKey.Bytes
	}
	redactKey := redact.DeriveHMACKey(masterKeyBytes, redact.DomainProxyPreview)

	auditSvc := audit.NewService(app, logger)
	auditSvc.SetRedactKey(redactKey)
	notifier := notify.NewAuditLogNotifier(auditSvc, logger)
	authSvc := auth.NewService(app, auditSvc, nil)
	authSvc.SetLogger(logger)
	secretSvc, err := secret.NewService(app, masterKey, auditSvc)
	if err != nil {
		return nil, fmt.Errorf("init secret service: %w", err)
	}
	secretSvc.SetLogger(logger)
	snapshotSvc := snapshot.NewServiceWithKey(app, masterKey)
	reconciler := reconcile.NewExecutor(auditSvc, reconcile.WithLogger(logger))

	tracer := opts.NetTracer
	if tracer == nil {
		tracer = netx.NewTracer(netx.TraceEnabledFromEnv(), logger, nil)
	}
	netMgr := netx.NewManager(netx.Config{
		Sys:    opts.SysNet,
		Tracer: tracer,
	})
	addCleanup(netMgr.CloseIdleConnections)

	netdiagSvc := netdiag.NewService(netdiag.ServiceConfig{
		App:      app,
		NetMgr:   netMgr,
		Audit:    auditSvc,
		Notifier: notifier,
		Logger:   logger,
	})
	addCleanup(netdiagSvc.Stop)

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
	addCleanup(ddnsSvc.Stop)

	deviceSvc, err := device.NewService(device.ServiceConfig{
		App:        app,
		Audit:      auditSvc,
		Secrets:    secretSvc,
		Notifier:   notifier,
		NetMgr:     netMgr,
		Reconciler: reconciler,
		OUILookup:  oui.Lookup,
		Netdiag:    &deviceNetdiagAdapter{svc: netdiagSvc},
		Logger:     logger,
	})
	if err != nil {
		return nil, fmt.Errorf("init device service: %w", err)
	}
	addCleanup(deviceSvc.Stop)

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
	addCleanup(mihomoSvc.Stop)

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
		return nil, fmt.Errorf("init ingress service: %w", err)
	}
	addCleanup(ingressSvc.Stop)

	// M6b §3 #2 / D1 / D6：全生产代码唯一一处构造 IGDLocator（复用中立 upnp 只读客户端的 SSDP 发现与默认网关校验）。
	var upnpLocator upnpigd.IGDLocator
	if roUPnP, ok := netdiagSvc.UPnPClient().(*upnp.ReadOnlyUPnPClient); ok && roUPnP != nil {
		upnpLocator = upnpigd.NewUPnPIGDLocator(roUPnP)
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
		DNSProviders:             &acmeDNSProviderAdapter{svc: ddnsSvc},
		IngressHostnames:         &acmeIngressHostnameAdapter{svc: ingressSvc},
		Logger:                   logger,
		AuthoritativeDNSOverride: strings.TrimSpace(os.Getenv(EnvACMEAuthDNS)),
		OnCertUpdated:            ingressSvc.ReloadCertificates,
	})
	if err != nil {
		return nil, fmt.Errorf("init acme service: %w", err)
	}
	addCleanup(acmeSvc.Stop)
	// M9：经组合根将 acme 可部署证书查询接口注入 ingress，避免 ingress 直接查询 certificates 表。
	ingressSvc.SetCertificateProvider(&ingressCertProviderAdapter{svc: acmeSvc})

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
		return nil, fmt.Errorf("init tunnel service: %w", err)
	}
	addCleanup(tunnelSvc.Stop)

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
		return nil, fmt.Errorf("init agent service: %w", err)
	}
	addCleanup(agentSvc.Stop)

	if err := reconciler.Register(agentSvc); err != nil {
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
		return nil, fmt.Errorf("init traffic service: %w", err)
	}
	addCleanup(trafficSvc.Stop)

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
		return nil, fmt.Errorf("init exposure service: %w", err)
	}
	addCleanup(exposureSvc.Stop)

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
	addCleanup(mihomoLogHub.Close)

	// M4a/M4b/M9：初始化代理配置接管与实时控制台服务，经由组合根适配器与共享 Notifier 桥接。
	proxySvc, err := proxy.NewService(proxy.ServiceConfig{
		App:               app,
		MasterKey:         masterKey,
		NetMgr:            netMgr,
		Secrets:           secretSvc,
		Audit:             auditSvc,
		Notifier:          notifier,
		MihomoConfig:      &proxyMihomoConfigAdapter{svc: mihomoManagedSvc},
		ClearImportLayout: mihomoSvc.ClearImportLayout,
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
		return nil, fmt.Errorf("init proxy service: %w", err)
	}
	addCleanup(proxySvc.Stop)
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
		OnBeforeDelete:      proxySvc.OnBeforeDeleteInstance,
		OnDeleteAborted:     proxySvc.OnDeleteAbortedInstance,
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

	// M3a S13 / M3b Q3 / M3c §5.1 / M3d / M4a / M9 P0 #4：删除密钥前检查所有业务模块（含 traffic GeoIP MaxMind 密钥）的引用关系，有引用时返回 409。
	secretSvc.RegisterRefChecker(mihomoSvc.FindSecretReferences)
	secretSvc.RegisterRefChecker(ddnsSvc.FindSecretReferences)
	secretSvc.RegisterRefChecker(acmeSvc.FindSecretReferences)
	secretSvc.RegisterRefChecker(ingressSvc.FindSecretReferences)
	secretSvc.RegisterRefChecker(tunnelSvc.FindSecretReferences)
	secretSvc.RegisterRefChecker(agentSvc.CheckSecretReferences)
	secretSvc.RegisterRefChecker(exposureSvc.FindSecretReferences)
	secretSvc.RegisterRefChecker(proxySvc.FindSecretReferences)
	secretSvc.RegisterRefChecker(deviceSvc.CheckSecretReferences)
	secretSvc.RegisterRefChecker(trafficSvc.FindSecretReferences)

	mcpSvc, err := mcp.NewService(mcp.ServiceConfig{
		App:       app,
		Audit:     auditSvc,
		Logger:    logger,
		RedactKey: redactKey,
		Readers:   buildMCPReaders(netdiagSvc, trafficSvc, deviceSvc, exposureSvc, tunnelSvc, auditSvc),
	})
	if err != nil {
		return nil, fmt.Errorf("init mcp service: %w", err)
	}

	ingressProtoToken, err := streamguard.NewIngressProtoToken()
	if err != nil {
		return nil, fmt.Errorf("generate ingress proto token: %w", err)
	}
	ingressSvc.SetIngressProtoToken(ingressProtoToken)
	trafficSvc.WS().SetIngressToken(ingressProtoToken)
	proxySvc.SetConsoleIngressToken(ingressProtoToken)
	tunnelSvc.SetStreamIngressToken(ingressProtoToken)

	ok = true
	return &Services{
		App:               app,
		DataRootDir:       dataRootDir,
		Notify:            notifier,
		Audit:             auditSvc,
		Auth:              authSvc,
		Secret:            secretSvc,
		Snapshot:          snapshotSvc,
		Reconciler:        reconciler,
		Netx:              netMgr,
		Netdiag:           netdiagSvc,
		DDNS:              ddnsSvc,
		Device:            deviceSvc,
		Mihomo:            mihomoSvc,
		MihomoManaged:     mihomoManagedSvc,
		MihomoRuntime:     mihomoRuntimeClient,
		MihomoLogHub:      mihomoLogHub,
		Proxy:             proxySvc,
		ACME:              acmeSvc,
		Ingress:           ingressSvc,
		Tunnel:            tunnelSvc,
		Agent:             agentSvc,
		Exposure:          exposureSvc,
		Traffic:           trafficSvc,
		MCP:               mcpSvc,
		IngressProtoToken: ingressProtoToken,
		logger:            logger,
	}, nil
}

// -----------------------------------------------------------------------------
// 跨模块轻量只读适配器（遵循 design §9，禁止业务模块之间直接查询彼此的数据库表）
// -----------------------------------------------------------------------------

type acmeDNSProviderAdapter struct {
	svc *ddns.Service
}

func (a *acmeDNSProviderAdapter) GetDNSProviderInfo(ctx context.Context, id string) (*acme.DNSProviderInfo, error) {
	if a == nil || a.svc == nil {
		return nil, nil
	}
	dto, err := a.svc.GetProvider(ctx, id)
	if err != nil || dto == nil {
		return nil, err
	}
	return &acme.DNSProviderInfo{
		ID:           dto.ID,
		Name:         dto.Name,
		Type:         dto.Type,
		CredentialID: dto.Credential,
	}, nil
}

func (a *acmeDNSProviderAdapter) ListDNSProviderInfos(ctx context.Context) ([]acme.DNSProviderInfo, error) {
	if a == nil || a.svc == nil {
		return nil, nil
	}
	list, err := a.svc.ListProviders(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]acme.DNSProviderInfo, 0, len(list))
	for _, p := range list {
		out = append(out, acme.DNSProviderInfo{
			ID:           p.ID,
			Name:         p.Name,
			Type:         p.Type,
			CredentialID: p.Credential,
		})
	}
	return out, nil
}

type acmeIngressHostnameAdapter struct {
	svc *ingress.Service
}

func (a *acmeIngressHostnameAdapter) ListIngressHostnames(ctx context.Context) ([]string, error) {
	if a == nil || a.svc == nil {
		return nil, nil
	}
	routes, err := a.svc.ListRoutes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		if h := strings.TrimSpace(r.Hostname); h != "" {
			out = append(out, h)
		}
	}
	return out, nil
}

type ingressCertProviderAdapter struct {
	svc *acme.Service
}

func (a *ingressCertProviderAdapter) ListIngressCertificates(ctx context.Context) ([]ingress.CertificateMaterial, error) {
	if a == nil || a.svc == nil {
		return nil, nil
	}
	certs, err := a.svc.ListDeployableCertificates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ingress.CertificateMaterial, 0, len(certs))
	for _, c := range certs {
		out = append(out, ingress.CertificateMaterial{
			ID:          c.ID,
			CertPEM:     c.CertPEM,
			KeySecretID: c.KeySecretID,
			KeyPEM:      c.KeyPEM,
		})
	}
	return out, nil
}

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
