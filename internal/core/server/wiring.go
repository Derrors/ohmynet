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
	proxybridge "github.com/Derrors/ohmynet/internal/proxy/bridge"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/upnp"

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

type serviceWiringBuilder struct {
	app         core.App
	masterKey   *secret.MasterKey
	logger      *slog.Logger
	opts        ServiceOptions
	dataRootDir string
	redactKey   []byte
	cleanups    []func()

	auditSvc            *audit.Service
	notifier            notify.Notifier
	authSvc             *auth.Service
	secretSvc           *secret.Service
	snapshotSvc         *snapshot.Service
	reconciler          *reconcile.Executor
	netMgr              *netx.Manager
	netdiagSvc          *netdiag.Service
	ddnsReg             *provider.Registry
	ddnsSvc             *ddns.Service
	deviceSvc           *device.Service
	mihomoSvc           *mihomo.Service
	mihomoManagedSvc    *managed.Service
	ingressSvc          *ingress.Service
	acmeSvc             *acme.Service
	tunnelSvc           *tunnel.Service
	agentSvc            *agent.Service
	trafficSvc          *traffic.Service
	exposureSvc         *exposure.Service
	mihomoRuntimeClient *mihomoruntime.Client
	mihomoLogHub        *mihomoruntime.LogHub
	proxySvc            *proxy.Service
	mcpSvc              *mcp.Service
	ingressProtoToken   string
}

func (b *serviceWiringBuilder) addCleanup(fn func()) {
	b.cleanups = append(b.cleanups, fn)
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

	var masterKeyBytes []byte
	if masterKey != nil {
		masterKeyBytes = masterKey.Bytes
	}
	b := &serviceWiringBuilder{
		app:         app,
		masterKey:   masterKey,
		logger:      logger,
		opts:        opts,
		dataRootDir: dataRootDir,
		redactKey:   redact.DeriveHMACKey(masterKeyBytes, redact.DomainProxyPreview),
	}

	ok := false
	defer func() {
		if ok {
			return
		}
		for i := len(b.cleanups) - 1; i >= 0; i-- {
			b.cleanups[i]()
		}
	}()

	if err := b.initCoreAndNetworkServices(); err != nil {
		return nil, err
	}
	if err := b.initRoutingAndControlServices(); err != nil {
		return nil, err
	}
	if err := b.initObservabilityAndProxyServices(); err != nil {
		return nil, err
	}
	if err := b.wireCrossModuleReferenceCheckers(); err != nil {
		return nil, err
	}
	if err := b.initMCPAndStreamTokens(); err != nil {
		return nil, err
	}

	ok = true
	return b.buildServices(), nil
}

func (b *serviceWiringBuilder) initCoreAndNetworkServices() error {
	b.auditSvc = audit.NewService(b.app, b.logger)
	b.auditSvc.SetRedactKey(b.redactKey)
	b.notifier = notify.NewAuditLogNotifier(b.auditSvc, b.logger)
	b.authSvc = auth.NewService(b.app, b.auditSvc, nil)
	b.authSvc.SetLogger(b.logger)
	secretSvc, err := secret.NewService(b.app, b.masterKey, b.auditSvc)
	if err != nil {
		return fmt.Errorf("init secret service: %w", err)
	}
	secretSvc.SetLogger(b.logger)
	b.secretSvc = secretSvc
	b.snapshotSvc = snapshot.NewServiceWithKey(b.app, b.masterKey)
	b.reconciler = reconcile.NewExecutor(b.auditSvc, reconcile.WithLogger(b.logger))

	tracer := b.opts.NetTracer
	if tracer == nil {
		tracer = netx.NewTracer(netx.TraceEnabledFromEnv(), b.logger, nil)
	}
	b.netMgr = netx.NewManager(netx.Config{
		Sys:    b.opts.SysNet,
		Tracer: tracer,
	})
	b.addCleanup(b.netMgr.CloseIdleConnections)

	b.netdiagSvc = netdiag.NewService(netdiag.ServiceConfig{
		App:      b.app,
		NetMgr:   b.netMgr,
		Audit:    b.auditSvc,
		Notifier: b.notifier,
		Logger:   b.logger,
	})
	b.addCleanup(b.netdiagSvc.Stop)

	b.ddnsReg = provider.NewRegistry(provider.RegistryConfig{
		NetMgr:              b.netMgr,
		EnableFake:          b.opts.EnableFakeDNS,
		FakeChalltestsrvURL: strings.TrimSpace(os.Getenv(EnvFakeChalltestsrvURL)),
	})
	ipRes := ipsource.NewResolver(b.netMgr, b.netdiagSvc.UPnPClient(), b.netdiagSvc)
	ddnsSvc, err := ddns.NewService(ddns.ServiceConfig{
		App:        b.app,
		NetMgr:     b.netMgr,
		Secrets:    b.secretSvc,
		Audit:      b.auditSvc,
		Reconciler: b.reconciler,
		Registry:   b.ddnsReg,
		IPResolver: ipRes,
		Logger:     b.logger,
	})
	if err != nil {
		return fmt.Errorf("init ddns service: %w", err)
	}
	b.ddnsSvc = ddnsSvc
	b.addCleanup(b.ddnsSvc.Stop)

	deviceSvc, err := device.NewService(device.ServiceConfig{
		App:        b.app,
		Audit:      b.auditSvc,
		Secrets:    b.secretSvc,
		Notifier:   b.notifier,
		NetMgr:     b.netMgr,
		Reconciler: b.reconciler,
		OUILookup:  oui.Lookup,
		Netdiag:    &deviceNetdiagAdapter{svc: b.netdiagSvc},
		Logger:     b.logger,
	})
	if err != nil {
		return fmt.Errorf("init device service: %w", err)
	}
	b.deviceSvc = deviceSvc
	b.addCleanup(b.deviceSvc.Stop)
	return nil
}

func (b *serviceWiringBuilder) initRoutingAndControlServices() error {
	mihomoSvc, err := mihomo.NewService(mihomo.ServiceConfig{
		App:       b.app,
		NetMgr:    b.netMgr,
		Secrets:   b.secretSvc,
		Audit:     b.auditSvc,
		Logger:    b.logger,
		RedactKey: b.redactKey,
	})
	if err != nil {
		return fmt.Errorf("init mihomo service: %w", err)
	}
	b.mihomoSvc = mihomoSvc
	b.addCleanup(b.mihomoSvc.Stop)

	mihomoManagedSvc, err := managed.NewService(managed.ServiceConfig{
		App:        b.app,
		NetMgr:     b.netMgr,
		Secrets:    b.secretSvc,
		Snapshots:  b.snapshotSvc,
		Audit:      b.auditSvc,
		Reconciler: b.reconciler,
		Logger:     b.logger,
		RedactKey:  b.redactKey,
	})
	if err != nil {
		return fmt.Errorf("init mihomo managed service: %w", err)
	}
	b.mihomoManagedSvc = mihomoManagedSvc

	ingressSvc, err := ingress.NewService(ingress.ServiceConfig{
		App:           b.app,
		NetMgr:        b.netMgr,
		Secrets:       b.secretSvc,
		Audit:         b.auditSvc,
		Reconciler:    b.reconciler,
		AdminHTTPAddr: b.opts.AdminHTTPAddr,
		Logger:        b.logger,
	})
	if err != nil {
		return fmt.Errorf("init ingress service: %w", err)
	}
	b.ingressSvc = ingressSvc
	b.addCleanup(b.ingressSvc.Stop)

	// 全生产代码唯一一处构造 IGDLocator（复用中立 upnp 只读客户端的 SSDP 发现与默认网关校验）。
	var upnpLocator upnpigd.IGDLocator
	if roUPnP, ok := b.netdiagSvc.UPnPClient().(*upnp.ReadOnlyUPnPClient); ok && roUPnP != nil {
		upnpLocator = upnpigd.NewUPnPIGDLocator(roUPnP)
	}
	upnpPortMapper := upnpigd.NewClient(upnpigd.ClientConfig{
		NetMgr:       b.netMgr,
		Locator:      upnpLocator,
		EnabledCheck: b.deviceSvc.IsPortMappingEnabled,
		AdminPort:    b.ingressSvc.AdminHTTPPort,
		Logger:       b.logger,
	})
	b.deviceSvc.SetPortMapper(upnpPortMapper)
	b.deviceSvc.SetAdminPortFunc(b.ingressSvc.AdminHTTPPort)

	acmeSvc, err := acme.NewService(acme.ServiceConfig{
		App:                      b.app,
		NetMgr:                   b.netMgr,
		Secrets:                  b.secretSvc,
		Audit:                    b.auditSvc,
		Reconciler:               b.reconciler,
		Registry:                 b.ddnsReg,
		DNSProviders:             &acmeDNSProviderAdapter{svc: b.ddnsSvc},
		IngressHostnames:         &acmeIngressHostnameAdapter{svc: b.ingressSvc},
		Logger:                   b.logger,
		AuthoritativeDNSOverride: strings.TrimSpace(os.Getenv(EnvACMEAuthDNS)),
		OnCertUpdated:            b.ingressSvc.ReloadCertificates,
	})
	if err != nil {
		return fmt.Errorf("init acme service: %w", err)
	}
	b.acmeSvc = acmeSvc
	b.addCleanup(b.acmeSvc.Stop)
	// 经组合根将 acme 可部署证书查询接口注入 ingress，避免 ingress 直接查询 certificates 表。
	b.ingressSvc.SetCertificateProvider(&ingressCertProviderAdapter{svc: b.acmeSvc})

	authSvc := b.authSvc
	tunnelSvc, err := tunnel.NewService(tunnel.ServiceConfig{
		App:           b.app,
		DataRootDir:   b.dataRootDir,
		NetMgr:        b.netMgr,
		Secrets:       b.secretSvc,
		Snapshots:     b.snapshotSvc,
		MihomoManaged: b.mihomoManagedSvc,
		Reconciler:    b.reconciler,
		Audit:         b.auditSvc,
		UserLookup:    authSvc.LookupUserTokenKey,
		ActorDisplayLookup: func(userID string) (string, string, bool, error) {
			info, found, err := authSvc.LookupUserInfo(userID)
			if err != nil || !found {
				return "", "", found, err
			}
			label := strings.TrimSpace(info.Name)
			if label == "" {
				label = strings.TrimSpace(info.Email)
			}
			return label, info.Role, true, nil
		},
		Logger: b.logger,
	})
	if err != nil {
		return fmt.Errorf("init tunnel service: %w", err)
	}
	b.tunnelSvc = tunnelSvc
	b.addCleanup(b.tunnelSvc.Stop)

	agentSvc, err := agent.NewService(agent.ServiceConfig{
		App:           b.app,
		NetMgr:        b.netMgr,
		Secrets:       b.secretSvc,
		Snapshots:     b.snapshotSvc,
		Executor:      b.reconciler,
		MihomoManaged: b.mihomoManagedSvc,
		Audit:         b.auditSvc,
		Logger:        b.logger,
	})
	if err != nil {
		return fmt.Errorf("init agent service: %w", err)
	}
	b.agentSvc = agentSvc
	b.addCleanup(b.agentSvc.Stop)

	if err := b.reconciler.Register(b.agentSvc); err != nil {
		return fmt.Errorf("register agent_frps reconciler module: %w", err)
	}
	b.tunnelSvc.SetAgentProvider(&tunnelAgentAdapter{svc: b.agentSvc})
	b.agentSvc.SetFRPServerRefChecker(b.tunnelSvc.CheckAgentReferences)
	b.agentSvc.SetOnFRPSConfigApplied(b.tunnelSvc.OnAgentFRPSConfigApplied)
	tunnelAdapter := &netdiagTunnelAdapter{svc: b.tunnelSvc}
	b.netdiagSvc.SetInboundDeps(
		&netdiagAgentAdapter{svc: b.agentSvc},
		&netdiagIngressAdapter{svc: b.ingressSvc},
		tunnelAdapter,
	)
	b.netdiagSvc.SetFrpStatusReader(tunnelAdapter)
	return nil
}

func (b *serviceWiringBuilder) initObservabilityAndProxyServices() error {
	trafficSvc, err := traffic.NewService(traffic.ServiceConfig{
		App:         b.app,
		DataRootDir: b.dataRootDir,
		Mihomo:      b.mihomoSvc,
		NetMgr:      b.netMgr,
		Secrets:     b.secretSvc,
		Audit:       b.auditSvc,
		UserLookup:  b.authSvc.LookupUserTokenKey,
		Logger:      b.logger,
	})
	if err != nil {
		return fmt.Errorf("init traffic service: %w", err)
	}
	b.trafficSvc = trafficSvc
	b.addCleanup(b.trafficSvc.Stop)

	exposureSvc, err := exposure.NewService(exposure.ServiceConfig{
		App:           b.app,
		Reconciler:    b.reconciler,
		Audit:         b.auditSvc,
		Logger:        b.logger,
		Secrets:       b.secretSvc,
		Devices:       b.deviceSvc,
		PortMappings:  b.deviceSvc,
		DDNS:          b.ddnsSvc,
		ACME:          b.acmeSvc,
		Ingress:       b.ingressSvc,
		Tunnel:        b.tunnelSvc,
		Agent:         b.agentSvc,
		Netdiag:       b.netdiagSvc,
		MihomoManaged: b.mihomoManagedSvc,
	})
	if err != nil {
		return fmt.Errorf("init exposure service: %w", err)
	}
	b.exposureSvc = exposureSvc
	b.addCleanup(b.exposureSvc.Stop)

	// 将 Exposure 已启用域名集合接入 traffic 自有服务标注缓存，并在 Exposure 变更时失效缓存。
	b.trafficSvc.SetOwnDomainSource(b.exposureSvc)
	b.exposureSvc.SetOnOwnDomainsChanged(b.trafficSvc.InvalidateOwnDomains)

	// 接入 ingress 与 frpc 原子入站计数交换源及纯本地展示标签解析器（遵守 docs/design.md §9 模块边界）。
	b.trafficSvc.SetInboundSources(
		&trafficIngressInboundAdapter{svc: b.ingressSvc},
		&trafficTunnelInboundAdapter{svc: b.tunnelSvc},
	)
	b.trafficSvc.SetInboundLabelResolver(newTrafficInboundLabelResolver(b.ingressSvc, b.exposureSvc, b.tunnelSvc, b.logger))
	b.trafficSvc.SetDeviceIPIndexReader(newTrafficDeviceIPIndexReader(b.deviceSvc))

	// 接入设备发现全部来源（邻居表、mDNS、SSDP、traffic 只读源 IP 接口）。
	b.deviceSvc.SetDiscoveryDeps(discovery.NewRunnerDeps(b.netMgr, b.trafficSvc))

	// 初始化受端点白名单保护的 mihomo 运行时客户端与实时日志共享 Hub（共用安装级 core/redact HMAC 密钥）。
	redactKey := b.redactKey
	b.mihomoRuntimeClient = mihomoruntime.NewClient(b.netMgr)
	b.mihomoRuntimeClient.SetRedactKey(redactKey)
	mihomoLogHub := mihomoruntime.NewLogHub(mihomoruntime.LogHubOptions{
		Client:   b.mihomoRuntimeClient,
		Resolver: b.mihomoSvc,
		Logger:   b.logger,
		RedactPayload: func(line string) string {
			return redact.StringURLsWithKey(redactKey, line)
		},
	})
	b.mihomoLogHub = mihomoLogHub
	b.addCleanup(mihomoLogHub.Close)

	// 初始化代理配置接管与实时控制台服务，经由桥接与共享 Notifier 装配。
	mihomoManagedSvc := b.mihomoManagedSvc
	proxySvc, err := proxy.NewService(proxy.ServiceConfig{
		App:             b.app,
		MasterKey:       b.masterKey,
		NetMgr:          b.netMgr,
		Secrets:         b.secretSvc,
		Audit:           b.auditSvc,
		Notifier:        b.notifier,
		MihomoInstances: b.mihomoSvc,
		MihomoConfig:    proxybridge.NewMihomoConfigBridge(mihomoManagedSvc),
		RuntimeConsole:  proxybridge.NewRuntimeConsoleBridge(b.mihomoSvc, b.mihomoRuntimeClient, mihomoLogHub, b.logger),
		UserLookup:      b.authSvc.LookupUserTokenKey,
		DeviceLookup:    b.deviceSvc.LookupName,
		Logger:          b.logger,
	})
	if err != nil {
		return fmt.Errorf("init proxy service: %w", err)
	}
	b.proxySvc = proxySvc
	b.addCleanup(proxySvc.Stop)
	mihomoManagedSvc.SetProxyStateBridge(proxybridge.NewManagedProxyStateBridge(proxySvc))
	mihomoManagedSvc.SetFullModeProxyBridge(proxybridge.NewManagedFullModeProxyBridge(proxySvc))

	// 注册 mihomo 实例生命周期钩子：
	//   - 事务内钩子：关闭 manage_config 或修改路径时在同事务内复位 proxy_instance_settings 与导入记录有效性；
	//   - 提交后钩子：刷新日志 Hub、下游托管条目与 proxy 内存缓存失效；
	//   - 删除钩子：先登记可逆准备，删库成功后级联清理托管条目、快照、日志流与代理数据。
	tunnelSvc := b.tunnelSvc
	agentSvc := b.agentSvc
	b.mihomoSvc.RegisterHooks(mihomo.InstanceHooks{
		OnInstanceUpdatedInTx: proxySvc.OnMihomoInstanceUpdatedInTx,
		OnInstanceUpdated:     proxySvc.OnMihomoInstanceUpdated,
		OnInstanceChanged: func(dto mihomo.InstanceDTO) {
			mihomoLogHub.NotifyInstanceChanged(dto.ID)
			proxySvc.OnMihomoInstanceChanged(dto)
			tunnelSvc.OnMihomoInstanceChanged(dto)
			agentSvc.OnMihomoInstanceChanged(context.Background())
			exposureSvc.OnMihomoInstanceChanged(dto)
		},
		OnBeforeDelete:  proxySvc.OnBeforeDeleteInstance,
		OnDeleteAborted: proxySvc.OnDeleteAbortedInstance,
		OnAfterDelete: func(ctx context.Context, instanceID string, managed bool) error {
			mihomoLogHub.DisconnectInstance(instanceID)
			err1 := mihomoManagedSvc.OnAfterDeleteInstance(ctx, instanceID, managed)
			err2 := proxySvc.OnAfterDeleteInstance(ctx, instanceID, managed)
			return errors.Join(err1, err2)
		},
	})
	return nil
}

func (b *serviceWiringBuilder) wireCrossModuleReferenceCheckers() error {
	// 删除 DNS 服务商、IP 来源、ACME 账户、frp_server 前通过注入接口检查跨模块引用（遵守 docs/design.md §9 模块边界）。
	acmeSvc := b.acmeSvc
	ddnsProviderRefRegistrations := []struct {
		module  string
		checker ddns.ProviderRefChecker
	}{
		{
			module: refModACME,
			checker: func(ctx context.Context, providerID string) ([]ddns.RefRecord, error) {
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
			},
		},
		{module: refModExposure, checker: b.exposureSvc.CheckDNSProviderReferences},
	}
	for _, reg := range ddnsProviderRefRegistrations {
		if err := b.ddnsSvc.RegisterNamedProviderRefChecker(reg.module, reg.checker); err != nil {
			return fmt.Errorf("register ddns provider ref checker %q: %w", reg.module, err)
		}
	}
	b.ddnsSvc.RegisterIPSourceRefChecker(b.exposureSvc.CheckIPSourceReferences)
	b.acmeSvc.RegisterAccountRefChecker(b.exposureSvc.CheckACMEAccountReferences)
	b.tunnelSvc.RegisterServerRefChecker(b.exposureSvc.CheckFRPServerReferences)

	// 删除密钥前具名注册全部 10 个业务模块的引用检查器（含 traffic GeoIP MaxMind 密钥），有引用时返回 409。
	secretRefRegistrations := []struct {
		module  string
		checker secret.RefChecker
	}{
		{module: refModMihomo, checker: b.mihomoSvc.FindSecretReferences},
		{module: refModDDNS, checker: b.ddnsSvc.FindSecretReferences},
		{module: refModACME, checker: b.acmeSvc.FindSecretReferences},
		{module: refModIngress, checker: b.ingressSvc.FindSecretReferences},
		{module: refModTunnel, checker: b.tunnelSvc.FindSecretReferences},
		{module: refModAgent, checker: b.agentSvc.CheckSecretReferences},
		{module: refModExposure, checker: b.exposureSvc.FindSecretReferences},
		{module: refModProxy, checker: b.proxySvc.FindSecretReferences},
		{module: refModDevice, checker: b.deviceSvc.CheckSecretReferences},
		{module: refModTraffic, checker: b.trafficSvc.FindSecretReferences},
	}
	for _, reg := range secretRefRegistrations {
		if err := b.secretSvc.RegisterNamedRefChecker(reg.module, reg.checker); err != nil {
			return fmt.Errorf("register secret ref checker %q: %w", reg.module, err)
		}
	}
	return nil
}

func (b *serviceWiringBuilder) initMCPAndStreamTokens() error {
	mcpSvc, err := mcp.NewService(mcp.ServiceConfig{
		App:       b.app,
		Audit:     b.auditSvc,
		Logger:    b.logger,
		RedactKey: b.redactKey,
		Readers:   buildMCPReaders(b.netdiagSvc, b.trafficSvc, b.deviceSvc, b.exposureSvc, b.tunnelSvc, b.auditSvc),
	})
	if err != nil {
		return fmt.Errorf("init mcp service: %w", err)
	}
	b.mcpSvc = mcpSvc

	ingressProtoToken, err := streamguard.NewIngressProtoToken()
	if err != nil {
		return fmt.Errorf("generate ingress proto token: %w", err)
	}
	b.ingressProtoToken = ingressProtoToken
	b.ingressSvc.SetIngressProtoToken(ingressProtoToken)
	b.trafficSvc.WS().SetIngressToken(ingressProtoToken)
	b.proxySvc.SetConsoleIngressToken(ingressProtoToken)
	b.tunnelSvc.SetStreamIngressToken(ingressProtoToken)
	return nil
}

func (b *serviceWiringBuilder) buildServices() *Services {
	return &Services{
		App:               b.app,
		DataRootDir:       b.dataRootDir,
		Notify:            b.notifier,
		Audit:             b.auditSvc,
		Auth:              b.authSvc,
		Secret:            b.secretSvc,
		Snapshot:          b.snapshotSvc,
		Reconciler:        b.reconciler,
		Netx:              b.netMgr,
		Netdiag:           b.netdiagSvc,
		DDNS:              b.ddnsSvc,
		Device:            b.deviceSvc,
		Mihomo:            b.mihomoSvc,
		MihomoManaged:     b.mihomoManagedSvc,
		MihomoRuntime:     b.mihomoRuntimeClient,
		MihomoLogHub:      b.mihomoLogHub,
		Proxy:             b.proxySvc,
		ACME:              b.acmeSvc,
		Ingress:           b.ingressSvc,
		Tunnel:            b.tunnelSvc,
		Agent:             b.agentSvc,
		Exposure:          b.exposureSvc,
		Traffic:           b.trafficSvc,
		MCP:               b.mcpSvc,
		IngressProtoToken: b.ingressProtoToken,
		logger:            b.logger,
	}
}

// -----------------------------------------------------------------------------
// 跨模块轻量只读适配器（遵循 docs/design.md §9，禁止业务模块之间直接查询彼此的数据库表）
// -----------------------------------------------------------------------------

type acmeDNSProviderAdapter struct {
	svc *ddns.Service
}

func (a *acmeDNSProviderAdapter) GetDNSProviderInfo(ctx context.Context, id string) (*acme.DNSProviderInfo, error) {
	if a == nil || a.svc == nil {
		return nil, fmt.Errorf("%w: ddns service unavailable", acme.ErrDependencyMissing)
	}
	dto, err := a.svc.GetProvider(ctx, id)
	if err != nil {
		return nil, err
	}
	if dto == nil {
		return nil, nil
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
		return nil, fmt.Errorf("%w: ddns service unavailable", acme.ErrDependencyMissing)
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
		return nil, fmt.Errorf("%w: ingress service unavailable", acme.ErrDependencyMissing)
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
		return nil, fmt.Errorf("%w: acme service unavailable", ingress.ErrDependencyMissing)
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

// deviceNetdiagAdapter 为 device 逻辑拓扑提供只读 netdiag 环境画像（遵循 docs/design.md §9 模块边界）。
type deviceNetdiagAdapter struct {
	svc *netdiag.Service
}

func (a *deviceNetdiagAdapter) LatestTopologySnapshot(ctx context.Context) (*device.NetdiagTopologySnapshot, error) {
	if a == nil || a.svc == nil {
		return nil, nil
	}
	sum, err := a.svc.LatestTopologySummary(ctx)
	if err != nil || sum == nil {
		return nil, err
	}
	return &device.NetdiagTopologySnapshot{
		Available:             sum.Available,
		GeneratedAt:           sum.GeneratedAt,
		Interface:             sum.Interface,
		NASIPv4:               sum.NASIPv4,
		NASIPv4Prefix:         sum.NASIPv4Prefix,
		GatewayV4:             sum.GatewayV4,
		NASIPv6:               sum.NASIPv6,
		GatewayV6:             sum.GatewayV6,
		NATType:               sum.NATType,
		HasPublicIPv4:         sum.HasPublicIPv4,
		PublicIPv4:            sum.PublicIPv4,
		PublicIPv4Consistent:  sum.PublicIPv4Consistent,
		PortForwardAvailable:  sum.PortForwardAvailable,
		PortForwardReasonCode: sum.PortForwardReasonCode,
		PortForwardReason:     sum.PortForwardReason,
		RouterFound:           sum.RouterFound,
		RouterModel:           sum.RouterModel,
		RouterVendor:          sum.RouterVendor,
		RouterFriendly:        sum.RouterFriendly,
		RouterWANIPv4:         sum.RouterWANIPv4,
		RouterIsGW:            sum.RouterIsGW,
	}, nil
}
