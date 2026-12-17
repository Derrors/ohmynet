// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/application/importer/normalize.go
//   - internal/application/importer/service.go
package tunnel

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/pelletier/go-toml/v2"
)

// poduxRecordIDSuffixRe 匹配 podux 导出时拼在代理名/访问者 serverName 末尾的 "-<15位PocketBase ID>" 后缀（M3b §6、Q2）。
var poduxRecordIDSuffixRe = regexp.MustCompile(`^(.+)-([a-z0-9]{15})$`)

// stripPoduxSuffix 去掉 podux 运行期/导出附加的 "-<15位小写字母数字ID>" 后缀。
func stripPoduxSuffix(name string) (cleaned string, stripped bool) {
	trimmed := strings.TrimSpace(name)
	m := poduxRecordIDSuffixRe.FindStringSubmatch(trimmed)
	if len(m) == 3 && strings.TrimSpace(m[1]) != "" {
		return m[1], true
	}
	return trimmed, false
}

// ==================== TOML 解析模型 ====================

type tomlFrpClientConfig struct {
	ServerAddr string              `toml:"serverAddr"`
	ServerPort int                 `toml:"serverPort"`
	User       string              `toml:"user"`
	DNSServer  string              `toml:"dnsServer"`
	Auth       tomlAuthConfig      `toml:"auth"`
	Log        tomlLogConfig       `toml:"log"`
	Transport  tomlTransportConfig `toml:"transport"`
	Metadatas  map[string]string   `toml:"metadatas"`
	Proxies    []tomlProxyConfig   `toml:"proxies"`
	Visitors   []tomlVisitorConfig `toml:"visitors"`
}

type tomlAuthConfig struct {
	Method           string         `toml:"method"`
	Token            string         `toml:"token"`
	AdditionalScopes []string       `toml:"additionalScopes"`
	OIDC             tomlOIDCConfig `toml:"oidc"`
}

type tomlOIDCConfig struct {
	ClientID                 string            `toml:"clientID"`
	ClientSecret             string            `toml:"clientSecret"`
	Audience                 string            `toml:"audience"`
	Scope                    string            `toml:"scope"`
	TokenEndpointURL         string            `toml:"tokenEndpointURL"`
	AdditionalEndpointParams map[string]string `toml:"additionalEndpointParams"`
	TrustedCaFile            string            `toml:"trustedCaFile"`
	InsecureSkipVerify       bool              `toml:"insecureSkipVerify"`
}

type tomlLogConfig struct {
	Level   string `toml:"level"`
	MaxDays int64  `toml:"maxDays"`
}

type tomlTransportConfig struct {
	Protocol                string        `toml:"protocol"`
	ProxyURL                string        `toml:"proxyURL"`
	TCPMux                  *bool         `toml:"tcpMux"`
	TCPMuxKeepaliveInterval int64         `toml:"tcpMuxKeepaliveInterval"`
	DialServerTimeout       int64         `toml:"dialServerTimeout"`
	DialServerKeepalive     int64         `toml:"dialServerKeepalive"`
	HeartbeatInterval       int64         `toml:"heartbeatInterval"`
	HeartbeatTimeout        int64         `toml:"heartbeatTimeout"`
	PoolCount               int           `toml:"poolCount"`
	TLS                     tomlTLSConfig `toml:"tls"`
}

type tomlTLSConfig struct {
	Enable                    *bool  `toml:"enable"`
	DisableCustomTLSFirstByte *bool  `toml:"disableCustomTLSFirstByte"`
	ServerName                string `toml:"serverName"`
	CertFile                  string `toml:"certFile"`
	KeyFile                   string `toml:"keyFile"`
	TrustedCaFile             string `toml:"trustedCaFile"`
}

type tomlProxyConfig struct {
	Name          string         `toml:"name"`
	Type          string         `toml:"type"`
	LocalIP       string         `toml:"localIP"`
	LocalPort     int            `toml:"localPort"`
	RemotePort    int            `toml:"remotePort"`
	Subdomain     string         `toml:"subdomain"`
	CustomDomains []string       `toml:"customDomains"`
	Transport     map[string]any `toml:"transport"`
	SecretKey     string         `toml:"secretKey"`
	AllowUsers    []string       `toml:"allowUsers"`
	HealthCheck   map[string]any `toml:"healthCheck"`
	Plugin        map[string]any `toml:"plugin"`

	// 存入 frp_proxies.options（httpPassword 拆入密钥库 http_password，绝不写进 options JSON，Q3）
	Locations         []string       `toml:"locations"`
	HTTPUser          string         `toml:"httpUser"`
	HTTPPassword      string         `toml:"httpPassword"`
	HostHeaderRewrite string         `toml:"hostHeaderRewrite"`
	RequestHeaders    map[string]any `toml:"requestHeaders"`
	ResponseHeaders   map[string]any `toml:"responseHeaders"`
	RouteByHTTPUser   string         `toml:"routeByHTTPUser"`
	Multiplexer       string         `toml:"multiplexer"`
	LoadBalancer      map[string]any `toml:"loadBalancer"`
}

type tomlVisitorConfig struct {
	Name              string         `toml:"name"`
	Type              string         `toml:"type"`
	ServerName        string         `toml:"serverName"`
	ServerUser        string         `toml:"serverUser"`
	SecretKey         string         `toml:"secretKey"`
	BindAddr          string         `toml:"bindAddr"`
	BindPort          int            `toml:"bindPort"`
	KeepTunnelOpen    bool           `toml:"keepTunnelOpen"`
	FallbackTo        string         `toml:"fallbackTo"`
	FallbackTimeoutMs int            `toml:"fallbackTimeoutMs"`
	Transport         map[string]any `toml:"transport"`
}

// ==================== 内部解析产物（仅内存持有待入库凭据，绝不通过 Preview 返回） ====================

type parsedImportBundle struct {
	format   string
	server   parsedImportServer
	proxies  []parsedImportProxy
	visitors []parsedImportVisitor
	warnings []ImportWarning
}

type parsedImportServer struct {
	name           string
	serverAddr     string
	serverPort     int
	user           string
	authMethod     string
	authSecretVal  string // 待写入 secrets（kind=frp）的明文
	authConfig     map[string]any
	transport      frpengine.TransportSpec
	logConfig      frpengine.LogSpec
	metadatas      map[string]string
	tlsClientCert  string
	tlsClientKey   string // 待写入 secrets（kind=frp）的私钥 PEM
	tlsTrustedCA   string
	willDisable    bool
	disableReasons []string
	willReject     bool
	rejectReasons  []string
	secretFields   []string
}

type parsedImportProxy struct {
	name              string
	originalName      string
	proxyType         string
	localIP           string
	localPort         int
	remotePort        int
	subdomain         string
	customDomains     []string
	transport         map[string]any
	plugin            map[string]any
	allowUsers        []string
	healthCheck       map[string]any
	options           map[string]any
	secretKeyVal      string
	httpPasswordVal   string
	pluginPasswordVal string
	pluginTLSKeyVal   string
	pluginType        string
	willDisable       bool
	disableReasons    []string
	willReject        bool
	rejectReasons     []string
	secretFields      []string
}

type parsedImportVisitor struct {
	name               string
	originalName       string
	visitorType        string
	serverName         string
	originalServerName string
	serverUser         string
	secretKeyVal       string
	bindAddr           string
	bindPort           int
	keepTunnelOpen     bool
	fallbackTo         string // 已去后缀的目标访问者裸名
	fallbackTimeoutMs  int
	transport          map[string]any
	willDisable        bool
	disableReasons     []string
	willReject         bool
	rejectReasons      []string
	secretFields       []string
}

// PreviewPoduxImport 解析上传的 .toml 或 .zip（<=1MB），返回完整导入预览（不写库、不回显任何凭据明文）。
func (s *Service) PreviewPoduxImport(_ context.Context, raw []byte, filename string) (*ImportPreviewResponse, error) {
	bundle, err := parseImportPayload(raw, filename)
	if err != nil {
		return nil, err
	}
	return s.buildImportPreview(bundle), nil
}

// ConfirmPoduxImport 解析并按 conflict_mode（仅 skip | rename，绝不覆盖）执行导入：
// 所有凭据写入密钥库（kind=frp），含不支持字段的对象自动设为禁用并记录原因，创建的新启用服务器立即触发解析与 TUN 排除同步。
func (s *Service) ConfirmPoduxImport(ctx context.Context, actor, ip string, raw []byte, filename string, opts ImportConfirmOptions) (*ImportConfirmResult, error) {
	mode := opts.ConflictMode
	if mode == "" {
		mode = ConflictSkip
	}
	if mode != ConflictSkip && mode != ConflictRename {
		return nil, fmt.Errorf("%w: conflict_mode must be \"skip\" or \"rename\" (overwrite is forbidden)", ErrInvalidInput)
	}

	bundle, err := parseImportPayload(raw, filename)
	if err != nil {
		return nil, err
	}
	if override := strings.TrimSpace(opts.ServerNameOverride); override != "" {
		bundle.server.name = override
	}

	res := &ImportConfirmResult{
		Warnings: bundle.warnings,
	}

	var createdSecretIDs []string

	createSecret := func(nameHint, value string) (string, error) {
		val := strings.TrimSpace(value)
		if val == "" || val == frpengine.RedactedValue {
			return "", nil
		}
		secName, err := s.allocateUniqueSecretName(ctx, nameHint)
		if err != nil {
			return "", err
		}
		meta, err := s.secrets.Create(ctx, actor, ip, secret.CreateInput{
			Name:        secName,
			Kind:        secret.KindFRP,
			Value:       val,
			Description: fmt.Sprintf("imported from podux (%s)", bundle.server.name),
		})
		if err != nil {
			return "", err
		}
		createdSecretIDs = append(createdSecretIDs, meta.ID)
		res.SecretsCreated++
		return meta.ID, nil
	}

	rollbackSecrets := func() {
		for _, id := range createdSecretIDs {
			if delErr := s.secrets.Delete(ctx, actor, ip, id); delErr != nil {
				s.logger.Warn("rollback imported frp secret failed", "secret_id", id, "error", delErr)
			}
		}
	}

	// B4/B5：若服务器本身未通过明文凭据或证书校验，禁止导入（绝不静默丢弃、绝不明文入库、绝不回显凭据值）
	if bundle.server.willReject {
		joined := strings.Join(bundle.server.rejectReasons, "; ")
		sentinel := ErrInvalidInput
		if strings.Contains(strings.ToLower(joined), "plaintext") || strings.Contains(strings.ToLower(joined), "private key") {
			sentinel = ErrPlaintextSecret
		}
		return nil, fmt.Errorf("%w: server %q cannot be imported: %s", sentinel, bundle.server.name, joined)
	}

	// 1. 决定目标服务器（S7：仅名称且地址端口全部相同时才匹配复用；仅名称相同但地址端口不同视为冲突）
	exactSrv, nameConflictSrv := s.findExistingServerForImport(bundle.server.name, bundle.server.serverAddr, bundle.server.serverPort)
	targetServerID := ""
	targetServerName := bundle.server.name

	if exactSrv != nil {
		switch mode {
		case ConflictSkip:
			if exactSrv.GetBool("pending_delete") {
				return nil, fmt.Errorf("%w: target server %q is pending deletion", ErrConflict, exactSrv.GetString("name"))
			}
			targetServerID = exactSrv.Id
			targetServerName = exactSrv.GetString("name")
			res.ServerID = targetServerID
			res.ServerName = targetServerName
			res.ServerAction = "skipped"
		case ConflictRename:
			targetServerName = s.allocateUniqueServerName(bundle.server.name)
			res.ServerAction = "renamed"
		}
	} else if nameConflictSrv != nil || s.isServerNamePublishing(bundle.server.name) {
		switch mode {
		case ConflictSkip:
			if s.isServerNamePublishing(bundle.server.name) {
				return nil, fmt.Errorf("%w: server name %q is reserved by an active publish", ErrConflict, bundle.server.name)
			}
			return nil, fmt.Errorf("%w: server name %q already exists with a different address/port; use rename mode or choose another server_name_override", ErrConflict, bundle.server.name)
		case ConflictRename:
			targetServerName = s.allocateUniqueServerName(bundle.server.name)
			res.ServerAction = "renamed"
		}
	} else {
		res.ServerAction = "created"
	}

	// B4：新建服务器前，先用与 API 相同的 validateServerInput 校验（不含尚未创建的密钥 ID）
	var validatedServerInput ServerInput
	srvEnabled := !bundle.server.willDisable
	if targetServerID == "" {
		preSrvIn := ServerInput{
			Name:                  targetServerName,
			ServerAddr:            bundle.server.serverAddr,
			ServerPort:            bundle.server.serverPort,
			User:                  bundle.server.user,
			AuthMethod:            bundle.server.authMethod,
			AuthConfig:            bundle.server.authConfig,
			Transport:             bundle.server.transport,
			LogConfig:             bundle.server.logConfig,
			Metadatas:             bundle.server.metadatas,
			TLSClientCert:         bundle.server.tlsClientCert,
			TLSTrustedCA:          bundle.server.tlsTrustedCA,
			TLSInsecureSkipVerify: false, // Q5 #4：导入绝不替用户打开跳过校验
		}
		if _, verr := s.validateServerInput(ctx, preSrvIn, srvEnabled); verr != nil {
			return nil, fmt.Errorf("imported server %q rejected: %w", targetServerName, verr)
		}
	}

	// 若需新建服务器，先为服务器凭据创建密钥，再写入数据库
	var srvAuthSecID, srvTLSKeySecID string
	if targetServerID == "" {
		if bundle.server.authSecretVal != "" {
			id, err := createSecret(fmt.Sprintf("frp-%s-auth", targetServerName), bundle.server.authSecretVal)
			if err != nil {
				rollbackSecrets()
				return nil, fmt.Errorf("store server auth secret: %w", err)
			}
			srvAuthSecID = id
		}
		if bundle.server.tlsClientKey != "" {
			id, err := createSecret(fmt.Sprintf("frp-%s-tls-key", targetServerName), bundle.server.tlsClientKey)
			if err != nil {
				rollbackSecrets()
				return nil, fmt.Errorf("store server tls_client_key: %w", err)
			}
			srvTLSKeySecID = id
		}
		var verr error
		validatedServerInput, verr = s.validateServerInput(ctx, ServerInput{
			Name:                  targetServerName,
			ServerAddr:            bundle.server.serverAddr,
			ServerPort:            bundle.server.serverPort,
			User:                  bundle.server.user,
			AuthMethod:            bundle.server.authMethod,
			AuthSecret:            srvAuthSecID,
			AuthConfig:            bundle.server.authConfig,
			Transport:             bundle.server.transport,
			LogConfig:             bundle.server.logConfig,
			Metadatas:             bundle.server.metadatas,
			TLSClientKey:          srvTLSKeySecID,
			TLSClientCert:         bundle.server.tlsClientCert,
			TLSTrustedCA:          bundle.server.tlsTrustedCA,
			TLSInsecureSkipVerify: false,
		}, srvEnabled)
		if verr != nil {
			rollbackSecrets()
			return nil, fmt.Errorf("imported server %q rejected: %w", targetServerName, verr)
		}
	}

	// 预先决定每条 proxy / visitor 是 create / rename / skip / rejected 并仅对通过 validate*InputCore 的条目创建密钥
	type plannedProxy struct {
		item      parsedImportProxy
		finalName string
		action    string // created | renamed | skipped | rejected
		validated ProxyInput
	}
	plannedProxies := make([]plannedProxy, 0, len(bundle.proxies))
	usedProxyNames := map[string]bool{}
	if targetServerID != "" {
		if existing, err := s.listProxyRecords(targetServerID); err == nil {
			for _, r := range existing {
				usedProxyNames[r.GetString("name")] = true
			}
		}
	}
	for _, p := range bundle.proxies {
		if p.willReject {
			plannedProxies = append(plannedProxies, plannedProxy{item: p, finalName: p.name, action: "rejected"})
			continue
		}
		pp := plannedProxy{item: p, finalName: p.name, action: "created"}
		if usedProxyNames[p.name] {
			if mode == ConflictSkip {
				pp.action = "skipped"
				plannedProxies = append(plannedProxies, pp)
				continue
			}
			pp.finalName = allocateUniqueFromSet(p.name, usedProxyNames)
			pp.action = "renamed"
		}

		// B4：在创建密钥之前先走与 API 相同的 validateProxyInputCore（明文凭据/私钥 PEM/键冲突在此拦截）
		pEnabled := !p.willDisable
		preProxyIn := ProxyInput{
			Name:          pp.finalName,
			ProxyType:     p.proxyType,
			LocalIP:       p.localIP,
			LocalPort:     p.localPort,
			RemotePort:    p.remotePort,
			Subdomain:     p.subdomain,
			CustomDomains: p.customDomains,
			Transport:     p.transport,
			Plugin:        p.plugin,
			AllowUsers:    p.allowUsers,
			HealthCheck:   p.healthCheck,
			Options:       p.options,
		}
		if _, verr := s.validateProxyInputCore(ctx, preProxyIn, pEnabled, true); verr != nil {
			pp.action = "rejected"
			res.Warnings = append(res.Warnings, ImportWarning{
				Code:   WarnObjectRejected,
				Target: pp.finalName,
				Detail: verr.Error(),
			})
			plannedProxies = append(plannedProxies, pp)
			continue
		}

		usedProxyNames[pp.finalName] = true

		var secKeyID, httpPwdID, plugPwdID, plugTLSID string
		var err error
		if p.secretKeyVal != "" {
			secKeyID, err = createSecret(fmt.Sprintf("frp-%s-%s-sk", targetServerName, pp.finalName), p.secretKeyVal)
			if err != nil {
				rollbackSecrets()
				return nil, err
			}
		}
		if p.httpPasswordVal != "" {
			httpPwdID, err = createSecret(fmt.Sprintf("frp-%s-%s-http-pwd", targetServerName, pp.finalName), p.httpPasswordVal)
			if err != nil {
				rollbackSecrets()
				return nil, err
			}
		}
		if p.pluginPasswordVal != "" {
			plugPwdID, err = createSecret(fmt.Sprintf("frp-%s-%s-plugin-pwd", targetServerName, pp.finalName), p.pluginPasswordVal)
			if err != nil {
				rollbackSecrets()
				return nil, err
			}
		}
		if p.pluginTLSKeyVal != "" {
			plugTLSID, err = createSecret(fmt.Sprintf("frp-%s-%s-plugin-key", targetServerName, pp.finalName), p.pluginTLSKeyVal)
			if err != nil {
				rollbackSecrets()
				return nil, err
			}
		}
		preProxyIn.SecretKey = secKeyID
		preProxyIn.HTTPPassword = httpPwdID
		preProxyIn.PluginPassword = plugPwdID
		preProxyIn.PluginTLSKey = plugTLSID
		validatedProxy, verr := s.validateProxyInputCore(ctx, preProxyIn, pEnabled, true)
		if verr != nil {
			rollbackSecrets()
			return nil, fmt.Errorf("imported proxy %q rejected: %w", pp.finalName, verr)
		}
		pp.validated = validatedProxy
		plannedProxies = append(plannedProxies, pp)
	}

	type plannedVisitor struct {
		item      parsedImportVisitor
		finalName string
		action    string // created | renamed | skipped | rejected
		validated VisitorInput
	}
	plannedVisitors := make([]plannedVisitor, 0, len(bundle.visitors))
	usedVisitorNames := map[string]bool{}
	if targetServerID != "" {
		if existing, err := s.listVisitorRecords(targetServerID); err == nil {
			for _, r := range existing {
				usedVisitorNames[r.GetString("name")] = true
			}
		}
	}
	visitorNameRemap := map[string]string{}
	for _, v := range bundle.visitors {
		if v.willReject {
			plannedVisitors = append(plannedVisitors, plannedVisitor{item: v, finalName: v.name, action: "rejected"})
			continue
		}
		pv := plannedVisitor{item: v, finalName: v.name, action: "created"}
		if usedVisitorNames[v.name] {
			if mode == ConflictSkip {
				pv.action = "skipped"
				plannedVisitors = append(plannedVisitors, pv)
				continue
			}
			pv.finalName = allocateUniqueFromSet(v.name, usedVisitorNames)
			pv.action = "renamed"
		}

		vEnabled := !v.willDisable
		preVisitorIn := VisitorInput{
			Name:              pv.finalName,
			VisitorType:       v.visitorType,
			ServerName:        v.serverName,
			ServerUser:        v.serverUser,
			BindAddr:          v.bindAddr,
			BindPort:          v.bindPort,
			KeepTunnelOpen:    v.keepTunnelOpen,
			FallbackTo:        "", // 第二遍按 ID 回填
			FallbackTimeoutMs: v.fallbackTimeoutMs,
			Transport:         v.transport,
		}
		if _, verr := s.validateVisitorInputCore(ctx, "", "", preVisitorIn, vEnabled, true); verr != nil {
			pv.action = "rejected"
			res.Warnings = append(res.Warnings, ImportWarning{
				Code:   WarnObjectRejected,
				Target: pv.finalName,
				Detail: verr.Error(),
			})
			plannedVisitors = append(plannedVisitors, pv)
			continue
		}

		usedVisitorNames[pv.finalName] = true
		visitorNameRemap[v.name] = pv.finalName

		if v.secretKeyVal != "" {
			var err error
			preVisitorIn.SecretKey, err = createSecret(fmt.Sprintf("frp-%s-visitor-%s-sk", targetServerName, pv.finalName), v.secretKeyVal)
			if err != nil {
				rollbackSecrets()
				return nil, err
			}
		}
		validatedVisitor, verr := s.validateVisitorInputCore(ctx, "", "", preVisitorIn, vEnabled, true)
		if verr != nil {
			rollbackSecrets()
			return nil, fmt.Errorf("imported visitor %q rejected: %w", pv.finalName, verr)
		}
		pv.validated = validatedVisitor
		plannedVisitors = append(plannedVisitors, pv)
	}

	// 2. 在单事务中原子写入 server、proxies、visitors 并回填 visitor fallback_to（全部以待发布状态写入，不直接生效）。
	unlockTarget := func() {}
	if targetServerID != "" {
		unlockTarget = s.lockServer(targetServerID)
		if err := s.ensureServerNotPublishing(targetServerID); err != nil {
			unlockTarget()
			rollbackSecrets()
			return nil, err
		}
	}
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if targetServerID == "" {
			if err := s.ensureServerNameNotPublishing(targetServerName); err != nil {
				return err
			}
			if err := s.ensureUniqueServerNameForPlan(txApp, targetServerName, "", map[string]bool{"__import__": true}); err != nil {
				return err
			}
			srvCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPServers)
			if err != nil {
				return err
			}
			srvRec := core.NewRecord(srvCol)
			autoStart := opts.AutoStart && srvEnabled
			applyServerFields(srvRec, validatedServerInput, srvEnabled, autoStart)
			srvRec.Set("status", string(frpengine.ServerStateStopped))
			srvRec.Set("resolved_ips", "[]")
			srvRec.Set("resolved_at", "")
			srvRec.Set("bound_local_ip", "")
			srvRec.Set("applied", "")
			srvRec.Set("pending_delete", false)
			if bundle.server.willDisable {
				srvRec.Set("last_error", truncateErr(strings.Join(bundle.server.disableReasons, "; ")))
			} else {
				srvRec.Set("last_error", "")
			}
			if err := txApp.Save(srvRec); err != nil {
				return err
			}
			targetServerID = srvRec.Id
			res.ServerID = srvRec.Id
			res.ServerName = targetServerName
		}

		proxyCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPProxies)
		if err != nil {
			return err
		}
		for _, pp := range plannedProxies {
			if pp.action == "rejected" {
				res.ProxiesRejected++
				continue
			}
			if pp.action == "skipped" {
				res.ProxiesSkipped++
				continue
			}
			pRec := core.NewRecord(proxyCol)
			pRec.Set("server", targetServerID)
			pEnabled := !pp.item.willDisable
			applyProxyFields(pRec, pp.validated, pEnabled)
			pRec.Set("boot_status", "offline")
			pRec.Set("owned_by", "")
			pRec.Set("applied", "")
			pRec.Set("pending_delete", false)
			if pp.item.willDisable {
				pRec.Set("last_error", truncateErr(strings.Join(pp.item.disableReasons, "; ")))
				res.ProxiesDisabled++
			} else {
				pRec.Set("last_error", "")
			}
			// 若与同服务器现有代理发生端口/域名冲突，导入自动降级为禁用而不丢记录（不覆盖且不损坏）
			if pEnabled {
				if cerr := checkProxyConflicts(txApp, pRec); cerr != nil {
					pRec.Set("enabled", false)
					pRec.Set("last_error", truncateErr(cerr.Error()))
					res.ProxiesDisabled++
				}
			}
			if err := txApp.Save(pRec); err != nil {
				return err
			}
			if pp.action == "renamed" {
				res.ProxiesRenamed++
			} else {
				res.ProxiesCreated++
			}
		}

		visitorCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
		if err != nil {
			return err
		}
		createdVisitorRecs := make([]*core.Record, 0, len(plannedVisitors))
		visitorIDByFinalName := make(map[string]string, len(plannedVisitors))
		// 先收集目标服务器上已有访问者名 -> ID，供 fallback_to 解析
		if existingVisitors, err := txApp.FindAllRecords(collections.CollectionFRPVisitors, dbx.HashExp{"server": targetServerID}); err == nil {
			for _, ev := range existingVisitors {
				visitorIDByFinalName[ev.GetString("name")] = ev.Id
			}
		}
		pendingFallbacks := make([]struct {
			rec            *core.Record
			targetOrigName string
		}, 0)

		for _, pv := range plannedVisitors {
			if pv.action == "rejected" {
				res.VisitorsRejected++
				continue
			}
			if pv.action == "skipped" {
				res.VisitorsSkipped++
				continue
			}
			vRec := core.NewRecord(visitorCol)
			vRec.Set("server", targetServerID)
			vEnabled := !pv.item.willDisable
			applyVisitorFields(vRec, pv.validated, vEnabled)
			vRec.Set("applied", "")
			vRec.Set("pending_delete", false)
			if pv.item.willDisable {
				res.VisitorsDisabled++
			} else if cerr := checkVisitorConflicts(txApp, vRec); cerr != nil {
				vRec.Set("enabled", false)
				res.VisitorsDisabled++
			}
			if err := txApp.Save(vRec); err != nil {
				return err
			}
			createdVisitorRecs = append(createdVisitorRecs, vRec)
			visitorIDByFinalName[pv.finalName] = vRec.Id
			if pv.item.fallbackTo != "" {
				pendingFallbacks = append(pendingFallbacks, struct {
					rec            *core.Record
					targetOrigName string
				}{rec: vRec, targetOrigName: pv.item.fallbackTo})
			}
			if pv.action == "renamed" {
				res.VisitorsRenamed++
			} else {
				res.VisitorsCreated++
			}
		}

		for _, pf := range pendingFallbacks {
			targetName := pf.targetOrigName
			if remapped, ok := visitorNameRemap[targetName]; ok {
				targetName = remapped
			}
			if targetID, ok := visitorIDByFinalName[targetName]; ok && targetID != pf.rec.Id {
				pf.rec.Set("fallback_to", targetID)
				if err := txApp.Save(pf.rec); err != nil {
					return err
				}
			}
		}
		_ = createdVisitorRecs
		return nil
	}); err != nil {
		unlockTarget()
		rollbackSecrets()
		return nil, mapSaveError(err, "imported frp resource conflicts with an existing record")
	}
	unlockTarget()

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.import.confirm",
		Target: res.ServerID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"format":            bundle.format,
			"conflict_mode":     string(mode),
			"server_action":     res.ServerAction,
			"server_name":       res.ServerName,
			"proxies_created":   res.ProxiesCreated,
			"proxies_renamed":   res.ProxiesRenamed,
			"proxies_skipped":   res.ProxiesSkipped,
			"proxies_disabled":  res.ProxiesDisabled,
			"visitors_created":  res.VisitorsCreated,
			"visitors_renamed":  res.VisitorsRenamed,
			"visitors_skipped":  res.VisitorsSkipped,
			"visitors_disabled": res.VisitorsDisabled,
			"secrets_created":   res.SecretsCreated,
		},
		IP: ip,
	})

	return res, nil
}

// ==================== 载荷解包（.toml / .zip 安全防穿越与防炸弹） ====================

func parseImportPayload(raw []byte, filename string) (*parsedImportBundle, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty import payload", ErrInvalidInput)
	}
	if len(raw) > MaxImportUploadBytes {
		return nil, fmt.Errorf("%w: import payload exceeds 1 MiB limit", ErrInvalidInput)
	}

	var tomlBytes []byte
	certs := map[string]string{}
	format := "toml"

	isZip := (len(raw) >= 4 && raw[0] == 'P' && raw[1] == 'K' && raw[2] == 3 && raw[3] == 4) ||
		strings.HasSuffix(strings.ToLower(strings.TrimSpace(filename)), ".zip")
	if isZip {
		format = "zip"
		var err error
		tomlBytes, certs, err = extractImportZip(raw)
		if err != nil {
			return nil, err
		}
	} else {
		tomlBytes = raw
	}

	return parseTomlToBundle(format, tomlBytes, certs)
}

func extractImportZip(raw []byte) ([]byte, map[string]string, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid zip archive: %v", ErrInvalidInput, err)
	}
	if len(zr.File) > MaxImportZipEntries {
		return nil, nil, fmt.Errorf("%w: zip archive has too many entries (max %d)", ErrInvalidInput, MaxImportZipEntries)
	}

	var totalBytes int64
	files := make(map[string][]byte, len(zr.File))

	for _, f := range zr.File {
		// M2：严格拒绝符号链接与其他非普通文件（fs.FileMode 不使用 0o170000 掩码，直接判断 IsDir / IsRegular）
		if f.FileInfo().IsDir() {
			continue
		}
		if !f.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("%w: zip archive contains non-regular entry %q", ErrInvalidInput, f.Name)
		}
		cleanName, err := sanitizeZipEntryPath(f.Name)
		if err != nil {
			return nil, nil, err
		}
		rc, err := f.Open()
		if err != nil {
			return nil, nil, fmt.Errorf("%w: open zip entry %q: %v", ErrInvalidInput, cleanName, err)
		}
		remaining := MaxImportZipExtractedBytes - totalBytes
		if remaining <= 0 {
			_ = rc.Close()
			return nil, nil, fmt.Errorf("%w: zip extracted size exceeds 4 MiB limit", ErrInvalidInput)
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, remaining+1))
		_ = rc.Close()
		if readErr != nil {
			return nil, nil, fmt.Errorf("%w: read zip entry %q: %v", ErrInvalidInput, cleanName, readErr)
		}
		totalBytes += int64(len(data))
		if totalBytes > MaxImportZipExtractedBytes {
			return nil, nil, fmt.Errorf("%w: zip extracted size exceeds 4 MiB limit", ErrInvalidInput)
		}
		files[cleanName] = data
	}

	// 查找 frpc.toml（根目录或单层子目录）
	tomlPath := ""
	for p := range files {
		if path.Base(p) == "frpc.toml" {
			if tomlPath == "" || len(p) < len(tomlPath) {
				tomlPath = p
			}
		}
	}
	if tomlPath == "" {
		return nil, nil, fmt.Errorf("%w: zip archive does not contain frpc.toml", ErrInvalidInput)
	}
	rootPrefix := path.Dir(tomlPath)
	if rootPrefix == "." {
		rootPrefix = ""
	}

	certs := make(map[string]string)
	for p, data := range files {
		if p == tomlPath {
			continue
		}
		rel := p
		if rootPrefix != "" && strings.HasPrefix(p, rootPrefix+"/") {
			rel = strings.TrimPrefix(p, rootPrefix+"/")
		}
		certs[rel] = string(data)
		if strings.HasPrefix(rel, "certs/") {
			certs["./"+rel] = string(data)
		}
	}
	return files[tomlPath], certs, nil
}

func sanitizeZipEntryPath(raw string) (string, error) {
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: zip path %q contains backslash", ErrInvalidInput, raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("%w: zip path %q must be relative", ErrInvalidInput, raw)
	}
	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return "", fmt.Errorf("%w: zip path traversal rejected: %q", ErrInvalidInput, raw)
	}
	return cleaned, nil
}

// ==================== TOML 规整、校验与转换 ====================

func parseTomlToBundle(format string, tomlBytes []byte, zipCerts map[string]string) (*parsedImportBundle, error) {
	var cfg tomlFrpClientConfig
	if err := toml.Unmarshal(tomlBytes, &cfg); err != nil {
		return nil, fmt.Errorf("%w: TOML parse failed: %v", ErrInvalidInput, err)
	}

	// 基础字段规整（移植自 podux normalize.go）
	cfg.ServerAddr = strings.TrimSpace(cfg.ServerAddr)
	if cfg.ServerAddr == "" {
		return nil, fmt.Errorf("%w: serverAddr is required", ErrInvalidInput)
	}
	if cfg.ServerPort == 0 {
		cfg.ServerPort = 7000
	}
	if cfg.ServerPort < 1 || cfg.ServerPort > 65535 {
		return nil, fmt.Errorf("%w: invalid serverPort %d", ErrInvalidInput, cfg.ServerPort)
	}

	am := strings.ToLower(strings.TrimSpace(cfg.Auth.Method))
	switch am {
	case "":
		am = "token"
	case "none":
		// podux 回归不变量：auth.method = "none" 不得复活休眠的 auth.token！
		cfg.Auth.Token = ""
		cfg.Auth.OIDC.ClientSecret = ""
	case "token", "oidc":
	default:
		return nil, fmt.Errorf("%w: unsupported auth.method %q", ErrInvalidInput, cfg.Auth.Method)
	}

	proto := strings.ToLower(strings.TrimSpace(cfg.Transport.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	if !frpengine.AllStoredProtocols[proto] {
		return nil, fmt.Errorf("%w: unsupported transport.protocol %q", ErrInvalidInput, proto)
	}

	if cfg.Log.Level == "" {
		cfg.Log.Level = "info"
	}
	if cfg.Log.MaxDays <= 0 {
		cfg.Log.MaxDays = 3
	}

	var warnings []ImportWarning
	addWarn := func(code, target, detail string) {
		for _, w := range warnings {
			if w.Code == code && w.Target == target && w.Detail == detail {
				return
			}
		}
		warnings = append(warnings, ImportWarning{Code: code, Target: target, Detail: detail})
	}

	// 检查服务器级 Q1 不支持项
	srv := parsedImportServer{
		name:       fmt.Sprintf("%s:%d", cfg.ServerAddr, cfg.ServerPort),
		serverAddr: cfg.ServerAddr,
		serverPort: cfg.ServerPort,
		user:       strings.TrimSpace(cfg.User),
		authMethod: am,
		authConfig: map[string]any{},
		logConfig: frpengine.LogSpec{
			Level:   cfg.Log.Level,
			MaxDays: cfg.Log.MaxDays,
		},
		metadatas: cfg.Metadatas,
	}
	if srv.metadatas == nil {
		srv.metadatas = map[string]string{}
	}

	// TLS 默认 enable=true（与 frp v0.71.1 及 podux 一致）
	tlsEnable := true
	if cfg.Transport.TLS.Enable != nil {
		tlsEnable = *cfg.Transport.TLS.Enable
	}
	srv.transport = frpengine.TransportSpec{
		Protocol:                proto,
		TCPMux:                  cfg.Transport.TCPMux,
		TCPMuxKeepaliveInterval: cfg.Transport.TCPMuxKeepaliveInterval,
		DialServerTimeout:       cfg.Transport.DialServerTimeout,
		DialServerKeepAlive:     cfg.Transport.DialServerKeepalive,
		HeartbeatInterval:       cfg.Transport.HeartbeatInterval,
		HeartbeatTimeout:        cfg.Transport.HeartbeatTimeout,
		PoolCount:               cfg.Transport.PoolCount,
		TLS: frpengine.TLSTransport{
			Enable:                    &tlsEnable,
			DisableCustomTLSFirstByte: cfg.Transport.TLS.DisableCustomTLSFirstByte,
			ServerName:                strings.TrimSpace(cfg.Transport.TLS.ServerName),
		},
	}

	if !frpengine.AllowedRuntimeProtocols[proto] {
		reason := fmt.Sprintf("transport.protocol %q is disabled at runtime (cannot bind physical egress)", proto)
		srv.willDisable = true
		srv.disableReasons = append(srv.disableReasons, reason)
		addWarn(WarnUnsupportedProtocol, srv.name, reason)
	}
	if !frpengine.AllowedRuntimeAuthMethods[am] {
		reason := fmt.Sprintf("auth.method %q is disabled at runtime (uses unbound http.DefaultClient)", am)
		srv.willDisable = true
		srv.disableReasons = append(srv.disableReasons, reason)
		addWarn(WarnUnsupportedAuthMethod, srv.name, reason)
	}
	if strings.TrimSpace(cfg.Transport.ProxyURL) != "" {
		reason := "transport.proxyURL is forbidden and was stripped"
		srv.willDisable = true
		srv.disableReasons = append(srv.disableReasons, reason)
		addWarn(WarnProxyURLStripped, srv.name, reason)
	}
	if strings.TrimSpace(cfg.DNSServer) != "" {
		reason := "dnsServer is forbidden (ohmynet uses netx.Resolver) and was stripped"
		srv.willDisable = true
		srv.disableReasons = append(srv.disableReasons, reason)
		addWarn(WarnDNSServerStripped, srv.name, reason)
	}

	// 提取服务器认证配置与凭据（不回显）
	if len(cfg.Auth.AdditionalScopes) > 0 {
		srv.authConfig["additional_scopes"] = cfg.Auth.AdditionalScopes
	}
	if am == "token" {
		if tok := cleanImportedSecret(cfg.Auth.Token); tok != "" {
			srv.authSecretVal = tok
			srv.secretFields = append(srv.secretFields, "auth_secret")
		}
	} else if am == "oidc" {
		if cfg.Auth.OIDC.ClientID != "" {
			srv.authConfig["oidc_client_id"] = cfg.Auth.OIDC.ClientID
		}
		if cfg.Auth.OIDC.Audience != "" {
			srv.authConfig["oidc_audience"] = cfg.Auth.OIDC.Audience
		}
		if cfg.Auth.OIDC.Scope != "" {
			srv.authConfig["oidc_scope"] = cfg.Auth.OIDC.Scope
		}
		if cfg.Auth.OIDC.TokenEndpointURL != "" {
			srv.authConfig["oidc_token_endpoint_url"] = cfg.Auth.OIDC.TokenEndpointURL
		}
		if len(cfg.Auth.OIDC.AdditionalEndpointParams) > 0 {
			srv.authConfig["oidc_additional_params"] = cfg.Auth.OIDC.AdditionalEndpointParams
		}
		if cfg.Auth.OIDC.InsecureSkipVerify {
			srv.authConfig["oidc_insecure_skip_verify"] = true
		}
		if ca, ignored, invalidErr := resolveImportedPEM(cfg.Auth.OIDC.TrustedCaFile, zipCerts, false); invalidErr != nil {
			reason := fmt.Sprintf("auth.oidc.trustedCaFile: %v", invalidErr)
			srv.willReject = true
			srv.rejectReasons = append(srv.rejectReasons, reason)
			addWarn(WarnObjectRejected, srv.name, reason)
		} else if ignored {
			addWarn(WarnTLSFilePathIgnored, srv.name, "auth.oidc.trustedCaFile file path ignored")
		} else if ca != "" {
			srv.authConfig["oidc_trusted_ca"] = ca
		}
		if sec := cleanImportedSecret(cfg.Auth.OIDC.ClientSecret); sec != "" {
			srv.authSecretVal = sec
			srv.secretFields = append(srv.secretFields, "auth_secret")
		}
	}

	// 服务器 TLS 证书与私钥（私钥仅进入密钥库，不落明文字段；B5：zip 与内联 PEM 同等校验 CERTIFICATE 块）
	if certPEM, ignored, invalidErr := resolveImportedPEM(cfg.Transport.TLS.CertFile, zipCerts, false); invalidErr != nil {
		reason := fmt.Sprintf("transport.tls.certFile: %v", invalidErr)
		srv.willReject = true
		srv.rejectReasons = append(srv.rejectReasons, reason)
		addWarn(WarnObjectRejected, srv.name, reason)
	} else if ignored {
		addWarn(WarnTLSFilePathIgnored, srv.name, "transport.tls.certFile file path ignored")
	} else {
		srv.tlsClientCert = certPEM
	}
	if keyPEM, ignored, invalidErr := resolveImportedPEM(cfg.Transport.TLS.KeyFile, zipCerts, true); invalidErr != nil {
		reason := fmt.Sprintf("transport.tls.keyFile: %v", invalidErr)
		srv.willReject = true
		srv.rejectReasons = append(srv.rejectReasons, reason)
		addWarn(WarnObjectRejected, srv.name, reason)
	} else if ignored {
		addWarn(WarnTLSFilePathIgnored, srv.name, "transport.tls.keyFile file path ignored")
	} else if keyPEM != "" {
		srv.tlsClientKey = keyPEM
		srv.secretFields = append(srv.secretFields, "tls_client_key")
	}
	if caPEM, ignored, invalidErr := resolveImportedPEM(cfg.Transport.TLS.TrustedCaFile, zipCerts, false); invalidErr != nil {
		reason := fmt.Sprintf("transport.tls.trustedCaFile: %v", invalidErr)
		srv.willReject = true
		srv.rejectReasons = append(srv.rejectReasons, reason)
		addWarn(WarnObjectRejected, srv.name, reason)
	} else if ignored {
		addWarn(WarnTLSFilePathIgnored, srv.name, "transport.tls.trustedCaFile file path ignored")
	} else {
		srv.tlsTrustedCA = caPEM
	}

	// Q5 #4（review-1 B1）：TLS 开启（含 wss）但无 CA 时，导入设为 disabled 并提示需要补充 CA 或显式选择不校验；绝不替用户开启不校验。
	if isServerTLSEnabled(srv.transport) && strings.TrimSpace(srv.tlsTrustedCA) == "" && !srv.willReject {
		reason := "未提供 frps CA，无法校验证书；需要补充 CA，或显式选择不校验"
		srv.willDisable = true
		srv.disableReasons = append(srv.disableReasons, reason)
		addWarn(WarnTLSCAMissing, srv.name, reason)
	}

	// B4：在预览阶段即用存储层同一规则检查 server JSON 字段（metadatas、auth_config），绝不静默丢弃、绝不明文入库
	if err := checkNoPlaintextSecretsInJSON("auth_config", srv.authConfig); err != nil {
		srv.willReject = true
		srv.rejectReasons = append(srv.rejectReasons, err.Error())
		addWarn(WarnObjectRejected, srv.name, err.Error())
	}
	if err := checkNoPlaintextSecretsInJSON("metadatas", stringMapToAny(srv.metadatas)); err != nil {
		srv.willReject = true
		srv.rejectReasons = append(srv.rejectReasons, err.Error())
		addWarn(WarnObjectRejected, srv.name, err.Error())
	}

	// M7：只有当文件中所有有效代理名和访问者名都带 podux "-<15位ID>" 后缀时才整体剥离，避免把用户自定义名误剥成重名或断连
	shouldStripPodux, anyMatchedPodux := detectPoduxSuffixConvention(cfg.Proxies, cfg.Visitors)
	if !shouldStripPodux && anyMatchedPodux {
		addWarn(WarnPoduxSuffixKept, srv.name, "mixed naming detected (not all proxies/visitors carry podux ID suffix); kept original names without stripping")
	}

	// 代理列表解析（含 M7 后缀剥离、重名检测、Q1/Q3/B4/B5/M1 检查）
	seenProxyNames := map[string]bool{}
	proxies := make([]parsedImportProxy, 0, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		pType := strings.ToLower(strings.TrimSpace(p.Type))
		if pType == "" {
			pType = "tcp"
		}
		if !frpengine.AllStoredProxyTypes[pType] {
			addWarn(WarnUnsupportedProxySkipped, p.Name, fmt.Sprintf("unsupported proxy type %q skipped", pType))
			continue
		}
		rawName := strings.TrimSpace(p.Name)
		if rawName == "" {
			return nil, fmt.Errorf("%w: proxy name is required", ErrInvalidInput)
		}
		cleanName, stripped := rawName, false
		if shouldStripPodux {
			cleanName, stripped = stripPoduxSuffix(rawName)
			if stripped {
				addWarn(WarnPoduxSuffixStripped, cleanName, fmt.Sprintf("stripped podux ID suffix from proxy %q", rawName))
			}
		}
		if seenProxyNames[cleanName] {
			return nil, fmt.Errorf("%w: duplicate proxy name %q in imported configuration", ErrInvalidInput, cleanName)
		}
		seenProxyNames[cleanName] = true

		// 用 frp 原生校验验证基本字段合法性（跳过暂存路径证书）
		if err := validateImportedProxyStruct(pType, p); err != nil {
			return nil, fmt.Errorf("%w: invalid imported proxy %q: %v", ErrInvalidInput, cleanName, err)
		}

		pp := parsedImportProxy{
			name:          cleanName,
			proxyType:     pType,
			localIP:       strings.TrimSpace(p.LocalIP),
			localPort:     p.LocalPort,
			remotePort:    p.RemotePort,
			subdomain:     strings.TrimSpace(p.Subdomain),
			customDomains: nonNilStrings(p.CustomDomains),
			transport:     clonePlainMap(p.Transport),
			allowUsers:    nonNilStrings(p.AllowUsers),
			healthCheck:   clonePlainMap(p.HealthCheck),
			options:       map[string]any{},
			plugin:        map[string]any{},
		}
		if stripped {
			pp.originalName = rawName
		}

		// Q3：分离 options 与 httpPassword（绝不将 httpPassword 写入 options JSON）
		if len(p.Locations) > 0 {
			pp.options["locations"] = p.Locations
		}
		if p.HTTPUser != "" {
			pp.options["httpUser"] = p.HTTPUser
		}
		if pwd := cleanImportedSecret(p.HTTPPassword); pwd != "" {
			pp.httpPasswordVal = pwd
			pp.secretFields = append(pp.secretFields, "http_password")
		}
		if p.HostHeaderRewrite != "" {
			pp.options["hostHeaderRewrite"] = p.HostHeaderRewrite
		}
		if len(p.RequestHeaders) > 0 {
			pp.options["requestHeaders"] = p.RequestHeaders
		}
		if len(p.ResponseHeaders) > 0 {
			pp.options["responseHeaders"] = p.ResponseHeaders
		}
		if p.RouteByHTTPUser != "" {
			pp.options["routeByHTTPUser"] = p.RouteByHTTPUser
		}
		if p.Multiplexer != "" {
			pp.options["multiplexer"] = p.Multiplexer
		}
		if len(p.LoadBalancer) > 0 {
			pp.options["loadBalancer"] = p.LoadBalancer
		}
		if sk := cleanImportedSecret(p.SecretKey); sk != "" {
			pp.secretKeyVal = sk
			pp.secretFields = append(pp.secretFields, "secret_key")
		}

		// Q3 + Q1 + M1 + B5：先按不区分大小写/下划线规整 plugin 键名，再提取密钥库字段并保留未知字段供 B4 明文守卫拦截
		if len(p.Plugin) > 0 {
			canonPlug, cerr := frpengine.CanonicalizePluginMap(p.Plugin)
			if cerr != nil {
				reason := fmt.Sprintf("plugin: %v", cerr)
				pp.willReject = true
				pp.rejectReasons = append(pp.rejectReasons, reason)
				addWarn(WarnObjectRejected, cleanName, reason)
			} else {
				for k, v := range canonPlug {
					switch k {
					case "type":
						if s, ok := v.(string); ok {
							pp.pluginType = strings.ToLower(strings.TrimSpace(s))
							pp.plugin["type"] = pp.pluginType
						}
					case "httpPassword":
						if s, ok := v.(string); ok {
							if pwd := cleanImportedSecret(s); pwd != "" {
								pp.pluginPasswordVal = pwd
								pp.secretFields = append(pp.secretFields, "plugin_password")
							}
						}
					case "keyPath":
						if s, ok := v.(string); ok {
							if keyPEM, ignored, invalidErr := resolveImportedPEM(s, zipCerts, true); invalidErr != nil {
								reason := fmt.Sprintf("plugin.keyPath: %v", invalidErr)
								pp.willReject = true
								pp.rejectReasons = append(pp.rejectReasons, reason)
								addWarn(WarnObjectRejected, cleanName, reason)
							} else if ignored {
								addWarn(WarnTLSFilePathIgnored, cleanName, "plugin.keyPath file path ignored")
							} else if keyPEM != "" {
								pp.pluginTLSKeyVal = keyPEM
								pp.secretFields = append(pp.secretFields, "plugin_tls_key")
							}
						}
					case "crtPath":
						if s, ok := v.(string); ok {
							if crtPEM, ignored, invalidErr := resolveImportedPEM(s, zipCerts, false); invalidErr != nil {
								reason := fmt.Sprintf("plugin.crtPath: %v", invalidErr)
								pp.willReject = true
								pp.rejectReasons = append(pp.rejectReasons, reason)
								addWarn(WarnObjectRejected, cleanName, reason)
							} else if ignored {
								addWarn(WarnTLSFilePathIgnored, cleanName, "plugin.crtPath file path ignored")
							} else if crtPEM != "" {
								pp.plugin["crtPath"] = crtPEM
							}
						}
					default:
						// B4：不再静默丢弃未知凭据键，交由下方明文守卫显式拒绝该代理并在预览中列出原因
						pp.plugin[k] = v
					}
				}
			}
		}

		// Q1 + M1 运行期禁用检测（均读取规整后的规范键名）
		if !frpengine.AllowedRuntimeProxyTypes[pType] {
			reason := fmt.Sprintf("proxy type %q is disabled at runtime", pType)
			pp.willDisable = true
			pp.disableReasons = append(pp.disableReasons, reason)
			addWarn(WarnUnsupportedProxyType, cleanName, reason)
		}
		if pp.localIP != "" {
			if err := frpengine.ValidateLocalTargetHost(pp.localIP); err != nil {
				reason := fmt.Sprintf("local_ip %q rejected (must be IP literal or localhost)", pp.localIP)
				pp.willDisable = true
				pp.disableReasons = append(pp.disableReasons, reason)
				addWarn(WarnHostnameLocalTarget, cleanName, reason)
			}
		}
		if pp.pluginType != "" && !frpengine.AllowedRuntimePlugins[pp.pluginType] {
			reason := fmt.Sprintf("plugin %q is disabled at runtime (unbound outbound forward proxy)", pp.pluginType)
			pp.willDisable = true
			pp.disableReasons = append(pp.disableReasons, reason)
			addWarn(WarnUnsupportedPlugin, cleanName, reason)
		}
		if rawAddr, ok := pp.plugin["localAddr"].(string); ok && strings.TrimSpace(rawAddr) != "" {
			if err := frpengine.ValidateLocalAddr(rawAddr); err != nil {
				reason := fmt.Sprintf("plugin.localAddr %q rejected (must be IP literal or localhost)", rawAddr)
				pp.willDisable = true
				pp.disableReasons = append(pp.disableReasons, reason)
				addWarn(WarnHostnameLocalTarget, cleanName, reason)
			}
		}
		if pp.pluginType == "static_file" {
			lp, _ := pp.plugin["localPath"].(string)
			if strings.TrimSpace(lp) == "" || !filepath.IsAbs(strings.TrimSpace(lp)) {
				reason := "static_file localPath must be an absolute path"
				pp.willDisable = true
				pp.disableReasons = append(pp.disableReasons, reason)
				addWarn(WarnRelativeStaticFilePath, cleanName, reason)
			}
		}

		// B4：在预览阶段即用与 API 相同的明文凭据规则校验代理 JSON 字段，未通过的对象标记拒绝并在预览说明原因
		for _, pair := range []struct {
			field string
			val   map[string]any
		}{
			{"transport", pp.transport},
			{"plugin", pp.plugin},
			{"health_check", pp.healthCheck},
			{"options", pp.options},
		} {
			if err := checkNoPlaintextSecretsInJSON(pair.field, pair.val); err != nil {
				pp.willReject = true
				pp.rejectReasons = append(pp.rejectReasons, err.Error())
				addWarn(WarnObjectRejected, cleanName, err.Error())
			}
		}

		proxies = append(proxies, pp)
	}

	// 访问者列表解析（M7：与代理共享同一剥离判定，遵循 Q2）
	seenVisitorNames := map[string]bool{}
	visitors := make([]parsedImportVisitor, 0, len(cfg.Visitors))
	for _, v := range cfg.Visitors {
		vType := strings.ToLower(strings.TrimSpace(v.Type))
		if !frpengine.AllStoredVisitorTypes[vType] {
			addWarn(WarnUnsupportedVisitorSkipped, v.Name, fmt.Sprintf("unsupported visitor type %q skipped", v.Type))
			continue
		}
		rawName := strings.TrimSpace(v.Name)
		if rawName == "" {
			return nil, fmt.Errorf("%w: visitor name is required", ErrInvalidInput)
		}
		cleanName, strippedName := rawName, false
		cleanServerName, strippedSrvName := strings.TrimSpace(v.ServerName), false
		cleanFallback := strings.TrimSpace(v.FallbackTo)
		if shouldStripPodux {
			cleanName, strippedName = stripPoduxSuffix(rawName)
			if strippedName {
				addWarn(WarnPoduxSuffixStripped, cleanName, fmt.Sprintf("stripped podux ID suffix from visitor %q", rawName))
			}
			cleanServerName, strippedSrvName = stripPoduxSuffix(v.ServerName)
			if strippedSrvName {
				addWarn(WarnPoduxSuffixStripped, cleanName, fmt.Sprintf("stripped podux ID suffix from visitor serverName %q", v.ServerName))
			}
			cleanFallback, _ = stripPoduxSuffix(v.FallbackTo)
		}
		if seenVisitorNames[cleanName] {
			return nil, fmt.Errorf("%w: duplicate visitor name %q in imported configuration", ErrInvalidInput, cleanName)
		}
		seenVisitorNames[cleanName] = true

		pv := parsedImportVisitor{
			name:              cleanName,
			visitorType:       vType,
			serverName:        cleanServerName,
			serverUser:        strings.TrimSpace(v.ServerUser),
			bindAddr:          strings.TrimSpace(v.BindAddr),
			bindPort:          v.BindPort,
			keepTunnelOpen:    v.KeepTunnelOpen,
			fallbackTo:        cleanFallback,
			fallbackTimeoutMs: v.FallbackTimeoutMs,
			transport:         clonePlainMap(v.Transport),
		}
		if strippedName {
			pv.originalName = rawName
		}
		if strippedSrvName {
			pv.originalServerName = strings.TrimSpace(v.ServerName)
		}
		if sk := cleanImportedSecret(v.SecretKey); sk != "" {
			pv.secretKeyVal = sk
			pv.secretFields = append(pv.secretFields, "secret_key")
		}
		if !frpengine.AllowedRuntimeVisitorTypes[vType] {
			reason := fmt.Sprintf("visitor type %q is disabled at runtime", vType)
			pv.willDisable = true
			pv.disableReasons = append(pv.disableReasons, reason)
			addWarn(WarnUnsupportedVisitorType, cleanName, reason)
		}
		if pv.bindAddr != "" {
			if err := frpengine.ValidateLocalTargetHost(pv.bindAddr); err != nil {
				reason := fmt.Sprintf("bind_addr %q rejected (must be IP literal or localhost)", pv.bindAddr)
				pv.willDisable = true
				pv.disableReasons = append(pv.disableReasons, reason)
				addWarn(WarnHostnameLocalTarget, cleanName, reason)
			}
		}
		if err := checkNoPlaintextSecretsInJSON("transport", pv.transport); err != nil {
			pv.willReject = true
			pv.rejectReasons = append(pv.rejectReasons, err.Error())
			addWarn(WarnObjectRejected, cleanName, err.Error())
		}
		visitors = append(visitors, pv)
	}

	return &parsedImportBundle{
		format:   format,
		server:   srv,
		proxies:  proxies,
		visitors: visitors,
		warnings: warnings,
	}, nil
}

func (s *Service) buildImportPreview(bundle *parsedImportBundle) *ImportPreviewResponse {
	exactSrv, nameConflictSrv := s.findExistingServerForImport(bundle.server.name, bundle.server.serverAddr, bundle.server.serverPort)
	tlsOn := isServerTLSEnabled(bundle.server.transport)

	previewSrv := ImportPreviewServer{
		Name:           bundle.server.name,
		ServerAddr:     bundle.server.serverAddr,
		ServerPort:     bundle.server.serverPort,
		User:           bundle.server.user,
		AuthMethod:     bundle.server.authMethod,
		Protocol:       bundle.server.transport.Protocol,
		TLSEnabled:     tlsOn,
		SecretFields:   nonNilStrings(bundle.server.secretFields),
		WillDisable:    bundle.server.willDisable,
		DisableReasons: bundle.server.disableReasons,
		WillReject:     bundle.server.willReject,
		RejectReasons:  bundle.server.rejectReasons,
	}
	warns := append([]ImportWarning(nil), bundle.warnings...)
	existingProxies := map[string]string{}
	existingVisitors := map[string]string{}
	if exactSrv != nil {
		previewSrv.IsDuplicate = true
		previewSrv.ExistingID = exactSrv.Id
		if recs, err := s.listProxyRecords(exactSrv.Id); err == nil {
			for _, r := range recs {
				existingProxies[r.GetString("name")] = r.Id
			}
		}
		if recs, err := s.listVisitorRecords(exactSrv.Id); err == nil {
			for _, r := range recs {
				existingVisitors[r.GetString("name")] = r.Id
			}
		}
	} else if nameConflictSrv != nil {
		previewSrv.NameConflict = true
		previewSrv.ExistingID = nameConflictSrv.Id
		warns = append(warns, ImportWarning{
			Code:   WarnServerNameConflict,
			Target: bundle.server.name,
			Detail: fmt.Sprintf("server name %q already exists with a different address/port; use rename mode or change server name", bundle.server.name),
		})
	}

	proxies := make([]ImportPreviewProxy, 0, len(bundle.proxies))
	for _, p := range bundle.proxies {
		item := ImportPreviewProxy{
			Name:           p.name,
			OriginalName:   p.originalName,
			ProxyType:      p.proxyType,
			LocalIP:        p.localIP,
			LocalPort:      p.localPort,
			RemotePort:     p.remotePort,
			Subdomain:      p.subdomain,
			CustomDomains:  p.customDomains,
			PluginType:     p.pluginType,
			SecretFields:   nonNilStrings(p.secretFields),
			WillDisable:    p.willDisable,
			DisableReasons: p.disableReasons,
			WillReject:     p.willReject,
			RejectReasons:  p.rejectReasons,
		}
		if existID, dup := existingProxies[p.name]; dup {
			item.IsDuplicate = true
			item.ExistingID = existID
		}
		proxies = append(proxies, item)
	}

	visitors := make([]ImportPreviewVisitor, 0, len(bundle.visitors))
	for _, v := range bundle.visitors {
		item := ImportPreviewVisitor{
			Name:               v.name,
			OriginalName:       v.originalName,
			VisitorType:        v.visitorType,
			ServerName:         v.serverName,
			OriginalServerName: v.originalServerName,
			BindAddr:           v.bindAddr,
			BindPort:           v.bindPort,
			SecretFields:       nonNilStrings(v.secretFields),
			WillDisable:        v.willDisable,
			DisableReasons:     v.disableReasons,
			WillReject:         v.willReject,
			RejectReasons:      v.rejectReasons,
		}
		if existID, dup := existingVisitors[v.name]; dup {
			item.IsDuplicate = true
			item.ExistingID = existID
		}
		visitors = append(visitors, item)
	}

	if warns == nil {
		warns = []ImportWarning{}
	}
	return &ImportPreviewResponse{
		Format:   bundle.format,
		Server:   previewSrv,
		Proxies:  proxies,
		Visitors: visitors,
		Warnings: warns,
	}
}

// findExistingServerForImport 按 S7 区分精确匹配（名称且地址端口全相同）与仅名称冲突（名称相同但地址端口不同，含其他服务器已发布 applied.Name）。
func (s *Service) findExistingServerForImport(name, addr string, port int) (exactMatch *core.Record, nameOnlyConflict *core.Record) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return nil, nil
	}
	var exact core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"name": name, "server_addr": addr, "server_port": port}).
		Limit(1).
		One(&exact); err == nil {
		return &exact, nil
	}
	var byName core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"name": name}).
		Limit(1).
		One(&byName); err == nil {
		return nil, &byName
	}
	var all []*core.Record
	if err := s.app.RecordQuery(col).All(&all); err == nil {
		cleanName := strings.TrimSpace(name)
		for _, r := range all {
			ap, decErr := decodeAppliedServer(r)
			if decErr == nil && ap != nil && strings.TrimSpace(ap.Name) == cleanName {
				return nil, r
			}
		}
	}
	return nil, nil
}

func (s *Service) allocateUniqueServerName(base string) string {
	used := map[string]bool{}
	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err == nil {
			for _, r := range recs {
				used[strings.ToLower(strings.TrimSpace(r.GetString("name")))] = true
				if ap, decErr := decodeAppliedServer(r); decErr == nil && ap != nil && strings.TrimSpace(ap.Name) != "" {
					used[strings.ToLower(strings.TrimSpace(ap.Name))] = true
				}
			}
		}
	}
	for _, reserved := range s.snapshotPublishingServerNames() {
		used[strings.ToLower(strings.TrimSpace(reserved))] = true
	}
	if !used[strings.ToLower(strings.TrimSpace(base))] {
		return base
	}
	for i := 2; i < 10000; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !used[strings.ToLower(strings.TrimSpace(cand))] {
			return cand
		}
	}
	return fmt.Sprintf("%s-import", base)
}

func (s *Service) allocateUniqueSecretName(ctx context.Context, base string) (string, error) {
	clean := sanitizeSecretName(base)
	used := map[string]bool{}
	if s.secrets != nil {
		items, err := s.secrets.List(ctx)
		if err != nil {
			return "", err
		}
		for _, item := range items {
			used[item.Name] = true
		}
	}
	return allocateUniqueFromSet(clean, used), nil
}

func allocateUniqueFromSet(base string, used map[string]bool) string {
	if !used[base] {
		return base
	}
	for i := 2; i < 10000; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !used[cand] {
			return cand
		}
	}
	return fmt.Sprintf("%s-import", base)
}

func sanitizeSecretName(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.NewReplacer(":", "-", "/", "-", " ", "-", "\\", "-").Replace(s)
	if len(s) > 100 {
		s = s[:100]
	}
	if s == "" {
		return "frp-imported-secret"
	}
	return s
}

func cleanImportedSecret(val string) string {
	v := strings.TrimSpace(val)
	if v == "" || v == frpengine.RedactedValue {
		return ""
	}
	return v
}

// detectPoduxSuffixConvention 遵循 review-1 M7：仅当导入文件中所有有效代理与访问者的名字都符合 podux 后缀格式时才剥离。
func detectPoduxSuffixConvention(proxies []tomlProxyConfig, visitors []tomlVisitorConfig) (allMatched bool, anyMatched bool) {
	total := 0
	all := true
	for _, p := range proxies {
		pType := strings.ToLower(strings.TrimSpace(p.Type))
		if pType == "" {
			pType = "tcp"
		}
		if !frpengine.AllStoredProxyTypes[pType] {
			continue
		}
		rawName := strings.TrimSpace(p.Name)
		if rawName == "" {
			continue
		}
		total++
		if _, ok := stripPoduxSuffix(rawName); ok {
			anyMatched = true
		} else {
			all = false
		}
	}
	for _, v := range visitors {
		vType := strings.ToLower(strings.TrimSpace(v.Type))
		if !frpengine.AllStoredVisitorTypes[vType] {
			continue
		}
		rawName := strings.TrimSpace(v.Name)
		if rawName == "" {
			continue
		}
		total++
		if _, ok := stripPoduxSuffix(rawName); ok {
			anyMatched = true
		} else {
			all = false
		}
	}
	return total > 0 && all, anyMatched
}

func resolveImportedPEM(raw string, zipCerts map[string]string, allowPrivateKey bool) (pemContent string, ignoredPath bool, invalidErr error) {
	v := strings.TrimSpace(raw)
	if v == "" || v == frpengine.RedactedValue {
		return "", false, nil
	}

	content := ""
	fromSource := false
	if strings.Contains(v, "-----BEGIN ") {
		content = v
		fromSource = true
	} else {
		// 查找 zip 中随附的相对证书文件（如 certs/cert.pem 或 certs/plugin-xxx.key）
		cleaned := path.Clean(strings.TrimPrefix(v, "./"))
		if c, ok := zipCerts[cleaned]; ok {
			content = strings.TrimSpace(c)
			fromSource = true
		} else if c, ok := zipCerts[v]; ok {
			content = strings.TrimSpace(c)
			fromSource = true
		}
	}
	if !fromSource {
		// 非 zip 附带的宿主机本地路径（如 /etc/frp/client.key）一律忽略并告警，防止任意文件读取！
		return "", true, nil
	}
	if content == "" || content == frpengine.RedactedValue {
		return "", false, nil
	}
	// B5：无论内联还是来自 zip 文件，公开证书/CA 字段只接受 CERTIFICATE PEM 块，严禁私钥或其他块进入公开列！
	if !allowPrivateKey {
		if err := frpengine.ValidatePublicCertificatePEM(content); err != nil {
			return "", false, err
		}
		return content, false, nil
	}
	if !strings.Contains(strings.ToUpper(content), "-----BEGIN ") {
		return "", false, errors.New("private key file does not contain PEM data")
	}
	return content, false, nil
}

func clonePlainMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return slices.Clone(in)
}

func validateImportedProxyStruct(proxyType string, p tomlProxyConfig) error {
	p.Type = proxyType
	// 仅做基础结构校验，跳过插件私钥路径等在导入时由 ohmynet 处理的字段
	c := v1.NewProxyConfigurerByType(v1.ProxyType(proxyType))
	if c == nil {
		return errors.New("unknown proxy type")
	}
	b, err := toml.Marshal(p)
	if err != nil {
		return err
	}
	var fields map[string]any
	if err := toml.Unmarshal(b, &fields); err != nil {
		return err
	}
	jb, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(jb, c); err != nil {
		return err
	}
	return nil
}
