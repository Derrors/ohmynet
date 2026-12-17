package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	manualServerChangeKind  = "manual_server"
	tunnelPlanTTL           = 10 * time.Minute
	tunnelPlanMaxEntries    = 64
	tunnelPlanMaxPerScope   = 8
	tunnelPlanMaxTotalBytes = 8 << 20
	tunnelSnapshotVersion   = 1
	tunnelManualPayloadKey  = "tunnel_manual_step"
	tempRestoreNamePrefix   = "__ohmynet_restore_"
	// maxAppliedJSONBytes 与迁移中 applied 字段的 MaxSize（2 MiB）保持一致，
	// 覆盖各字段上限之和及 JSON 转义余量，保证原生 SQL 更新与 PocketBase Save 行为一致。
	maxAppliedJSONBytes = 2 * 1024 * 1024
)

type serverFingerprints struct {
	Desired string
	Applied string
}

type pendingTunnelPlan struct {
	Plan         *reconcile.Plan
	Fingerprints map[string]serverFingerprints
	ServerIDs    []string
	ExpiresAt    time.Time
}

type manualPlanStepPayload struct {
	mu                sync.Mutex
	ServerID          string
	Expected          serverFingerprints
	RevertBefore      *ManualServerChangeState // 未脱敏的完整 Before 状态（仅驻留内存，供 RevertChange 精确恢复）
	Actor             string
	IP                string
	SnapshotIDs       map[string]string
	SnapshotMu        *sync.Mutex
	AppliedSnapshotID string
	DeferredSecretsMu *sync.Mutex
	DeferredSecrets   *[]string
	DBCommitted       bool
	WasRunning        bool
	WasSupervised     bool
	PrevResolvedIPs   []string
}

// serverTarget 返回单台 frp 服务器在 Reconciler 与快照存储中统一使用的目标键。
func serverTarget(serverID string) string {
	return "frp_server:" + strings.TrimSpace(serverID)
}

// -----------------------------------------------------------------------------
// 规范化配置、严格 applied 解码与待发布状态计算
// -----------------------------------------------------------------------------

func normalizeAppliedServer(c AppliedServerConfig) AppliedServerConfig {
	c.Name = strings.TrimSpace(c.Name)
	c.Agent = strings.TrimSpace(c.Agent)
	c.ServerAddr = strings.TrimSpace(c.ServerAddr)
	if c.ServerPort == 0 {
		c.ServerPort = 7000
	}
	c.User = strings.TrimSpace(c.User)
	c.AuthMethod = strings.ToLower(strings.TrimSpace(c.AuthMethod))
	if c.AuthMethod == "" {
		c.AuthMethod = "token"
	}
	c.AuthSecret = strings.TrimSpace(c.AuthSecret)
	if c.AuthConfig == nil {
		c.AuthConfig = map[string]any{}
	}
	c.Transport.Protocol = strings.ToLower(strings.TrimSpace(c.Transport.Protocol))
	if c.Transport.Protocol == "" {
		c.Transport.Protocol = "tcp"
	}
	c.Transport.TLS.ServerName = strings.TrimSpace(c.Transport.TLS.ServerName)
	c.LogConfig.Level = strings.TrimSpace(c.LogConfig.Level)
	if c.LogConfig.Level == "" {
		c.LogConfig.Level = "info"
	}
	if c.LogConfig.MaxDays <= 0 {
		c.LogConfig.MaxDays = 3
	}
	if c.Metadatas == nil {
		c.Metadatas = map[string]string{}
	}
	c.TLSClientKey = strings.TrimSpace(c.TLSClientKey)
	c.TLSClientCert = strings.TrimSpace(c.TLSClientCert)
	c.TLSTrustedCA = strings.TrimSpace(c.TLSTrustedCA)
	c.Description = strings.TrimSpace(c.Description)
	return c
}

func normalizeAppliedProxy(c AppliedProxyConfig) AppliedProxyConfig {
	c.Name = strings.TrimSpace(c.Name)
	c.ProxyType = strings.ToLower(strings.TrimSpace(c.ProxyType))
	if c.ProxyType == "" {
		c.ProxyType = "tcp"
	}
	c.LocalIP = strings.TrimSpace(c.LocalIP)
	c.Subdomain = strings.TrimSpace(c.Subdomain)
	if c.CustomDomains == nil {
		c.CustomDomains = []string{}
	}
	if c.Transport == nil {
		c.Transport = map[string]any{}
	}
	if c.Plugin == nil {
		c.Plugin = map[string]any{}
	}
	c.SecretKey = strings.TrimSpace(c.SecretKey)
	c.HTTPPassword = strings.TrimSpace(c.HTTPPassword)
	c.PluginPassword = strings.TrimSpace(c.PluginPassword)
	c.PluginTLSKey = strings.TrimSpace(c.PluginTLSKey)
	if c.AllowUsers == nil {
		c.AllowUsers = []string{}
	}
	if c.HealthCheck == nil {
		c.HealthCheck = map[string]any{}
	}
	if c.Options == nil {
		c.Options = map[string]any{}
	}
	c.Description = strings.TrimSpace(c.Description)
	return c
}

func normalizeAppliedVisitor(c AppliedVisitorConfig) AppliedVisitorConfig {
	c.Name = strings.TrimSpace(c.Name)
	c.VisitorType = strings.ToLower(strings.TrimSpace(c.VisitorType))
	if c.VisitorType == "" {
		c.VisitorType = "stcp"
	}
	c.ServerName = strings.TrimSpace(c.ServerName)
	c.ServerUser = strings.TrimSpace(c.ServerUser)
	c.SecretKey = strings.TrimSpace(c.SecretKey)
	c.BindAddr = strings.TrimSpace(c.BindAddr)
	c.FallbackTo = strings.TrimSpace(c.FallbackTo)
	if c.Transport == nil {
		c.Transport = map[string]any{}
	}
	c.Description = strings.TrimSpace(c.Description)
	return c
}

func desiredServerConfigFromRecord(r *core.Record) AppliedServerConfig {
	return normalizeAppliedServer(AppliedServerConfig{
		Name:                  r.GetString("name"),
		Agent:                 r.GetString("agent"),
		ServerAddr:            r.GetString("server_addr"),
		ServerPort:            r.GetInt("server_port"),
		User:                  r.GetString("user"),
		AuthMethod:            r.GetString("auth_method"),
		AuthSecret:            r.GetString("auth_secret"),
		AuthConfig:            decodeJSONMap(r, "auth_config"),
		Transport:             decodeTransportSpec(r),
		LogConfig:             decodeLogSpec(r),
		Metadatas:             decodeStringMap(r, "metadatas"),
		TLSClientKey:          r.GetString("tls_client_key"),
		TLSClientCert:         r.GetString("tls_client_cert"),
		TLSTrustedCA:          r.GetString("tls_trusted_ca"),
		TLSInsecureSkipVerify: r.GetBool("tls_insecure_skip_verify"),
		Description:           r.GetString("description"),
		Enabled:               r.GetBool("enabled"),
		AutoStart:             r.GetBool("auto_start"),
	})
}

func desiredProxyConfigFromRecord(r *core.Record) AppliedProxyConfig {
	return normalizeAppliedProxy(AppliedProxyConfig{
		Name:           r.GetString("name"),
		ProxyType:      r.GetString("proxy_type"),
		LocalIP:        r.GetString("local_ip"),
		LocalPort:      r.GetInt("local_port"),
		RemotePort:     r.GetInt("remote_port"),
		Subdomain:      r.GetString("subdomain"),
		CustomDomains:  decodeStringSlice(r, "custom_domains"),
		Transport:      decodeJSONMap(r, "transport"),
		Plugin:         decodeJSONMap(r, "plugin"),
		SecretKey:      r.GetString("secret_key"),
		HTTPPassword:   r.GetString("http_password"),
		PluginPassword: r.GetString("plugin_password"),
		PluginTLSKey:   r.GetString("plugin_tls_key"),
		AllowUsers:     decodeStringSlice(r, "allow_users"),
		HealthCheck:    decodeJSONMap(r, "health_check"),
		Options:        decodeJSONMap(r, "options"),
		Description:    r.GetString("description"),
		Enabled:        r.GetBool("enabled"),
	})
}

func desiredVisitorConfigFromRecord(r *core.Record) AppliedVisitorConfig {
	return normalizeAppliedVisitor(AppliedVisitorConfig{
		Name:              r.GetString("name"),
		VisitorType:       r.GetString("visitor_type"),
		ServerName:        r.GetString("server_name"),
		ServerUser:        r.GetString("server_user"),
		SecretKey:         r.GetString("secret_key"),
		BindAddr:          r.GetString("bind_addr"),
		BindPort:          r.GetInt("bind_port"),
		KeepTunnelOpen:    r.GetBool("keep_tunnel_open"),
		FallbackTo:        r.GetString("fallback_to"),
		FallbackTimeoutMs: r.GetInt("fallback_timeout_ms"),
		Transport:         decodeJSONMap(r, "transport"),
		Description:       r.GetString("description"),
		Enabled:           r.GetBool("enabled"),
	})
}

func hasRawAppliedJSON(r *core.Record) bool {
	if r == nil {
		return false
	}
	raw := strings.TrimSpace(r.GetString("applied"))
	return raw != "" && raw != "null" && raw != `""`
}

func decodeAppliedServer(r *core.Record) (*AppliedServerConfig, error) {
	if !hasRawAppliedJSON(r) {
		return nil, nil
	}
	var cfg AppliedServerConfig
	if err := r.UnmarshalJSONField("applied", &cfg); err != nil {
		return nil, fmt.Errorf("%w: frp_server %s applied JSON is invalid: %v", ErrCorruptAppliedState, r.Id, err)
	}
	norm := normalizeAppliedServer(cfg)
	return &norm, nil
}

func decodeAppliedProxy(r *core.Record) (*AppliedProxyConfig, error) {
	if !hasRawAppliedJSON(r) {
		return nil, nil
	}
	var cfg AppliedProxyConfig
	if err := r.UnmarshalJSONField("applied", &cfg); err != nil {
		return nil, fmt.Errorf("%w: frp_proxy %s applied JSON is invalid: %v", ErrCorruptAppliedState, r.Id, err)
	}
	norm := normalizeAppliedProxy(cfg)
	return &norm, nil
}

func decodeAppliedVisitor(r *core.Record) (*AppliedVisitorConfig, error) {
	if !hasRawAppliedJSON(r) {
		return nil, nil
	}
	var cfg AppliedVisitorConfig
	if err := r.UnmarshalJSONField("applied", &cfg); err != nil {
		return nil, fmt.Errorf("%w: frp_visitor %s applied JSON is invalid: %v", ErrCorruptAppliedState, r.Id, err)
	}
	norm := normalizeAppliedVisitor(cfg)
	return &norm, nil
}

func canonicalJSONString(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// encodeAppliedJSON 序列化已发布配置并校验不超过 applied 字段上限，确保原生 SQL 写入与 PocketBase Save 行为一致。
func encodeAppliedJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("marshal applied config: %w", err)
	}
	if len(b) > maxAppliedJSONBytes {
		return "", fmt.Errorf("%w: applied configuration JSON (%d bytes) exceeds maximum allowed size (%d bytes)", ErrInvalidInput, len(b), maxAppliedJSONBytes)
	}
	return string(b), nil
}

func serverPendingAction(r *core.Record) (string, error) {
	if r == nil {
		return PendingActionNone, nil
	}
	applied, err := decodeAppliedServer(r)
	if err != nil {
		return PendingActionNone, err
	}
	if r.GetBool("pending_delete") {
		return PendingActionDelete, nil
	}
	if applied == nil {
		return PendingActionCreate, nil
	}
	if canonicalJSONString(desiredServerConfigFromRecord(r)) != canonicalJSONString(*applied) {
		return PendingActionUpdate, nil
	}
	return PendingActionNone, nil
}

func proxyPendingAction(r *core.Record) (string, error) {
	if r == nil || strings.TrimSpace(r.GetString("owned_by")) != "" {
		return PendingActionNone, nil
	}
	applied, err := decodeAppliedProxy(r)
	if err != nil {
		return PendingActionNone, err
	}
	if r.GetBool("pending_delete") {
		return PendingActionDelete, nil
	}
	if applied == nil {
		return PendingActionCreate, nil
	}
	if canonicalJSONString(desiredProxyConfigFromRecord(r)) != canonicalJSONString(*applied) {
		return PendingActionUpdate, nil
	}
	return PendingActionNone, nil
}

func visitorPendingAction(r *core.Record) (string, error) {
	if r == nil {
		return PendingActionNone, nil
	}
	applied, err := decodeAppliedVisitor(r)
	if err != nil {
		return PendingActionNone, err
	}
	if r.GetBool("pending_delete") {
		return PendingActionDelete, nil
	}
	if applied == nil {
		return PendingActionCreate, nil
	}
	if canonicalJSONString(desiredVisitorConfigFromRecord(r)) != canonicalJSONString(*applied) {
		return PendingActionUpdate, nil
	}
	return PendingActionNone, nil
}

func countServerPendingChanges(srv *core.Record, proxies, visitors []*core.Record) (int, error) {
	count := 0
	act, err := serverPendingAction(srv)
	if err != nil {
		return 0, err
	}
	if act != PendingActionNone {
		count++
	}
	for _, p := range proxies {
		pa, err := proxyPendingAction(p)
		if err != nil {
			return 0, err
		}
		if pa != PendingActionNone {
			count++
		}
	}
	for _, v := range visitors {
		va, err := visitorPendingAction(v)
		if err != nil {
			return 0, err
		}
		if va != PendingActionNone {
			count++
		}
	}
	return count, nil
}

func appliedServerToInput(c AppliedServerConfig) ServerInput {
	en := c.Enabled
	as := c.AutoStart
	return ServerInput{
		Name:                  c.Name,
		AgentID:               c.Agent,
		ServerAddr:            c.ServerAddr,
		ServerPort:            c.ServerPort,
		User:                  c.User,
		AuthMethod:            c.AuthMethod,
		AuthSecret:            c.AuthSecret,
		AuthConfig:            c.AuthConfig,
		Transport:             c.Transport,
		LogConfig:             c.LogConfig,
		Metadatas:             c.Metadatas,
		TLSClientKey:          c.TLSClientKey,
		TLSClientCert:         c.TLSClientCert,
		TLSTrustedCA:          c.TLSTrustedCA,
		TLSInsecureSkipVerify: c.TLSInsecureSkipVerify,
		Description:           c.Description,
		Enabled:               &en,
		AutoStart:             &as,
	}
}

func appliedProxyToInput(c AppliedProxyConfig) ProxyInput {
	en := c.Enabled
	return ProxyInput{
		Name:           c.Name,
		ProxyType:      c.ProxyType,
		LocalIP:        c.LocalIP,
		LocalPort:      c.LocalPort,
		RemotePort:     c.RemotePort,
		Subdomain:      c.Subdomain,
		CustomDomains:  c.CustomDomains,
		Transport:      c.Transport,
		Plugin:         c.Plugin,
		SecretKey:      c.SecretKey,
		HTTPPassword:   c.HTTPPassword,
		PluginPassword: c.PluginPassword,
		PluginTLSKey:   c.PluginTLSKey,
		AllowUsers:     c.AllowUsers,
		HealthCheck:    c.HealthCheck,
		Options:        c.Options,
		Description:    c.Description,
		Enabled:        &en,
	}
}

func appliedVisitorToInput(c AppliedVisitorConfig) VisitorInput {
	en := c.Enabled
	return VisitorInput{
		Name:              c.Name,
		VisitorType:       c.VisitorType,
		ServerName:        c.ServerName,
		ServerUser:        c.ServerUser,
		SecretKey:         c.SecretKey,
		BindAddr:          c.BindAddr,
		BindPort:          c.BindPort,
		KeepTunnelOpen:    c.KeepTunnelOpen,
		FallbackTo:        c.FallbackTo,
		FallbackTimeoutMs: c.FallbackTimeoutMs,
		Transport:         c.Transport,
		Description:       c.Description,
		Enabled:           &en,
	}
}

func applyVisitorColsTx(dbApp core.App, visitorID string, cols map[string]any) error {
	if strings.TrimSpace(visitorID) == "" || len(cols) == 0 {
		return nil
	}
	sets := make([]string, 0, len(cols)+1)
	params := dbx.Params{
		"id":  visitorID,
		"upd": time.Now().UTC().Format("2006-01-02 15:04:05.000Z"),
	}
	for k, v := range cols {
		sets = append(sets, fmt.Sprintf("[[%s]] = {:%s}", k, k))
		params[k] = v
	}
	sets = append(sets, "[[updated]] = {:upd}")
	q := fmt.Sprintf("UPDATE {{%s}} SET %s WHERE [[id]] = {:id}", collections.CollectionFRPVisitors, strings.Join(sets, ", "))
	_, err := dbApp.DB().NewQuery(q).Bind(params).Execute()
	return err
}

func visitorConfigCols(c AppliedVisitorConfig) map[string]any {
	return map[string]any{
		"name":                c.Name,
		"visitor_type":        c.VisitorType,
		"server_name":         c.ServerName,
		"server_user":         c.ServerUser,
		"secret_key":          c.SecretKey,
		"bind_addr":           c.BindAddr,
		"bind_port":           c.BindPort,
		"keep_tunnel_open":    c.KeepTunnelOpen,
		"fallback_to":         c.FallbackTo,
		"fallback_timeout_ms": c.FallbackTimeoutMs,
		"transport":           mustJSON(c.Transport),
		"description":         c.Description,
		"enabled":             c.Enabled,
	}
}

// -----------------------------------------------------------------------------
// 双指纹计算（仅覆盖手动行，不因 Exposure owned 代理变动而触发误报 409）
// -----------------------------------------------------------------------------

func computeServerManualFingerprints(app core.App, serverID string) (serverFingerprints, error) {
	srv, err := app.FindRecordById(collections.CollectionFRPServers, serverID)
	if err != nil {
		return serverFingerprints{}, ErrNotFound
	}
	proxies, err := listProxyRecordsFromApp(app, serverID)
	if err != nil {
		return serverFingerprints{}, err
	}
	visitors, err := listVisitorRecordsFromApp(app, serverID)
	if err != nil {
		return serverFingerprints{}, err
	}
	return computeFingerprintsFromRecords(srv, proxies, visitors)
}

func computeFingerprintsFromRecords(srv *core.Record, proxies, visitors []*core.Record) (serverFingerprints, error) {
	type proxyDesiredRow struct {
		ID            string             `json:"id"`
		Config        AppliedProxyConfig `json:"config"`
		PendingDelete bool               `json:"pending_delete"`
	}
	type proxyAppliedRow struct {
		ID      string              `json:"id"`
		Applied *AppliedProxyConfig `json:"applied"`
	}
	type visitorDesiredRow struct {
		ID            string               `json:"id"`
		Config        AppliedVisitorConfig `json:"config"`
		PendingDelete bool                 `json:"pending_delete"`
	}
	type visitorAppliedRow struct {
		ID      string                `json:"id"`
		Applied *AppliedVisitorConfig `json:"applied"`
	}

	appliedSrv, err := decodeAppliedServer(srv)
	if err != nil {
		return serverFingerprints{}, err
	}

	pDesired := make([]proxyDesiredRow, 0, len(proxies))
	pApplied := make([]proxyAppliedRow, 0, len(proxies))
	for _, p := range proxies {
		if strings.TrimSpace(p.GetString("owned_by")) != "" {
			continue
		}
		ap, err := decodeAppliedProxy(p)
		if err != nil {
			return serverFingerprints{}, err
		}
		pDesired = append(pDesired, proxyDesiredRow{
			ID:            p.Id,
			Config:        desiredProxyConfigFromRecord(p),
			PendingDelete: p.GetBool("pending_delete"),
		})
		pApplied = append(pApplied, proxyAppliedRow{
			ID:      p.Id,
			Applied: ap,
		})
	}
	sort.Slice(pDesired, func(i, j int) bool { return pDesired[i].ID < pDesired[j].ID })
	sort.Slice(pApplied, func(i, j int) bool { return pApplied[i].ID < pApplied[j].ID })

	vDesired := make([]visitorDesiredRow, 0, len(visitors))
	vApplied := make([]visitorAppliedRow, 0, len(visitors))
	for _, v := range visitors {
		av, err := decodeAppliedVisitor(v)
		if err != nil {
			return serverFingerprints{}, err
		}
		vDesired = append(vDesired, visitorDesiredRow{
			ID:            v.Id,
			Config:        desiredVisitorConfigFromRecord(v),
			PendingDelete: v.GetBool("pending_delete"),
		})
		vApplied = append(vApplied, visitorAppliedRow{
			ID:      v.Id,
			Applied: av,
		})
	}
	sort.Slice(vDesired, func(i, j int) bool { return vDesired[i].ID < vDesired[j].ID })
	sort.Slice(vApplied, func(i, j int) bool { return vApplied[i].ID < vApplied[j].ID })

	desiredDoc := struct {
		Server        AppliedServerConfig `json:"server"`
		PendingDelete bool                `json:"pending_delete"`
		Proxies       []proxyDesiredRow   `json:"proxies"`
		Visitors      []visitorDesiredRow `json:"visitors"`
	}{
		Server:        desiredServerConfigFromRecord(srv),
		PendingDelete: srv.GetBool("pending_delete"),
		Proxies:       pDesired,
		Visitors:      vDesired,
	}
	appliedDoc := struct {
		Server   *AppliedServerConfig `json:"server"`
		Proxies  []proxyAppliedRow    `json:"proxies"`
		Visitors []visitorAppliedRow  `json:"visitors"`
	}{
		Server:   appliedSrv,
		Proxies:  pApplied,
		Visitors: vApplied,
	}

	dSum := sha256.Sum256([]byte(canonicalJSONString(desiredDoc)))
	aSum := sha256.Sum256([]byte(canonicalJSONString(appliedDoc)))
	return serverFingerprints{
		Desired: hex.EncodeToString(dSum[:]),
		Applied: hex.EncodeToString(aSum[:]),
	}, nil
}

func listProxyRecordsFromApp(app core.App, serverID string) ([]*core.Record, error) {
	col, err := app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := app.RecordQuery(col).
		Where(dbx.HashExp{"server": serverID}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	return recs, nil
}

func listVisitorRecordsFromApp(app core.App, serverID string) ([]*core.Record, error) {
	col, err := app.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := app.RecordQuery(col).
		Where(dbx.HashExp{"server": serverID}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	return recs, nil
}

// ensureUniqueServerNameForPlan 校验服务器名称唯一性：
//   - 当 planServerSet 为空时，检查与所有其他服务器期望列唯一性（供 CreateServer / UpdateServer 复用）；
//   - 当 planServerSet 非空时，本 Plan 内其他服务器按期望名称比较（跳过待删项），非本 Plan 服务器同时比较期望名称与已发布名称。
func (s *Service) ensureUniqueServerNameForPlan(dbApp core.App, name, excludeID string, planServerSet map[string]bool) error {
	allServers, err := dbApp.FindAllRecords(collections.CollectionFRPServers)
	if err != nil {
		return err
	}
	for _, other := range allServers {
		if other.Id == excludeID {
			continue
		}
		if len(planServerSet) == 0 {
			if strings.TrimSpace(other.GetString("name")) == name {
				return fmt.Errorf("%w: server name %q already exists", ErrConflict, name)
			}
			continue
		}
		if planServerSet[other.Id] {
			if other.GetBool("pending_delete") {
				continue
			}
			if strings.TrimSpace(other.GetString("name")) == name {
				return fmt.Errorf("%w: server name %q already exists", ErrConflict, name)
			}
			continue
		}
		if strings.TrimSpace(other.GetString("name")) == name {
			return fmt.Errorf("%w: server name %q already exists", ErrConflict, name)
		}
		ap, err := decodeAppliedServer(other)
		if err != nil {
			return err
		}
		if ap != nil && strings.TrimSpace(ap.Name) == name {
			return fmt.Errorf("%w: server name %q conflicts with published server %s", ErrConflict, name, other.Id)
		}
	}
	return nil
}

// -----------------------------------------------------------------------------
// 面向跨模块只读消费方的已发布视图（仅读取 applied，绝不泄露未发布期望配置）
// -----------------------------------------------------------------------------

// GetPublishedServer 返回指定 frp 服务器的已发布只读视图；若服务器从未发布或已标记 pending_delete 则返回 ErrServerUnavailable。
func (s *Service) GetPublishedServer(_ context.Context, id string) (*PublishedServerView, error) {
	rec, err := s.findServerRecord(strings.TrimSpace(id))
	if err != nil {
		return nil, err
	}
	applied, err := decodeAppliedServer(rec)
	if err != nil {
		return nil, err
	}
	if rec.GetBool("pending_delete") {
		return nil, fmt.Errorf("%w: server %s is pending deletion", ErrServerUnavailable, rec.Id)
	}
	if applied == nil {
		return nil, fmt.Errorf("%w: server %s has not been published", ErrServerUnavailable, rec.Id)
	}
	return &PublishedServerView{
		ID:         rec.Id,
		Name:       applied.Name,
		AgentID:    applied.Agent,
		ServerAddr: applied.ServerAddr,
		ServerPort: applied.ServerPort,
		Enabled:    applied.Enabled,
		AutoStart:  applied.AutoStart,
	}, nil
}

// ListPublishedServers 返回所有已发布（applied 非空）的 frp 服务器只读视图（含尚未发布删除的运行中服务器，供流量入站映射等只读消费）。
func (s *Service) ListPublishedServers(_ context.Context) ([]PublishedServerView, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]PublishedServerView, 0, len(recs))
	for _, r := range recs {
		applied, err := decodeAppliedServer(r)
		if err != nil {
			return nil, err
		}
		if applied == nil {
			continue
		}
		out = append(out, PublishedServerView{
			ID:         r.Id,
			Name:       applied.Name,
			AgentID:    applied.Agent,
			ServerAddr: applied.ServerAddr,
			ServerPort: applied.ServerPort,
			Enabled:    applied.Enabled,
			AutoStart:  applied.AutoStart,
		})
	}
	return out, nil
}

// ListPublishedProxies 返回指定服务器下所有已发布（applied 非空）代理的只读视图。
func (s *Service) ListPublishedProxies(_ context.Context, serverID string) ([]PublishedProxyView, error) {
	recs, err := s.listProxyRecords(strings.TrimSpace(serverID))
	if err != nil {
		return nil, err
	}
	out := make([]PublishedProxyView, 0, len(recs))
	for _, r := range recs {
		applied, err := decodeAppliedProxy(r)
		if err != nil {
			return nil, err
		}
		if applied == nil {
			continue
		}
		enc, _ := applied.Transport["useEncryption"].(bool)
		comp, _ := applied.Transport["useCompression"].(bool)
		out = append(out, PublishedProxyView{
			ID:         r.Id,
			ServerID:   r.GetString("server"),
			Name:       applied.Name,
			ProxyType:  applied.ProxyType,
			Transport:  clonePlainMap(applied.Transport),
			Encrypted:  enc,
			Compressed: comp,
			Enabled:    applied.Enabled,
			OwnedBy:    strings.TrimSpace(r.GetString("owned_by")),
		})
	}
	return out, nil
}
