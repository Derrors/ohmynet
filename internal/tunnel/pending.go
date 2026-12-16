package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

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
	Actor             string
	IP                string
	SnapshotIDs       map[string]string
	SnapshotMu        *sync.Mutex
	DeferredSecretsMu *sync.Mutex
	DeferredSecrets   *[]string
	DBCommitted       bool
	WasRunning        bool
	WasSupervised     bool
	PrevResolvedIPs   []string
}

func serverSnapshotTarget(serverID string) string {
	return "frp_server:" + strings.TrimSpace(serverID)
}

func serverChangeTarget(serverID string) string {
	return "frp_server:" + strings.TrimSpace(serverID)
}

// -----------------------------------------------------------------------------
// 规范化配置与待发布状态计算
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
	return raw != "" && raw != "null"
}

func decodeAppliedServer(r *core.Record) *AppliedServerConfig {
	if !hasRawAppliedJSON(r) {
		return nil
	}
	var cfg AppliedServerConfig
	if err := r.UnmarshalJSONField("applied", &cfg); err != nil {
		return nil
	}
	norm := normalizeAppliedServer(cfg)
	return &norm
}

func decodeAppliedProxy(r *core.Record) *AppliedProxyConfig {
	if !hasRawAppliedJSON(r) {
		return nil
	}
	var cfg AppliedProxyConfig
	if err := r.UnmarshalJSONField("applied", &cfg); err != nil {
		return nil
	}
	norm := normalizeAppliedProxy(cfg)
	return &norm
}

func decodeAppliedVisitor(r *core.Record) *AppliedVisitorConfig {
	if !hasRawAppliedJSON(r) {
		return nil
	}
	var cfg AppliedVisitorConfig
	if err := r.UnmarshalJSONField("applied", &cfg); err != nil {
		return nil
	}
	norm := normalizeAppliedVisitor(cfg)
	return &norm
}

func canonicalJSONString(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func serverPendingAction(r *core.Record) string {
	if r == nil {
		return PendingActionNone
	}
	if r.GetBool("pending_delete") {
		return PendingActionDelete
	}
	applied := decodeAppliedServer(r)
	if applied == nil {
		return PendingActionCreate
	}
	if canonicalJSONString(desiredServerConfigFromRecord(r)) != canonicalJSONString(*applied) {
		return PendingActionUpdate
	}
	return PendingActionNone
}

func proxyPendingAction(r *core.Record) string {
	if r == nil || strings.TrimSpace(r.GetString("owned_by")) != "" {
		return PendingActionNone
	}
	if r.GetBool("pending_delete") {
		return PendingActionDelete
	}
	applied := decodeAppliedProxy(r)
	if applied == nil {
		return PendingActionCreate
	}
	if canonicalJSONString(desiredProxyConfigFromRecord(r)) != canonicalJSONString(*applied) {
		return PendingActionUpdate
	}
	return PendingActionNone
}

func visitorPendingAction(r *core.Record) string {
	if r == nil {
		return PendingActionNone
	}
	if r.GetBool("pending_delete") {
		return PendingActionDelete
	}
	applied := decodeAppliedVisitor(r)
	if applied == nil {
		return PendingActionCreate
	}
	if canonicalJSONString(desiredVisitorConfigFromRecord(r)) != canonicalJSONString(*applied) {
		return PendingActionUpdate
	}
	return PendingActionNone
}

func countServerPendingChanges(srv *core.Record, proxies, visitors []*core.Record) int {
	count := 0
	if serverPendingAction(srv) != PendingActionNone {
		count++
	}
	for _, p := range proxies {
		if proxyPendingAction(p) != PendingActionNone {
			count++
		}
	}
	for _, v := range visitors {
		if visitorPendingAction(v) != PendingActionNone {
			count++
		}
	}
	return count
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
	return computeFingerprintsFromRecords(srv, proxies, visitors), nil
}

func computeFingerprintsFromRecords(srv *core.Record, proxies, visitors []*core.Record) serverFingerprints {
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

	pDesired := make([]proxyDesiredRow, 0, len(proxies))
	pApplied := make([]proxyAppliedRow, 0, len(proxies))
	for _, p := range proxies {
		if strings.TrimSpace(p.GetString("owned_by")) != "" {
			continue
		}
		pDesired = append(pDesired, proxyDesiredRow{
			ID:            p.Id,
			Config:        desiredProxyConfigFromRecord(p),
			PendingDelete: p.GetBool("pending_delete"),
		})
		pApplied = append(pApplied, proxyAppliedRow{
			ID:      p.Id,
			Applied: decodeAppliedProxy(p),
		})
	}
	sort.Slice(pDesired, func(i, j int) bool { return pDesired[i].ID < pDesired[j].ID })
	sort.Slice(pApplied, func(i, j int) bool { return pApplied[i].ID < pApplied[j].ID })

	vDesired := make([]visitorDesiredRow, 0, len(visitors))
	vApplied := make([]visitorAppliedRow, 0, len(visitors))
	for _, v := range visitors {
		vDesired = append(vDesired, visitorDesiredRow{
			ID:            v.Id,
			Config:        desiredVisitorConfigFromRecord(v),
			PendingDelete: v.GetBool("pending_delete"),
		})
		vApplied = append(vApplied, visitorAppliedRow{
			ID:      v.Id,
			Applied: decodeAppliedVisitor(v),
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
		Server:   decodeAppliedServer(srv),
		Proxies:  pApplied,
		Visitors: vApplied,
	}

	dSum := sha256.Sum256([]byte(canonicalJSONString(desiredDoc)))
	aSum := sha256.Sum256([]byte(canonicalJSONString(appliedDoc)))
	return serverFingerprints{
		Desired: hex.EncodeToString(dSum[:]),
		Applied: hex.EncodeToString(aSum[:]),
	}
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

// -----------------------------------------------------------------------------
// 差异生成（新增、修改、删除、启停；凭据仅展示密钥 ID，证书仅展示摘要）
// -----------------------------------------------------------------------------

func summarizePEMForDiff(pem string) string {
	trimmed := strings.TrimSpace(pem)
	if trimmed == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(trimmed))
	return fmt.Sprintf("PEM(sha256:%s)", hex.EncodeToString(sum[:6]))
}

func diffServerFields(before, after AppliedServerConfig) []TunnelFieldDiff {
	var diffs []TunnelFieldDiff
	add := func(field string, b, a any) {
		if canonicalJSONString(b) != canonicalJSONString(a) {
			diffs = append(diffs, TunnelFieldDiff{Field: field, Before: b, After: a})
		}
	}
	add("name", before.Name, after.Name)
	add("agent", before.Agent, after.Agent)
	add("server_addr", before.ServerAddr, after.ServerAddr)
	add("server_port", before.ServerPort, after.ServerPort)
	add("user", before.User, after.User)
	add("auth_method", before.AuthMethod, after.AuthMethod)
	add("auth_secret", before.AuthSecret, after.AuthSecret)
	add("auth_config", before.AuthConfig, after.AuthConfig)
	add("transport", before.Transport, after.Transport)
	add("log_config", before.LogConfig, after.LogConfig)
	add("metadatas", before.Metadatas, after.Metadatas)
	add("tls_client_key", before.TLSClientKey, after.TLSClientKey)
	add("tls_client_cert", summarizePEMForDiff(before.TLSClientCert), summarizePEMForDiff(after.TLSClientCert))
	add("tls_trusted_ca", summarizePEMForDiff(before.TLSTrustedCA), summarizePEMForDiff(after.TLSTrustedCA))
	add("tls_insecure_skip_verify", before.TLSInsecureSkipVerify, after.TLSInsecureSkipVerify)
	add("description", before.Description, after.Description)
	add("enabled", before.Enabled, after.Enabled)
	add("auto_start", before.AutoStart, after.AutoStart)
	return diffs
}

func diffProxyFields(before, after AppliedProxyConfig) []TunnelFieldDiff {
	var diffs []TunnelFieldDiff
	add := func(field string, b, a any) {
		if canonicalJSONString(b) != canonicalJSONString(a) {
			diffs = append(diffs, TunnelFieldDiff{Field: field, Before: b, After: a})
		}
	}
	add("name", before.Name, after.Name)
	add("proxy_type", before.ProxyType, after.ProxyType)
	add("local_ip", before.LocalIP, after.LocalIP)
	add("local_port", before.LocalPort, after.LocalPort)
	add("remote_port", before.RemotePort, after.RemotePort)
	add("subdomain", before.Subdomain, after.Subdomain)
	add("custom_domains", before.CustomDomains, after.CustomDomains)
	add("transport", before.Transport, after.Transport)
	add("plugin", frpengine.RedactPrivateKeyPEMInMap(before.Plugin), frpengine.RedactPrivateKeyPEMInMap(after.Plugin))
	add("secret_key", before.SecretKey, after.SecretKey)
	add("http_password", before.HTTPPassword, after.HTTPPassword)
	add("plugin_password", before.PluginPassword, after.PluginPassword)
	add("plugin_tls_key", before.PluginTLSKey, after.PluginTLSKey)
	add("allow_users", before.AllowUsers, after.AllowUsers)
	add("health_check", before.HealthCheck, after.HealthCheck)
	add("options", before.Options, after.Options)
	add("description", before.Description, after.Description)
	add("enabled", before.Enabled, after.Enabled)
	return diffs
}

func diffVisitorFields(before, after AppliedVisitorConfig) []TunnelFieldDiff {
	var diffs []TunnelFieldDiff
	add := func(field string, b, a any) {
		if canonicalJSONString(b) != canonicalJSONString(a) {
			diffs = append(diffs, TunnelFieldDiff{Field: field, Before: b, After: a})
		}
	}
	add("name", before.Name, after.Name)
	add("visitor_type", before.VisitorType, after.VisitorType)
	add("server_name", before.ServerName, after.ServerName)
	add("server_user", before.ServerUser, after.ServerUser)
	add("secret_key", before.SecretKey, after.SecretKey)
	add("bind_addr", before.BindAddr, after.BindAddr)
	add("bind_port", before.BindPort, after.BindPort)
	add("keep_tunnel_open", before.KeepTunnelOpen, after.KeepTunnelOpen)
	add("fallback_to", before.FallbackTo, after.FallbackTo)
	add("fallback_timeout_ms", before.FallbackTimeoutMs, after.FallbackTimeoutMs)
	add("transport", before.Transport, after.Transport)
	add("description", before.Description, after.Description)
	add("enabled", before.Enabled, after.Enabled)
	return diffs
}

func classifyUpdateAction(fields []TunnelFieldDiff, beforeEnabled, afterEnabled bool) string {
	if len(fields) == 1 && fields[0].Field == "enabled" {
		if afterEnabled && !beforeEnabled {
			return "enable"
		}
		if !afterEnabled && beforeEnabled {
			return "disable"
		}
	}
	return "update"
}

// -----------------------------------------------------------------------------
// Plan 预览、应用与 Reconciler 集成
// -----------------------------------------------------------------------------

func (s *Service) checkServerDeleteAllowed(ctx context.Context, srvID string, proxies []*core.Record) error {
	for _, p := range proxies {
		if owner := strings.TrimSpace(p.GetString("owned_by")); owner != "" {
			return fmt.Errorf("%w: proxy %q is owned by %q", ErrOwnedByReadOnly, p.GetString("name"), owner)
		}
	}
	s.serverRefCheckersMu.RLock()
	refCheckers := append([]func(ctx context.Context, serverID string) ([]string, error)(nil), s.serverRefCheckers...)
	s.serverRefCheckersMu.RUnlock()
	for _, fn := range refCheckers {
		extRefs, extErr := fn(ctx, srvID)
		if extErr != nil {
			return fmt.Errorf("check external references for frp server %s: %w", srvID, extErr)
		}
		if len(extRefs) > 0 {
			return fmt.Errorf("%w: frp server is still referenced by %s", ErrConflict, strings.Join(extRefs, ", "))
		}
	}
	return nil
}

func (s *Service) validateServerDesiredState(ctx context.Context, dbApp core.App, srv *core.Record, proxies, visitors []*core.Record, planServerSet map[string]bool) error {
	if srv.GetBool("pending_delete") {
		return s.checkServerDeleteAllowed(ctx, srv.Id, proxies)
	}
	if len(planServerSet) == 0 {
		planServerSet = map[string]bool{srv.Id: true}
	}
	desiredSrv := desiredServerConfigFromRecord(srv)
	if _, err := s.validateServerInput(ctx, appliedServerToInput(desiredSrv), desiredSrv.Enabled); err != nil {
		return err
	}
	if err := s.ensureUniqueServerNameForPlan(dbApp, desiredSrv.Name, srv.Id, planServerSet); err != nil {
		return err
	}

	activeVisitorIDs := make(map[string]struct{}, len(visitors))
	for _, v := range visitors {
		if !v.GetBool("pending_delete") {
			activeVisitorIDs[v.Id] = struct{}{}
		}
	}

	// 构造同一服务器发布后的生效代理集合（含 owned 代理与非待删手动代理）用于名称与端口/域名冲突校验。
	effectiveProxies := make([]effectiveProxyEntry, 0, len(proxies))
	seenProxyNames := make(map[string]struct{}, len(proxies))
	for _, p := range proxies {
		owner := strings.TrimSpace(p.GetString("owned_by"))
		if owner != "" {
			cfg := desiredProxyConfigFromRecord(p)
			if ap := decodeAppliedProxy(p); ap != nil {
				cfg = *ap
			}
			if _, dup := seenProxyNames[cfg.Name]; dup {
				return fmt.Errorf("%w: duplicate proxy name %q on server %s", ErrConflict, cfg.Name, srv.Id)
			}
			seenProxyNames[cfg.Name] = struct{}{}
			effectiveProxies = append(effectiveProxies, effectiveProxyFromApplied(p.Id, srv.Id, owner, cfg))
			continue
		}
		if p.GetBool("pending_delete") {
			continue
		}
		dp := desiredProxyConfigFromRecord(p)
		if _, dup := seenProxyNames[dp.Name]; dup {
			return fmt.Errorf("%w: duplicate proxy name %q on server %s", ErrConflict, dp.Name, srv.Id)
		}
		seenProxyNames[dp.Name] = struct{}{}
		if _, err := s.validateProxyInput(ctx, appliedProxyToInput(dp), dp.Enabled); err != nil {
			return fmt.Errorf("proxy %q: %w", dp.Name, err)
		}
		effectiveProxies = append(effectiveProxies, effectiveProxyFromApplied(p.Id, srv.Id, "", dp))
	}
	for _, ep := range effectiveProxies {
		if ep.OwnedBy != "" {
			continue
		}
		if err := checkProxyConflictsAgainst(ep, effectiveProxies); err != nil {
			return err
		}
	}

	// 构造本次 Plan 发布后的全宿主机生效访问者集合（本 Plan 内服务器用期望状态，其余服务器用已发布 applied 状态且保留其未发布 pending_delete 占用）。
	effectiveVisitors, err := buildEffectiveVisitorsForPlan(dbApp, planServerSet)
	if err != nil {
		return err
	}

	seenVisitorNames := make(map[string]struct{}, len(visitors))
	for _, v := range visitors {
		if v.GetBool("pending_delete") {
			continue
		}
		dv := desiredVisitorConfigFromRecord(v)
		if _, dup := seenVisitorNames[dv.Name]; dup {
			return fmt.Errorf("%w: duplicate visitor name %q on server %s", ErrConflict, dv.Name, srv.Id)
		}
		seenVisitorNames[dv.Name] = struct{}{}
		if dv.FallbackTo != "" {
			if _, ok := activeVisitorIDs[dv.FallbackTo]; !ok || dv.FallbackTo == v.Id {
				return fmt.Errorf("%w: visitor %q fallback_to references unavailable visitor", ErrInvalidInput, dv.Name)
			}
		}
		if _, err := s.validateVisitorInput(ctx, srv.Id, v.Id, appliedVisitorToInput(dv), dv.Enabled); err != nil {
			return fmt.Errorf("visitor %q: %w", dv.Name, err)
		}
		if err := checkVisitorConflictsAgainst(effectiveVisitorFromApplied(v.Id, srv.Id, dv), effectiveVisitors); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) ensureUniqueServerNameForPlan(dbApp core.App, name, excludeID string, planServerSet map[string]bool) error {
	allServers, err := dbApp.FindAllRecords(collections.CollectionFRPServers)
	if err != nil {
		return err
	}
	for _, other := range allServers {
		if other.Id == excludeID {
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
		// 非本 Plan 服务器：同时校验已发布名称与期望名称（数据库唯一索引约束期望名称）。
		if strings.TrimSpace(other.GetString("name")) == name {
			return fmt.Errorf("%w: server name %q already exists", ErrConflict, name)
		}
		if ap := decodeAppliedServer(other); ap != nil && strings.TrimSpace(ap.Name) == name {
			return fmt.Errorf("%w: server name %q conflicts with published server %s", ErrConflict, name, other.Id)
		}
	}
	return nil
}

// PreviewPendingChanges 扫描全部（或指定）服务器的待发布手动 frp 变更，校验期望状态并生成待确认 Plan。
func (s *Service) PreviewPendingChanges(ctx context.Context, actor, serverID string) (*TunnelPlanPreview, error) {
	scopeID := strings.TrimSpace(serverID)
	var srvIDs []string
	if scopeID != "" {
		if _, err := s.findServerRecord(scopeID); err != nil {
			return nil, err
		}
		srvIDs = []string{scopeID}
	} else {
		col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
		if err != nil {
			return nil, err
		}
		var recs []*core.Record
		if err := s.app.RecordQuery(col).OrderBy("id ASC").All(&recs); err != nil {
			return nil, err
		}
		for _, r := range recs {
			srvIDs = append(srvIDs, r.Id)
		}
	}

	planID := "tun_" + core.GenerateDefaultRandomId()
	plan := &reconcile.Plan{
		ID:     planID,
		Source: ModuleName,
	}
	previews := make([]ServerPlanPreview, 0)
	fingerprints := make(map[string]serverFingerprints)
	affectedIDs := make([]string, 0)
	var warnings []string

	// 先筛选本次预览真正包含待发布变更的服务器集合，使跨服务器冲突校验精确对应「本次发布后的生效状态」。
	planServerSet := make(map[string]bool, len(srvIDs))
	pendingIDs := make([]string, 0, len(srvIDs))
	for _, sid := range srvIDs {
		unlock := s.lockServer(sid)
		srv, err := s.findServerRecord(sid)
		if err != nil {
			unlock()
			if errors.Is(err, ErrNotFound) && scopeID == "" {
				continue
			}
			return nil, err
		}
		proxies, err := s.listProxyRecords(sid)
		if err != nil {
			unlock()
			return nil, err
		}
		visitors, err := s.listVisitorRecords(sid)
		if err != nil {
			unlock()
			return nil, err
		}
		hasPending := countServerPendingChanges(srv, proxies, visitors) > 0
		unlock()
		if hasPending {
			planServerSet[sid] = true
			pendingIDs = append(pendingIDs, sid)
		}
	}

	for _, sid := range pendingIDs {
		unlock := s.lockServer(sid)
		srv, err := s.findServerRecord(sid)
		if err != nil {
			unlock()
			if errors.Is(err, ErrNotFound) && scopeID == "" {
				continue
			}
			return nil, err
		}
		proxies, err := s.listProxyRecords(sid)
		if err != nil {
			unlock()
			return nil, err
		}
		visitors, err := s.listVisitorRecords(sid)
		if err != nil {
			unlock()
			return nil, err
		}
		if countServerPendingChanges(srv, proxies, visitors) == 0 {
			unlock()
			continue
		}
		if err := s.validateServerDesiredState(ctx, s.app, srv, proxies, visitors, planServerSet); err != nil {
			unlock()
			return nil, err
		}

		fp := computeFingerprintsFromRecords(srv, proxies, visitors)
		change, srvPreview, srvWarns := buildServerChangeAndPreview(srv, proxies, visitors, fp)
		unlock()

		plan.Changes = append(plan.Changes, change)
		previews = append(previews, srvPreview)
		warnings = append(warnings, srvWarns...)
		fingerprints[sid] = fp
		affectedIDs = append(affectedIDs, sid)
	}

	if len(plan.Changes) == 0 {
		return &TunnelPlanPreview{
			PlanID:     planID,
			Noop:       true,
			HasChanges: false,
			Plan:       plan,
			Servers:    []ServerPlanPreview{},
		}, nil
	}

	plan.Warns = warnings
	expiresAt := time.Now().UTC().Add(tunnelPlanTTL)
	scopeKey := scopeID
	if scopeKey == "" {
		scopeKey = "all"
	}
	s.plans.Put(planID, scopeKey, strings.TrimSpace(actor), &pendingTunnelPlan{
		Plan:         plan,
		Fingerprints: fingerprints,
		ServerIDs:    affectedIDs,
		ExpiresAt:    expiresAt,
	})

	return &TunnelPlanPreview{
		PlanID:     planID,
		ExpiresAt:  expiresAt.Format(time.RFC3339),
		Noop:       false,
		HasChanges: true,
		Plan:       plan,
		Servers:    previews,
		Warnings:   warnings,
	}, nil
}

func buildServerChangeAndPreview(
	srv *core.Record,
	proxies, visitors []*core.Record,
	fp serverFingerprints,
) (reconcile.Change, ServerPlanPreview, []string) {
	desiredSrv := desiredServerConfigFromRecord(srv)
	appliedSrv := decodeAppliedServer(srv)
	srvPendingDelete := srv.GetBool("pending_delete")

	var warnings []string
	var diffItems []TunnelDiffItem

	// 构建 Before 与 After 手动状态快照（不含 owned_by != "" 的代理）。
	beforeState := &ManualServerChangeState{
		Kind:                manualServerChangeKind,
		ServerID:            srv.Id,
		Server:              appliedSrv,
		DesiredServer:       &desiredSrv,
		ServerPendingDelete: srvPendingDelete,
		Proxies:             make([]ManualProxySnapshotEntry, 0),
		Visitors:            make([]ManualVisitorSnapshotEntry, 0),
	}
	afterState := &ManualServerChangeState{
		Kind:     manualServerChangeKind,
		ServerID: srv.Id,
		Deleted:  srvPendingDelete,
		Proxies:  make([]ManualProxySnapshotEntry, 0),
		Visitors: make([]ManualVisitorSnapshotEntry, 0),
	}

	op := reconcile.OpUpdate
	if srvPendingDelete {
		op = reconcile.OpDelete
		name := desiredSrv.Name
		if appliedSrv != nil && appliedSrv.Name != "" {
			name = appliedSrv.Name
		}
		diffItems = append(diffItems, TunnelDiffItem{
			ResourceKind: "server",
			ResourceID:   srv.Id,
			Name:         name,
			Action:       "delete",
		})
	} else {
		afterSrvCopy := desiredSrv
		afterState.Server = &afterSrvCopy
		if appliedSrv == nil {
			op = reconcile.OpCreate
			diffItems = append(diffItems, TunnelDiffItem{
				ResourceKind: "server",
				ResourceID:   srv.Id,
				Name:         desiredSrv.Name,
				Action:       "create",
			})
		} else {
			fields := diffServerFields(*appliedSrv, desiredSrv)
			if len(fields) > 0 {
				diffItems = append(diffItems, TunnelDiffItem{
					ResourceKind: "server",
					ResourceID:   srv.Id,
					Name:         desiredSrv.Name,
					Action:       classifyUpdateAction(fields, appliedSrv.Enabled, desiredSrv.Enabled),
					Fields:       fields,
				})
			}
		}
		if desiredSrv.Enabled && isServerTLSMissingCA(desiredSrv.Transport, desiredSrv.TLSTrustedCA, desiredSrv.TLSInsecureSkipVerify) {
			warnings = append(warnings, fmt.Sprintf("server %q: %s", desiredSrv.Name, frpengine.ErrTLSCAUnverified.Error()))
		}
	}

	visitorNameByID := make(map[string]string, len(visitors))
	appliedVisitorNameByID := make(map[string]string, len(visitors))
	for _, v := range visitors {
		visitorNameByID[v.Id] = strings.TrimSpace(v.GetString("name"))
		if av := decodeAppliedVisitor(v); av != nil {
			appliedVisitorNameByID[v.Id] = av.Name
		}
	}

	for _, p := range proxies {
		if strings.TrimSpace(p.GetString("owned_by")) != "" {
			continue
		}
		dp := desiredProxyConfigFromRecord(p)
		ap := decodeAppliedProxy(p)
		pDel := p.GetBool("pending_delete")

		dpCopy := dp
		if ap != nil {
			beforeState.Proxies = append(beforeState.Proxies, ManualProxySnapshotEntry{
				ID:            p.Id,
				Config:        *ap,
				DesiredConfig: &dpCopy,
				PendingDelete: pDel,
			})
		} else {
			beforeState.Proxies = append(beforeState.Proxies, ManualProxySnapshotEntry{
				ID:            p.Id,
				DesiredConfig: &dpCopy,
				Unpublished:   true,
				PendingDelete: pDel,
			})
		}

		if srvPendingDelete || pDel {
			if ap != nil {
				diffItems = append(diffItems, TunnelDiffItem{
					ResourceKind: "proxy",
					ResourceID:   p.Id,
					Name:         ap.Name,
					Action:       "delete",
				})
			}
			continue
		}

		afterState.Proxies = append(afterState.Proxies, ManualProxySnapshotEntry{
			ID:     p.Id,
			Config: dp,
		})
		if ap == nil {
			diffItems = append(diffItems, TunnelDiffItem{
				ResourceKind: "proxy",
				ResourceID:   p.Id,
				Name:         dp.Name,
				Action:       "create",
			})
		} else {
			fields := diffProxyFields(*ap, dp)
			if len(fields) > 0 {
				diffItems = append(diffItems, TunnelDiffItem{
					ResourceKind: "proxy",
					ResourceID:   p.Id,
					Name:         dp.Name,
					Action:       classifyUpdateAction(fields, ap.Enabled, dp.Enabled),
					Fields:       fields,
				})
			}
		}
	}

	for _, v := range visitors {
		dv := desiredVisitorConfigFromRecord(v)
		av := decodeAppliedVisitor(v)
		vDel := v.GetBool("pending_delete")

		dvCopy := dv
		if av != nil {
			beforeState.Visitors = append(beforeState.Visitors, ManualVisitorSnapshotEntry{
				ID:             v.Id,
				Config:         *av,
				DesiredConfig:  &dvCopy,
				FallbackToName: appliedVisitorNameByID[av.FallbackTo],
				PendingDelete:  vDel,
			})
		} else {
			beforeState.Visitors = append(beforeState.Visitors, ManualVisitorSnapshotEntry{
				ID:             v.Id,
				DesiredConfig:  &dvCopy,
				FallbackToName: visitorNameByID[dv.FallbackTo],
				Unpublished:    true,
				PendingDelete:  vDel,
			})
		}

		if srvPendingDelete || vDel {
			if av != nil {
				diffItems = append(diffItems, TunnelDiffItem{
					ResourceKind: "visitor",
					ResourceID:   v.Id,
					Name:         av.Name,
					Action:       "delete",
				})
			}
			continue
		}

		afterState.Visitors = append(afterState.Visitors, ManualVisitorSnapshotEntry{
			ID:             v.Id,
			Config:         dv,
			FallbackToName: visitorNameByID[dv.FallbackTo],
		})
		if av == nil {
			diffItems = append(diffItems, TunnelDiffItem{
				ResourceKind: "visitor",
				ResourceID:   v.Id,
				Name:         dv.Name,
				Action:       "create",
			})
		} else {
			fields := diffVisitorFields(*av, dv)
			if len(fields) > 0 {
				diffItems = append(diffItems, TunnelDiffItem{
					ResourceKind: "visitor",
					ResourceID:   v.Id,
					Name:         dv.Name,
					Action:       classifyUpdateAction(fields, av.Enabled, dv.Enabled),
					Fields:       fields,
				})
			}
		}
	}

	stepPayload := &manualPlanStepPayload{
		ServerID: srv.Id,
		Expected: fp,
	}
	ch := reconcile.Change{
		Module:     ModuleName,
		Target:     serverChangeTarget(srv.Id),
		Op:         op,
		Before:     beforeState,
		After:      afterState,
		Reversible: true,
		Payload: map[string]any{
			tunnelManualPayloadKey: stepPayload,
		},
	}
	srvName := desiredSrv.Name
	if srvPendingDelete && appliedSrv != nil && appliedSrv.Name != "" {
		srvName = appliedSrv.Name
	}
	srvPreview := ServerPlanPreview{
		ServerID:   srv.Id,
		ServerName: srvName,
		Op:         op,
		Items:      diffItems,
	}
	return ch, srvPreview, warnings
}

// ApplyPendingPlan 验证待执行 Plan 的操作者、有效期与每台服务器的双指纹后，经 Reconciler Executor 执行。
func (s *Service) ApplyPendingPlan(ctx context.Context, actor, ip, planID string) (*TunnelPlanApplyResponse, error) {
	cleanID := strings.TrimSpace(planID)
	if cleanID == "" {
		return nil, ErrPlanExpired
	}
	now := time.Now().UTC()
	pending, err := s.plans.ConsumeIf(cleanID, strings.TrimSpace(actor), func(p *pendingTunnelPlan) error {
		if p == nil || now.After(p.ExpiresAt) {
			return ErrPlanExpired
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, planstore.ErrNotFound) {
			return nil, ErrPlanExpired
		}
		return nil, err
	}

	// 预先收集待删除服务器与待物理删除代理名，在整个 Plan（含回滚）完成前锁定发布态，
	// 阻止并发手动编辑与并发二次发布，并防止 owned 代理在 DB 提交到热加载间隙抢占被删代理名。
	deletingServers := make(map[string]bool)
	deletedProxyNames := make(map[string][]string)
	for _, ch := range pending.Plan.Changes {
		beforeSt, isManual, _ := decodeManualServerChangeState(ch.Before)
		if !isManual || beforeSt == nil {
			continue
		}
		sid := strings.TrimSpace(beforeSt.ServerID)
		if ch.Op == reconcile.OpDelete {
			deletingServers[sid] = true
		}
		for _, p := range beforeSt.Proxies {
			if ch.Op == reconcile.OpDelete || p.PendingDelete {
				if p.Config.Name != "" {
					deletedProxyNames[sid] = append(deletedProxyNames[sid], p.Config.Name)
				}
				if p.DesiredConfig != nil && p.DesiredConfig.Name != "" {
					deletedProxyNames[sid] = append(deletedProxyNames[sid], p.DesiredConfig.Name)
				}
			}
		}
	}
	if err := s.acquirePublishingServers(cleanID, pending.ServerIDs, deletingServers, deletedProxyNames); err != nil {
		return nil, err
	}
	defer s.releasePublishingServers(cleanID, pending.ServerIDs)

	// 执行前预检所有服务器的期望与已发布双指纹，任一漂移则立即返回 409，不启动部分写入。
	for _, sid := range pending.ServerIDs {
		unlock := s.lockServer(sid)
		curFP, fpErr := computeServerManualFingerprints(s.app, sid)
		unlock()
		if fpErr != nil {
			if errors.Is(fpErr, ErrNotFound) {
				return nil, fmt.Errorf("%w: server %s no longer exists", ErrPlanDrifted, sid)
			}
			return nil, fpErr
		}
		wantFP := pending.Fingerprints[sid]
		if curFP.Desired != wantFP.Desired || curFP.Applied != wantFP.Applied {
			return nil, fmt.Errorf("%w: server %s changed since preview", ErrPlanDrifted, sid)
		}
	}

	snapIDs := make(map[string]string, len(pending.ServerIDs))
	var snapMu sync.Mutex
	var deferredSecretsMu sync.Mutex
	var deferredSecrets []string
	for i := range pending.Plan.Changes {
		if pl, ok := pending.Plan.Changes[i].Payload[tunnelManualPayloadKey].(*manualPlanStepPayload); ok && pl != nil {
			pl.Actor = actor
			pl.IP = ip
			pl.SnapshotIDs = snapIDs
			pl.SnapshotMu = &snapMu
			pl.DeferredSecretsMu = &deferredSecretsMu
			pl.DeferredSecrets = &deferredSecrets
		}
	}

	res, execErr := s.reconciler.Execute(ctx, actor, pending.Plan)
	planSuccess := execErr == nil && res != nil && res.Success
	if planSuccess && len(deferredSecrets) > 0 {
		// 仅在整个 Plan 全部步骤成功后才执行不可逆的脱离引用密钥清理，避免后续步骤失败回滚后出现悬空密钥引用。
		s.cleanupUnreferencedSecrets(ctx, actor, ip, dedupeNonEmpty(deferredSecrets))
	}
	appliedCount := 0
	if res != nil {
		for _, st := range res.Steps {
			if st.Status == reconcile.StatusApplied {
				appliedCount++
			}
		}
	}
	resp := &TunnelPlanApplyResponse{
		PlanID:         pending.Plan.ID,
		Success:        planSuccess,
		ServersApplied: appliedCount,
		SnapshotIDs:    snapIDs,
		Result:         res,
	}
	if execErr != nil {
		return resp, execErr
	}
	return resp, nil
}

func decodeManualServerChangeState(v any) (*ManualServerChangeState, bool, error) {
	if v == nil {
		return nil, false, nil
	}
	switch st := v.(type) {
	case *ManualServerChangeState:
		if st == nil {
			return nil, false, nil
		}
		return st, true, nil
	case ManualServerChangeState:
		return &st, true, nil
	case *OwnedProxyChangeState, OwnedProxyChangeState:
		return nil, false, nil
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, false, err
		}
		var probe struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(raw, &probe); err != nil {
			return nil, false, nil
		}
		if probe.Kind != manualServerChangeKind {
			return nil, false, nil
		}
		var out ManualServerChangeState
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, true, fmt.Errorf("decode manual server change state: %w", err)
		}
		return &out, true, nil
	}
}

func (s *Service) saveServerSnapshot(ctx context.Context, actor, serverID string, content ServerSnapshotContent, appliedAt *time.Time, note string) (*snapshot.Snapshot, error) {
	if s.snapshots == nil {
		return nil, nil
	}
	content.Version = tunnelSnapshotVersion
	content.ServerID = serverID
	raw, err := json.Marshal(content)
	if err != nil {
		return nil, fmt.Errorf("marshal tunnel server snapshot: %w", err)
	}
	snap, _, err := s.snapshots.Save(ctx, snapshot.SaveInput{
		Module:    ModuleName,
		Target:    serverSnapshotTarget(serverID),
		Content:   string(raw),
		Encrypted: false,
		CreatedBy: actor,
		AppliedAt: appliedAt,
		Note:      note,
	})
	if err != nil {
		return nil, err
	}
	return snap, nil
}

func (s *Service) ensureBaselineSnapshot(ctx context.Context, actor, serverID string, before *ManualServerChangeState) {
	if s.snapshots == nil || before == nil || before.Server == nil {
		return
	}
	existing, err := s.snapshots.List(ctx, serverSnapshotTarget(serverID))
	if err != nil || len(existing) > 0 {
		return
	}
	proxies := make([]ManualProxySnapshotEntry, 0, len(before.Proxies))
	for _, p := range before.Proxies {
		if p.Unpublished {
			continue
		}
		proxies = append(proxies, ManualProxySnapshotEntry{
			ID:     p.ID,
			Config: p.Config,
		})
	}
	visitors := make([]ManualVisitorSnapshotEntry, 0, len(before.Visitors))
	for _, v := range before.Visitors {
		if v.Unpublished {
			continue
		}
		visitors = append(visitors, ManualVisitorSnapshotEntry{
			ID:             v.ID,
			Config:         v.Config,
			FallbackToName: v.FallbackToName,
		})
	}
	if _, err := s.saveServerSnapshot(ctx, actor, serverID, ServerSnapshotContent{
		Server:   before.Server,
		Proxies:  proxies,
		Visitors: visitors,
	}, nil, "pre-apply baseline"); err != nil && s.logger != nil {
		s.logger.Warn("save pre-apply tunnel baseline snapshot failed", "server_id", serverID, "error", err)
	}
}

func collectManualStateSecretIDs(st *ManualServerChangeState) []string {
	if st == nil {
		return nil
	}
	var ids []string
	if st.Server != nil {
		ids = append(ids, st.Server.AuthSecret, st.Server.TLSClientKey)
	}
	for _, p := range st.Proxies {
		if p.Unpublished {
			continue
		}
		ids = append(ids, p.Config.SecretKey, p.Config.HTTPPassword, p.Config.PluginPassword, p.Config.PluginTLSKey)
	}
	for _, v := range st.Visitors {
		if v.Unpublished {
			continue
		}
		ids = append(ids, v.Config.SecretKey)
	}
	return dedupeNonEmpty(ids)
}

func (s *Service) applyManualServerChange(ctx context.Context, c reconcile.Change, before, after *ManualServerChangeState) error {
	if after == nil || strings.TrimSpace(after.ServerID) == "" {
		return fmt.Errorf("%w: missing manual server change after state", ErrInvalidInput)
	}
	serverID := strings.TrimSpace(after.ServerID)
	payload, _ := c.Payload[tunnelManualPayloadKey].(*manualPlanStepPayload)
	actor := SystemActorTunnel
	ip := ""
	if payload != nil {
		if strings.TrimSpace(payload.Actor) != "" {
			actor = payload.Actor
		}
		ip = payload.IP
	}

	if hook := s.getBeforeManualApplyLockHook(); hook != nil {
		hook(serverID)
	}

	if after.Deleted {
		return s.applyManualServerDelete(ctx, actor, ip, serverID, before, after, payload)
	}
	return s.applyManualServerUpsert(ctx, actor, ip, serverID, before, after, payload)
}

func (s *Service) applyManualServerDelete(
	ctx context.Context,
	actor, ip, serverID string,
	before, after *ManualServerChangeState,
	payload *manualPlanStepPayload,
) error {
	unlock := s.lockServer(serverID)
	srv, err := s.findServerRecord(serverID)
	if err != nil {
		unlock()
		return err
	}
	proxies, err := s.listProxyRecords(serverID)
	if err != nil {
		unlock()
		return err
	}
	visitors, err := s.listVisitorRecords(serverID)
	if err != nil {
		unlock()
		return err
	}
	if payload != nil {
		curFP := computeFingerprintsFromRecords(srv, proxies, visitors)
		if curFP.Desired != payload.Expected.Desired || curFP.Applied != payload.Expected.Applied {
			unlock()
			return fmt.Errorf("%w: server %s changed before apply", ErrPlanDrifted, serverID)
		}
		payload.mu.Lock()
		payload.WasRunning = s.engine.IsRunning(serverID)
		payload.WasSupervised = s.engine.IsSupervised(serverID)
		payload.PrevResolvedIPs = decodeStringSlice(srv, "resolved_ips")
		payload.mu.Unlock()
	}
	if err := s.checkServerDeleteAllowed(ctx, serverID, proxies); err != nil {
		unlock()
		return err
	}
	unlock()

	if stopErr := s.engine.Stop(serverID); stopErr != nil {
		return fmt.Errorf("stop frpc before deleting server %s: %w", serverID, stopErr)
	}

	unlock = s.lockServer(serverID)
	srv, err = s.findServerRecord(serverID)
	if err != nil {
		unlock()
		return err
	}
	proxies, err = s.listProxyRecords(serverID)
	if err != nil {
		unlock()
		return err
	}
	visitors, err = s.listVisitorRecords(serverID)
	if err != nil {
		unlock()
		return err
	}
	if payload != nil {
		curFP := computeFingerprintsFromRecords(srv, proxies, visitors)
		if curFP.Desired != payload.Expected.Desired || curFP.Applied != payload.Expected.Applied {
			unlock()
			return fmt.Errorf("%w: server %s changed while stopping", ErrPlanDrifted, serverID)
		}
	}
	if err := s.checkServerDeleteAllowed(ctx, serverID, proxies); err != nil {
		unlock()
		return err
	}
	if s.engine.IsRunning(serverID) || s.engine.IsSupervised(serverID) {
		unlock()
		return fmt.Errorf("%w: frpc was restarted concurrently", ErrConflict)
	}

	s.ensureBaselineSnapshot(ctx, actor, serverID, before)
	prevIPs := decodeStringSlice(srv, "resolved_ips")
	serverName := srv.GetString("name")
	secretIDs := dedupeNonEmpty(append(collectServerSecretIDs(srv, proxies, visitors), collectManualStateSecretIDs(before)...))

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		for _, v := range visitors {
			if err := txApp.Delete(v); err != nil {
				return err
			}
		}
		for _, p := range proxies {
			if err := txApp.Delete(p); err != nil {
				return err
			}
		}
		return txApp.Delete(srv)
	}); err != nil {
		unlock()
		return fmt.Errorf("delete frp server %s in apply: %w", serverID, err)
	}

	if payload != nil {
		payload.mu.Lock()
		payload.DBCommitted = true
		payload.mu.Unlock()
	}
	s.clearLastTargetIP(serverID)
	if s.mihomoManaged != nil {
		if _, err := s.mihomoManaged.OwnerSync(ctx, SystemActorTunnel, ownerKeyForServer(serverID), nil); err != nil {
			s.logger.Warn("clear mihomo TUN exclude for deleted frp server failed", "server_id", serverID, "error", err)
		}
	}
	unlock()

	if hook := s.getAfterManualApplyDBHook(); hook != nil {
		hook(serverID)
	}
	if hook := s.getBeforeManualApplyReloadHook(); hook != nil {
		if hookErr := hook(serverID); hookErr != nil {
			return hookErr
		}
	}

	_ = s.engine.Stop(serverID)
	if cleanErr := s.engine.CleanupServerDir(serverID); cleanErr != nil {
		s.logger.Warn("cleanup frpc certificate directory for deleted server failed", "server_id", serverID, "error", cleanErr)
	}
	s.engine.MarkServerDeleted(serverID)
	if len(prevIPs) > 0 {
		s.handoffSharedIPs(ctx, serverID, prevIPs)
	}
	if len(secretIDs) > 0 {
		if payload != nil && payload.DeferredSecrets != nil && payload.DeferredSecretsMu != nil {
			payload.DeferredSecretsMu.Lock()
			*payload.DeferredSecrets = append(*payload.DeferredSecrets, secretIDs...)
			payload.DeferredSecretsMu.Unlock()
		} else {
			s.cleanupUnreferencedSecrets(ctx, actor, ip, secretIDs)
		}
	}

	appliedNow := time.Now().UTC()
	if snap, snapErr := s.saveServerSnapshot(ctx, actor, serverID, ServerSnapshotContent{
		Server:   nil,
		Proxies:  []ManualProxySnapshotEntry{},
		Visitors: []ManualVisitorSnapshotEntry{},
	}, &appliedNow, fmt.Sprintf("deleted server %s", serverName)); snapErr == nil && snap != nil {
		reconcile.SetStepDetail(ctx, "snapshot_id", snap.ID)
		if payload != nil && payload.SnapshotIDs != nil && payload.SnapshotMu != nil {
			payload.SnapshotMu.Lock()
			payload.SnapshotIDs[serverID] = snap.ID
			payload.SnapshotMu.Unlock()
		}
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.plan.apply_server",
		Target: serverID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":    serverName,
			"op":      reconcile.OpDelete,
			"proxies": len(proxies),
		},
		IP: ip,
	})
	return nil
}

func (s *Service) applyManualServerUpsert(
	ctx context.Context,
	actor, ip, serverID string,
	before, after *ManualServerChangeState,
	payload *manualPlanStepPayload,
) error {
	if after.Server == nil {
		return fmt.Errorf("%w: missing server config in apply", ErrInvalidInput)
	}

	unlock := s.lockServer(serverID)
	srv, err := s.findServerRecord(serverID)
	if err != nil {
		unlock()
		return err
	}
	proxies, err := s.listProxyRecords(serverID)
	if err != nil {
		unlock()
		return err
	}
	visitors, err := s.listVisitorRecords(serverID)
	if err != nil {
		unlock()
		return err
	}
	if payload != nil {
		curFP := computeFingerprintsFromRecords(srv, proxies, visitors)
		if curFP.Desired != payload.Expected.Desired || curFP.Applied != payload.Expected.Applied {
			unlock()
			return fmt.Errorf("%w: server %s changed before apply", ErrPlanDrifted, serverID)
		}
	}
	if err := s.validateServerDesiredState(ctx, s.app, srv, proxies, visitors, map[string]bool{serverID: true}); err != nil {
		unlock()
		return err
	}

	wasRunning := s.engine.IsRunning(serverID)
	wasSupervised := s.engine.IsSupervised(serverID)
	prevAppliedSrv := decodeAppliedServer(srv)
	prevEnabled := prevAppliedSrv != nil && prevAppliedSrv.Enabled
	prevAutoStart := prevAppliedSrv != nil && prevAppliedSrv.AutoStart
	prevAddr := ""
	if prevAppliedSrv != nil {
		prevAddr = strings.TrimSpace(prevAppliedSrv.ServerAddr)
	}
	prevIPs := decodeStringSlice(srv, "resolved_ips")
	prevStatus := srv.GetString("status")
	desiredSrv := desiredServerConfigFromRecord(srv)
	addrChanged := !strings.EqualFold(prevAddr, desiredSrv.ServerAddr)

	if payload != nil {
		payload.mu.Lock()
		payload.WasRunning = wasRunning
		payload.WasSupervised = wasSupervised
		payload.PrevResolvedIPs = append([]string(nil), prevIPs...)
		payload.mu.Unlock()
	}

	s.ensureBaselineSnapshot(ctx, actor, serverID, before)
	beforeSecrets := collectManualStateSecretIDs(before)

	var snapshotProxies []ManualProxySnapshotEntry
	var snapshotVisitors []ManualVisitorSnapshotEntry
	visitorNameByID := make(map[string]string, len(visitors))
	for _, v := range visitors {
		if !v.GetBool("pending_delete") {
			visitorNameByID[v.Id] = strings.TrimSpace(v.GetString("name"))
		}
	}

	// 单事务原子写入该服务器全部手动行的 applied 并物理删除 pending_delete 行（绝不触碰 owned 代理）。
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		// 先物理删除待删除行，避免后续冲突复检受已删行干扰。
		for _, v := range visitors {
			if v.GetBool("pending_delete") {
				if err := txApp.Delete(v); err != nil {
					return err
				}
			}
		}
		for _, p := range proxies {
			if strings.TrimSpace(p.GetString("owned_by")) != "" {
				continue
			}
			if p.GetBool("pending_delete") {
				if err := txApp.Delete(p); err != nil {
					return err
				}
			}
		}

		srvCols := map[string]any{
			"applied":        canonicalJSONString(desiredSrv),
			"pending_delete": false,
		}
		if addrChanged {
			srvCols["resolved_ips"] = "[]"
			srvCols["resolved_at"] = ""
		}
		if err := updateServerColsTx(txApp, serverID, srvCols); err != nil {
			return err
		}

		for _, p := range proxies {
			if strings.TrimSpace(p.GetString("owned_by")) != "" || p.GetBool("pending_delete") {
				continue
			}
			dp := desiredProxyConfigFromRecord(p)
			pCols := map[string]any{
				"applied":        canonicalJSONString(dp),
				"pending_delete": false,
			}
			if !dp.Enabled {
				pCols["boot_status"] = "offline"
				pCols["last_error"] = ""
			}
			if err := updateProxyColsTx(txApp, p.Id, pCols); err != nil {
				return err
			}
			snapshotProxies = append(snapshotProxies, ManualProxySnapshotEntry{
				ID:     p.Id,
				Config: dp,
			})
		}

		for _, v := range visitors {
			if v.GetBool("pending_delete") {
				continue
			}
			dv := desiredVisitorConfigFromRecord(v)
			if err := applyVisitorColsTx(txApp, v.Id, map[string]any{
				"applied":        canonicalJSONString(dv),
				"pending_delete": false,
			}); err != nil {
				return err
			}
			snapshotVisitors = append(snapshotVisitors, ManualVisitorSnapshotEntry{
				ID:             v.Id,
				Config:         dv,
				FallbackToName: visitorNameByID[dv.FallbackTo],
			})
		}
		return nil
	}); err != nil {
		unlock()
		return fmt.Errorf("apply frp server %s changes in transaction: %w", serverID, err)
	}

	if payload != nil {
		payload.mu.Lock()
		payload.DBCommitted = true
		payload.mu.Unlock()
	}

	var droppedForHandoff []string
	if !desiredSrv.Enabled {
		if prevEnabled || len(prevIPs) > 0 {
			droppedForHandoff = s.syncServerTUNExcludeOwnedLocked(ctx, serverID, desiredSrv.Name, desiredSrv.ServerAddr, false, nil, prevIPs)
		}
	}
	unlock()

	if hook := s.getAfterManualApplyDBHook(); hook != nil {
		hook(serverID)
	}
	if hook := s.getBeforeManualApplyReloadHook(); hook != nil {
		if hookErr := hook(serverID); hookErr != nil {
			return hookErr
		}
	}

	// 锁外同步运行时引擎、DNS 解析与 TUN 排除。
	if !desiredSrv.Enabled {
		_ = s.engine.Stop(serverID)
		s.clearLastTargetIP(serverID)
		if len(droppedForHandoff) > 0 {
			s.handoffSharedIPs(ctx, serverID, droppedForHandoff)
		}
	} else {
		if !desiredSrv.AutoStart {
			s.engine.CancelSupervision(serverID)
		} else if wasRunning || (!prevAutoStart && prevStatus == string(frpengine.ServerStateError)) {
			s.engine.EnsureSupervised(serverID)
		}
		if addrChanged {
			s.clearLastTargetIP(serverID)
		}
		switch {
		case addrChanged || !prevEnabled || len(prevIPs) == 0:
			resErr := s.refreshSingleServerByID(ctx, serverID, prevIPs)
			if resErr != nil && addrChanged {
				u2 := s.lockServer(serverID)
				var dropped []string
				if cur, cerr := s.app.FindRecordById(collections.CollectionFRPServers, serverID); cerr == nil {
					if curApplied := decodeAppliedServer(cur); curApplied != nil && strings.EqualFold(curApplied.ServerAddr, desiredSrv.ServerAddr) {
						dropped = s.syncServerTUNExcludeOwnedLocked(ctx, serverID, curApplied.Name, desiredSrv.ServerAddr, false, nil, prevIPs)
					}
				}
				u2()
				if len(dropped) > 0 {
					s.handoffSharedIPs(ctx, serverID, dropped)
				}
				if desiredSrv.AutoStart && (wasRunning || wasSupervised) {
					_ = s.engine.StopInstance(serverID)
					u3 := s.lockServer(serverID)
					if cur, cerr := s.app.FindRecordById(collections.CollectionFRPServers, serverID); cerr == nil {
						if curApplied := decodeAppliedServer(cur); curApplied != nil &&
							strings.EqualFold(curApplied.ServerAddr, desiredSrv.ServerAddr) &&
							!s.engine.IsRunning(serverID) {
							s.OnServerState(serverID, frpengine.ServerStateError, "", resErr.Error())
						}
					}
					u3()
					s.engine.EnsureSupervised(serverID)
				} else {
					_ = s.engine.Stop(serverID)
				}
			} else if resErr == nil {
				if s.engine.IsRunning(serverID) {
					if err := s.engine.Reconcile(serverID); err != nil {
						return fmt.Errorf("reload running frpc %s: %w", serverID, err)
					}
				} else if s.engine.IsSupervised(serverID) {
					s.engine.WakeSupervisor(serverID)
				}
			}
		default:
			if s.engine.IsRunning(serverID) {
				if err := s.engine.Reconcile(serverID); err != nil {
					return fmt.Errorf("reload running frpc %s: %w", serverID, err)
				}
			} else if s.engine.IsSupervised(serverID) {
				s.engine.WakeSupervisor(serverID)
			}
		}
	}

	// 清理已解除引用的旧密钥（FindSecretReferences 同时覆盖期望与 applied，确保被引用的密钥安全保留）。
	afterSecrets := toStringSet(collectManualStateSecretIDs(after))
	var detached []string
	for _, oldID := range beforeSecrets {
		if _, kept := afterSecrets[oldID]; !kept {
			detached = append(detached, oldID)
		}
	}
	if len(detached) > 0 {
		if payload != nil && payload.DeferredSecrets != nil && payload.DeferredSecretsMu != nil {
			payload.DeferredSecretsMu.Lock()
			*payload.DeferredSecrets = append(*payload.DeferredSecrets, detached...)
			payload.DeferredSecretsMu.Unlock()
		} else {
			s.cleanupUnreferencedSecrets(ctx, actor, ip, detached)
		}
	}

	appliedNow := time.Now().UTC()
	desiredSrvCopy := desiredSrv
	if snap, snapErr := s.saveServerSnapshot(ctx, actor, serverID, ServerSnapshotContent{
		Server:   &desiredSrvCopy,
		Proxies:  snapshotProxies,
		Visitors: snapshotVisitors,
	}, &appliedNow, fmt.Sprintf("applied (%d proxies, %d visitors)", len(snapshotProxies), len(snapshotVisitors))); snapErr == nil && snap != nil {
		reconcile.SetStepDetail(ctx, "snapshot_id", snap.ID)
		if payload != nil && payload.SnapshotIDs != nil && payload.SnapshotMu != nil {
			payload.SnapshotMu.Lock()
			payload.SnapshotIDs[serverID] = snap.ID
			payload.SnapshotMu.Unlock()
		}
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.plan.apply_server",
		Target: serverID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":     desiredSrv.Name,
			"enabled":  desiredSrv.Enabled,
			"proxies":  len(snapshotProxies),
			"visitors": len(snapshotVisitors),
		},
		IP: ip,
	})
	return nil
}

func (s *Service) revertManualServerChange(ctx context.Context, c reconcile.Change, before *ManualServerChangeState) error {
	if before == nil || strings.TrimSpace(before.ServerID) == "" {
		return nil
	}
	payload, _ := c.Payload[tunnelManualPayloadKey].(*manualPlanStepPayload)
	if payload != nil {
		payload.mu.Lock()
		committed := payload.DBCommitted
		payload.mu.Unlock()
		if !committed {
			return nil
		}
	}

	serverID := strings.TrimSpace(before.ServerID)
	actor := SystemActorTunnel
	ip := ""
	wasRunning := false
	wasSupervised := false
	var prevResolvedIPs []string
	if payload != nil {
		if strings.TrimSpace(payload.Actor) != "" {
			actor = payload.Actor
		}
		ip = payload.IP
		payload.mu.Lock()
		wasRunning = payload.WasRunning
		wasSupervised = payload.WasSupervised
		prevResolvedIPs = append([]string(nil), payload.PrevResolvedIPs...)
		payload.mu.Unlock()
	}

	unlock := s.lockServer(serverID)
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		// 1. 恢复 frp_servers 记录（如 Apply 删除了服务器则按原 ID 重建）。
		_, findErr := txApp.FindRecordById(collections.CollectionFRPServers, serverID)
		appliedSrvJSON := ""
		if before.Server != nil {
			appliedSrvJSON = canonicalJSONString(normalizeAppliedServer(*before.Server))
		}
		if findErr != nil {
			srvCol, colErr := txApp.FindCollectionByNameOrId(collections.CollectionFRPServers)
			if colErr != nil {
				return colErr
			}
			srvRec := core.NewRecord(srvCol)
			srvRec.Id = serverID
			desired := before.DesiredServer
			if desired == nil {
				desired = before.Server
			}
			if desired == nil {
				return errors.New("cannot restore deleted frp server: missing server state")
			}
			normDesired := normalizeAppliedServer(*desired)
			applyServerFields(srvRec, appliedServerToInput(normDesired), normDesired.Enabled, normDesired.AutoStart)
			srvRec.Set("status", string(frpengine.ServerStateStopped))
			srvRec.Set("last_error", "")
			srvRec.Set("resolved_ips", mustJSON(prevResolvedIPs))
			srvRec.Set("resolved_at", "")
			srvRec.Set("bound_local_ip", "")
			srvRec.Set("applied", appliedSrvJSON)
			srvRec.Set("pending_delete", before.ServerPendingDelete)
			if err := txApp.Save(srvRec); err != nil {
				return fmt.Errorf("recreate frp server %s during revert: %w", serverID, err)
			}
		} else {
			cols := map[string]any{
				"applied":        appliedSrvJSON,
				"pending_delete": before.ServerPendingDelete,
			}
			if len(prevResolvedIPs) > 0 {
				cols["resolved_ips"] = mustJSON(prevResolvedIPs)
			}
			if err := updateServerColsTx(txApp, serverID, cols); err != nil {
				return fmt.Errorf("restore frp server %s applied during revert: %w", serverID, err)
			}
		}

		// 2. 恢复手动代理（不触碰任何 owned_by != "" 代理）。
		pxyCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPProxies)
		if err != nil {
			return err
		}
		for _, entry := range before.Proxies {
			appliedJSON := ""
			if !entry.Unpublished {
				appliedJSON = canonicalJSONString(normalizeAppliedProxy(entry.Config))
			}
			existing, fErr := txApp.FindRecordById(collections.CollectionFRPProxies, entry.ID)
			if fErr != nil {
				rec := core.NewRecord(pxyCol)
				rec.Id = entry.ID
				rec.Set("server", serverID)
				desired := entry.Config
				if entry.DesiredConfig != nil {
					desired = *entry.DesiredConfig
				}
				norm := normalizeAppliedProxy(desired)
				applyProxyFields(rec, appliedProxyToInput(norm), norm.Enabled)
				rec.Set("boot_status", "offline")
				rec.Set("last_error", "")
				rec.Set("owned_by", "")
				rec.Set("applied", appliedJSON)
				rec.Set("pending_delete", entry.PendingDelete)
				if err := txApp.Save(rec); err != nil {
					return fmt.Errorf("recreate frp proxy %s during revert: %w", entry.ID, err)
				}
			} else if strings.TrimSpace(existing.GetString("owned_by")) == "" {
				if err := updateProxyColsTx(txApp, existing.Id, map[string]any{
					"applied":        appliedJSON,
					"pending_delete": entry.PendingDelete,
				}); err != nil {
					return fmt.Errorf("restore frp proxy %s applied during revert: %w", entry.ID, err)
				}
			}
		}

		// 3. 恢复访问者（先不含 fallback_to 写入，再回填，避免重建多条互相引用的访问者时外键顺序冲突）。
		visCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
		if err != nil {
			return err
		}
		var restoreFallbacks []struct {
			id         string
			fallbackTo string
		}
		for _, entry := range before.Visitors {
			appliedJSON := ""
			if !entry.Unpublished {
				appliedJSON = canonicalJSONString(normalizeAppliedVisitor(entry.Config))
			}
			existing, fErr := txApp.FindRecordById(collections.CollectionFRPVisitors, entry.ID)
			if fErr != nil {
				rec := core.NewRecord(visCol)
				rec.Id = entry.ID
				rec.Set("server", serverID)
				desired := entry.Config
				if entry.DesiredConfig != nil {
					desired = *entry.DesiredConfig
				}
				norm := normalizeAppliedVisitor(desired)
				origFB := norm.FallbackTo
				norm.FallbackTo = ""
				applyVisitorFields(rec, appliedVisitorToInput(norm), norm.Enabled)
				rec.Set("applied", appliedJSON)
				rec.Set("pending_delete", entry.PendingDelete)
				if err := txApp.Save(rec); err != nil {
					return fmt.Errorf("recreate frp visitor %s during revert: %w", entry.ID, err)
				}
				if origFB != "" {
					restoreFallbacks = append(restoreFallbacks, struct {
						id         string
						fallbackTo string
					}{id: entry.ID, fallbackTo: origFB})
				}
			} else {
				if err := applyVisitorColsTx(txApp, existing.Id, map[string]any{
					"applied":        appliedJSON,
					"pending_delete": entry.PendingDelete,
				}); err != nil {
					return fmt.Errorf("restore frp visitor %s applied during revert: %w", entry.ID, err)
				}
			}
		}
		for _, fb := range restoreFallbacks {
			if err := applyVisitorColsTx(txApp, fb.id, map[string]any{"fallback_to": fb.fallbackTo}); err != nil {
				return fmt.Errorf("restore frp visitor %s fallback_to during revert: %w", fb.id, err)
			}
		}
		return nil
	}); err != nil {
		unlock()
		return err
	}

	if before.Server == nil || !before.Server.Enabled {
		_ = s.syncServerTUNExcludeOwnedLocked(ctx, serverID, "", "", false, nil, nil)
	} else if len(prevResolvedIPs) > 0 {
		_ = s.syncServerTUNExcludeOwnedLocked(ctx, serverID, before.Server.Name, before.Server.ServerAddr, true, prevResolvedIPs, nil)
	}
	unlock()

	// 锁外将 frpc 引擎恢复至 Before 状态。
	if before.Server == nil || !before.Server.Enabled {
		_ = s.engine.Stop(serverID)
		s.clearLastTargetIP(serverID)
	} else {
		if s.engine.IsRunning(serverID) {
			if err := s.engine.Reconcile(serverID); err != nil {
				return fmt.Errorf("reconcile frpc %s back to before state: %w", serverID, err)
			}
		} else if wasRunning {
			if err := s.engine.Start(serverID); err != nil {
				return fmt.Errorf("restart frpc %s during revert: %w", serverID, err)
			}
		}
		if wasSupervised && before.Server.AutoStart {
			s.engine.EnsureSupervised(serverID)
		}
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.plan.revert_server",
		Target: serverID,
		Result: audit.ResultOK,
		IP:     ip,
	})
	return nil
}

// -----------------------------------------------------------------------------
// 放弃待发布变更
// -----------------------------------------------------------------------------

// DiscardPendingChanges 放弃全部（或指定服务器）的手动待发布变更：
//   - applied 为空的未发布行直接物理删除；
//   - 已发布行恢复为 applied，并清除 pending_delete；
//   - owned_by 非空的代理不受影响。
func (s *Service) DiscardPendingChanges(ctx context.Context, actor, ip, serverID string) (*DiscardPendingResult, error) {
	scopeID := strings.TrimSpace(serverID)
	var srvIDs []string
	if scopeID != "" {
		if _, err := s.findServerRecord(scopeID); err != nil {
			return nil, err
		}
		srvIDs = []string{scopeID}
	} else {
		col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
		if err != nil {
			return nil, err
		}
		var recs []*core.Record
		if err := s.app.RecordQuery(col).OrderBy("id ASC").All(&recs); err != nil {
			return nil, err
		}
		for _, r := range recs {
			srvIDs = append(srvIDs, r.Id)
		}
	}

	out := &DiscardPendingResult{}
	var orphanSecrets []string

	for _, sid := range srvIDs {
		unlock := s.lockServer(sid)
		if err := s.ensureServerNotPublishing(sid); err != nil {
			unlock()
			return nil, err
		}
		srv, err := s.findServerRecord(sid)
		if err != nil {
			unlock()
			if errors.Is(err, ErrNotFound) && scopeID == "" {
				continue
			}
			return nil, err
		}
		proxies, err := s.listProxyRecords(sid)
		if err != nil {
			unlock()
			return nil, err
		}
		visitors, err := s.listVisitorRecords(sid)
		if err != nil {
			unlock()
			return nil, err
		}
		if countServerPendingChanges(srv, proxies, visitors) == 0 {
			unlock()
			continue
		}

		appliedSrv := decodeAppliedServer(srv)
		if appliedSrv == nil {
			// 未发布服务器：直接删除服务器及全部未发布子行。
			if err := s.checkServerDeleteAllowed(ctx, sid, proxies); err != nil {
				unlock()
				return nil, err
			}
			orphanSecrets = append(orphanSecrets, collectServerSecretIDs(srv, proxies, visitors)...)
			if err := s.app.RunInTransaction(func(txApp core.App) error {
				for _, v := range visitors {
					if err := txApp.Delete(v); err != nil {
						return err
					}
					out.DeletedItems++
				}
				for _, p := range proxies {
					if err := txApp.Delete(p); err != nil {
						return err
					}
					out.DeletedItems++
				}
				if err := txApp.Delete(srv); err != nil {
					return err
				}
				out.DeletedItems++
				return nil
			}); err != nil {
				unlock()
				return nil, fmt.Errorf("discard unpublished server %s: %w", sid, err)
			}
			out.DiscardedServers++
			unlock()
			continue
		}

		// 已发布服务器：先删除未发布的代理/访问者，再按两阶段安全重命名将已发布行恢复为 applied。
		if err := s.app.RunInTransaction(func(txApp core.App) error {
			// 1. 删除未发布行（applied 为空）。
			var restoreProxies []*core.Record
			for _, p := range proxies {
				if strings.TrimSpace(p.GetString("owned_by")) != "" {
					continue
				}
				if decodeAppliedProxy(p) == nil {
					orphanSecrets = append(orphanSecrets, proxySecretIDs(p)...)
					if err := txApp.Delete(p); err != nil {
						return err
					}
					out.DeletedItems++
				} else if proxyPendingAction(p) != PendingActionNone {
					restoreProxies = append(restoreProxies, p)
				}
			}
			var restoreVisitors []*core.Record
			for _, v := range visitors {
				if decodeAppliedVisitor(v) == nil {
					if sec := strings.TrimSpace(v.GetString("secret_key")); sec != "" {
						orphanSecrets = append(orphanSecrets, sec)
					}
					if err := txApp.Delete(v); err != nil {
						return err
					}
					out.DeletedItems++
				} else if visitorPendingAction(v) != PendingActionNone {
					restoreVisitors = append(restoreVisitors, v)
				}
			}

			// 2. 恢复服务器期望字段与 pending_delete。
			if serverPendingAction(srv) != PendingActionNone {
				orphanSecrets = append(orphanSecrets, srv.GetString("auth_secret"), srv.GetString("tls_client_key"))
				cols := serverConfigCols(appliedServerToInput(*appliedSrv), appliedSrv.Enabled, appliedSrv.AutoStart, false)
				cols["pending_delete"] = false
				if err := updateServerColsTx(txApp, srv.Id, cols); err != nil {
					return err
				}
				out.RestoredItems++
			}

			// 3. 两阶段重命名避免同服务器内多个代理互换名称时触发唯一索引冲突。
			for _, p := range restoreProxies {
				ap := decodeAppliedProxy(p)
				if ap != nil && strings.TrimSpace(p.GetString("name")) != ap.Name {
					if err := updateProxyColsTx(txApp, p.Id, map[string]any{"name": tempRestoreNamePrefix + p.Id}); err != nil {
						return err
					}
				}
			}
			for _, p := range restoreProxies {
				ap := decodeAppliedProxy(p)
				if ap == nil {
					continue
				}
				orphanSecrets = append(orphanSecrets, proxySecretIDs(p)...)
				cols := proxyConfigCols(appliedProxyToInput(*ap), ap.Enabled)
				cols["pending_delete"] = false
				if err := updateProxyColsTx(txApp, p.Id, cols); err != nil {
					return err
				}
				out.RestoredItems++
			}

			// 4. 两阶段重命名恢复访问者。
			for _, v := range restoreVisitors {
				av := decodeAppliedVisitor(v)
				if av != nil && strings.TrimSpace(v.GetString("name")) != av.Name {
					if err := applyVisitorColsTx(txApp, v.Id, map[string]any{"name": tempRestoreNamePrefix + v.Id}); err != nil {
						return err
					}
				}
			}
			for _, v := range restoreVisitors {
				av := decodeAppliedVisitor(v)
				if av == nil {
					continue
				}
				if sec := strings.TrimSpace(v.GetString("secret_key")); sec != "" {
					orphanSecrets = append(orphanSecrets, sec)
				}
				cols := visitorConfigCols(*av)
				cols["pending_delete"] = false
				if err := applyVisitorColsTx(txApp, v.Id, cols); err != nil {
					return err
				}
				out.RestoredItems++
			}
			return nil
		}); err != nil {
			unlock()
			return nil, fmt.Errorf("discard pending changes for server %s: %w", sid, err)
		}

		out.DiscardedServers++
		unlock()
	}

	if len(orphanSecrets) > 0 {
		s.cleanupUnreferencedSecrets(ctx, actor, ip, orphanSecrets)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.pending.discard",
		Target: scopeID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"discarded_servers": out.DiscardedServers,
			"deleted_items":     out.DeletedItems,
			"restored_items":    out.RestoredItems,
		},
		IP: ip,
	})
	return out, nil
}

// -----------------------------------------------------------------------------
// 服务器快照列表与回滚（载入期望配置，再走常规预览与应用）
// -----------------------------------------------------------------------------

// ListServerSnapshots 列出指定服务器的配置快照摘要（按最新倒序，不含任何明文凭据）。
func (s *Service) ListServerSnapshots(ctx context.Context, serverID string) ([]ServerSnapshotSummary, error) {
	cleanID := strings.TrimSpace(serverID)
	if _, err := s.findServerRecord(cleanID); err != nil {
		return nil, err
	}
	if s.snapshots == nil {
		return []ServerSnapshotSummary{}, nil
	}
	snaps, err := s.snapshots.List(ctx, serverSnapshotTarget(cleanID))
	if err != nil {
		return nil, err
	}
	out := make([]ServerSnapshotSummary, 0, len(snaps))
	for _, sn := range snaps {
		if sn.Module != ModuleName {
			continue
		}
		summary := ServerSnapshotSummary{
			ID:          sn.ID,
			Target:      sn.Target,
			ContentHash: sn.ContentHash,
			Parent:      sn.Parent,
			CreatedBy:   sn.CreatedBy,
			Note:        sn.Note,
			Created:     sn.Created.UTC().Format(time.RFC3339),
		}
		if sn.AppliedAt != nil && !sn.AppliedAt.IsZero() {
			summary.AppliedAt = sn.AppliedAt.UTC().Format(time.RFC3339)
		}
		var content ServerSnapshotContent
		if err := json.Unmarshal([]byte(sn.Content), &content); err == nil {
			if content.Server != nil {
				summary.ServerName = content.Server.Name
			} else {
				summary.Deleted = true
			}
			summary.ProxyCount = len(content.Proxies)
			summary.VisitorCount = len(content.Visitors)
		}
		out = append(out, summary)
	}
	return out, nil
}

// RollbackServerFromSnapshot 将选中快照载入该服务器手动行的期望配置（不动 applied，不动 owned 行），
// 之后用户按常规流程预览并应用。若快照中的名称或域名与现有 owned 行冲突则拒绝回滚。
func (s *Service) RollbackServerFromSnapshot(ctx context.Context, actor, ip, serverID, snapshotID string) (*RollbackServerResult, error) {
	cleanSrvID := strings.TrimSpace(serverID)
	cleanSnapID := strings.TrimSpace(snapshotID)
	if cleanSrvID == "" || cleanSnapID == "" {
		return nil, fmt.Errorf("%w: server_id and snapshot_id are required", ErrInvalidInput)
	}
	if s.snapshots == nil {
		return nil, errors.New("snapshot store unavailable")
	}

	snap, err := s.snapshots.Get(ctx, cleanSnapID)
	if err != nil {
		if errors.Is(err, snapshot.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if snap.Module != ModuleName || snap.Target != serverSnapshotTarget(cleanSrvID) {
		return nil, ErrNotFound
	}
	var content ServerSnapshotContent
	if err := json.Unmarshal([]byte(snap.Content), &content); err != nil {
		return nil, fmt.Errorf("parse tunnel server snapshot %s: %w", cleanSnapID, err)
	}
	if content.Server == nil {
		return nil, fmt.Errorf("%w: cannot roll back to a server deletion snapshot", ErrInvalidInput)
	}

	targetSrv := normalizeAppliedServer(*content.Server)
	// 先校验快照引用的全部密钥仍存在且作用域合法。
	if _, err := s.validateServerInput(ctx, appliedServerToInput(targetSrv), targetSrv.Enabled); err != nil {
		return nil, fmt.Errorf("snapshot server config invalid: %w", err)
	}
	normProxies := make([]ManualProxySnapshotEntry, 0, len(content.Proxies))
	for _, entry := range content.Proxies {
		np := normalizeAppliedProxy(entry.Config)
		if _, err := s.validateProxyInput(ctx, appliedProxyToInput(np), np.Enabled); err != nil {
			return nil, fmt.Errorf("snapshot proxy %q invalid: %w", np.Name, err)
		}
		normProxies = append(normProxies, ManualProxySnapshotEntry{ID: entry.ID, Config: np})
	}
	normVisitors := make([]ManualVisitorSnapshotEntry, 0, len(content.Visitors))
	for _, entry := range content.Visitors {
		nv := normalizeAppliedVisitor(entry.Config)
		if _, err := s.validateVisitorInput(ctx, "", "", appliedVisitorToInput(nv), nv.Enabled); err != nil {
			return nil, fmt.Errorf("snapshot visitor %q invalid: %w", nv.Name, err)
		}
		normVisitors = append(normVisitors, ManualVisitorSnapshotEntry{
			ID:             entry.ID,
			Config:         nv,
			FallbackToName: entry.FallbackToName,
		})
	}

	unlock := s.lockServer(cleanSrvID)
	defer unlock()
	if err := s.ensureServerNotPublishing(cleanSrvID); err != nil {
		return nil, err
	}

	srv, err := s.findServerRecord(cleanSrvID)
	if err != nil {
		return nil, err
	}
	proxies, err := s.listProxyRecords(cleanSrvID)
	if err != nil {
		return nil, err
	}
	visitors, err := s.listVisitorRecords(cleanSrvID)
	if err != nil {
		return nil, err
	}

	// 检查快照中的手动代理是否与现存 owned 代理发生名称或域名冲突（拒绝回滚并给出清晰说明）。
	ownedProxies := make([]*core.Record, 0)
	manualProxies := make([]*core.Record, 0, len(proxies))
	for _, p := range proxies {
		if strings.TrimSpace(p.GetString("owned_by")) != "" {
			ownedProxies = append(ownedProxies, p)
		} else {
			manualProxies = append(manualProxies, p)
		}
	}
	for _, sp := range normProxies {
		for _, op := range ownedProxies {
			owner := strings.TrimSpace(op.GetString("owned_by"))
			if strings.EqualFold(strings.TrimSpace(op.GetString("name")), sp.Config.Name) {
				return nil, &OwnerConflictError{
					ConflictID:    op.Id,
					ConflictOwner: owner,
					Resource:      "frp_proxy",
					Detail:        fmt.Sprintf("snapshot proxy %q conflicts with existing owned proxy %q (owned by %s)", sp.Config.Name, op.GetString("name"), owner),
				}
			}
			if sp.Config.Enabled && op.GetBool("enabled") {
				ownedDomains := lowerNonEmpty(decodeStringSlice(op, "custom_domains"))
				for _, d := range lowerNonEmpty(sp.Config.CustomDomains) {
					if slices.Contains(ownedDomains, d) {
						return nil, &OwnerConflictError{
							ConflictID:    op.Id,
							ConflictOwner: owner,
							Resource:      "frp_proxy",
							Detail:        fmt.Sprintf("snapshot proxy %q domain %q conflicts with existing owned proxy %q (owned by %s)", sp.Config.Name, d, op.GetString("name"), owner),
						}
					}
				}
			}
		}
	}

	if err := s.ensureUniqueServerNameForPlan(s.app, targetSrv.Name, srv.Id, map[string]bool{srv.Id: true}); err != nil {
		return nil, err
	}

	// 将快照载入手动行的期望配置（绝不修改 applied，绝不触碰 owned 代理）。
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		// 1. 服务器期望字段
		srvCols := serverConfigCols(appliedServerToInput(targetSrv), targetSrv.Enabled, targetSrv.AutoStart, false)
		srvCols["pending_delete"] = false
		if err := updateServerColsTx(txApp, srv.Id, srvCols); err != nil {
			return err
		}

		// 2. 匹配手动代理：优先按 Name 复用（确保不会与保留为 pending_delete 的旧行发生唯一索引碰撞），其次按 ID 复用。
		manualByID := make(map[string]*core.Record, len(manualProxies))
		manualByName := make(map[string]*core.Record, len(manualProxies))
		for _, mp := range manualProxies {
			manualByID[mp.Id] = mp
			manualByName[strings.TrimSpace(mp.GetString("name"))] = mp
		}
		matchedProxyIDs := make(map[string]bool, len(normProxies))
		type proxyPlan struct {
			existing *core.Record
			entry    ManualProxySnapshotEntry
		}
		pPlans := make([]proxyPlan, len(normProxies))
		for i, sp := range normProxies {
			pPlans[i] = proxyPlan{entry: sp}
			if m, ok := manualByName[sp.Config.Name]; ok && !matchedProxyIDs[m.Id] {
				pPlans[i].existing = m
				matchedProxyIDs[m.Id] = true
			}
		}
		for i, sp := range normProxies {
			if pPlans[i].existing != nil || sp.ID == "" {
				continue
			}
			if m, ok := manualByID[sp.ID]; ok && !matchedProxyIDs[m.Id] {
				pPlans[i].existing = m
				matchedProxyIDs[m.Id] = true
			}
		}

		// 先处理快照中不再存在的手动代理：未发布行直接删，已发布行置 pending_delete（并临时改名避免挡住新建同名行？
		// 注意：若某旧行已被标记 pending_delete 但新快照要重建同名行，上面按 Name 匹配会复用该行并取消 pending_delete！）
		for _, mp := range manualProxies {
			if matchedProxyIDs[mp.Id] {
				continue
			}
			if decodeAppliedProxy(mp) == nil {
				if err := txApp.Delete(mp); err != nil {
					return err
				}
			} else {
				if err := updateProxyColsTx(txApp, mp.Id, map[string]any{"pending_delete": true}); err != nil {
					return err
				}
			}
		}

		// 两阶段重命名避免既有代理改名碰撞
		for _, pl := range pPlans {
			if pl.existing != nil && strings.TrimSpace(pl.existing.GetString("name")) != pl.entry.Config.Name {
				if err := updateProxyColsTx(txApp, pl.existing.Id, map[string]any{"name": tempRestoreNamePrefix + pl.existing.Id}); err != nil {
					return err
				}
			}
		}

		pxyCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPProxies)
		if err != nil {
			return err
		}
		for _, pl := range pPlans {
			if pl.existing != nil {
				cols := proxyConfigCols(appliedProxyToInput(pl.entry.Config), pl.entry.Config.Enabled)
				cols["pending_delete"] = false
				if err := updateProxyColsTx(txApp, pl.existing.Id, cols); err != nil {
					return err
				}
			} else {
				rec := core.NewRecord(pxyCol)
				if pl.entry.ID != "" {
					if _, existsErr := txApp.FindRecordById(collections.CollectionFRPProxies, pl.entry.ID); existsErr != nil {
						rec.Id = pl.entry.ID
					}
				}
				rec.Set("server", srv.Id)
				applyProxyFields(rec, appliedProxyToInput(pl.entry.Config), pl.entry.Config.Enabled)
				rec.Set("boot_status", "offline")
				rec.Set("last_error", "")
				rec.Set("owned_by", "")
				rec.Set("applied", "")
				rec.Set("pending_delete", false)
				if err := txApp.Save(rec); err != nil {
					return err
				}
			}
		}

		// 3. 匹配访问者：优先按 Name 复用，其次按 ID 复用（同上避免唯一索引碰撞）。
		visByID := make(map[string]*core.Record, len(visitors))
		visByName := make(map[string]*core.Record, len(visitors))
		for _, v := range visitors {
			visByID[v.Id] = v
			visByName[strings.TrimSpace(v.GetString("name"))] = v
		}
		matchedVisIDs := make(map[string]bool, len(normVisitors))
		type visPlan struct {
			existing *core.Record
			entry    ManualVisitorSnapshotEntry
			finalID  string
		}
		vPlans := make([]visPlan, len(normVisitors))
		for i, sv := range normVisitors {
			vPlans[i] = visPlan{entry: sv}
			if m, ok := visByName[sv.Config.Name]; ok && !matchedVisIDs[m.Id] {
				vPlans[i].existing = m
				matchedVisIDs[m.Id] = true
			}
		}
		for i, sv := range normVisitors {
			if vPlans[i].existing != nil || sv.ID == "" {
				continue
			}
			if m, ok := visByID[sv.ID]; ok && !matchedVisIDs[m.Id] {
				vPlans[i].existing = m
				matchedVisIDs[m.Id] = true
			}
		}

		for _, v := range visitors {
			if matchedVisIDs[v.Id] {
				continue
			}
			if decodeAppliedVisitor(v) == nil {
				if err := txApp.Delete(v); err != nil {
					return err
				}
			} else {
				if err := applyVisitorColsTx(txApp, v.Id, map[string]any{"pending_delete": true}); err != nil {
					return err
				}
			}
		}
		for _, pl := range vPlans {
			if pl.existing != nil && strings.TrimSpace(pl.existing.GetString("name")) != pl.entry.Config.Name {
				if err := applyVisitorColsTx(txApp, pl.existing.Id, map[string]any{"name": tempRestoreNamePrefix + pl.existing.Id}); err != nil {
					return err
				}
			}
		}

		visCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
		if err != nil {
			return err
		}
		finalVisIDByOrigID := make(map[string]string, len(vPlans))
		finalVisIDByName := make(map[string]string, len(vPlans))
		for i := range vPlans {
			pl := &vPlans[i]
			cfgNoFB := pl.entry.Config
			cfgNoFB.FallbackTo = ""
			if pl.existing != nil {
				cols := visitorConfigCols(cfgNoFB)
				cols["pending_delete"] = false
				if err := applyVisitorColsTx(txApp, pl.existing.Id, cols); err != nil {
					return err
				}
				pl.finalID = pl.existing.Id
			} else {
				rec := core.NewRecord(visCol)
				if pl.entry.ID != "" {
					if _, existsErr := txApp.FindRecordById(collections.CollectionFRPVisitors, pl.entry.ID); existsErr != nil {
						rec.Id = pl.entry.ID
					}
				}
				rec.Set("server", srv.Id)
				applyVisitorFields(rec, appliedVisitorToInput(cfgNoFB), cfgNoFB.Enabled)
				rec.Set("applied", "")
				rec.Set("pending_delete", false)
				if err := txApp.Save(rec); err != nil {
					return err
				}
				pl.finalID = rec.Id
			}
			if pl.entry.ID != "" {
				finalVisIDByOrigID[pl.entry.ID] = pl.finalID
			}
			finalVisIDByName[pl.entry.Config.Name] = pl.finalID
		}
		// 回填访问者 fallback_to 引用。
		for _, pl := range vPlans {
			fb := ""
			if pl.entry.Config.FallbackTo != "" {
				fb = finalVisIDByOrigID[pl.entry.Config.FallbackTo]
			}
			if fb == "" && pl.entry.FallbackToName != "" {
				fb = finalVisIDByName[pl.entry.FallbackToName]
			}
			if fb != "" && fb != pl.finalID {
				if err := applyVisitorColsTx(txApp, pl.finalID, map[string]any{"fallback_to": fb}); err != nil {
					return err
				}
			}
		}

		// 事务内复检完整期望冲突（包含跨服务器访问者端口冲突）。
		reloadedSrv, err := txApp.FindRecordById(collections.CollectionFRPServers, srv.Id)
		if err != nil {
			return err
		}
		reloadedProxies, err := listProxyRecordsFromApp(txApp, srv.Id)
		if err != nil {
			return err
		}
		reloadedVisitors, err := listVisitorRecordsFromApp(txApp, srv.Id)
		if err != nil {
			return err
		}
		return s.validateServerDesiredState(ctx, txApp, reloadedSrv, reloadedProxies, reloadedVisitors, map[string]bool{srv.Id: true})
	}); err != nil {
		return nil, err
	}

	reSrv, _ := s.findServerRecord(cleanSrvID)
	reProxies, _ := s.listProxyRecords(cleanSrvID)
	reVisitors, _ := s.listVisitorRecords(cleanSrvID)
	pendingCount := countServerPendingChanges(reSrv, reProxies, reVisitors)

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.rollback_load",
		Target: cleanSrvID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"snapshot_id":           cleanSnapID,
			"pending_changes_count": pendingCount,
		},
		IP: ip,
	})

	return &RollbackServerResult{
		ServerID:            cleanSrvID,
		SnapshotID:          cleanSnapID,
		PendingChangesCount: pendingCount,
	}, nil
}

// GetPublishedServer 返回单个已发布 frp 服务器的只读视图（供 exposure 等外部模块消费）。
// 若服务器从未发布或正处于 pending_delete 状态，则按不可用返回 ErrServerUnavailable。
func (s *Service) GetPublishedServer(_ context.Context, id string) (*PublishedServerView, error) {
	rec, err := s.findServerRecord(id)
	if err != nil {
		return nil, err
	}
	if rec.GetBool("pending_delete") {
		return nil, fmt.Errorf("%w: server %s is pending deletion", ErrServerUnavailable, rec.Id)
	}
	applied := decodeAppliedServer(rec)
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
		applied := decodeAppliedServer(r)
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
		applied := decodeAppliedProxy(r)
		if applied == nil {
			continue
		}
		out = append(out, PublishedProxyView{
			ID:        r.Id,
			ServerID:  r.GetString("server"),
			Name:      applied.Name,
			ProxyType: applied.ProxyType,
			Transport: clonePlainMap(applied.Transport),
			Enabled:   applied.Enabled,
			OwnedBy:   strings.TrimSpace(r.GetString("owned_by")),
		})
	}
	return out, nil
}

// -----------------------------------------------------------------------------
// 测试同步/故障注入钩子（用于确定性并发测试与失败回滚测试）
// -----------------------------------------------------------------------------

// SetBeforeManualApplyLockHookForTest 仅供并发测试在手动服务器 Apply 获取 serverLock 前注入同步点。
func (s *Service) SetBeforeManualApplyLockHookForTest(fn func(serverID string)) {
	s.testHooksMu.Lock()
	s.beforeManualApplyLockHook = fn
	s.testHooksMu.Unlock()
}

// SetAfterManualApplyDBHookForTest 仅供并发测试在手动服务器 Apply 提交数据库事务并释放锁后、热加载前注入同步点。
func (s *Service) SetAfterManualApplyDBHookForTest(fn func(serverID string)) {
	s.testHooksMu.Lock()
	s.afterManualApplyDBHook = fn
	s.testHooksMu.Unlock()
}

// SetBeforeManualApplyReloadHookForTest 仅供回滚测试在手动服务器 Apply 写库后、热加载前注入错误以验证完整回滚。
func (s *Service) SetBeforeManualApplyReloadHookForTest(fn func(serverID string) error) {
	s.testHooksMu.Lock()
	s.beforeManualApplyReloadHook = fn
	s.testHooksMu.Unlock()
}

// SetBeforeOwnedUpsertLockHookForTest 仅供并发测试在 Exposure UpsertOwnedProxy 获取 serverLock 前注入同步点。
func (s *Service) SetBeforeOwnedUpsertLockHookForTest(fn func(serverID string)) {
	s.testHooksMu.Lock()
	s.beforeOwnedUpsertLockHook = fn
	s.testHooksMu.Unlock()
}

func (s *Service) getBeforeManualApplyLockHook() func(serverID string) {
	s.testHooksMu.RLock()
	defer s.testHooksMu.RUnlock()
	return s.beforeManualApplyLockHook
}

func (s *Service) getAfterManualApplyDBHook() func(serverID string) {
	s.testHooksMu.RLock()
	defer s.testHooksMu.RUnlock()
	return s.afterManualApplyDBHook
}

func (s *Service) getBeforeManualApplyReloadHook() func(serverID string) error {
	s.testHooksMu.RLock()
	defer s.testHooksMu.RUnlock()
	return s.beforeManualApplyReloadHook
}

func (s *Service) getBeforeOwnedUpsertLockHook() func(serverID string) {
	s.testHooksMu.RLock()
	defer s.testHooksMu.RUnlock()
	return s.beforeOwnedUpsertLockHook
}
