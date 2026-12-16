package migrations

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	m "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

func init() {
	m.Register(upFRPPendingChanges, downFRPPendingChanges)
}

func upFRPPendingChanges(app core.App) error {
	// 1. 为 frp_servers / frp_proxies / frp_visitors 添加 applied（已发布规范化配置）与 pending_delete 字段。
	for _, colName := range []string{
		collections.CollectionFRPServers,
		collections.CollectionFRPProxies,
		collections.CollectionFRPVisitors,
	} {
		col, err := app.FindCollectionByNameOrId(colName)
		if err != nil {
			return fmt.Errorf("find %s: %w", colName, err)
		}
		changed := false
		if col.Fields.GetByName("applied") == nil {
			// 各配置字段上限之和：frp_servers 约 287 KiB（双 64 KiB PEM + auth_config/transport/metadatas/log_config），
			// frp_proxies 约 165 KiB（plugin/options/transport/health_check/custom_domains/allow_users）；
			// 计入 JSON 换行与引号转义余量后设为 2 MiB，保证所有合法配置在迁移、应用和回滚重建时行为一致。
			col.Fields.Add(&core.JSONField{
				Name:    "applied",
				MaxSize: 2 * 1024 * 1024,
			})
			changed = true
		}
		if col.Fields.GetByName("pending_delete") == nil {
			col.Fields.Add(&core.BoolField{
				Name: "pending_delete",
			})
			changed = true
		}
		if changed {
			if err := app.Save(col); err != nil {
				return fmt.Errorf("add pending change fields to %s: %w", colName, err)
			}
		}
	}

	// 2. 为现有行回填 applied 为当前配置的规范化结果，升级后不存在任何待发布变更。
	if err := backfillFRPServerApplied(app); err != nil {
		return err
	}
	if err := backfillFRPProxyApplied(app); err != nil {
		return err
	}
	if err := backfillFRPVisitorApplied(app); err != nil {
		return err
	}
	return nil
}

func downFRPPendingChanges(app core.App) error {
	for _, colName := range []string{
		collections.CollectionFRPServers,
		collections.CollectionFRPProxies,
		collections.CollectionFRPVisitors,
	} {
		col, err := app.FindCollectionByNameOrId(colName)
		if err != nil {
			continue
		}
		changed := false
		if col.Fields.GetByName("applied") != nil {
			col.Fields.RemoveByName("applied")
			changed = true
		}
		if col.Fields.GetByName("pending_delete") != nil {
			col.Fields.RemoveByName("pending_delete")
			changed = true
		}
		if changed {
			if err := app.Save(col); err != nil {
				return fmt.Errorf("remove pending change fields from %s: %w", colName, err)
			}
		}
	}
	return nil
}

type migTransportTLS struct {
	Enable                    *bool  `json:"enable,omitempty"`
	DisableCustomTLSFirstByte *bool  `json:"disable_custom_tls_first_byte,omitempty"`
	ServerName                string `json:"server_name,omitempty"`
}

type migTransportSpec struct {
	Protocol                string          `json:"protocol,omitempty"`
	TCPMux                  *bool           `json:"tcp_mux,omitempty"`
	TCPMuxKeepaliveInterval int64           `json:"tcp_mux_keepalive_interval,omitempty"`
	DialServerTimeout       int64           `json:"dial_server_timeout,omitempty"`
	DialServerKeepAlive     int64           `json:"dial_server_keepalive,omitempty"`
	HeartbeatInterval       int64           `json:"heartbeat_interval,omitempty"`
	HeartbeatTimeout        int64           `json:"heartbeat_timeout,omitempty"`
	PoolCount               int             `json:"pool_count,omitempty"`
	ProxyURL                string          `json:"proxy_url,omitempty"`
	TLS                     migTransportTLS `json:"tls,omitempty"`
}

type migLogSpec struct {
	Level   string `json:"level,omitempty"`
	MaxDays int64  `json:"max_days,omitempty"`
}

type migAppliedServer struct {
	Name                  string            `json:"name"`
	Agent                 string            `json:"agent"`
	ServerAddr            string            `json:"server_addr"`
	ServerPort            int               `json:"server_port"`
	User                  string            `json:"user"`
	AuthMethod            string            `json:"auth_method"`
	AuthSecret            string            `json:"auth_secret"`
	AuthConfig            map[string]any    `json:"auth_config"`
	Transport             migTransportSpec  `json:"transport"`
	LogConfig             migLogSpec        `json:"log_config"`
	Metadatas             map[string]string `json:"metadatas"`
	TLSClientKey          string            `json:"tls_client_key"`
	TLSClientCert         string            `json:"tls_client_cert"`
	TLSTrustedCA          string            `json:"tls_trusted_ca"`
	TLSInsecureSkipVerify bool              `json:"tls_insecure_skip_verify"`
	Description           string            `json:"description"`
	Enabled               bool              `json:"enabled"`
	AutoStart             bool              `json:"auto_start"`
}

type migAppliedProxy struct {
	Name           string         `json:"name"`
	ProxyType      string         `json:"proxy_type"`
	LocalIP        string         `json:"local_ip"`
	LocalPort      int            `json:"local_port"`
	RemotePort     int            `json:"remote_port"`
	Subdomain      string         `json:"subdomain"`
	CustomDomains  []string       `json:"custom_domains"`
	Transport      map[string]any `json:"transport"`
	Plugin         map[string]any `json:"plugin"`
	SecretKey      string         `json:"secret_key"`
	HTTPPassword   string         `json:"http_password"`
	PluginPassword string         `json:"plugin_password"`
	PluginTLSKey   string         `json:"plugin_tls_key"`
	AllowUsers     []string       `json:"allow_users"`
	HealthCheck    map[string]any `json:"health_check"`
	Options        map[string]any `json:"options"`
	Description    string         `json:"description"`
	Enabled        bool           `json:"enabled"`
}

type migAppliedVisitor struct {
	Name              string         `json:"name"`
	VisitorType       string         `json:"visitor_type"`
	ServerName        string         `json:"server_name"`
	ServerUser        string         `json:"server_user"`
	SecretKey         string         `json:"secret_key"`
	BindAddr          string         `json:"bind_addr"`
	BindPort          int            `json:"bind_port"`
	KeepTunnelOpen    bool           `json:"keep_tunnel_open"`
	FallbackTo        string         `json:"fallback_to"`
	FallbackTimeoutMs int            `json:"fallback_timeout_ms"`
	Transport         map[string]any `json:"transport"`
	Description       string         `json:"description"`
	Enabled           bool           `json:"enabled"`
}

func migHasJSONValue(rec *core.Record, field string) bool {
	raw := strings.TrimSpace(rec.GetString(field))
	return raw != "" && raw != "null"
}

func migDecodeMap(rec *core.Record, field string) map[string]any {
	var m map[string]any
	_ = rec.UnmarshalJSONField(field, &m)
	if m == nil {
		return map[string]any{}
	}
	return m
}

func migDecodeStringMap(rec *core.Record, field string) map[string]string {
	var m map[string]string
	_ = rec.UnmarshalJSONField(field, &m)
	if m == nil {
		return map[string]string{}
	}
	return m
}

func migDecodeStringSlice(rec *core.Record, field string) []string {
	var s []string
	_ = rec.UnmarshalJSONField(field, &s)
	if s == nil {
		return []string{}
	}
	return s
}

func backfillFRPServerApplied(app core.App) error {
	col, err := app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return fmt.Errorf("find %s: %w", collections.CollectionFRPServers, err)
	}
	var recs []*core.Record
	if err := app.RecordQuery(col).All(&recs); err != nil {
		return fmt.Errorf("list %s: %w", collections.CollectionFRPServers, err)
	}
	for _, r := range recs {
		if migHasJSONValue(r, "applied") {
			continue
		}
		var tr migTransportSpec
		_ = r.UnmarshalJSONField("transport", &tr)
		tr.Protocol = strings.ToLower(strings.TrimSpace(tr.Protocol))
		if tr.Protocol == "" {
			tr.Protocol = "tcp"
		}
		tr.TLS.ServerName = strings.TrimSpace(tr.TLS.ServerName)

		var lg migLogSpec
		_ = r.UnmarshalJSONField("log_config", &lg)
		lg.Level = strings.TrimSpace(lg.Level)
		if lg.Level == "" {
			lg.Level = "info"
		}
		if lg.MaxDays <= 0 {
			lg.MaxDays = 3
		}

		am := strings.ToLower(strings.TrimSpace(r.GetString("auth_method")))
		if am == "" {
			am = "token"
		}
		port := r.GetInt("server_port")
		if port == 0 {
			port = 7000
		}

		applied := migAppliedServer{
			Name:                  strings.TrimSpace(r.GetString("name")),
			Agent:                 strings.TrimSpace(r.GetString("agent")),
			ServerAddr:            strings.TrimSpace(r.GetString("server_addr")),
			ServerPort:            port,
			User:                  strings.TrimSpace(r.GetString("user")),
			AuthMethod:            am,
			AuthSecret:            strings.TrimSpace(r.GetString("auth_secret")),
			AuthConfig:            migDecodeMap(r, "auth_config"),
			Transport:             tr,
			LogConfig:             lg,
			Metadatas:             migDecodeStringMap(r, "metadatas"),
			TLSClientKey:          strings.TrimSpace(r.GetString("tls_client_key")),
			TLSClientCert:         strings.TrimSpace(r.GetString("tls_client_cert")),
			TLSTrustedCA:          strings.TrimSpace(r.GetString("tls_trusted_ca")),
			TLSInsecureSkipVerify: r.GetBool("tls_insecure_skip_verify"),
			Description:           strings.TrimSpace(r.GetString("description")),
			Enabled:               r.GetBool("enabled"),
			AutoStart:             r.GetBool("auto_start"),
		}
		raw, err := json.Marshal(applied)
		if err != nil {
			return fmt.Errorf("marshal applied config for server %s: %w", r.Id, err)
		}
		r.Set("applied", string(raw))
		r.Set("pending_delete", false)
		if err := app.Save(r); err != nil {
			return fmt.Errorf("backfill applied for server %s: %w", r.Id, err)
		}
	}
	return nil
}

func backfillFRPProxyApplied(app core.App) error {
	col, err := app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		return fmt.Errorf("find %s: %w", collections.CollectionFRPProxies, err)
	}
	var recs []*core.Record
	if err := app.RecordQuery(col).All(&recs); err != nil {
		return fmt.Errorf("list %s: %w", collections.CollectionFRPProxies, err)
	}
	for _, r := range recs {
		if migHasJSONValue(r, "applied") {
			continue
		}
		pt := strings.ToLower(strings.TrimSpace(r.GetString("proxy_type")))
		if pt == "" {
			pt = "tcp"
		}
		applied := migAppliedProxy{
			Name:           strings.TrimSpace(r.GetString("name")),
			ProxyType:      pt,
			LocalIP:        strings.TrimSpace(r.GetString("local_ip")),
			LocalPort:      r.GetInt("local_port"),
			RemotePort:     r.GetInt("remote_port"),
			Subdomain:      strings.TrimSpace(r.GetString("subdomain")),
			CustomDomains:  migDecodeStringSlice(r, "custom_domains"),
			Transport:      migDecodeMap(r, "transport"),
			Plugin:         migDecodeMap(r, "plugin"),
			SecretKey:      strings.TrimSpace(r.GetString("secret_key")),
			HTTPPassword:   strings.TrimSpace(r.GetString("http_password")),
			PluginPassword: strings.TrimSpace(r.GetString("plugin_password")),
			PluginTLSKey:   strings.TrimSpace(r.GetString("plugin_tls_key")),
			AllowUsers:     migDecodeStringSlice(r, "allow_users"),
			HealthCheck:    migDecodeMap(r, "health_check"),
			Options:        migDecodeMap(r, "options"),
			Description:    strings.TrimSpace(r.GetString("description")),
			Enabled:        r.GetBool("enabled"),
		}
		raw, err := json.Marshal(applied)
		if err != nil {
			return fmt.Errorf("marshal applied config for proxy %s: %w", r.Id, err)
		}
		r.Set("applied", string(raw))
		r.Set("pending_delete", false)
		if err := app.Save(r); err != nil {
			return fmt.Errorf("backfill applied for proxy %s: %w", r.Id, err)
		}
	}
	return nil
}

func backfillFRPVisitorApplied(app core.App) error {
	col, err := app.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
	if err != nil {
		return fmt.Errorf("find %s: %w", collections.CollectionFRPVisitors, err)
	}
	var recs []*core.Record
	if err := app.RecordQuery(col).All(&recs); err != nil {
		return fmt.Errorf("list %s: %w", collections.CollectionFRPVisitors, err)
	}
	for _, r := range recs {
		if migHasJSONValue(r, "applied") {
			continue
		}
		vt := strings.ToLower(strings.TrimSpace(r.GetString("visitor_type")))
		if vt == "" {
			vt = "stcp"
		}
		applied := migAppliedVisitor{
			Name:              strings.TrimSpace(r.GetString("name")),
			VisitorType:       vt,
			ServerName:        strings.TrimSpace(r.GetString("server_name")),
			ServerUser:        strings.TrimSpace(r.GetString("server_user")),
			SecretKey:         strings.TrimSpace(r.GetString("secret_key")),
			BindAddr:          strings.TrimSpace(r.GetString("bind_addr")),
			BindPort:          r.GetInt("bind_port"),
			KeepTunnelOpen:    r.GetBool("keep_tunnel_open"),
			FallbackTo:        strings.TrimSpace(r.GetString("fallback_to")),
			FallbackTimeoutMs: r.GetInt("fallback_timeout_ms"),
			Transport:         migDecodeMap(r, "transport"),
			Description:       strings.TrimSpace(r.GetString("description")),
			Enabled:           r.GetBool("enabled"),
		}
		raw, err := json.Marshal(applied)
		if err != nil {
			return fmt.Errorf("marshal applied config for visitor %s: %w", r.Id, err)
		}
		r.Set("applied", string(raw))
		r.Set("pending_delete", false)
		if err := app.Save(r); err != nil {
			return fmt.Errorf("backfill applied for visitor %s: %w", r.Id, err)
		}
	}
	return nil
}
