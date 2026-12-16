package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/secret"
)

func (s *Service) SaveDesiredFRPSConfig(ctx context.Context, actor, ip, agentID string, in DesiredFRPSConfigInput) (*DesiredFRPSConfigDTO, error) {
	if _, err := s.findAgentRecord(agentID); err != nil {
		return nil, err
	}
	normCfg, err := agentproto.NormalizeAndValidateFRPSConfig(in.Config)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	secID := strings.TrimSpace(in.AuthTokenSecretID)
	if secID == "" {
		return nil, fmt.Errorf("%w: auth_token_secret_id is required", ErrInvalidInput)
	}
	meta, err := s.secrets.Get(ctx, secID)
	if err != nil {
		return nil, fmt.Errorf("%w: auth_token secret not found", ErrInvalidInput)
	}
	if !secret.IsKindAllowedForModule(ReconcilerModuleName, meta.Kind) {
		return nil, secret.ScopeMismatchError(ReconcilerModuleName, secID, meta.Kind)
	}

	cfgRec, err := s.findOrInitFRPSConfigRecord(agentID)
	if err != nil {
		return nil, err
	}
	cfgRec.Set("config", mustJSON(normCfg))
	cfgRec.Set("auth_token", secID)
	if err := s.app.Save(cfgRec); err != nil {
		return nil, err
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "agent.frps_config.save",
		Target: agentID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"bind_port":            normCfg.BindPort,
			"vhost_http_port":      normCfg.VhostHTTPPort,
			"vhost_https_port":     normCfg.VhostHTTPSPort,
			"tls_force":            normCfg.EffectiveTLSForce(),
			"auth_token_secret_id": secID,
		},
		IP: ip,
	})
	dto := recordToDesiredFRPSDTO(cfgRec)
	return &dto, nil
}

func (s *Service) ResolveLinkedServerConfig(_ context.Context, agentID string) (*LinkedFRPSServerConfig, error) {
	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return nil, err
	}
	_, host, err := ValidateAgentURL(rec.GetString("url"))
	if err != nil {
		return nil, err
	}
	cfgRec, err := s.findFRPSConfigRecord(agentID)
	if err != nil || cfgRec == nil {
		return nil, fmt.Errorf("%w: agent %q has no frps configuration yet", ErrInvalidInput, rec.GetString("name"))
	}
	rawApplied := strings.TrimSpace(cfgRec.GetString("applied_config"))
	authSecID := strings.TrimSpace(cfgRec.GetString("applied_auth_token"))
	if rawApplied == "" || rawApplied == "null" || authSecID == "" {
		return nil, fmt.Errorf("%w: agent %q frps configuration has not been applied yet; configure and apply frps first", ErrInvalidInput, rec.GetString("name"))
	}
	var frpsCfg agentproto.FRPSConfig
	if err := json.Unmarshal([]byte(rawApplied), &frpsCfg); err != nil || frpsCfg.BindPort < 1 || frpsCfg.BindPort > 65535 {
		return nil, fmt.Errorf("%w: agent %q applied frps bind_port is not configured", ErrInvalidInput, rec.GetString("name"))
	}
	caPEM := strings.TrimSpace(rec.GetString("frps_ca_cert_pem"))
	if caPEM == "" {
		return nil, fmt.Errorf("%w: agent %q has no frps CA certificate yet; poll agent first", ErrInvalidInput, rec.GetString("name"))
	}
	var pubIPs agentproto.PublicIPInfo
	if rawPub := strings.TrimSpace(rec.GetString("public_ips")); rawPub != "" && rawPub != "null" {
		_ = json.Unmarshal([]byte(rawPub), &pubIPs)
	}
	return &LinkedFRPSServerConfig{
		AgentID:         rec.Id,
		AgentName:       rec.GetString("name"),
		ServerAddr:      host,
		ServerPort:      frpsCfg.BindPort,
		VhostHTTPSPort:  frpsCfg.VhostHTTPSPort,
		VhostHTTPPort:   frpsCfg.VhostHTTPPort,
		PublicIPv4:      append([]string(nil), pubIPs.IPv4...),
		PublicIPv6:      append([]string(nil), pubIPs.IPv6...),
		AuthSecretID:    authSecID,
		FRPSCACertPEM:   caPEM,
		FRPSServerName:  agentproto.FRPSInternalServerName,
		FRPSCAChangedAt: rec.GetString("frps_ca_changed_at"),
	}, nil
}
