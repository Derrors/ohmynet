package tunnel

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// 密钥引用检查与密文更新通知
// -----------------------------------------------------------------------------

// FindSecretReferences 检查指定密钥 ID 是否正被任何 frp_servers、frp_proxies 或 frp_visitors
// 的期望配置或已发布（applied）配置引用，确保仍被运行中配置依赖的密钥不可删除。
// 覆盖全部 7 个凭据引用字段：
//   - frp_servers: auth_secret, tls_client_key
//   - frp_proxies: secret_key, http_password, plugin_password, plugin_tls_key
//   - frp_visitors: secret_key
func (s *Service) FindSecretReferences(_ context.Context, secretID string) ([]string, error) {
	cleanID := strings.TrimSpace(secretID)
	if cleanID == "" {
		return nil, nil
	}
	for {
		genBefore, activePlan := s.secretPublishingState(cleanID)
		if activePlan != "" {
			return []string{fmt.Sprintf("frp_publish_plan:%s.secret(%s)", activePlan, cleanID)}, nil
		}
		refs, err := s.findSecretDBReferences(cleanID)
		if err != nil {
			return nil, err
		}
		if len(refs) > 0 {
			return refs, nil
		}
		genAfter, activePlanAfter := s.secretPublishingState(cleanID)
		if activePlanAfter != "" {
			return []string{fmt.Sprintf("frp_publish_plan:%s.secret(%s)", activePlanAfter, cleanID)}, nil
		}
		if genAfter == genBefore {
			return refs, nil
		}
	}
}

func (s *Service) findSecretDBReferences(cleanID string) ([]string, error) {
	var refs []string

	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err != nil {
			return nil, err
		}
		for _, r := range recs {
			if strings.TrimSpace(r.GetString("auth_secret")) == cleanID {
				refs = append(refs, fmt.Sprintf("frp_server:%s(%s).auth_secret", r.Id, r.GetString("name")))
			}
			if strings.TrimSpace(r.GetString("tls_client_key")) == cleanID {
				refs = append(refs, fmt.Sprintf("frp_server:%s(%s).tls_client_key", r.Id, r.GetString("name")))
			}
			ap, decErr := decodeAppliedServer(r)
			if decErr != nil {
				return nil, decErr
			}
			if ap != nil {
				if ap.AuthSecret == cleanID {
					refs = append(refs, fmt.Sprintf("frp_server:%s(%s).applied.auth_secret", r.Id, ap.Name))
				}
				if ap.TLSClientKey == cleanID {
					refs = append(refs, fmt.Sprintf("frp_server:%s(%s).applied.tls_client_key", r.Id, ap.Name))
				}
			}
		}
	}

	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPProxies); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err != nil {
			return nil, err
		}
		for _, r := range recs {
			for _, field := range []string{"secret_key", "http_password", "plugin_password", "plugin_tls_key"} {
				if strings.TrimSpace(r.GetString(field)) == cleanID {
					refs = append(refs, fmt.Sprintf("frp_proxy:%s(%s).%s", r.Id, r.GetString("name"), field))
				}
			}
			ap, decErr := decodeAppliedProxy(r)
			if decErr != nil {
				return nil, decErr
			}
			if ap != nil {
				if ap.SecretKey == cleanID {
					refs = append(refs, fmt.Sprintf("frp_proxy:%s(%s).applied.secret_key", r.Id, ap.Name))
				}
				if ap.HTTPPassword == cleanID {
					refs = append(refs, fmt.Sprintf("frp_proxy:%s(%s).applied.http_password", r.Id, ap.Name))
				}
				if ap.PluginPassword == cleanID {
					refs = append(refs, fmt.Sprintf("frp_proxy:%s(%s).applied.plugin_password", r.Id, ap.Name))
				}
				if ap.PluginTLSKey == cleanID {
					refs = append(refs, fmt.Sprintf("frp_proxy:%s(%s).applied.plugin_tls_key", r.Id, ap.Name))
				}
			}
		}
	}

	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPVisitors); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err != nil {
			return nil, err
		}
		for _, r := range recs {
			if strings.TrimSpace(r.GetString("secret_key")) == cleanID {
				refs = append(refs, fmt.Sprintf("frp_visitor:%s(%s).secret_key", r.Id, r.GetString("name")))
			}
			ap, decErr := decodeAppliedVisitor(r)
			if decErr != nil {
				return nil, decErr
			}
			if ap != nil && ap.SecretKey == cleanID {
				refs = append(refs, fmt.Sprintf("frp_visitor:%s(%s).applied.secret_key", r.Id, ap.Name))
			}
		}
	}

	return refs, nil
}

// NotifySecretChanged 在密钥库轮换某条 frp 密钥后，通知已发布配置（applied）中引用该密钥的运行中 frpc 重新加载或重启。
func (s *Service) NotifySecretChanged(secretID string) {
	cleanID := strings.TrimSpace(secretID)
	if cleanID == "" {
		return
	}
	restartServers := make(map[string]struct{})
	reloadServers := make(map[string]struct{})

	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err == nil {
			for _, r := range recs {
				ap, decErr := decodeAppliedServer(r)
				if decErr != nil {
					s.logger.Error("skip secret-change notify for server with corrupt applied JSON", "server_id", r.Id, "error", decErr)
					continue
				}
				if ap != nil && (ap.AuthSecret == cleanID || ap.TLSClientKey == cleanID) {
					restartServers[r.Id] = struct{}{}
				}
			}
		}
	}
	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPProxies); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err == nil {
			for _, r := range recs {
				ap, decErr := decodeAppliedProxy(r)
				if decErr != nil {
					s.logger.Error("skip secret-change notify for proxy with corrupt applied JSON", "proxy_id", r.Id, "error", decErr)
					continue
				}
				if ap != nil &&
					(ap.SecretKey == cleanID || ap.HTTPPassword == cleanID || ap.PluginPassword == cleanID || ap.PluginTLSKey == cleanID) {
					reloadServers[r.GetString("server")] = struct{}{}
				}
			}
		}
	}
	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPVisitors); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err == nil {
			for _, r := range recs {
				ap, decErr := decodeAppliedVisitor(r)
				if decErr != nil {
					s.logger.Error("skip secret-change notify for visitor with corrupt applied JSON", "visitor_id", r.Id, "error", decErr)
					continue
				}
				if ap != nil && ap.SecretKey == cleanID {
					reloadServers[r.GetString("server")] = struct{}{}
				}
			}
		}
	}

	for srvID := range restartServers {
		if s.engine.IsRunning(srvID) {
			s.engine.RequestRestart(srvID)
		} else if s.engine.IsSupervised(srvID) {
			s.engine.WakeSupervisor(srvID)
		}
	}
	for srvID := range reloadServers {
		if _, already := restartServers[srvID]; already {
			continue
		}
		if s.engine.IsRunning(srvID) {
			s.engine.RequestReload(srvID)
		} else if s.engine.IsSupervised(srvID) {
			s.engine.WakeSupervisor(srvID)
		}
	}
}

// -----------------------------------------------------------------------------
// 凭据校验、解密与清理辅助
// -----------------------------------------------------------------------------

func (s *Service) validateFRPSecretRef(ctx context.Context, field, secretID string) (string, error) {
	id := strings.TrimSpace(secretID)
	if id == "" {
		return "", nil
	}
	meta, err := s.secrets.Get(ctx, id)
	if err != nil {
		return "", fmt.Errorf("%w: %s references invalid secret %q", ErrInvalidInput, field, id)
	}
	if !secret.IsKindAllowedForModule(SecretCallerModule, meta.Kind) {
		return "", secret.ScopeMismatchError(SecretCallerModule, id, meta.Kind)
	}
	return id, nil
}

func (s *Service) resolveFRPSecret(ctx context.Context, secretID string) (string, error) {
	return s.secrets.Resolve(secret.WithCaller(ctx, SecretCallerModule), strings.TrimSpace(secretID))
}

func (s *Service) cleanupUnreferencedSecrets(ctx context.Context, actor, ip string, ids []string) {
	for _, id := range dedupeNonEmpty(ids) {
		if err := s.secrets.Delete(ctx, actor, ip, id); err != nil {
			var inUse *secret.InUseError
			if errors.As(err, &inUse) || errors.Is(err, secret.ErrNotFound) {
				continue
			}
			s.logger.Warn("cascade delete unreferenced frp secret failed", "secret_id", id, "error", err)
		}
	}
}

func checkNoPlaintextSecretsInJSON(fieldName string, v any) error {
	if v == nil {
		return nil
	}
	if hit, found := frpengine.FindPlaintextSecretField(v); found {
		return fmt.Errorf("%w: %s.%s", ErrPlaintextSecret, fieldName, hit)
	}
	return nil
}

func checkNoPrivateKeyInPublicPEM(fieldName, pemText string) error {
	if strings.TrimSpace(pemText) == "" {
		return nil
	}
	if frpengine.ContainsPrivateKeyPEM(pemText) {
		return fmt.Errorf("%w: %s must contain only public certificate PEM, not a private key", ErrPlaintextSecret, fieldName)
	}
	if err := frpengine.ValidatePublicCertificatePEM(pemText); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrInvalidInput, fieldName, err)
	}
	return nil
}

func proxySecretIDs(p *core.Record) []string {
	return dedupeNonEmpty([]string{
		p.GetString("secret_key"),
		p.GetString("http_password"),
		p.GetString("plugin_password"),
		p.GetString("plugin_tls_key"),
	})
}

func collectServerSecretIDs(srv *core.Record, proxies, visitors []*core.Record) ([]string, error) {
	ids := []string{
		srv.GetString("auth_secret"),
		srv.GetString("tls_client_key"),
	}
	apSrv, err := decodeAppliedServer(srv)
	if err != nil {
		return nil, err
	}
	if apSrv != nil {
		ids = append(ids, apSrv.AuthSecret, apSrv.TLSClientKey)
	}
	for _, p := range proxies {
		ids = append(ids, proxySecretIDs(p)...)
		ap, err := decodeAppliedProxy(p)
		if err != nil {
			return nil, err
		}
		if ap != nil {
			ids = append(ids, ap.SecretKey, ap.HTTPPassword, ap.PluginPassword, ap.PluginTLSKey)
		}
	}
	for _, v := range visitors {
		ids = append(ids, v.GetString("secret_key"))
		av, err := decodeAppliedVisitor(v)
		if err != nil {
			return nil, err
		}
		if av != nil {
			ids = append(ids, av.SecretKey)
		}
	}
	return dedupeNonEmpty(ids), nil
}
