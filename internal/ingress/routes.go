package ingress

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ListRoutes 列出所有入口路由并附带每条路由当前匹配的证书状态。
func (s *Service) ListRoutes(_ context.Context) ([]RouteDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionIngressRoutes)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("hostname ASC", "id ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]RouteDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToRouteDTO(r))
	}
	return out, nil
}

// GetRoute 返回单条入口路由详情。
func (s *Service) GetRoute(_ context.Context, id string) (*RouteDTO, error) {
	rec, err := s.findRouteRecord(id)
	if err != nil {
		return nil, err
	}
	dto := s.recordToRouteDTO(rec)
	return &dto, nil
}

// CreateRoute 新建入口路由（校验管理界面保护与 basic_auth 密钥作用域），保存后立即热加载生效。
func (s *Service) CreateRoute(ctx context.Context, actor, ip string, in RouteInput) (*RouteDTO, error) {
	host, err := NormalizeRouteHostname(in.Hostname)
	if err != nil {
		return nil, err
	}
	upstreamURL, upHost, upPort, err := ValidateUpstreamURL(in.Upstream)
	if err != nil {
		return nil, err
	}
	access, err := ValidateAccessMode(in.Access)
	if err != nil {
		return nil, err
	}

	allowAdmin := false
	if in.AllowAdminUI != nil {
		allowAdmin = *in.AllowAdminUI
	}
	if !allowAdmin {
		if err := s.checkAdminUIProtection(ctx, upHost, upPort); err != nil {
			return nil, err
		}
	}

	basicAuthID := strings.TrimSpace(in.BasicAuthSecretID)
	if err := s.validateBasicAuthBinding(ctx, access, basicAuthID); err != nil {
		return nil, err
	}
	if access != AccessBasicAuth {
		basicAuthID = ""
	}

	skipVerify := false
	if in.UpstreamTLSSkipVerify != nil {
		skipVerify = *in.UpstreamTLSSkipVerify
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionIngressRoutes)
	if err != nil {
		return nil, err
	}
	rec := core.NewRecord(col)
	rec.Set("hostname", host)
	rec.Set("upstream", upstreamURL.String())
	rec.Set("upstream_tls_skip_verify", skipVerify)
	rec.Set("access", access)
	rec.Set("basic_auth", basicAuthID)
	rec.Set("allow_admin_ui", allowAdmin)
	rec.Set("enabled", enabled)
	rec.Set("owned_by", "")

	if err := s.app.Save(rec); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: ingress route for hostname %q already exists", ErrConflict, host)
		}
		return nil, fmt.Errorf("create ingress route: %w", err)
	}

	_ = s.ReloadRoutes(ctx)
	dto := s.recordToRouteDTO(rec)

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ingress.route.create",
		Target: dto.Hostname,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"route_id":                 dto.ID,
			"upstream":                 dto.Upstream,
			"upstream_tls_skip_verify": dto.UpstreamTLSSkipVerify,
			"access":                   dto.Access,
			"allow_admin_ui":           dto.AllowAdminUI,
			"enabled":                  dto.Enabled,
		},
		IP: ip,
	})
	return &dto, nil
}

// UpdateRoute 修改手动入口路由（owned_by 非空时只读拒绝），保存后立即热加载生效。
func (s *Service) UpdateRoute(ctx context.Context, actor, ip, id string, in RouteInput) (*RouteDTO, error) {
	rec, err := s.findRouteRecord(id)
	if err != nil {
		return nil, err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return nil, fmt.Errorf("%w: ingress route is owned by %q and is read-only", ErrConflict, owner)
	}

	hostRaw := in.Hostname
	if strings.TrimSpace(hostRaw) == "" {
		hostRaw = rec.GetString("hostname")
	}
	host, err := NormalizeRouteHostname(hostRaw)
	if err != nil {
		return nil, err
	}

	upRaw := in.Upstream
	if strings.TrimSpace(upRaw) == "" {
		upRaw = rec.GetString("upstream")
	}
	upstreamURL, upHost, upPort, err := ValidateUpstreamURL(upRaw)
	if err != nil {
		return nil, err
	}

	accRaw := in.Access
	if strings.TrimSpace(accRaw) == "" {
		accRaw = rec.GetString("access")
	}
	access, err := ValidateAccessMode(accRaw)
	if err != nil {
		return nil, err
	}

	allowAdmin := rec.GetBool("allow_admin_ui")
	if in.AllowAdminUI != nil {
		allowAdmin = *in.AllowAdminUI
	}
	if !allowAdmin {
		if err := s.checkAdminUIProtection(ctx, upHost, upPort); err != nil {
			return nil, err
		}
	}

	basicAuthID := strings.TrimSpace(in.BasicAuthSecretID)
	if basicAuthID == "" && access == AccessBasicAuth {
		basicAuthID = strings.TrimSpace(rec.GetString("basic_auth"))
	}
	if err := s.validateBasicAuthBinding(ctx, access, basicAuthID); err != nil {
		return nil, err
	}
	if access != AccessBasicAuth {
		basicAuthID = ""
	}

	rec.Set("hostname", host)
	rec.Set("upstream", upstreamURL.String())
	if in.UpstreamTLSSkipVerify != nil {
		rec.Set("upstream_tls_skip_verify", *in.UpstreamTLSSkipVerify)
	}
	rec.Set("access", access)
	rec.Set("basic_auth", basicAuthID)
	rec.Set("allow_admin_ui", allowAdmin)
	if in.Enabled != nil {
		rec.Set("enabled", *in.Enabled)
	}

	if err := s.app.Save(rec); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: ingress route for hostname %q already exists", ErrConflict, host)
		}
		return nil, fmt.Errorf("update ingress route: %w", err)
	}

	_ = s.ReloadRoutes(ctx)
	dto := s.recordToRouteDTO(rec)

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ingress.route.update",
		Target: dto.Hostname,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"route_id":                 dto.ID,
			"upstream":                 dto.Upstream,
			"upstream_tls_skip_verify": dto.UpstreamTLSSkipVerify,
			"access":                   dto.Access,
			"allow_admin_ui":           dto.AllowAdminUI,
			"enabled":                  dto.Enabled,
		},
		IP: ip,
	})
	return &dto, nil
}

// DeleteRoute 删除手动入口路由并立即热加载生效。
func (s *Service) DeleteRoute(ctx context.Context, actor, ip, id string) error {
	rec, err := s.findRouteRecord(id)
	if err != nil {
		return err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return fmt.Errorf("%w: ingress route is owned by %q and is read-only", ErrConflict, owner)
	}
	host := rec.GetString("hostname")
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete ingress route: %w", err)
	}
	_ = s.ReloadRoutes(ctx)

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ingress.route.delete",
		Target: host,
		Result: audit.ResultOK,
		Detail: map[string]any{"route_id": id},
		IP:     ip,
	})
	return nil
}

// FindSecretReferences 返回引用指定 basic_auth 密钥的入口路由列表，供密钥库删除前检查。
func (s *Service) FindSecretReferences(_ context.Context, secretID string) ([]string, error) {
	cleanID := strings.TrimSpace(secretID)
	if cleanID == "" || s.app == nil {
		return nil, nil
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionIngressRoutes)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"basic_auth": cleanID}).
		OrderBy("hostname ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	refs := make([]string, 0, len(recs))
	for _, r := range recs {
		refs = append(refs, fmt.Sprintf("ingress_route:%s(%s)", r.GetString("hostname"), r.Id))
	}
	return refs, nil
}

func (s *Service) basicAuthCacheKey(secretID, user, pass string) [32]byte {
	mac := hmac.New(sha256.New, s.basicAuthHMACKey[:])
	var lenBuf [8]byte
	for _, part := range []string{secretID, user, pass} {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(part)))
		_, _ = mac.Write(lenBuf[:])
		_, _ = mac.Write([]byte(part))
	}
	var sum [32]byte
	mac.Sum(sum[:0])
	return sum
}

func (s *Service) epochForSecretLocked(secretID string) secretAuthEpoch {
	return secretAuthEpoch{
		global: s.authGlobalEpoch,
		secret: s.authSecretEpochs[secretID],
	}
}

func (s *Service) currentSecretEpoch(secretID string) secretAuthEpoch {
	s.authCacheMu.RLock()
	epoch := s.epochForSecretLocked(secretID)
	s.authCacheMu.RUnlock()
	return epoch
}

func (s *Service) isBasicAuthVerifiedCached(key [32]byte, secretID string) (bool, secretAuthEpoch) {
	now := s.now()
	s.authCacheMu.RLock()
	entry, ok := s.authVerifiedCache[key]
	epoch := s.epochForSecretLocked(secretID)
	s.authCacheMu.RUnlock()
	return ok && entry.secretID == secretID && now.Before(entry.expiresAt), epoch
}

// cacheBasicAuthVerifiedIfCurrent 在该密钥与全局凭据代数均未变更的前提下写入验证缓存。
// 返回 false 表示校验期间发生了凭据失效或轮换，调用方不得放行旧结果，而应重新解析并复核最新密钥。
func (s *Service) cacheBasicAuthVerifiedIfCurrent(key [32]byte, secretID string, expectedGen uint64, expectedEpoch secretAuthEpoch) bool {
	now := s.now()
	exp := now.Add(basicAuthVerifiedCacheTTL)
	s.authCacheMu.Lock()
	defer s.authCacheMu.Unlock()
	if s.epochForSecretLocked(secretID) != expectedEpoch {
		return false
	}
	if s.authCacheGen != expectedGen {
		// 仅发生 clearAuthCache（如 ReloadRoutes）而凭据代数未变：不写回缓存，但本次校验依然有效。
		return true
	}
	if len(s.authVerifiedCache) >= basicAuthVerifiedCacheMax {
		for k, v := range s.authVerifiedCache {
			if !now.Before(v.expiresAt) {
				delete(s.authVerifiedCache, k)
			}
		}
		if len(s.authVerifiedCache) >= basicAuthVerifiedCacheMax {
			s.authVerifiedCache = make(map[[32]byte]authVerifiedEntry)
		}
	}
	s.authVerifiedCache[key] = authVerifiedEntry{expiresAt: exp, secretID: secretID}
	return true
}

func (s *Service) validateBasicAuthBinding(ctx context.Context, access, secretID string) error {
	if access != AccessBasicAuth {
		return nil
	}
	if secretID == "" {
		return fmt.Errorf("%w: basic_auth secret is required when access is basic_auth", ErrInvalidInput)
	}
	meta, err := s.secrets.Get(ctx, secretID)
	if err != nil {
		return fmt.Errorf("%w: basic_auth secret %q not found", ErrInvalidInput, secretID)
	}
	if meta.Kind != secret.KindBasicAuth {
		return secret.ScopeMismatchError(ModuleName, meta.ID, meta.Kind)
	}
	return nil
}

func (s *Service) resolveBasicAuthSecret(ctx context.Context, secretID string) (string, uint64, secretAuthEpoch, error) {
	if secretID == "" {
		return "", 0, secretAuthEpoch{}, errors.New("empty basic_auth secret id")
	}
	const maxResolveAttempts = 3
	for attempt := 0; attempt < maxResolveAttempts; attempt++ {
		s.authCacheMu.RLock()
		gen := s.authCacheGen
		epoch := s.epochForSecretLocked(secretID)
		cached, ok := s.authCache[secretID]
		s.authCacheMu.RUnlock()
		if ok {
			return cached, gen, epoch, nil
		}

		val, err := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), secretID)
		if err != nil {
			return "", 0, secretAuthEpoch{}, err
		}

		s.authCacheMu.Lock()
		curEpoch := s.epochForSecretLocked(secretID)
		if curEpoch == epoch {
			// 仅缓存代数变化（如 ReloadRoutes）而凭据代数未变时，本次读到的值仍有效：
			// 不写回缓存，直接返回结果而不触发无谓重试。
			if s.authCacheGen == gen {
				s.authCache[secretID] = val
			}
			s.authCacheMu.Unlock()
			return val, gen, epoch, nil
		}
		// 解析期间该密钥（或全局）凭据代数发生了变化：丢弃此次过期结果（绝不写回缓存）并重读最新值。
		s.authCacheMu.Unlock()
	}
	return "", 0, secretAuthEpoch{}, errors.New("basic_auth secret rotated concurrently during resolve")
}

func (s *Service) findRouteRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionIngressRoutes, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) recordToRouteDTO(r *core.Record) RouteDTO {
	host := r.GetString("hostname")
	certStatus, certID, certNotAfter := s.certStore.LookupStatus(host)
	return RouteDTO{
		ID:                    r.Id,
		Hostname:              host,
		Upstream:              r.GetString("upstream"),
		UpstreamTLSSkipVerify: r.GetBool("upstream_tls_skip_verify"),
		Access:                r.GetString("access"),
		BasicAuthSecretID:     r.GetString("basic_auth"),
		AllowAdminUI:          r.GetBool("allow_admin_ui"),
		Enabled:               r.GetBool("enabled"),
		OwnedBy:               r.GetString("owned_by"),
		CertStatus:            certStatus,
		CertID:                certID,
		CertNotAfter:          certNotAfter,
		Created:               r.GetString("created"),
		Updated:               r.GetString("updated"),
	}
}
