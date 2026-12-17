package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/secret"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
)

// RegisterAccountFunc 允许单元测试注入自定义账户注册回调，默认使用 lego v4。
type RegisterAccountFunc func(ctx context.Context, directoryURL, email, caBundle string, accountKey crypto.PrivateKey) (string, error)

// -----------------------------------------------------------------------------
// ACME 账户管理
// -----------------------------------------------------------------------------

type legoAccountUser struct {
	email string
	reg   *registration.Resource
	key   crypto.PrivateKey
}

func (u *legoAccountUser) GetEmail() string                        { return u.email }
func (u *legoAccountUser) GetRegistration() *registration.Resource { return u.reg }
func (u *legoAccountUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

// ListAccounts 列出全部 ACME 账户元数据（不含私钥）。
func (s *Service) ListAccounts(_ context.Context) ([]AccountDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionACMEAccounts)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC", "id ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]AccountDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, recordToAccountDTO(r))
	}
	return out, nil
}

// GetAccount 返回单个 ACME 账户元数据（不含私钥）。
func (s *Service) GetAccount(_ context.Context, id string) (*AccountDTO, error) {
	rec, err := s.findAccountRecord(id)
	if err != nil {
		return nil, err
	}
	dto := recordToAccountDTO(rec)
	return &dto, nil
}

// CreateAccount 生成 ECDSA P-256 账户私钥、向 CA 注册账户并将私钥以 kind=acme_account 加密存入密钥库。
func (s *Service) CreateAccount(ctx context.Context, actor, ip string, in AccountInput) (*AccountDTO, error) {
	ca, dirURL, err := DirectoryURLForCA(in.CA, in.DirectoryURL)
	if err != nil {
		return nil, err
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if email != "" && (!strings.Contains(email, "@") || strings.ContainsAny(email, " \t\r\n")) {
		return nil, fmt.Errorf("%w: invalid email %q", ErrInvalidInput, in.Email)
	}

	caBundle := ""
	if ca == CACustom {
		caBundle = strings.TrimSpace(in.CABundle)
		if _, err := ValidateCABundle(caBundle); err != nil {
			return nil, err
		}
	} else if strings.TrimSpace(in.CABundle) != "" {
		return nil, fmt.Errorf("%w: ca_bundle is only allowed for custom CA", ErrInvalidInput)
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionACMEAccounts)
	if err != nil {
		return nil, err
	}
	var dup []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"directory_url": dirURL, "email": email}).
		Limit(1).
		All(&dup); err == nil && len(dup) > 0 {
		return nil, fmt.Errorf("%w: ACME account for (%s, %s) already exists", ErrConflict, dirURL, email)
	}

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ACME account key: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("marshal ACME account key: %w", err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	regFn := s.registerAccountFunc
	if regFn == nil {
		regFn = s.registerAccountWithLego
	}
	regURI, err := regFn(ctx, dirURL, email, caBundle, privKey)
	if err != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "acme.account.create",
			Target: dirURL,
			Result: audit.ResultError,
			Detail: map[string]any{"ca": ca, "email": email, "error": redact.TextWithKey(nil, err.Error())},
			IP:     ip,
		})
		return nil, fmt.Errorf("register ACME account with CA: %w", err)
	}

	secName := fmt.Sprintf("acme-account-%s-%s", ca, core.GenerateDefaultRandomId())
	secMeta, err := s.secrets.Create(ctx, actor, ip, secret.CreateInput{
		Name:        secName,
		Kind:        secret.KindACMEAccount,
		Value:       keyPEM,
		Description: fmt.Sprintf("ACME account key (%s %s)", ca, email),
	})
	if err != nil {
		return nil, fmt.Errorf("store ACME account key in secret vault: %w", err)
	}

	rec := core.NewRecord(col)
	rec.Set("ca", ca)
	rec.Set("directory_url", dirURL)
	rec.Set("email", email)
	rec.Set("key", secMeta.ID)
	rec.Set("registration_uri", regURI)
	rec.Set("ca_bundle", caBundle)
	if err := s.app.Save(rec); err != nil {
		_ = s.secrets.Delete(ctx, actor, ip, secMeta.ID)
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: ACME account for (%s, %s) already exists", ErrConflict, dirURL, email)
		}
		return nil, fmt.Errorf("save ACME account: %w", err)
	}

	dto := recordToAccountDTO(rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "acme.account.create",
		Target: dto.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"ca":               dto.CA,
			"directory_url":    dto.DirectoryURL,
			"email":            dto.Email,
			"registration_uri": dto.RegistrationURI,
		},
		IP: ip,
	})
	return &dto, nil
}

// DeleteAccount 删除未被证书引用的 ACME 账户及其密钥。
func (s *Service) DeleteAccount(ctx context.Context, actor, ip, id string) error {
	rec, err := s.findAccountRecord(id)
	if err != nil {
		return err
	}
	certCol, err := s.app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err == nil {
		var refs []*core.Record
		if err := s.app.RecordQuery(certCol).Where(dbx.HashExp{"account": rec.Id}).Limit(1).All(&refs); err == nil && len(refs) > 0 {
			return fmt.Errorf("%w: ACME account is still referenced by certificate %s", ErrConflict, refs[0].Id)
		}
	}
	s.accountRefCheckersMu.RLock()
	checkers := append([]func(ctx context.Context, accountID string) ([]string, error)(nil), s.accountRefCheckers...)
	s.accountRefCheckersMu.RUnlock()
	for _, fn := range checkers {
		extRefs, extErr := fn(ctx, rec.Id)
		if extErr != nil {
			return fmt.Errorf("check external references for ACME account %s: %w", rec.Id, extErr)
		}
		if len(extRefs) > 0 {
			return fmt.Errorf("%w: ACME account is still referenced by %s", ErrConflict, strings.Join(extRefs, ", "))
		}
	}

	keyID := rec.GetString("key")
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete ACME account: %w", err)
	}
	if keyID != "" {
		_ = s.secrets.Delete(ctx, actor, ip, keyID)
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "acme.account.delete",
		Target: id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"ca":            rec.GetString("ca"),
			"directory_url": rec.GetString("directory_url"),
		},
		IP: ip,
	})
	return nil
}

func (s *Service) registerAccountWithLego(ctx context.Context, directoryURL, email, caBundle string, accountKey crypto.PrivateKey) (string, error) {
	ensureLegoCNAMEDisabled()
	user := &legoAccountUser{
		email: email,
		key:   accountKey,
	}
	httpClient, err := s.newACMEHTTPClient(caBundle)
	if err != nil {
		return "", err
	}
	cfg := lego.NewConfig(user)
	cfg.CADirURL = directoryURL
	cfg.HTTPClient = httpClient

	client, err := lego.NewClient(cfg)
	if err != nil {
		return "", fmt.Errorf("create lego client: %w", err)
	}
	_ = ctx
	reg, err := client.Registration.Register(registration.RegisterOptions{
		TermsOfServiceAgreed: true,
	})
	if err != nil {
		return "", err
	}
	return reg.URI, nil
}

func (s *Service) findAccountRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionACMEAccounts, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) loadAccountCAMap() map[string]string {
	out := make(map[string]string)
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionACMEAccounts)
	if err != nil {
		return out
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).All(&recs); err != nil {
		return out
	}
	for _, r := range recs {
		out[r.Id] = r.GetString("ca")
	}
	return out
}

func recordToAccountDTO(r *core.Record) AccountDTO {
	return AccountDTO{
		ID:              r.Id,
		CA:              r.GetString("ca"),
		DirectoryURL:    r.GetString("directory_url"),
		Email:           r.GetString("email"),
		KeyID:           r.GetString("key"),
		RegistrationURI: r.GetString("registration_uri"),
		HasCABundle:     strings.TrimSpace(r.GetString("ca_bundle")) != "",
		Created:         r.GetString("created"),
		Updated:         r.GetString("updated"),
	}
}
