package agent

import (
	"context"
	"errors"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/migrations"
)

type errPendingSecretStore struct {
	pendingID  string
	pendingErr error
	activeID   string
	activeVal  string
}

func (s *errPendingSecretStore) Create(context.Context, string, string, secret.CreateInput) (*secret.Metadata, error) {
	return nil, errors.New("unused")
}
func (s *errPendingSecretStore) Update(context.Context, string, string, string, secret.UpdateInput) (*secret.Metadata, error) {
	return nil, errors.New("unused")
}
func (s *errPendingSecretStore) Delete(context.Context, string, string, string) error {
	return nil
}
func (s *errPendingSecretStore) Get(context.Context, string) (*secret.Metadata, error) {
	return nil, secret.ErrNotFound
}
func (s *errPendingSecretStore) List(context.Context) ([]secret.Metadata, error) {
	return nil, nil
}
func (s *errPendingSecretStore) Resolve(_ context.Context, id string) (string, error) {
	if id == s.pendingID {
		return "", s.pendingErr
	}
	if id == s.activeID {
		return s.activeVal, nil
	}
	return "", secret.ErrNotFound
}

func TestResolveActiveTokenPendingErrorHandling(t *testing.T) {
	app := pbtest.NewApp(t)
	col, err := app.FindCollectionByNameOrId(migrations.CollectionAgents)
	if err != nil {
		t.Fatal(err)
	}
	secCol, err := app.FindCollectionByNameOrId(migrations.CollectionSecrets)
	if err != nil {
		t.Fatal(err)
	}
	makeDummySecret := func(name string) string {
		r := core.NewRecord(secCol)
		r.Set("name", name)
		r.Set("kind", secret.KindAgent)
		r.Set("ciphertext", "x")
		r.Set("nonce", "y")
		r.Set("key_version", 1)
		if err := app.Save(r); err != nil {
			t.Fatal(err)
		}
		return r.Id
	}
	activeID := makeDummySecret("active-agent-tok")
	pendingID := makeDummySecret("pending-agent-tok")

	createAgentRec := func(name, pend string) *core.Record {
		r := core.NewRecord(col)
		r.Set("name", name)
		r.Set("url", "https://192.0.2.10:9443")
		r.Set("spki_sha256", "sha256:0000000000000000000000000000000000000000000000000000000000000000")
		r.Set("token", activeID)
		r.Set("pending_token", pend)
		r.Set("enabled", true)
		if err := app.Save(r); err != nil {
			t.Fatal(err)
		}
		return r
	}

	t.Run("non_not_found_error_preserves_pending_token", func(t *testing.T) {
		rec := createAgentRec("agent-decrypt-err", pendingID)
		store := &errPendingSecretStore{
			pendingID:  pendingID,
			pendingErr: secret.ErrDecryptFailed,
			activeID:   activeID,
			activeVal:  "active-plain",
		}
		svc, err := NewService(ServiceConfig{App: app, NetMgr: netx.NewManager(netx.Config{}), Secrets: store})
		if err != nil {
			t.Fatal(err)
		}

		_, rErr := svc.resolveActiveTokenWithRecoveryLocked(context.Background(), rec)
		if !errors.Is(rErr, secret.ErrDecryptFailed) {
			t.Fatalf("expected ErrDecryptFailed, got %v", rErr)
		}
		fresh, err := app.FindRecordById(migrations.CollectionAgents, rec.Id)
		if err != nil {
			t.Fatal(err)
		}
		if fresh.GetString("pending_token") != pendingID {
			t.Fatalf("pending_token must be preserved on non-NotFound error, got %q", fresh.GetString("pending_token"))
		}
	})

	t.Run("not_found_error_clears_pending_token_and_falls_back", func(t *testing.T) {
		rec := createAgentRec("agent-not-found", pendingID)
		store := &errPendingSecretStore{
			pendingID:  pendingID,
			pendingErr: secret.ErrNotFound,
			activeID:   activeID,
			activeVal:  "active-plain",
		}
		svc, err := NewService(ServiceConfig{App: app, NetMgr: netx.NewManager(netx.Config{}), Secrets: store})
		if err != nil {
			t.Fatal(err)
		}

		got, rErr := svc.resolveActiveTokenWithRecoveryLocked(context.Background(), rec)
		if rErr != nil || got != "active-plain" {
			t.Fatalf("expected fallback to active-plain, got %q err=%v", got, rErr)
		}
		fresh, err := app.FindRecordById(migrations.CollectionAgents, rec.Id)
		if err != nil {
			t.Fatal(err)
		}
		if fresh.GetString("pending_token") != "" {
			t.Fatalf("expected pending_token cleared on ErrNotFound, got %q", fresh.GetString("pending_token"))
		}
	})

	t.Run("check_secret_references_returns_db_error", func(t *testing.T) {
		errApp := pbtest.NewApp(t)
		svc, err := NewService(ServiceConfig{App: errApp, NetMgr: netx.NewManager(netx.Config{}), Secrets: &errPendingSecretStore{}})
		if err != nil {
			t.Fatal(err)
		}
		cfgCol, err := errApp.FindCollectionByNameOrId(migrations.CollectionAgentFRPSConfigs)
		if err != nil {
			t.Fatal(err)
		}
		if err := errApp.Delete(cfgCol); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.CheckSecretReferences(context.Background(), "sec-any"); err == nil {
			t.Fatal("expected CheckSecretReferences to return error when query fails")
		}
	})
}
