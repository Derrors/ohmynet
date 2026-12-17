package agent

import (
	"context"
	"errors"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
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
	col, err := app.FindCollectionByNameOrId(collections.CollectionAgents)
	if err != nil {
		t.Fatal(err)
	}
	secCol, err := app.FindCollectionByNameOrId(collections.CollectionSecrets)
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
		fresh, err := app.FindRecordById(collections.CollectionAgents, rec.Id)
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
		fresh, err := app.FindRecordById(collections.CollectionAgents, rec.Id)
		if err != nil {
			t.Fatal(err)
		}
		if fresh.GetString("pending_token") != "" {
			t.Fatalf("expected pending_token cleared on ErrNotFound, got %q", fresh.GetString("pending_token"))
		}
	})

	t.Run("check_secret_references_returns_db_error_on_both_queries_and_blocks_secret_delete", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			dropTable string
		}{
			{name: "agents_query_error", dropTable: collections.CollectionAgents},
			{name: "agent_frps_configs_query_error", dropTable: collections.CollectionAgentFRPSConfigs},
		} {
			t.Run(tc.name, func(t *testing.T) {
				errApp := pbtest.NewApp(t)
				mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
					DataRootDir:    t.TempDir(),
					UseExplicitEnv: true,
				})
				if err != nil {
					t.Fatal(err)
				}
				secSvc, err := secret.NewService(errApp, mk, nil)
				if err != nil {
					t.Fatal(err)
				}
				svc, err := NewService(ServiceConfig{App: errApp, NetMgr: netx.NewManager(netx.Config{}), Secrets: secSvc})
				if err != nil {
					t.Fatal(err)
				}
				secSvc.RegisterRefCheckerForTest(svc.CheckSecretReferences)

				created, err := secSvc.Create(context.Background(), "admin", "127.0.0.1", secret.CreateInput{
					Name:  "probe-ref-err-" + tc.name,
					Kind:  secret.KindFRP,
					Value: "super-secret-value",
				})
				if err != nil {
					t.Fatal(err)
				}

				// 仅破坏目标查询对应的表，确保两个查询分支各自独立触发并返回错误。
				if _, err := errApp.DB().NewQuery("DROP TABLE " + tc.dropTable).Execute(); err != nil {
					t.Fatalf("drop table %s: %v", tc.dropTable, err)
				}

				if _, err := svc.CheckSecretReferences(context.Background(), created.ID); err == nil {
					t.Fatalf("expected CheckSecretReferences to fail when %s query fails", tc.dropTable)
				}

				// 经 secrets.Delete 端到端断言：引用检查出错时必须拒绝删除并保留原密钥记录。
				if err := secSvc.Delete(context.Background(), "admin", "127.0.0.1", created.ID); err == nil {
					t.Fatalf("expected secrets.Delete to be rejected when %s reference check fails", tc.dropTable)
				}
				if _, err := secSvc.Get(context.Background(), created.ID); err != nil {
					t.Fatalf("secret record must remain intact after rejected delete: %v", err)
				}
			})
		}
	})

	t.Run("sanitize_secret_name_part_trims_before_fallback", func(t *testing.T) {
		cases := []struct {
			in   string
			want string
		}{
			{"", "vps"},
			{"   ", "vps"},
			{"---", "vps"},
			{"香港节点", "vps"},
			{"-东京-01-", "01"},
			{"My_VPS-01", "my_vps-01"},
		}
		for _, tc := range cases {
			if got := sanitizeSecretNamePart(tc.in); got != tc.want {
				t.Errorf("sanitizeSecretNamePart(%q) = %q, want %q", tc.in, got, tc.want)
			}
		}
	})
}
