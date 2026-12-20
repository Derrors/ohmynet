package secret_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func randomKeyB64(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestLoadOrGenerateMasterKey(t *testing.T) {
	t.Parallel()
	t.Run("auto_generate_0600_and_warn_without_key_leak", func(t *testing.T) {
		dir := t.TempDir()
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))

		mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
			DataRootDir:    dir,
			UseExplicitEnv: true,
			Logger:         logger,
		})
		if err != nil {
			t.Fatalf("auto generate: %v", err)
		}
		if len(mk.Bytes) != secret.MasterKeySize {
			t.Fatalf("expected 32 bytes, got %d", len(mk.Bytes))
		}

		keyPath := filepath.Join(dir, secret.DefaultMasterKeyFilename)
		info, err := os.Stat(keyPath)
		if err != nil {
			t.Fatalf("stat generated key: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions, got %04o", info.Mode().Perm())
		}

		// 日志应告警并包含路径，但绝不包含密钥内容。
		logOut := logBuf.String()
		if !strings.Contains(logOut, keyPath) {
			t.Fatalf("expected warning log to mention path %q, got: %s", keyPath, logOut)
		}
		keyB64 := base64.StdEncoding.EncodeToString(mk.Bytes)
		if strings.Contains(logOut, keyB64) {
			t.Fatalf("log must NEVER contain master key material")
		}

		// 再次加载应复用同一密钥，不覆盖已有文件。
		mk2, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
			DataRootDir:    dir,
			UseExplicitEnv: true,
		})
		if err != nil {
			t.Fatalf("reload key: %v", err)
		}
		if !bytes.Equal(mk.Bytes, mk2.Bytes) {
			t.Fatalf("expected reloaded key to match existing key")
		}
	})

	t.Run("priority_env_over_file_over_default", func(t *testing.T) {
		dir := t.TempDir()
		defaultKey := randomKeyB64(t, 32)
		fileKey := randomKeyB64(t, 32)
		envKey := randomKeyB64(t, 32)

		defaultPath := filepath.Join(dir, secret.DefaultMasterKeyFilename)
		if err := os.WriteFile(defaultPath, []byte(defaultKey+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		customPath := filepath.Join(dir, "custom.key")
		if err := os.WriteFile(customPath, []byte("  "+fileKey+"\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		// 优先级 1：OHMYNET_MASTER_KEY
		mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
			DataRootDir:    dir,
			EnvKey:         envKey,
			EnvKeyFile:     customPath,
			UseExplicitEnv: true,
		})
		if err != nil {
			t.Fatalf("load env key: %v", err)
		}
		if base64.StdEncoding.EncodeToString(mk.Bytes) != envKey {
			t.Fatalf("expected env key to win")
		}

		// 优先级 2：OHMYNET_MASTER_KEY_FILE（并验证首尾空白裁剪）
		mk, err = secret.LoadOrGenerateMasterKey(secret.KeyConfig{
			DataRootDir:    dir,
			EnvKeyFile:     customPath,
			UseExplicitEnv: true,
		})
		if err != nil {
			t.Fatalf("load env file key: %v", err)
		}
		if base64.StdEncoding.EncodeToString(mk.Bytes) != fileKey {
			t.Fatalf("expected file key to win")
		}

		// 优先级 3：默认 <dir>/master.key
		mk, err = secret.LoadOrGenerateMasterKey(secret.KeyConfig{
			DataRootDir:    dir,
			UseExplicitEnv: true,
		})
		if err != nil {
			t.Fatalf("load default key: %v", err)
		}
		if base64.StdEncoding.EncodeToString(mk.Bytes) != defaultKey {
			t.Fatalf("expected default key to be loaded")
		}
	})

	t.Run("reject_wide_permissions", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, secret.DefaultMasterKeyFilename)
		if err := os.WriteFile(keyPath, []byte(randomKeyB64(t, 32)+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(keyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
			DataRootDir:    dir,
			UseExplicitEnv: true,
		})
		if err == nil || !strings.Contains(err.Error(), "permissions") {
			t.Fatalf("expected insecure permissions error, got: %v", err)
		}
	})

	t.Run("reject_wrong_length_or_bad_base64", func(t *testing.T) {
		dir := t.TempDir()
		_, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
			DataRootDir:    dir,
			EnvKey:         randomKeyB64(t, 16),
			UseExplicitEnv: true,
		})
		if err == nil || !strings.Contains(err.Error(), "32 bytes") {
			t.Fatalf("expected wrong length error, got: %v", err)
		}

		_, err = secret.LoadOrGenerateMasterKey(secret.KeyConfig{
			DataRootDir:    dir,
			EnvKey:         "!!!not-base64!!!",
			UseExplicitEnv: true,
		})
		if err == nil {
			t.Fatalf("expected base64 error")
		}
	})
}

func setupSecretTestEnv(t *testing.T) (core.App, *audit.Service, *secret.Service, http.Handler, string) {
	t.Helper()
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))

	auditSvc := audit.NewService(app, nil)
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatalf("load key: %v", err)
	}

	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatalf("new secret service: %v", err)
	}

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	se := &core.ServeEvent{App: app, Router: pbRouter}
	secSvc.RegisterRoutes(se)

	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatalf("build mux: %v", err)
	}

	// 创建一个普通用户用于测试鉴权与 API。
	usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatal(err)
	}
	u := core.NewRecord(usersCol)
	u.SetEmail("admin@example.com")
	u.SetPassword("StrongPass123!")
	u.Set("role", "admin")
	if err := app.Save(u); err != nil {
		t.Fatal(err)
	}
	tok, err := u.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	return app, auditSvc, secSvc, mux, tok
}

func TestSecretCRUDAPIAndNoPlaintextOrCiphertextLeak(t *testing.T) {
	t.Parallel()
	app, auditSvc, secSvc, mux, token := setupSecretTestEnv(t)
	ctx := context.Background()
	const plainValue = "test-cloudflare-token-9f8e7d6c5b4a"

	// 未登录访问 /api/secrets 返回 401。
	req := httptest.NewRequest(http.MethodGet, "/api/secrets", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// 普通用户直接访问 PocketBase 集合接口 /api/collections/secrets/records 返回 403。
	req = httptest.NewRequest(http.MethodGet, "/api/collections/secrets/records", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on direct secrets collection API, got %d", rec.Code)
	}

	// 创建密钥。
	createBody := `{"name":"cf-api","kind":"cloudflare","description":"DNS token","value":"` + plainValue + `"}`
	req = httptest.NewRequest(http.MethodPost, "/api/secrets", strings.NewReader(createBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create failed (%d): %s", rec.Code, rec.Body.String())
	}

	var created secret.Metadata
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	rawDBRec, err := app.FindRecordById(collections.CollectionSecrets, created.ID)
	if err != nil {
		t.Fatalf("find raw secret record: %v", err)
	}
	storedCipher := rawDBRec.GetString("ciphertext")
	storedNonce := rawDBRec.GetString("nonce")

	// 校验数据库文件本身不含明文。
	dbBytes, err := os.ReadFile(filepath.Join(app.DataDir(), "data.db"))
	if err != nil {
		t.Fatalf("read data.db: %v", err)
	}
	if bytes.Contains(dbBytes, []byte(plainValue)) {
		t.Fatalf("data.db must NEVER contain plaintext secret value")
	}

	// 校验创建/列表/详情响应中绝不包含明文、密文或 nonce。
	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{"create", "", rec.Body.String()},
		{"list", "/api/secrets", ""},
		{"detail", "/api/secrets/" + created.ID, ""},
	} {
		respText := tc.body
		if tc.path != "" {
			r := httptest.NewRequest(http.MethodGet, tc.path, nil)
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("%s failed (%d): %s", tc.name, w.Code, w.Body.String())
			}
			respText = w.Body.String()
		}
		for _, forbidden := range []string{plainValue, storedCipher, storedNonce, `"ciphertext"`, `"nonce"`, `"value"`} {
			if strings.Contains(respText, forbidden) {
				t.Fatalf("%s response leaked %q: %s", tc.name, forbidden, respText)
			}
		}
	}

	// 仅更新描述（value 留空）不应改动密文与 nonce。
	req = httptest.NewRequest(http.MethodPatch, "/api/secrets/"+created.ID, strings.NewReader(`{"description":"updated desc","value":""}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch failed (%d): %s", rec.Code, rec.Body.String())
	}
	afterPatch, _ := app.FindRecordById(collections.CollectionSecrets, created.ID)
	if afterPatch.GetString("ciphertext") != storedCipher || afterPatch.GetString("nonce") != storedNonce {
		t.Fatalf("empty value update must preserve existing ciphertext and nonce")
	}

	// 内部 Resolve 正确解密并记录调用模块审计（不含明文）。
	resolved, err := secSvc.Resolve(secret.WithCaller(ctx, "ddns"), created.ID)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if resolved != plainValue {
		t.Fatalf("resolved mismatch: got %q", resolved)
	}

	logs, err := auditSvc.Query(ctx, audit.QueryFilter{Action: audit.ActionSecretResolve})
	if err != nil || logs.TotalItems != 1 {
		t.Fatalf("expected 1 resolve audit log, got %+v, err=%v", logs, err)
	}
	if logs.Items[0].Actor != "system:ddns" || logs.Items[0].Result != audit.ResultOK {
		t.Fatalf("unexpected resolve audit entry: %+v", logs.Items[0])
	}
	logJSON, _ := json.Marshal(logs.Items[0])
	if strings.Contains(string(logJSON), plainValue) {
		t.Fatalf("audit log must NEVER contain plaintext")
	}

	// 删除密钥。
	req = httptest.NewRequest(http.MethodDelete, "/api/secrets/"+created.ID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete failed (%d): %s", rec.Code, rec.Body.String())
	}
}

func TestSecretAADBindingPreventsCiphertextSwap(t *testing.T) {
	t.Parallel()
	app, _, secSvc, _, _ := setupSecretTestEnv(t)
	ctx := context.Background()

	s1, err := secSvc.Create(ctx, "u1", "192.0.2.1", secret.CreateInput{
		Name:  "sec-one",
		Value: "value-one",
	})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := secSvc.Create(ctx, "u1", "192.0.2.1", secret.CreateInput{
		Name:  "sec-two",
		Value: "value-two",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 模拟攻击者把 sec-one 的 ciphertext 与 nonce 复制到 sec-two 记录上。
	rec1, _ := app.FindRecordById(collections.CollectionSecrets, s1.ID)
	rec2, _ := app.FindRecordById(collections.CollectionSecrets, s2.ID)
	rec2.Set("ciphertext", rec1.GetString("ciphertext"))
	rec2.Set("nonce", rec1.GetString("nonce"))
	if err := app.Save(rec2); err != nil {
		t.Fatal(err)
	}

	// 因为 AAD 绑定了记录 ID，解密 sec-two 必须失败！
	_, err = secSvc.Resolve(secret.WithCaller(ctx, "test"), s2.ID)
	if !errors.Is(err, secret.ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on copied ciphertext, got: %v", err)
	}
}

func TestWrongMasterKeyDoesNotCrashOrCorruptCiphertext(t *testing.T) {
	t.Parallel()
	app, auditSvc, secSvc, _, _ := setupSecretTestEnv(t)
	ctx := context.Background()

	created, err := secSvc.Create(ctx, "u1", "192.0.2.1", secret.CreateInput{
		Name:  "aliyun-ak",
		Value: "top-secret-value",
	})
	if err != nil {
		t.Fatal(err)
	}

	before, _ := app.FindRecordById(collections.CollectionSecrets, created.ID)
	origCipher := before.GetString("ciphertext")
	origNonce := before.GetString("nonce")

	// 用另一把合法 32 字节主密钥构造新的 Service（模拟更换 master.key 重启）。
	wrongKey, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		EnvKey:         randomKeyB64(t, 32),
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongSvc, err := secret.NewService(app, wrongKey, auditSvc)
	if err != nil {
		t.Fatalf("service startup with different master key should not fail: %v", err)
	}

	// 元数据列表仍正常可读，KeyMismatch 标记为 true。
	if !wrongSvc.KeyMismatch() {
		t.Fatalf("expected wrongSvc.KeyMismatch() to be true")
	}
	items, err := wrongSvc.List(ctx)
	if err != nil || len(items) != 1 {
		t.Fatalf("list should succeed even with wrong master key: items=%+v err=%v", items, err)
	}

	// 主密钥不匹配时，拒绝创建新密钥或更新密文值（防止混合密钥），原密文不变。
	if _, err := wrongSvc.Create(ctx, "u1", "192.0.2.1", secret.CreateInput{
		Name:  "mixed-key-secret",
		Value: "must-not-be-encrypted",
	}); !errors.Is(err, secret.ErrMasterKeyMismatch) {
		t.Fatalf("expected ErrMasterKeyMismatch on Create, got: %v", err)
	}

	newVal := "attempt-overwrite"
	if _, err := wrongSvc.Update(ctx, "u1", "192.0.2.1", created.ID, secret.UpdateInput{
		Value: &newVal,
	}); !errors.Is(err, secret.ErrMasterKeyMismatch) {
		t.Fatalf("expected ErrMasterKeyMismatch on Update value, got: %v", err)
	}

	// Resolve 应返回明确的解密错误，且绝不篡改或删除数据库中的原密文。
	_, err = wrongSvc.Resolve(secret.WithCaller(ctx, "ddns"), created.ID)
	if !errors.Is(err, secret.ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed, got: %v", err)
	}

	after, err := app.FindRecordById(collections.CollectionSecrets, created.ID)
	if err != nil {
		t.Fatalf("secret record should still exist: %v", err)
	}
	if after.GetString("ciphertext") != origCipher || after.GetString("nonce") != origNonce {
		t.Fatalf("ciphertext or nonce was modified on failed decrypt")
	}

	// 换回原主密钥后仍可正常解密，且 KeyMismatch 为 false。
	if secSvc.KeyMismatch() {
		t.Fatalf("expected original service KeyMismatch=false")
	}
	val, err := secSvc.Resolve(secret.WithCaller(ctx, "ddns"), created.ID)
	if err != nil || val != "top-secret-value" {
		t.Fatalf("expected original key to still decrypt intact ciphertext: val=%q err=%v", val, err)
	}
}

func TestMissingMasterKeyFailsWhenSecretsExistAndFingerprintPersisted(t *testing.T) {
	t.Parallel()
	rootDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: filepath.Join(rootDir, "pb_data")})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	// 首次空库加载主密钥 -> 自动生成并写入指纹到 _params。
	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatalf("initial LoadMasterKeyForApp: %v", err)
	}
	svc, err := secret.NewService(app, mk, nil)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if svc.KeyMismatch() {
		t.Fatalf("expected KeyMismatch=false on first init")
	}

	// 验证 _params 中已通过 core/settings 首次持久化主密钥指纹。
	var rawFP string
	if err := app.DB().Select("value").From("_params").Where(dbx.HashExp{"id": "ohmynet.master_key_fingerprint"}).Row(&rawFP); err != nil {
		t.Fatalf("expected fingerprint persisted in _params: %v", err)
	}
	wantFP := secret.MasterKeyFingerprint(mk.Bytes)
	if !strings.Contains(rawFP, wantFP) {
		t.Fatalf("stored fingerprint %s does not contain expected %s", rawFP, wantFP)
	}

	// 写入一条密钥。
	if _, err := svc.Create(context.Background(), "admin", "192.0.2.1", secret.CreateInput{
		Name:  "existing-secret",
		Value: "super-sensitive",
	}); err != nil {
		t.Fatalf("create secret: %v", err)
	}

	// 模拟 master.key 丢失：secrets 集合非空时必须报错退出，绝不能悄悄生成新密钥。
	keyPath := filepath.Join(rootDir, secret.DefaultMasterKeyFilename)
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}

	_, err = secret.LoadMasterKeyForApp(app, secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if !errors.Is(err, secret.ErrMissingMasterKey) {
		t.Fatalf("expected ErrMissingMasterKey when secrets exist and key is missing, got: %v", err)
	}
	if _, statErr := os.Stat(keyPath); !os.IsNotExist(statErr) {
		t.Fatalf("must NOT silently auto-generate master.key when secrets exist")
	}
}

func TestSecretUpdateValueAndDuplicateName(t *testing.T) {
	t.Parallel()
	app, _, secSvc, mux, token := setupSecretTestEnv(t)
	ctx := context.Background()

	s, err := secSvc.Create(ctx, "u1", "192.0.2.1", secret.CreateInput{
		Name:  "mihomo-secret",
		Kind:  "mihomo",
		Value: "old-secret-111",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 同名创建返回 409。
	req := httptest.NewRequest(http.MethodPost, "/api/secrets", strings.NewReader(`{"name":"mihomo-secret","value":"other"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on duplicate name, got %d: %s", rec.Code, rec.Body.String())
	}

	before, _ := app.FindRecordById(collections.CollectionSecrets, s.ID)
	oldCipher := before.GetString("ciphertext")
	oldNonce := before.GetString("nonce")

	// 更新新值会重新生成随机 nonce 和密文。
	req = httptest.NewRequest(http.MethodPatch, "/api/secrets/"+s.ID, strings.NewReader(`{"value":"new-secret-222"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on value update, got %d: %s", rec.Code, rec.Body.String())
	}

	after, _ := app.FindRecordById(collections.CollectionSecrets, s.ID)
	if after.GetString("ciphertext") == oldCipher || after.GetString("nonce") == oldNonce {
		t.Fatalf("expected new ciphertext and nonce after value update")
	}

	got, err := secSvc.Resolve(secret.WithCaller(ctx, "mihomo"), s.ID)
	if err != nil || got != "new-secret-222" {
		t.Fatalf("expected new plaintext, got %q err=%v", got, err)
	}

	// 跨模块作用域隔离——ddns/geoip 不得解密 mihomo 密钥，mihomo 不得解密 cloudflare 密钥。
	if _, err := secSvc.Resolve(secret.WithCaller(ctx, "ddns"), s.ID); !errors.Is(err, secret.ErrScopeMismatch) {
		t.Fatalf("expected ErrScopeMismatch for ddns resolving mihomo secret, got %v", err)
	}
	if _, err := secSvc.Resolve(secret.WithCaller(ctx, "geoip"), s.ID); !errors.Is(err, secret.ErrScopeMismatch) {
		t.Fatalf("expected ErrScopeMismatch for geoip resolving mihomo secret, got %v", err)
	}
	cf, err := secSvc.Create(ctx, "u1", "192.0.2.1", secret.CreateInput{
		Name:  "cf-scope-check",
		Kind:  "cloudflare",
		Value: "cf-tok-999",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secSvc.Resolve(secret.WithCaller(ctx, "mihomo"), cf.ID); !errors.Is(err, secret.ErrScopeMismatch) {
		t.Fatalf("expected ErrScopeMismatch for mihomo resolving cloudflare secret, got %v", err)
	}
	if _, err := secSvc.Resolve(secret.WithCaller(ctx, "geoip"), cf.ID); !errors.Is(err, secret.ErrScopeMismatch) {
		t.Fatalf("expected ErrScopeMismatch for geoip resolving cloudflare secret, got %v", err)
	}
	if val, err := secSvc.Resolve(secret.WithCaller(ctx, "ddns"), cf.ID); err != nil || val != "cf-tok-999" {
		t.Fatalf("expected ddns to resolve cloudflare secret, got %q err=%v", val, err)
	}
}

func TestSecretRBACViewerAndSuperuserRejected(t *testing.T) {
	t.Parallel()
	app, _, _, mux, _ := setupSecretTestEnv(t)

	usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatal(err)
	}
	viewer := core.NewRecord(usersCol)
	viewer.SetEmail("viewer@example.com")
	viewer.SetPassword("StrongPass123!")
	viewer.Set("role", "viewer")
	if err := app.Save(viewer); err != nil {
		t.Fatal(err)
	}
	viewerToken, err := viewer.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	// viewer 可以读取密钥列表，但写接口必须返回 403。
	req := httptest.NewRequest(http.MethodGet, "/api/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+viewerToken)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer GET /api/secrets expected 200, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/secrets", strings.NewReader(`{"name":"v-sec","value":"x"}`))
	req.Header.Set("Authorization", "Bearer "+viewerToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /api/secrets expected 403, got %d: %s", rec.Code, rec.Body.String())
	}

	// PocketBase superuser token 访问业务 /api/secrets 必须返回 403。
	suCol, err := app.FindCollectionByNameOrId(core.CollectionNameSuperusers)
	if err != nil {
		t.Fatal(err)
	}
	su := core.NewRecord(suCol)
	su.SetEmail("super@example.com")
	su.SetPassword("SuperPass123!")
	if err := app.Save(su); err != nil {
		t.Fatal(err)
	}
	suToken, err := su.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+suToken)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("superuser GET /api/secrets expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
}

// TestSecretKindEnumValidationAndAllowedKindsAPI 验证：
// 1. GET /api/secrets 返回完整的 allowed_kinds 枚举清单；
// 2. 新建支持全部 7 个枚举值（大小写归一），空值默认 "generic"，非法值返回 400 并列出允许值；
// 3. 更新修改 kind 时拒绝空值与非法值；
// 4. ErrScopeMismatch 错误消息明确指明「密钥类型不符，请把 kind 改为 X」。
func TestSecretKindEnumValidationAndAllowedKindsAPI(t *testing.T) {
	t.Parallel()
	_, _, secSvc, mux, adminToken := setupSecretTestEnv(t)
	ctx := context.Background()

	// 1. GET /api/secrets 包含 allowed_kinds
	req := httptest.NewRequest(http.MethodGet, "/api/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/secrets status=%d body=%s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Items        []secret.Metadata `json:"items"`
		AllowedKinds []string          `json:"allowed_kinds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.AllowedKinds) != len(secret.AllowedKinds) {
		t.Fatalf("expected %d allowed_kinds, got %v", len(secret.AllowedKinds), listResp.AllowedKinds)
	}

	// 2. 非法 kind 新建返回 400 且提示允许值
	reqBad := httptest.NewRequest(http.MethodPost, "/api/secrets", strings.NewReader(`{"name":"bad-kind","kind":"custom-freeform","value":"v1"}`))
	reqBad.Header.Set("Authorization", "Bearer "+adminToken)
	reqBad.Header.Set("Content-Type", "application/json")
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest || !strings.Contains(recBad.Body.String(), "mihomo") || !strings.Contains(recBad.Body.String(), "generic") {
		t.Fatalf("expected 400 with allowed kinds hint, got %d %s", recBad.Code, recBad.Body.String())
	}

	// 2b. HTTP POST /api/secrets 禁止用户手动新建 tls_key、acme_account 与 agent（含大写），返回 403
	for _, sysKind := range []string{secret.KindTLSKey, "TLS_KEY", secret.KindACMEAccount, "ACME_ACCOUNT", secret.KindAgent, "AGENT"} {
		body := fmt.Sprintf(`{"name":"api-block-%s","kind":%q,"value":"dummy-pem"}`, strings.ToLower(sysKind), sysKind)
		reqSys := httptest.NewRequest(http.MethodPost, "/api/secrets", strings.NewReader(body))
		reqSys.Header.Set("Authorization", "Bearer "+adminToken)
		reqSys.Header.Set("Content-Type", "application/json")
		recSys := httptest.NewRecorder()
		mux.ServeHTTP(recSys, reqSys)
		if recSys.Code != http.StatusForbidden {
			t.Fatalf("expected 403 creating system-managed kind %q via POST /api/secrets, got %d %s", sysKind, recSys.Code, recSys.Body.String())
		}
	}

	// kind=agent 仅允许 agent 模块使用，所有其他模块与 default 分支均拒绝。
	if !secret.IsKindAllowedForModule("agent", secret.KindAgent) {
		t.Fatalf("expected agent module to be allowed to use kind=agent")
	}
	if !secret.IsKindAllowedForModule("agent", secret.KindFRP) || !secret.IsKindAllowedForModule("agent_frps", secret.KindFRP) {
		t.Fatalf("expected agent/agent_frps modules to be allowed to use kind=frp")
	}
	for _, otherMod := range []string{"tunnel", "ddns", "mihomo", "mihomo_config", "acme", "ingress", "geoip", "agent_frps", "", "unknown", "other"} {
		if secret.IsKindAllowedForModule(otherMod, secret.KindAgent) {
			t.Fatalf("expected module %q to be denied kind=agent", otherMod)
		}
	}

	// 3. 空 kind 新建默认归入 generic
	defSec, err := secSvc.Create(ctx, "u1", "192.0.2.1", secret.CreateInput{
		Name:  "default-kind",
		Value: "v-default",
	})
	if err != nil {
		t.Fatalf("create with empty kind failed: %v", err)
	}
	if defSec.Kind != secret.KindGeneric {
		t.Fatalf("expected empty kind to default to generic, got %q", defSec.Kind)
	}

	// 4. 全部枚举值（含大写输入）均可正常创建并归一化为小写
	for _, k := range secret.AllowedKinds {
		val := "val-" + k
		if k == secret.KindBasicAuth {
			val = `{"username":"alice","password":"demo-pass-val"}`
		}
		created, err := secSvc.Create(ctx, "u1", "192.0.2.1", secret.CreateInput{
			Name:  "enum-" + k,
			Kind:  strings.ToUpper(k),
			Value: val,
		})
		if err != nil {
			t.Fatalf("create with valid kind %q failed: %v", k, err)
		}
		if created.Kind != k {
			t.Fatalf("expected normalized kind %q, got %q", k, created.Kind)
		}
	}

	// 5. Update 修改 kind 时拒绝空值与非法值，接受合法枚举值
	emptyKind := ""
	if _, err := secSvc.Update(ctx, "u1", "192.0.2.1", defSec.ID, secret.UpdateInput{Kind: &emptyKind}); !errors.Is(err, secret.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty kind update, got %v", err)
	}
	badKind := "not-a-kind"
	if _, err := secSvc.Update(ctx, "u1", "192.0.2.1", defSec.ID, secret.UpdateInput{Kind: &badKind}); !errors.Is(err, secret.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid kind update, got %v", err)
	}
	goodKind := "MIHOMO"
	updated, err := secSvc.Update(ctx, "u1", "192.0.2.1", defSec.ID, secret.UpdateInput{Kind: &goodKind})
	if err != nil || updated.Kind != secret.KindMihomo {
		t.Fatalf("expected update kind to mihomo, got %+v err=%v", updated, err)
	}

	// 6. ErrScopeMismatch 包含明确操作提示
	_, err = secSvc.Resolve(secret.WithCaller(ctx, "mihomo"), defSec.ID)
	if err != nil {
		t.Fatalf("expected mihomo resolve to succeed after kind updated to mihomo, got %v", err)
	}
	cfKind := secret.KindCloudflare
	if _, err := secSvc.Update(ctx, "u1", "192.0.2.1", defSec.ID, secret.UpdateInput{Kind: &cfKind}); err != nil {
		t.Fatal(err)
	}
	_, err = secSvc.Resolve(secret.WithCaller(ctx, "mihomo"), defSec.ID)
	if !errors.Is(err, secret.ErrScopeMismatch) || !strings.Contains(err.Error(), "密钥类型不符，请把 kind 改为 mihomo") {
		t.Fatalf("expected actionable scope mismatch error, got: %v", err)
	}
}

func TestSecretScopesAndBasicAuthBcrypt(t *testing.T) {
	t.Parallel()
	_, _, secSvc, _, _ := setupSecretTestEnv(t)
	ctx := context.Background()

	// 1. 作用域矩阵
	cases := []struct {
		module  string
		kind    string
		allowed bool
	}{
		{"acme", secret.KindACMEAccount, true},
		{"acme", secret.KindTLSKey, true},
		{"acme", secret.KindCloudflare, true},
		{"acme", secret.KindAliyun, true},
		{"acme", secret.KindDNSPod, true},
		{"acme", secret.KindGeneric, true},
		{"acme", secret.KindMihomo, false},
		{"acme", secret.KindGeoIP, false},
		{"acme", secret.KindMaxMind, false},
		{"acme", secret.KindBasicAuth, false},

		{"ingress", secret.KindTLSKey, true},
		{"ingress", secret.KindBasicAuth, true},
		{"ingress", secret.KindACMEAccount, false},
		{"ingress", secret.KindCloudflare, false},
		{"ingress", secret.KindMihomo, false},
		{"ingress", secret.KindGeneric, false},

		{"ddns", secret.KindCloudflare, true},
		{"ddns", secret.KindAliyun, true},
		{"ddns", secret.KindGeneric, true},
		{"ddns", secret.KindACMEAccount, false},
		{"ddns", secret.KindTLSKey, false},
		{"ddns", secret.KindBasicAuth, false},
		{"ddns", secret.KindMihomo, false},

		{"mihomo_config", secret.KindMihomo, true},
		{"mihomo_config", secret.KindTLSKey, false},

		// 未知模块（含未设置 caller 时的 "unknown"）禁止解密高敏密钥与 frp 凭据；
		// frp 仅允许 tunnel 模块解密，且 tunnel 不得解密其他 kind。
		{"tunnel", secret.KindFRP, true},
		{"tunnel", secret.KindGeneric, false},
		{"tunnel", secret.KindMihomo, false},
		{"tunnel", secret.KindTLSKey, false},
		{"ddns", secret.KindFRP, false},
		{"acme", secret.KindFRP, false},
		{"ingress", secret.KindFRP, false},
		{"mihomo", secret.KindFRP, false},
		{"mihomo_config", secret.KindFRP, false},
		{"geoip", secret.KindFRP, false},
		{"unknown", secret.KindTLSKey, false},
		{"unknown", secret.KindACMEAccount, false},
		{"unknown", secret.KindBasicAuth, false},
		{"unknown", secret.KindFRP, false},
		{"some_unknown_mod", secret.KindTLSKey, false},
		{"some_unknown_mod", secret.KindACMEAccount, false},
		{"some_unknown_mod", secret.KindBasicAuth, false},
		{"some_unknown_mod", secret.KindFRP, false},

		// proxy kind 仅允许 proxy 模块解密，其他模块及未知模块一律拒绝。
		{"proxy", secret.KindProxy, true},
		{"proxy", secret.KindGeneric, false},
		{"proxy", secret.KindMihomo, false},
		{"proxy", secret.KindFRP, false},
		{"ddns", secret.KindProxy, false},
		{"acme", secret.KindProxy, false},
		{"ingress", secret.KindProxy, false},
		{"tunnel", secret.KindProxy, false},
		{"agent", secret.KindProxy, false},
		{"mihomo", secret.KindProxy, false},
		{"mihomo_config", secret.KindProxy, false},
		{"geoip", secret.KindProxy, false},
		{"unknown", secret.KindProxy, false},
		{"some_unknown_mod", secret.KindProxy, false},

		// device kind 仅允许 device 模块解密，其他模块及未知模块一律拒绝。
		{"device", secret.KindDevice, true},
		{"device", secret.KindGeneric, false},
		{"device", secret.KindMihomo, false},
		{"device", secret.KindProxy, false},
		{"proxy", secret.KindDevice, false},
		{"ddns", secret.KindDevice, false},
		{"acme", secret.KindDevice, false},
		{"ingress", secret.KindDevice, false},
		{"tunnel", secret.KindDevice, false},
		{"agent", secret.KindDevice, false},
		{"mihomo", secret.KindDevice, false},
		{"mihomo_config", secret.KindDevice, false},
		{"geoip", secret.KindDevice, false},
		{"unknown", secret.KindDevice, false},
		{"some_unknown_mod", secret.KindDevice, false},
	}
	for _, tc := range cases {
		if got := secret.IsKindAllowedForModule(tc.module, tc.kind); got != tc.allowed {
			t.Errorf("IsKindAllowedForModule(%q, %q) = %v, want %v", tc.module, tc.kind, got, tc.allowed)
		}
	}

	// 2. basic_auth 仅存 bcrypt 哈希，永不存明文密码
	sentinelPlain := "SENTINEL-BASIC-AUTH-PASS-9942"
	created, err := secSvc.Create(ctx, "admin1", "192.0.2.1", secret.CreateInput{
		Name:  "ingress-admin-auth",
		Kind:  secret.KindBasicAuth,
		Value: `{"username":"bob","password":"` + sentinelPlain + `"}`,
	})
	if err != nil {
		t.Fatalf("create basic_auth secret: %v", err)
	}

	// ddns / acme / mihomo / geoip / unknown(裸 ctx) 均不得解密 basic_auth
	for _, deniedMod := range []string{"ddns", "acme", "mihomo", "geoip", "unknown"} {
		if _, err := secSvc.Resolve(secret.WithCaller(ctx, deniedMod), created.ID); !errors.Is(err, secret.ErrScopeMismatch) {
			t.Fatalf("expected ErrScopeMismatch for module %q resolving basic_auth, got %v", deniedMod, err)
		}
	}
	if _, err := secSvc.Resolve(ctx, created.ID); !errors.Is(err, secret.ErrScopeMismatch) {
		t.Fatalf("expected ErrScopeMismatch for unlabeled ctx (unknown caller) resolving basic_auth, got %v", err)
	}

	// ingress 允许解密，且解密后不含明文密码、仅含 bcrypt 哈希
	resolved, err := secSvc.Resolve(secret.WithCaller(ctx, "ingress"), created.ID)
	if err != nil {
		t.Fatalf("ingress resolve basic_auth failed: %v", err)
	}
	if strings.Contains(resolved, sentinelPlain) {
		t.Fatalf("basic_auth decrypted payload must not contain plaintext password: %s", resolved)
	}
	if !strings.Contains(resolved, "$2a$") && !strings.Contains(resolved, "$2b$") {
		t.Fatalf("expected bcrypt hash in stored basic_auth payload, got: %s", resolved)
	}
	if !secret.VerifyBasicAuth(resolved, "bob", sentinelPlain) {
		t.Fatalf("VerifyBasicAuth failed for valid credentials")
	}
	if secret.VerifyBasicAuth(resolved, "bob", "wrong-pass") {
		t.Fatalf("VerifyBasicAuth unexpectedly succeeded for wrong password")
	}
	if secret.VerifyBasicAuth(resolved, "mallory", sentinelPlain) {
		t.Fatalf("VerifyBasicAuth unexpectedly succeeded for wrong username")
	}

	// 非法 kind 切换为 basic_auth 不提供新值时必须拒绝
	other, err := secSvc.Create(ctx, "admin1", "192.0.2.1", secret.CreateInput{
		Name:  "plain-generic",
		Kind:  secret.KindGeneric,
		Value: "not-hashed",
	})
	if err != nil {
		t.Fatal(err)
	}
	baKind := secret.KindBasicAuth
	if _, err := secSvc.Update(ctx, "admin1", "192.0.2.1", other.ID, secret.UpdateInput{Kind: &baKind}); !errors.Is(err, secret.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput switching generic->basic_auth without new credential, got %v", err)
	}

	// 系统托管私钥（tls_key / acme_account）禁止修改 kind 或 value，且普通密钥禁止改 kind 为系统托管类型
	for _, sysKind := range []string{secret.KindTLSKey, secret.KindACMEAccount} {
		sysSec, err := secSvc.Create(ctx, "system:acme", "", secret.CreateInput{
			Name:  "sys-" + sysKind,
			Kind:  sysKind,
			Value: "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----",
		})
		if err != nil {
			t.Fatalf("create %s: %v", sysKind, err)
		}
		// 未知 caller 不得解密
		if _, err := secSvc.Resolve(ctx, sysSec.ID); !errors.Is(err, secret.ErrScopeMismatch) {
			t.Fatalf("expected ErrScopeMismatch for unknown caller resolving %s, got %v", sysKind, err)
		}
		// 禁止把 kind 改成 mihomo
		mihomoKind := secret.KindMihomo
		if _, err := secSvc.Update(ctx, "admin1", "192.0.2.1", sysSec.ID, secret.UpdateInput{Kind: &mihomoKind}); !errors.Is(err, secret.ErrImmutableSecret) {
			t.Fatalf("expected ErrImmutableSecret changing %s kind to mihomo, got %v", sysKind, err)
		}
		// 禁止修改密文值
		newVal := "hijacked"
		if _, err := secSvc.Update(ctx, "admin1", "192.0.2.1", sysSec.ID, secret.UpdateInput{Value: &newVal}); !errors.Is(err, secret.ErrImmutableSecret) {
			t.Fatalf("expected ErrImmutableSecret updating %s value, got %v", sysKind, err)
		}
		// 允许修改描述
		newDesc := "updated description"
		if _, err := secSvc.Update(ctx, "admin1", "192.0.2.1", sysSec.ID, secret.UpdateInput{Description: &newDesc}); err != nil {
			t.Fatalf("expected description update on %s to succeed, got %v", sysKind, err)
		}
		// 禁止把普通密钥 kind 改成 tls_key / acme_account
		targetSys := sysKind
		if _, err := secSvc.Update(ctx, "admin1", "192.0.2.1", other.ID, secret.UpdateInput{Kind: &targetSys}); !errors.Is(err, secret.ErrImmutableSecret) {
			t.Fatalf("expected ErrImmutableSecret switching generic->%s, got %v", sysKind, err)
		}
	}

	// 删除被业务模块引用的密钥必须返回 ErrInUse
	secSvc.RegisterRefCheckerForTest(func(_ context.Context, secretID string) ([]string, error) {
		if secretID == created.ID {
			return []string{"ingress_route:portal.example.com"}, nil
		}
		return nil, nil
	})
	if err := secSvc.Delete(ctx, "admin1", "192.0.2.1", created.ID); !errors.Is(err, secret.ErrInUse) {
		t.Fatalf("expected ErrInUse deleting referenced secret, got %v", err)
	}
}

func TestValidateNamedRefCheckersEnforcesBidirectionalSetAndNoUnnamed(t *testing.T) {
	t.Parallel()
	app := pbtest.NewApp(t)
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: t.TempDir()})
	if err != nil {
		t.Fatalf("load master key: %v", err)
	}
	auditSvc := audit.NewService(app, nil)
	noop := func(context.Context, string) ([]string, error) { return nil, nil }

	t.Run("empty_module_name_and_nil_checker_rejected", func(t *testing.T) {
		svc, err := secret.NewService(app, mk, auditSvc)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterNamedRefChecker("", noop); !errors.Is(err, secret.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for empty module name, got %v", err)
		}
		if err := svc.RegisterNamedRefChecker("   ", noop); !errors.Is(err, secret.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for whitespace module name, got %v", err)
		}
		if err := svc.RegisterNamedRefChecker("mihomo", nil); !errors.Is(err, secret.ErrDependencyMissing) {
			t.Fatalf("expected ErrDependencyMissing for nil callback, got %v", err)
		}
		if err := svc.ValidateRequiredDeps(); !errors.Is(err, secret.ErrDependencyMissing) {
			t.Fatalf("expected rejected registrations not to satisfy ValidateRequiredDeps, got %v", err)
		}
	})

	t.Run("empty_required_modules_rejected", func(t *testing.T) {
		svc, err := secret.NewService(app, mk, auditSvc)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterNamedRefChecker("mihomo", noop); err != nil {
			t.Fatal(err)
		}
		if err := svc.ValidateNamedRefCheckers(); !errors.Is(err, secret.ErrDependencyMissing) {
			t.Fatalf("expected ErrDependencyMissing for empty requiredModules, got %v", err)
		}
	})

	t.Run("unnamed_checker_mixed_with_named_rejected", func(t *testing.T) {
		svc, err := secret.NewService(app, mk, auditSvc)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterNamedRefChecker("mihomo", noop); err != nil {
			t.Fatal(err)
		}
		svc.RegisterRefCheckerForTest(noop)
		if err := svc.ValidateNamedRefCheckers("mihomo"); !errors.Is(err, secret.ErrDependencyMissing) {
			t.Fatalf("expected ErrDependencyMissing when unnamed checker is present, got %v", err)
		}
	})

	t.Run("unexpected_extra_module_rejected", func(t *testing.T) {
		svc, err := secret.NewService(app, mk, auditSvc)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterNamedRefChecker("mihomo", noop); err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterNamedRefChecker("undeclared_extra", noop); err != nil {
			t.Fatal(err)
		}
		err = svc.ValidateNamedRefCheckers("mihomo")
		if !errors.Is(err, secret.ErrDependencyMissing) || !strings.Contains(err.Error(), "undeclared_extra") {
			t.Fatalf("expected ErrDependencyMissing mentioning undeclared_extra, got %v", err)
		}
	})

	t.Run("exact_named_set_succeeds", func(t *testing.T) {
		svc, err := secret.NewService(app, mk, auditSvc)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterNamedRefChecker("mihomo", noop); err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterNamedRefChecker("ddns", noop); err != nil {
			t.Fatal(err)
		}
		if err := svc.ValidateNamedRefCheckers("mihomo", "ddns"); err != nil {
			t.Fatalf("expected exact named set to succeed, got %v", err)
		}
	})
}

func TestSecretValueRevisionAtomicAndOpaque(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app := pbtest.NewApp(t)
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: t.TempDir()})
	if err != nil {
		t.Fatalf("load master key: %v", err)
	}
	auditSvc := audit.NewService(app, nil)
	svc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	created, err := svc.Create(ctx, "admin1", "192.0.2.1", secret.CreateInput{
		Name:  "proxy-sub-url",
		Kind:  secret.KindProxy,
		Value: "https://example.com/sub-v1",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	plain1, rev1, err := svc.ResolveWithRevision(secret.WithCaller(ctx, "proxy"), created.ID)
	if err != nil {
		t.Fatalf("ResolveWithRevision: %v", err)
	}
	if plain1 != "https://example.com/sub-v1" {
		t.Fatalf("unexpected plaintext: %q", plain1)
	}
	if rev1.IsZero() {
		t.Fatal("expected non-zero ValueRevision")
	}
	if got := fmt.Sprint(rev1); got != "[redacted-secret-revision]" {
		t.Fatalf("expected redacted String(), got %q", got)
	}

	// 事务读视图下不写审计日志即可得到一致的修订标记。
	var auditBefore int
	if err := app.DB().Select("COUNT(*)").From(collections.CollectionAuditLogs).Row(&auditBefore); err != nil {
		t.Fatalf("count audit logs: %v", err)
	}
	var txRev secret.ValueRevision
	if err := app.RunInTransaction(func(txApp core.App) error {
		var rErr error
		txRev, rErr = svc.ValueRevisionInApp(txApp, created.ID)
		return rErr
	}); err != nil {
		t.Fatalf("ValueRevisionInApp in tx: %v", err)
	}
	if !txRev.Equal(rev1) {
		t.Fatal("expected tx ValueRevisionInApp to match ResolveWithRevision")
	}
	var auditAfter int
	if err := app.DB().Select("COUNT(*)").From(collections.CollectionAuditLogs).Row(&auditAfter); err != nil {
		t.Fatalf("count audit logs after: %v", err)
	}
	if auditAfter != auditBefore {
		t.Fatalf("ValueRevisionInApp must not write audit logs: before=%d after=%d", auditBefore, auditAfter)
	}

	// 仅改描述不改密文或类型时，修订标记保持不变。
	desc := "metadata only"
	if _, err := svc.Update(ctx, "admin1", "192.0.2.1", created.ID, secret.UpdateInput{Description: &desc}); err != nil {
		t.Fatalf("Update description: %v", err)
	}
	revAfterMeta, err := svc.ValueRevisionInApp(app, created.ID)
	if err != nil {
		t.Fatalf("ValueRevisionInApp after meta update: %v", err)
	}
	if !revAfterMeta.Equal(rev1) {
		t.Fatal("expected description-only update to preserve ValueRevision")
	}

	// 记录原 updated 时间戳，原地更新密文后将 updated 钉回同一毫秒，修订标记仍必须变化。
	var origUpdated string
	if err := app.DB().Select("updated").From(collections.CollectionSecrets).Where(dbx.HashExp{"id": created.ID}).Row(&origUpdated); err != nil {
		t.Fatalf("read original updated: %v", err)
	}
	newVal := "https://example.com/sub-v2"
	if _, err := svc.Update(ctx, "admin1", "192.0.2.1", created.ID, secret.UpdateInput{Value: &newVal}); err != nil {
		t.Fatalf("Update value: %v", err)
	}
	if _, err := app.DB().NewQuery("UPDATE secrets SET updated = {:u} WHERE id = {:id}").
		Bind(dbx.Params{"u": origUpdated, "id": created.ID}).Execute(); err != nil {
		t.Fatalf("pin updated timestamp: %v", err)
	}
	rev2, err := svc.ValueRevisionInApp(app, created.ID)
	if err != nil {
		t.Fatalf("ValueRevisionInApp after value update: %v", err)
	}
	if rev2.Equal(rev1) {
		t.Fatal("expected in-place value update with identical updated timestamp to change ValueRevision")
	}

	// 作用域不匹配时 ResolveWithRevision 仍返回当前记录修订标记，便于调用方感知后续修复。
	_, scopeRev, err := svc.ResolveWithRevision(secret.WithCaller(ctx, "ddns"), created.ID)
	if !errors.Is(err, secret.ErrScopeMismatch) {
		t.Fatalf("expected ErrScopeMismatch, got %v", err)
	}
	if !scopeRev.Equal(rev2) {
		t.Fatal("expected scope-mismatch ResolveWithRevision to still report current ValueRevision")
	}

	// 缺失 ID 返回 ErrNotFound；表读取故障不得被误判为 ErrNotFound。
	if _, err := svc.ValueRevisionInApp(app, "nonexistent-id"); !errors.Is(err, secret.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing secret, got %v", err)
	}
	if _, err := svc.ValueRevisionInApp(app, "   "); !errors.Is(err, secret.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for empty secret id, got %v", err)
	}

	brokenApp := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := brokenApp.Bootstrap(); err != nil {
		t.Fatalf("bootstrap bare app: %v", err)
	}
	t.Cleanup(func() { _ = brokenApp.ClearBootstrap() })
	_, dbErr := svc.ValueRevisionInApp(brokenApp, created.ID)
	if dbErr == nil || errors.Is(dbErr, secret.ErrNotFound) {
		t.Fatalf("expected non-ErrNotFound DB error when secrets table is unavailable, got %v", dbErr)
	}
}
