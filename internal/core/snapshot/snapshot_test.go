package snapshot_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
)

func newSnapshotTestSvc(t *testing.T) *snapshot.Service {
	t.Helper()
	app := pbtest.NewApp(t)
	return snapshot.NewServiceWithKey(app, nil)
}

func TestSnapshotSaveDeduplicationAndHistory(t *testing.T) {
	svc := newSnapshotTestSvc(t)
	ctx := context.Background()
	applied := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

	// 第一次保存成功创建。
	s1, created, err := svc.Save(ctx, snapshot.SaveInput{
		Module:    "mihomo",
		Target:    "mihomo:main/config.yaml",
		Content:   "port: 7890\nmode: rule\n",
		CreatedBy: "admin1",
		AppliedAt: &applied,
		Note:      "initial baseline",
	})
	if err != nil {
		t.Fatalf("save s1: %v", err)
	}
	if !created || s1.Parent != "" || s1.ContentHash == "" || s1.AppliedAt == nil {
		t.Fatalf("unexpected s1: created=%v snap=%+v", created, s1)
	}

	// 相同内容重复保存应去重，不创建新记录。
	s1Dup, created, err := svc.Save(ctx, snapshot.SaveInput{
		Module:    "mihomo",
		Target:    "mihomo:main/config.yaml",
		Content:   "port: 7890\nmode: rule\n",
		CreatedBy: "admin1",
		Note:      "duplicate save",
	})
	if err != nil {
		t.Fatalf("save duplicate: %v", err)
	}
	if created {
		t.Fatalf("expected deduplication (created=false) on identical content")
	}
	if s1Dup.ID != s1.ID {
		t.Fatalf("expected existing snapshot ID %s, got %s", s1.ID, s1Dup.ID)
	}

	// 内容变化后创建新快照，parent 指向 s1。
	s2, created, err := svc.Save(ctx, snapshot.SaveInput{
		Module:    "mihomo",
		Target:    "mihomo:main/config.yaml",
		Content:   "port: 7890\nmode: global\nlog-level: info\n",
		CreatedBy: "admin1",
		Note:      "switch mode",
	})
	if err != nil {
		t.Fatalf("save s2: %v", err)
	}
	if !created || s2.Parent != s1.ID {
		t.Fatalf("expected new snapshot with parent %s, got created=%v snap=%+v", s1.ID, created, s2)
	}

	// 回退到与 s1 相同内容时，因最新快照是 s2，应保存为 s3（parent=s2）。
	s3, created, err := svc.Save(ctx, snapshot.SaveInput{
		Module:    "mihomo",
		Target:    "mihomo:main/config.yaml",
		Content:   "port: 7890\nmode: rule\n",
		CreatedBy: "admin1",
		Note:      "rollback",
	})
	if err != nil {
		t.Fatalf("save s3: %v", err)
	}
	if !created || s3.Parent != s2.ID {
		t.Fatalf("expected rollback snapshot with parent %s, got created=%v snap=%+v", s2.ID, created, s3)
	}

	// Get 和 List 行为验证。
	fetched, err := svc.Get(ctx, s2.ID)
	if err != nil || fetched.Content != s2.Content {
		t.Fatalf("get s2 failed: %+v err=%v", fetched, err)
	}

	list, err := svc.List(ctx, "mihomo:main/config.yaml")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 3 {
		t.Fatalf("expected 3 snapshots, got %d", len(list))
	}
	if list[0].ID != s3.ID || list[1].ID != s2.ID || list[2].ID != s1.ID {
		t.Fatalf("expected newest-first order [s3, s2, s1], got [%s, %s, %s]", list[0].ID, list[1].ID, list[2].ID)
	}
}

func TestSnapshotDiff(t *testing.T) {
	svc := newSnapshotTestSvc(t)
	ctx := context.Background()

	a, _, err := svc.Save(ctx, snapshot.SaveInput{
		Module:  "mihomo",
		Target:  "config.yaml",
		Content: "line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := svc.Save(ctx, snapshot.SaveInput{
		Module:  "mihomo",
		Target:  "config.yaml",
		Content: "line1\nline2-edited\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10\nline11-added\n",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 相同快照 diff 为空。
	if d := svc.Diff(*a, *a); d != "" {
		t.Fatalf("expected empty diff for identical snapshots, got:\n%s", d)
	}

	// 不同快照输出标准 unified diff。
	d, err := svc.DiffByID(ctx, a.ID, b.ID)
	if err != nil {
		t.Fatalf("diff by id: %v", err)
	}
	for _, want := range []string{
		"--- a/config.yaml",
		"+++ b/config.yaml",
		"@@ -",
		"-line2\n",
		"+line2-edited\n",
		"+line11-added\n",
	} {
		if !strings.Contains(d, want) {
			t.Fatalf("unified diff missing %q:\n%s", want, d)
		}
	}
}

func TestSnapshotConcurrentSavePreservesLinearParentChain(t *testing.T) {
	svc := newSnapshotTestSvc(t)
	ctx := context.Background()

	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _, err := svc.Save(ctx, snapshot.SaveInput{
				Module:  "mihomo",
				Target:  "concurrent/config.yaml",
				Content: fmt.Sprintf("version: %d\n", idx),
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent save failed: %v", err)
	}

	list, err := svc.List(ctx, "concurrent/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != n {
		t.Fatalf("expected %d snapshots, got %d", n, len(list))
	}

	// 验证 parent 链线性无分叉：每个 parent 最多出现一次，且恰好 1 个根节点（parent==""）。
	parentSeen := make(map[string]int)
	roots := 0
	for _, s := range list {
		if s.Parent == "" {
			roots++
		} else {
			parentSeen[s.Parent]++
			if parentSeen[s.Parent] > 1 {
				t.Fatalf("parent chain forked at %s", s.Parent)
			}
		}
	}
	if roots != 1 {
		t.Fatalf("expected exactly 1 root snapshot, got %d", roots)
	}
}

func TestEncryptedSnapshotStorageRedactionAndDiffGuard(t *testing.T) {
	app := pbtest.NewApp(t)

	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	mk := &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}
	svc := snapshot.NewServiceWithKey(app, mk)
	ctx := context.Background()

	sentinel := "SENTINEL-MIHOMO-NODE-PASSWORD-7741"
	plainYAML := "secret: " + sentinel + "\nrules:\n  - MATCH,DIRECT\n"

	s1, created, err := svc.Save(ctx, snapshot.SaveInput{
		Module:    "mihomo_config",
		Target:    "mihomo:demo:config",
		Content:   plainYAML,
		Encrypted: true,
		CreatedBy: "admin1",
		Note:      "before apply",
	})
	if err != nil {
		t.Fatalf("save encrypted snapshot: %v", err)
	}
	if !created || !s1.Encrypted || s1.Content != "" {
		t.Fatalf("expected encrypted snapshot with redacted Content, got created=%v snap=%+v", created, s1)
	}

	// 1. 直接读取数据库集合记录：content 必须不是明文、不含哨兵字符串，且有 nonce 与 encrypted=true
	rawRec, err := app.FindRecordById(collections.CollectionSnapshots, s1.ID)
	if err != nil {
		t.Fatalf("find raw record: %v", err)
	}
	if !rawRec.GetBool("encrypted") {
		t.Fatalf("expected encrypted=true in DB")
	}
	if rawRec.GetString("nonce") == "" {
		t.Fatalf("expected non-empty nonce in DB")
	}
	if strings.Contains(rawRec.GetString("content"), sentinel) {
		t.Fatalf("DB content column contains plaintext sentinel!")
	}

	// 2. 相同内容重复保存应按明文哈希去重
	s1Dup, created2, err := svc.Save(ctx, snapshot.SaveInput{
		Module:    "mihomo_config",
		Target:    "mihomo:demo:config",
		Content:   plainYAML,
		Encrypted: true,
		CreatedBy: "admin1",
	})
	if err != nil || created2 || s1Dup.ID != s1.ID {
		t.Fatalf("expected deduplication for encrypted snapshot, got id=%v created=%v err=%v", s1Dup, created2, err)
	}

	// 3. Get、List、JSON 序列化均不得包含密文或明文哨兵
	got, err := svc.Get(ctx, s1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Content != "" {
		t.Fatalf("Get on encrypted snapshot leaked content: %q", got.Content)
	}
	list, err := svc.List(ctx, "mihomo:demo:config")
	if err != nil || len(list) != 1 || list[0].Content != "" {
		t.Fatalf("List on encrypted snapshot leaked content or wrong count: %+v err=%v", list, err)
	}
	blob, _ := json.Marshal(list)
	if strings.Contains(string(blob), sentinel) || strings.Contains(string(blob), rawRec.GetString("content")) {
		t.Fatalf("JSON serialization leaked plaintext or ciphertext")
	}

	// 4. GetDecrypted 正常解密回原始明文
	decSnap, decContent, err := svc.GetDecrypted(ctx, s1.ID)
	if err != nil || !decSnap.Encrypted || decContent != plainYAML {
		t.Fatalf("GetDecrypted mismatch: err=%v got=%q", err, decContent)
	}

	// 5. Diff 和 DiffByID 禁止用于加密快照
	s2, _, err := svc.Save(ctx, snapshot.SaveInput{
		Module:    "mihomo_config",
		Target:    "mihomo:demo:config",
		Content:   plainYAML + "# v2\n",
		Encrypted: true,
		CreatedBy: "admin1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if d := svc.Diff(*s1, *s2); d != "" {
		t.Fatalf("expected empty Diff for encrypted snapshots, got %q", d)
	}
	if _, err := svc.DiffByID(ctx, s1.ID, s2.ID); !errors.Is(err, snapshot.ErrEncryptedSnapshotDiffForbidden) {
		t.Fatalf("expected ErrEncryptedSnapshotDiffForbidden, got %v", err)
	}

	// 快照密文绑定 SnapshotDomain AAD，不得被其他域或零值域解密。
	if _, err := secret.OpenRecord(mk, secret.ProxySnapshotDomain(), rawRec.Id, rawRec.GetString("content"), rawRec.GetString("nonce")); !errors.Is(err, secret.ErrDecryptFailed) {
		t.Fatalf("expected snapshot ciphertext to fail decryption with proxy_snapshot domain, got %v", err)
	}
	if _, err := secret.OpenRecord(mk, secret.ProxyManualNodeDomain(), rawRec.Id, rawRec.GetString("content"), rawRec.GetString("nonce")); !errors.Is(err, secret.ErrDecryptFailed) {
		t.Fatalf("expected snapshot ciphertext to fail decryption with proxy_manual_node domain, got %v", err)
	}
	if _, err := secret.OpenRecord(mk, secret.RecordDomain{}, rawRec.Id, rawRec.GetString("content"), rawRec.GetString("nonce")); !errors.Is(err, secret.ErrDecryptFailed) {
		t.Fatalf("expected snapshot ciphertext to fail decryption with zero domain, got %v", err)
	}

	// M3: DeleteByTarget 级联删除该目标下的全部快照，且不影响其他目标
	otherSnap, _, err := svc.Save(ctx, snapshot.SaveInput{
		Module:    "mihomo_config",
		Target:    "mihomo_config:other-inst",
		Content:   "other: true\n",
		Encrypted: true,
		CreatedBy: "admin1",
	})
	if err != nil {
		t.Fatal(err)
	}
	nDeleted, err := svc.DeleteByTarget(ctx, "mihomo_config", "mihomo:demo:config")
	if err != nil || nDeleted != 2 {
		t.Fatalf("expected DeleteByTarget to delete 2 snapshots, got count=%d err=%v", nDeleted, err)
	}
	if rem, err := svc.List(ctx, "mihomo:demo:config"); err != nil || len(rem) != 0 {
		t.Fatalf("expected 0 remaining snapshots for deleted target, got %+v err=%v", rem, err)
	}
	if _, err := svc.Get(ctx, otherSnap.ID); err != nil {
		t.Fatalf("unrelated target snapshot should remain intact: %v", err)
	}

	// 6. 无主密钥时拒绝保存加密快照
	noKeySvc := snapshot.NewServiceWithKey(app, nil)
	if _, _, err := noKeySvc.Save(ctx, snapshot.SaveInput{
		Module:    "mihomo_config",
		Target:    "mihomo:demo:config",
		Content:   "secret: x\n",
		Encrypted: true,
	}); !errors.Is(err, snapshot.ErrEncryptionKeyRequired) {
		t.Fatalf("expected ErrEncryptionKeyRequired without key, got %v", err)
	}
}

func TestSnapshotDelete(t *testing.T) {
	svc := newSnapshotTestSvc(t)
	ctx := context.Background()

	s1, _, err := svc.Save(ctx, snapshot.SaveInput{
		Module:    "tunnel",
		Target:    "tunnel:server:s1",
		Content:   `{"v":1}`,
		CreatedBy: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	s2, _, err := svc.Save(ctx, snapshot.SaveInput{
		Module:    "tunnel",
		Target:    "tunnel:server:s1",
		Content:   `{"v":2}`,
		CreatedBy: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 缺少 module/target 必须拒绝并返回 ErrInvalidInput。
	if err := svc.Delete(ctx, "", "tunnel:server:s1", s2.ID); !errors.Is(err, snapshot.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty module, got %v", err)
	}
	if err := svc.Delete(ctx, "tunnel", "", s2.ID); !errors.Is(err, snapshot.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty target, got %v", err)
	}
	// 跨 module 或跨 target 删除必须拒绝并返回 ErrNotFound，且不删除目标快照。
	if err := svc.Delete(ctx, "other_module", "tunnel:server:s1", s2.ID); !errors.Is(err, snapshot.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for wrong module, got %v", err)
	}
	if err := svc.Delete(ctx, "tunnel", "tunnel:server:other", s2.ID); !errors.Is(err, snapshot.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for wrong target, got %v", err)
	}
	if _, err := svc.Get(ctx, s2.ID); err != nil {
		t.Fatalf("snapshot s2 must remain intact after cross-owner delete attempts: %v", err)
	}

	if err := svc.Delete(ctx, "tunnel", "tunnel:server:s1", s2.ID); err != nil {
		t.Fatalf("Delete(s2): %v", err)
	}
	if _, err := svc.Get(ctx, s2.ID); !errors.Is(err, snapshot.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
	// 再次删除同一 ID 保持幂等返回 nil。
	if err := svc.Delete(ctx, "tunnel", "tunnel:server:s1", s2.ID); err != nil {
		t.Fatalf("idempotent Delete(s2): %v", err)
	}
	// 同目标下其他快照不受影响。
	if got, err := svc.Get(ctx, s1.ID); err != nil || got.ID != s1.ID {
		t.Fatalf("expected s1 intact, got %+v err=%v", got, err)
	}
}
