package snapshot_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/snapshot"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

func newSnapshotTestSvc(t *testing.T) *snapshot.Service {
	t.Helper()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })
	return snapshot.NewService(app)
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
