package proxy_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestRefreshFailureRedactsBearerAndPEMAcrossPersistedAndNotifiedSinks(t *testing.T) {
	t.Parallel()
	const (
		probeBearerHead = "PROXY_REFRESH_BEARER_HEAD_1111"
		probeBearerTail = "PROXY_REFRESH_BEARER_TAIL_2222"
		probePEMBody    = "PROXY_REFRESH_PEM_SECRET_BODY_3333"
	)
	secrets := []string{probeBearerHead, probeBearerTail, probePEMBody}

	tmpDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(tmpDir, "pb_data"))
	logBuf := &syncLogBuf{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    tmpDir,
		UseExplicitEnv: true,
		Logger:         logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	auditSvc := audit.NewService(app, logger)
	secretSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	notifier := &recordingNotifier{}
	netMgr := newFakeProxyTestNetMgr()

	failingErr := errors.New(
		"upstream auth failed: Bearer " + probeBearerHead + "~" + probeBearerTail +
			" cert=-----BEGIN PRIVATE KEY-----\n" + probePEMBody + "\n-----END PRIVATE KEY-----",
	)
	fetcher := proxy.NewSubscriptionFetcher(netMgr, func(context.Context, string, int) ([]netip.Addr, error) {
		return nil, failingErr
	})

	instCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatal(err)
	}
	inst := core.NewRecord(instCol)
	inst.Set("name", "redact-refresh-inst")
	inst.Set("controller_url", "http://127.0.0.1:9090")
	inst.Set("enabled", true)
	if err := app.Save(inst); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
	svc, err := proxy.NewService(proxy.ServiceConfig{
		App:             app,
		MasterKey:       mk,
		NetMgr:          netMgr,
		Secrets:         secretSvc,
		Audit:           auditSvc,
		MihomoInstances: newTestMihomoService(t, app),
		UserLookup:      func(string) (string, bool, error) { return "", true, nil },
		Notifier:        notifier,
		Fetcher:         fetcher,
		Logger:          logger,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	subURL := "https://sub.example.com/feed"
	src, err := svc.CreateSource(ctx, "admin", "127.0.0.1", inst.Id, proxy.SourceInput{
		Name:    "sub-redact",
		Kind:    proxy.SourceKindSubscription,
		URL:     &subURL,
		Enabled: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("CreateSource: %v", err)
	}

	var lastRes *proxy.RefreshResult
	for i := 0; i < proxy.ConsecutiveFailureNotify; i++ {
		now = now.Add(time.Minute)
		res, rErr := svc.RefreshSource(ctx, "admin", "127.0.0.1", src.ID)
		if rErr != nil {
			t.Fatalf("RefreshSource attempt %d returned unexpected error: %v", i+1, rErr)
		}
		lastRes = res
	}

	// 1. RefreshResult.Error 必须已脱敏且不含明文。
	if !strings.Contains(lastRes.Error, "«redacted:") {
		t.Fatalf("expected redacted marker in RefreshResult.Error, got: %q", lastRes.Error)
	}
	for _, s := range secrets {
		if strings.Contains(lastRes.Error, s) {
			t.Fatalf("RefreshResult.Error leaked %q: %q", s, lastRes.Error)
		}
	}

	// 2. proxy_sources.last_error 必须已脱敏且不含明文。
	srcRec, err := app.FindRecordById(collections.CollectionProxySources, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	lastErr := srcRec.GetString("last_error")
	if !strings.Contains(lastErr, "«redacted:") {
		t.Fatalf("expected redacted marker in proxy_sources.last_error, got: %q", lastErr)
	}
	for _, s := range secrets {
		if strings.Contains(lastErr, s) {
			t.Fatalf("proxy_sources.last_error leaked %q: %q", s, lastErr)
		}
	}

	// 3. 失败快照 error 字段必须已脱敏且不含明文。
	snaps, err := app.FindAllRecords(collections.CollectionProxySnapshots)
	if err != nil || len(snaps) == 0 {
		t.Fatalf("expected failed snapshot records, got %d (err=%v)", len(snaps), err)
	}
	for _, sn := range snaps {
		snErr := sn.GetString("error")
		if !strings.Contains(snErr, "«redacted:") {
			t.Fatalf("expected redacted marker in snapshot error, got: %q", snErr)
		}
		for _, s := range secrets {
			if strings.Contains(snErr, s) {
				t.Fatalf("proxy_snapshots.error leaked %q: %q", s, snErr)
			}
		}
	}

	// 4. 审计日志 detail 不得含明文。
	audRecs, err := app.FindAllRecords(collections.CollectionAuditLogs)
	if err != nil {
		t.Fatal(err)
	}
	var refreshAudCount int
	for _, ar := range audRecs {
		if ar.GetString("action") != "proxy.source.refresh" {
			continue
		}
		refreshAudCount++
		detail := ar.GetString("detail")
		if !strings.Contains(detail, "«redacted:") {
			t.Fatalf("expected redacted marker in refresh audit detail, got: %q", detail)
		}
		for _, s := range secrets {
			if strings.Contains(detail, s) {
				t.Fatalf("refresh audit detail leaked %q: %q", s, detail)
			}
		}
	}
	if refreshAudCount < proxy.ConsecutiveFailureNotify {
		t.Fatalf("expected >= %d refresh audit logs, got %d", proxy.ConsecutiveFailureNotify, refreshAudCount)
	}

	// 5. 第 3 次连续失败发出的通知内容必须已脱敏且不含明文。
	notifier.mu.Lock()
	events := append([]byte(nil), func() []byte { b, _ := json.Marshal(notifier.events); return b }()...)
	evCount := len(notifier.events)
	notifier.mu.Unlock()
	if evCount != 1 {
		t.Fatalf("expected 1 failure notification after %d consecutive failures, got %d", proxy.ConsecutiveFailureNotify, evCount)
	}
	if !strings.Contains(string(events), "«redacted:") {
		t.Fatalf("expected redacted marker in notification payload, got: %s", string(events))
	}
	for _, s := range secrets {
		if strings.Contains(string(events), s) {
			t.Fatalf("notification payload leaked %q: %s", s, string(events))
		}
	}
}
