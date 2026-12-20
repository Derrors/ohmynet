package ddns_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type fakeCountingIPResolver struct {
	mu    sync.Mutex
	calls []ipsource.Config
	fn    func(ctx context.Context, cfg ipsource.Config) (netip.Addr, error)
}

func (f *fakeCountingIPResolver) Resolve(ctx context.Context, cfg ipsource.Config) (netip.Addr, error) {
	f.mu.Lock()
	f.calls = append(f.calls, ipsource.Config{
		ID:     cfg.ID,
		Name:   cfg.Name,
		Kind:   cfg.Kind,
		Family: cfg.Family,
		Params: append(json.RawMessage(nil), cfg.Params...),
	})
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		return netip.Addr{}, errors.New("fake resolver not configured")
	}
	return fn(ctx, cfg)
}

func (f *fakeCountingIPResolver) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeCountingIPResolver) reset() {
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
}

type ddnsCacheTestEnv struct {
	app      core.App
	auditSvc *audit.Service
	svc      *ddns.Service
	reg      *provider.Registry
	resolver *fakeCountingIPResolver
	provID   string

	nowMu sync.Mutex
	now   time.Time
}

func setupDDNSResolveCacheEnv(t *testing.T, fn func(ctx context.Context, cfg ipsource.Config) (netip.Addr, error)) *ddnsCacheTestEnv {
	t.Helper()
	dir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(dir, "pb_data"))

	logger := slog.New(slog.DiscardHandler)
	auditSvc := audit.NewService(app, logger)
	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{DataRootDir: dir})
	if err != nil {
		t.Fatalf("LoadMasterKeyForApp: %v", err)
	}
	secretSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatalf("secret.NewService: %v", err)
	}
	reconciler := reconcile.NewExecutor(auditSvc)
	netMgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		DNSUpstreams:     []string{"127.0.0.1:1"},
	})
	reg := provider.NewRegistry(provider.RegistryConfig{
		NetMgr:     netMgr,
		EnableFake: true,
	})
	resolver := &fakeCountingIPResolver{fn: fn}

	env := &ddnsCacheTestEnv{
		app:      app,
		auditSvc: auditSvc,
		reg:      reg,
		resolver: resolver,
		now:      time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC),
	}

	svc, err := ddns.NewService(ddns.ServiceConfig{
		App:        app,
		NetMgr:     netMgr,
		Secrets:    secretSvc,
		Audit:      auditSvc,
		Reconciler: reconciler,
		Registry:   reg,
		IPResolver: resolver,
		Logger:     logger,
		PlanTTL:    10 * time.Minute,
		Now: func() time.Time {
			env.nowMu.Lock()
			defer env.nowMu.Unlock()
			return env.now
		},
	})
	if err != nil {
		t.Fatalf("ddns.NewService: %v", err)
	}
	env.svc = svc

	ctx := context.Background()
	secMeta, err := secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "fake-dns-token",
		Kind:  secret.KindGeneric,
		Value: "fake-token-value",
	})
	if err != nil {
		t.Fatalf("create fake dns secret: %v", err)
	}
	zones := []string{"example.com"}
	enabled := true
	provDTO, err := svc.CreateProvider(ctx, "admin", "127.0.0.1", ddns.ProviderInput{
		Name:       "fake-dns-provider",
		Type:       provider.TypeFake,
		Credential: secMeta.ID,
		Zones:      &zones,
		Enabled:    &enabled,
	})
	if err != nil {
		t.Fatalf("CreateProvider: %v", err)
	}
	env.provID = provDTO.ID
	return env
}

func (e *ddnsCacheTestEnv) advance(d time.Duration) {
	e.nowMu.Lock()
	e.now = e.now.Add(d)
	e.nowMu.Unlock()
}

func (e *ddnsCacheTestEnv) createSource(t *testing.T, name, kind string, family int, params string) string {
	t.Helper()
	dto, err := e.svc.CreateIPSource(context.Background(), "admin", "127.0.0.1", ddns.IPSourceInput{
		Name:   name,
		Kind:   kind,
		Family: family,
		Params: json.RawMessage(params),
	})
	if err != nil {
		t.Fatalf("CreateIPSource(%s): %v", name, err)
	}
	return dto.ID
}

func (e *ddnsCacheTestEnv) insertRecord(t *testing.T, name, recType, sourceID, lastIP, remoteID string) *core.Record {
	t.Helper()
	col, err := e.app.FindCollectionByNameOrId(collections.CollectionDNSRecords)
	if err != nil {
		t.Fatalf("find dns_records collection: %v", err)
	}
	rec := core.NewRecord(col)
	rec.Set("provider", e.provID)
	rec.Set("zone", "example.com")
	rec.Set("name", name)
	rec.Set("type", recType)
	rec.Set("source", sourceID)
	rec.Set("ttl", 600)
	rec.Set("enabled", true)
	rec.Set("last_ip", lastIP)
	rec.Set("remote_id", remoteID)
	if err := e.app.Save(rec); err != nil {
		t.Fatalf("save dns record %s: %v", name, err)
	}
	return rec
}

func (e *ddnsCacheTestEnv) remoteValue(t *testing.T, fqdn, recType string) string {
	t.Helper()
	recs := e.reg.FakeStore().Snapshot(e.provID)
	for _, r := range recs {
		if r.Name == fqdn && r.Type == recType {
			return r.Value
		}
	}
	return ""
}

func (e *ddnsCacheTestEnv) countSyncAudits(t *testing.T, targetID, result string) int {
	t.Helper()
	page, err := e.auditSvc.Query(context.Background(), audit.QueryFilter{
		Action:  "ddns.sync",
		PerPage: 100,
	})
	if err != nil {
		t.Fatalf("audit.Query: %v", err)
	}
	n := 0
	for _, item := range page.Items {
		if item.Target == targetID && item.Result == result {
			n++
		}
	}
	return n
}

func TestRunScheduledSyncSharesUnchangedSourceAcrossRecordsAndRounds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var currentIP netip.Addr = netip.MustParseAddr("198.51.100.10")
	var ipMu sync.Mutex

	env := setupDDNSResolveCacheEnv(t, func(_ context.Context, cfg ipsource.Config) (netip.Addr, error) {
		ipMu.Lock()
		defer ipMu.Unlock()
		return currentIP, nil
	})

	srcEcho4 := env.createSource(t, "echo-v4", ipsource.KindHTTPEcho, netx.FamilyV4, `{}`)
	// 预置 r1 在远端与本地均已是最新 IP，验证其独立走跳过路径而 r2/r3 独立走 Reconciler 写入路径。
	env.reg.FakeStore().Seed(env.provID, provider.Record{
		ID:    "fake-seeded-1",
		Zone:  "example.com",
		Name:  "a1.example.com",
		Type:  "A",
		Value: "198.51.100.10",
		TTL:   600,
	})
	r1 := env.insertRecord(t, "a1.example.com", "A", srcEcho4, "198.51.100.10", "fake-seeded-1")
	r2 := env.insertRecord(t, "a2.example.com", "A", srcEcho4, "192.0.2.1", "")
	r3 := env.insertRecord(t, "a3.example.com", "A", srcEcho4, "", "")

	// 第 1 轮：3 条记录共享同一来源，仅执行 1 次解析，但各自独立判定/写入/审计。
	if err := env.svc.RunScheduledSync(ctx); err != nil {
		t.Fatalf("RunScheduledSync round 1: %v", err)
	}
	if got := env.resolver.count(); got != 1 {
		t.Fatalf("round 1 expected exactly 1 IP resolve across 3 records sharing source, got %d", got)
	}
	if v := env.remoteValue(t, "a1.example.com", "A"); v != "198.51.100.10" {
		t.Fatalf("a1 remote value = %q, want 198.51.100.10", v)
	}
	if v := env.remoteValue(t, "a2.example.com", "A"); v != "198.51.100.10" {
		t.Fatalf("a2 remote value = %q, want 198.51.100.10", v)
	}
	if v := env.remoteValue(t, "a3.example.com", "A"); v != "198.51.100.10" {
		t.Fatalf("a3 remote value = %q, want 198.51.100.10", v)
	}
	if env.countSyncAudits(t, r1.Id, audit.ResultOK) != 0 {
		t.Fatalf("r1 already up-to-date should not write ddns.sync audit")
	}
	if env.countSyncAudits(t, r2.Id, audit.ResultOK) != 1 || env.countSyncAudits(t, r3.Id, audit.ResultOK) != 1 {
		t.Fatalf("r2 and r3 must each independently write ddns.sync audit")
	}

	// 第 2 轮：必须重新解析（不沿用第 1 轮缓存），3 条记录仍共享该轮 1 次解析并同步到新 IP。
	ipMu.Lock()
	currentIP = netip.MustParseAddr("203.0.113.55")
	ipMu.Unlock()
	if err := env.svc.RunScheduledSync(ctx); err != nil {
		t.Fatalf("RunScheduledSync round 2: %v", err)
	}
	if got := env.resolver.count(); got != 2 {
		t.Fatalf("expected 2 total resolves after 2 rounds (1 per round), got %d", got)
	}
	for _, host := range []string{"a1.example.com", "a2.example.com", "a3.example.com"} {
		if v := env.remoteValue(t, host, "A"); v != "203.0.113.55" {
			t.Fatalf("%s remote value after round 2 = %q, want 203.0.113.55", host, v)
		}
	}

	// 手工 SyncRecord 与 PreviewCreatePlan / PreviewUpdatePlan 绝不读取定时巡检缓存。
	beforeManual := env.resolver.count()
	if _, err := env.svc.SyncRecord(ctx, "admin", "127.0.0.1", r1.Id); err != nil {
		t.Fatalf("manual SyncRecord: %v", err)
	}
	if got := env.resolver.count(); got != beforeManual+1 {
		t.Fatalf("manual SyncRecord must resolve fresh (+1), got delta=%d", got-beforeManual)
	}
	if _, err := env.svc.PreviewCreatePlan(ctx, "admin", ddns.RecordDraft{
		Provider: env.provID,
		Zone:     "example.com",
		Name:     "preview-new.example.com",
		Type:     "A",
		Source:   srcEcho4,
		TTL:      600,
	}); err != nil {
		t.Fatalf("PreviewCreatePlan: %v", err)
	}
	if got := env.resolver.count(); got != beforeManual+2 {
		t.Fatalf("PreviewCreatePlan must resolve fresh (+2), got delta=%d", got-beforeManual)
	}
	updDraft := ddns.RecordDraft{
		Provider: env.provID,
		Zone:     "example.com",
		Name:     "a1.example.com",
		Type:     "A",
		Source:   srcEcho4,
		TTL:      300,
	}
	if _, err := env.svc.PreviewRecordPlan(ctx, "admin", r1.Id, ddns.RecordPlanRequest{
		Action: ddns.PlanActionUpdate,
		Draft:  &updDraft,
	}); err != nil {
		t.Fatalf("PreviewRecordPlan(update): %v", err)
	}
	if got := env.resolver.count(); got != beforeManual+3 {
		t.Fatalf("PreviewRecordPlan(update) must resolve fresh (+3), got delta=%d", got-beforeManual)
	}
}

func TestRunScheduledSyncCacheKeyCoversAllEffectiveParams(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	env := setupDDNSResolveCacheEnv(t, func(_ context.Context, cfg ipsource.Config) (netip.Addr, error) {
		switch cfg.Kind {
		case ipsource.KindInterface:
			var p ipsource.InterfaceParams
			_ = json.Unmarshal(cfg.Params, &p)
			if cfg.Family == netx.FamilyV4 {
				if p.Interface == "eth0" {
					return netip.MustParseAddr("198.51.100.11"), nil
				}
				return netip.MustParseAddr("198.51.100.12"), nil
			}
			// IPv6：区分 suffix / prefix_len / match_prefix
			switch {
			case p.MatchPrefix == "2001:db8:2::/64":
				return netip.MustParseAddr("2001:db8:2::10"), nil
			case p.PrefixLen == 56:
				return netip.MustParseAddr("2001:db8:1::56"), nil
			case p.IPv6Suffix == "::2": // check-fixtures:ignore (IPv6 interface suffix)
				return netip.MustParseAddr("2001:db8:1::2"), nil
			default:
				return netip.MustParseAddr("2001:db8:1::1"), nil
			}
		case ipsource.KindNeighbor:
			var p ipsource.NeighborParams
			_ = json.Unmarshal(cfg.Params, &p)
			if p.MAC == "02:00:00:00:00:01" {
				return netip.MustParseAddr("2001:db8:3::1"), nil
			}
			return netip.MustParseAddr("2001:db8:3::2"), nil
		case ipsource.KindStatic:
			var p ipsource.StaticParams
			_ = json.Unmarshal(cfg.Params, &p)
			return netip.ParseAddr(p.IP)
		case ipsource.KindHTTPEcho:
			if cfg.Family == netx.FamilyV4 {
				return netip.MustParseAddr("203.0.113.4"), nil
			}
			return netip.MustParseAddr("2001:db8:4::6"), nil
		default:
			return netip.Addr{}, fmt.Errorf("unexpected kind %q", cfg.Kind)
		}
	})

	// 1. 同 kind(interface) + 同网卡(eth0)，但不同 ipv6_suffix / prefix_len / match_prefix -> 绝不能串用。
	srcIfV6Suf1 := env.createSource(t, "if-v6-suf1", ipsource.KindInterface, netx.FamilyV6, `{"interface":"eth0","ipv6_suffix":"::1","prefix_len":64,"match_prefix":"2001:db8:1::/64"}`)
	// 等价非规范写法（空格、未压缩 IPv6、大写前缀）应归一化到同一个键，与 srcIfV6Suf1 共享 1 次解析。
	srcIfV6Suf1Alias := env.createSource(t, "if-v6-suf1-alias", ipsource.KindInterface, netx.FamilyV6, `{"interface":" eth0 ","ipv6_suffix":"0:0::1","prefix_len":64,"match_prefix":"2001:DB8:0001::1/64"}`)
	altSuffix := "::2" // check-fixtures:ignore (IPv6 interface suffix)
	suf2Params, _ := json.Marshal(ipsource.InterfaceParams{
		Interface:   "eth0",
		IPv6Suffix:  altSuffix,
		PrefixLen:   64,
		MatchPrefix: "2001:db8:1::/64",
	})
	srcIfV6Suf2 := env.createSource(t, "if-v6-suf2", ipsource.KindInterface, netx.FamilyV6, string(suf2Params))
	srcIfV6Pfx56 := env.createSource(t, "if-v6-pfx56", ipsource.KindInterface, netx.FamilyV6, `{"interface":"eth0","ipv6_suffix":"::1","prefix_len":56,"match_prefix":"2001:db8:1::/64"}`)
	srcIfV6Match2 := env.createSource(t, "if-v6-match2", ipsource.KindInterface, netx.FamilyV6, `{"interface":"eth0","ipv6_suffix":"::1","prefix_len":64,"match_prefix":"2001:db8:2::/64"}`)

	// 2. 同 kind(interface) IPv4 不同网卡。
	srcIfV4Eth0 := env.createSource(t, "if-v4-eth0", ipsource.KindInterface, netx.FamilyV4, `{"interface":"eth0"}`)
	srcIfV4Eth1 := env.createSource(t, "if-v4-eth1", ipsource.KindInterface, netx.FamilyV4, `{"interface":"eth1"}`)

	// 3. 同 kind(neighbor) 同网卡不同 MAC。
	srcNb1 := env.createSource(t, "nb-1", ipsource.KindNeighbor, netx.FamilyV6, `{"interface":"eth0","mac":"02:00:00:00:00:01"}`)
	srcNb2 := env.createSource(t, "nb-2", ipsource.KindNeighbor, netx.FamilyV6, `{"interface":"eth0","mac":"02:00:00:00:00:02"}`)

	// 4. 同 kind(static) 不同静态 IP。
	srcSt1 := env.createSource(t, "st-1", ipsource.KindStatic, netx.FamilyV4, `{"ip":"198.51.100.101"}`)
	srcSt2 := env.createSource(t, "st-2", ipsource.KindStatic, netx.FamilyV4, `{"ip":"198.51.100.102"}`)

	// 5. 同 kind(http_echo) 不同 family。
	srcEcho4 := env.createSource(t, "echo-4", ipsource.KindHTTPEcho, netx.FamilyV4, `{}`)
	srcEcho6 := env.createSource(t, "echo-6", ipsource.KindHTTPEcho, netx.FamilyV6, `{}`)

	records := []struct {
		name    string
		recType string
		srcID   string
		wantIP  string
	}{
		{"if-suf1.example.com", "AAAA", srcIfV6Suf1, "2001:db8:1::1"},
		{"if-suf1-alias.example.com", "AAAA", srcIfV6Suf1Alias, "2001:db8:1::1"},
		{"if-suf2.example.com", "AAAA", srcIfV6Suf2, "2001:db8:1::2"},
		{"if-pfx56.example.com", "AAAA", srcIfV6Pfx56, "2001:db8:1::56"},
		{"if-match2.example.com", "AAAA", srcIfV6Match2, "2001:db8:2::10"},
		{"if-v4-eth0.example.com", "A", srcIfV4Eth0, "198.51.100.11"},
		{"if-v4-eth1.example.com", "A", srcIfV4Eth1, "198.51.100.12"},
		{"nb-1.example.com", "AAAA", srcNb1, "2001:db8:3::1"},
		{"nb-2.example.com", "AAAA", srcNb2, "2001:db8:3::2"},
		{"st-1.example.com", "A", srcSt1, "198.51.100.101"},
		{"st-2.example.com", "A", srcSt2, "198.51.100.102"},
		{"echo-4.example.com", "A", srcEcho4, "203.0.113.4"},
		{"echo-6.example.com", "AAAA", srcEcho6, "2001:db8:4::6"},
	}
	for _, tc := range records {
		env.insertRecord(t, tc.name, tc.recType, tc.srcID, "", "")
	}

	if err := env.svc.RunScheduledSync(ctx); err != nil {
		t.Fatalf("RunScheduledSync: %v", err)
	}
	// 共 13 条记录，其中 if-suf1 与 if-suf1-alias 归一化后完全等价 -> 严格 12 次解析。
	if got := env.resolver.count(); got != 12 {
		t.Fatalf("expected exactly 12 distinct resolves across 13 records (1 equivalent alias pair), got %d", got)
	}
	for _, tc := range records {
		if gotIP := env.remoteValue(t, tc.name, tc.recType); gotIP != tc.wantIP {
			t.Fatalf("%s/%s remote value = %q, want %q", tc.name, tc.recType, gotIP, tc.wantIP)
		}
	}
}

func TestRunScheduledSyncDetectsMidRoundSourceConfigUpdate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	env := setupDDNSResolveCacheEnv(t, func(_ context.Context, cfg ipsource.Config) (netip.Addr, error) {
		var p ipsource.StaticParams
		if err := json.Unmarshal(cfg.Params, &p); err != nil {
			return netip.Addr{}, err
		}
		return netip.ParseAddr(p.IP)
	})

	srcID := env.createSource(t, "mutable-src", ipsource.KindStatic, netx.FamilyV4, `{"ip":"198.51.100.10"}`)
	r1 := env.insertRecord(t, "first.example.com", "A", srcID, "", "")
	_ = env.insertRecord(t, "second.example.com", "A", srcID, "", "")

	// 当第 2 条记录准备加锁同步前，修改同一 IP 来源的参数，验证加锁重读后键变化并触发重新解析。
	var mu sync.Mutex
	seen := 0
	var firstName, secondName string
	env.svc.SetSyncLockHooks(func(recordID, _ string) {
		mu.Lock()
		seen++
		step := seen
		mu.Unlock()
		if step == 1 {
			if recordID == r1.Id {
				firstName, secondName = "first.example.com", "second.example.com"
			} else {
				firstName, secondName = "second.example.com", "first.example.com"
			}
			return
		}
		if step == 2 {
			if _, err := env.svc.UpdateIPSource(ctx, "admin", "127.0.0.1", srcID, ddns.IPSourceInput{
				Name:   "mutable-src",
				Kind:   ipsource.KindStatic,
				Family: netx.FamilyV4,
				Params: json.RawMessage(`{"ip":"198.51.100.99"}`),
			}); err != nil {
				t.Errorf("mid-round UpdateIPSource: %v", err)
			}
		}
	}, nil)

	if err := env.svc.RunScheduledSync(ctx); err != nil {
		t.Fatalf("RunScheduledSync: %v", err)
	}
	if got := env.resolver.count(); got != 2 {
		t.Fatalf("expected 2 resolves when shared source config changed mid-round, got %d", got)
	}
	if v := env.remoteValue(t, firstName, "A"); v != "198.51.100.10" {
		t.Fatalf("first record %s = %q, want 198.51.100.10", firstName, v)
	}
	if v := env.remoteValue(t, secondName, "A"); v != "198.51.100.99" {
		t.Fatalf("second record %s = %q, want 198.51.100.99", secondName, v)
	}
}

func TestRunScheduledSyncSharesNormalFailureAndRespectsCancellation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	resolveErr := errors.New("simulated echo timeout")

	env := setupDDNSResolveCacheEnv(t, func(_ context.Context, _ ipsource.Config) (netip.Addr, error) {
		return netip.Addr{}, resolveErr
	})

	srcID := env.createSource(t, "failing-echo", ipsource.KindHTTPEcho, netx.FamilyV4, `{}`)
	r1 := env.insertRecord(t, "fail1.example.com", "A", srcID, "", "")
	r2 := env.insertRecord(t, "fail2.example.com", "A", srcID, "", "")

	// 1. 普通解析失败：同轮仅调用 1 次解析，但两条记录各自独立递增 fail_count、设置退避并写错误审计。
	if err := env.svc.RunScheduledSync(ctx); err != nil {
		t.Fatalf("RunScheduledSync with normal source failure returned unexpected error: %v", err)
	}
	if got := env.resolver.count(); got != 1 {
		t.Fatalf("expected 1 resolve call for shared failing source in one round, got %d", got)
	}
	for _, id := range []string{r1.Id, r2.Id} {
		fresh, err := env.app.FindRecordById(collections.CollectionDNSRecords, id)
		if err != nil {
			t.Fatalf("FindRecordById(%s): %v", id, err)
		}
		if fresh.GetInt("fail_count") != 1 {
			t.Fatalf("record %s fail_count = %d, want 1", id, fresh.GetInt("fail_count"))
		}
		if fresh.GetString("next_retry_at") == "" || fresh.GetString("last_error") == "" {
			t.Fatalf("record %s expected backoff and last_error to be populated", id)
		}
		if audits := env.countSyncAudits(t, id, audit.ResultError); audits != 1 {
			t.Fatalf("record %s expected 1 ddns.sync error audit, got %d", id, audits)
		}
	}

	// 2. 越过退避窗后测试上下文取消：取消后立即停止，不再启动后续记录工作，也不误记失败退避。
	env.advance(5 * time.Minute)
	env.resolver.reset()

	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	env.resolver.mu.Lock()
	env.resolver.fn = func(_ context.Context, _ ipsource.Config) (netip.Addr, error) {
		cancel()
		return netip.Addr{}, context.Canceled
	}
	env.resolver.mu.Unlock()

	err := env.svc.RunScheduledSync(cctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from RunScheduledSync, got %v", err)
	}
	if got := env.resolver.count(); got != 1 {
		t.Fatalf("expected canceled RunScheduledSync to stop after 1 resolve, got %d", got)
	}
	for _, id := range []string{r1.Id, r2.Id} {
		fresh, findErr := env.app.FindRecordById(collections.CollectionDNSRecords, id)
		if findErr != nil {
			t.Fatalf("FindRecordById(%s): %v", id, findErr)
		}
		if fresh.GetInt("fail_count") != 1 {
			t.Fatalf("canceled round must not increment fail_count for record %s (got %d)", id, fresh.GetInt("fail_count"))
		}
	}
}
