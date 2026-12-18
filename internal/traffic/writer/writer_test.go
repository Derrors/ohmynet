// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/database/repositories/traffic-writer.test.ts
package writer_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

const testInst = "inst-writer"

func newTestWriter(t *testing.T) (*storage.DB, *writer.Writer) {
	t.Helper()
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	w := writer.New(db, nil)
	t.Cleanup(func() {
		w.Close()
		_ = db.Close()
	})
	return db, w
}

func TestTrafficWriterPortedFromNekoMaster(t *testing.T) {
	ctx := context.Background()

	t.Run("single update writes domain, IP, proxy, rule, hourly, and device stats", func(t *testing.T) {
		db, w := newTestWriter(t)
		err := w.WriteTrafficBatch(ctx, testInst, []writer.TrafficUpdate{{
			Domain:      "example.com",
			IP:          "203.0.113.4",
			Chain:       "ProxyA",
			Chains:      []string{"ProxyA", "RuleA"},
			Rule:        "DOMAIN-SUFFIX",
			RulePayload: "example.com",
			Upload:      100,
			Download:    200,
			SourceIP:    "192.168.1.10",
			TimestampMS: time.Now().UnixMilli(),
		}})
		if err != nil {
			t.Fatal(err)
		}

		var dom string
		var up, down, conns int64
		if err := db.ReadDB().QueryRow(`SELECT domain, total_upload, total_download, total_connections FROM domain_stats WHERE instance_id=?`, testInst).Scan(&dom, &up, &down, &conns); err != nil {
			t.Fatal(err)
		}
		if dom != "example.com" || up != 100 || down != 200 || conns != 1 {
			t.Fatalf("unexpected domain_stats: %s %d/%d/%d", dom, up, down, conns)
		}

		var ip string
		if err := db.ReadDB().QueryRow(`SELECT ip FROM ip_stats WHERE instance_id=?`, testInst).Scan(&ip); err != nil || ip != "203.0.113.4" {
			t.Fatalf("unexpected ip_stats: %q err=%v", ip, err)
		}

		var rule, fp string
		if err := db.ReadDB().QueryRow(`SELECT rule, final_proxy FROM rule_stats WHERE instance_id=?`, testInst).Scan(&rule, &fp); err != nil || rule != "RuleA" || fp != "ProxyA" {
			t.Fatalf("unexpected rule_stats: rule=%q fp=%q err=%v", rule, fp, err)
		}

		var src string
		if err := db.ReadDB().QueryRow(`SELECT source_ip FROM device_stats WHERE instance_id=?`, testInst).Scan(&src); err != nil || src != "192.168.1.10" {
			t.Fatalf("unexpected device_stats: %q err=%v", src, err)
		}
	})

	t.Run("skips zero-traffic updates", func(t *testing.T) {
		db, w := newTestWriter(t)
		if err := w.WriteTrafficBatch(ctx, testInst, []writer.TrafficUpdate{{
			Domain: "zero.example.com",
			IP:     "0.0.0.0",
			Chain:  "DIRECT",
			Chains: []string{"DIRECT"},
			Rule:   "Match",
			Upload: 0, Download: 0,
		}}); err != nil {
			t.Fatal(err)
		}
		var cnt int
		_ = db.ReadDB().QueryRow(`SELECT COUNT(*) FROM domain_stats WHERE instance_id=?`, testInst).Scan(&cnt)
		if cnt != 0 {
			t.Fatalf("expected 0 domain_stats rows for zero traffic, got %d", cnt)
		}
	})

	t.Run("appends distinct IP even when it is a substring of an existing one", func(t *testing.T) {
		db, w := newTestWriter(t)
		base := writer.TrafficUpdate{
			Domain:      "d.example.com",
			Chain:       "ProxyA",
			Chains:      []string{"ProxyA", "GroupA"},
			Rule:        "DOMAIN",
			RulePayload: "d.example.com",
			Upload:      10,
			Download:    10,
			SourceIP:    "192.168.1.3",
			TimestampMS: time.Now().UnixMilli(),
		}
		u1 := base
		u1.IP = "192.0.2.10"
		u2 := base
		u2.IP = "192.0.2.1"
		if err := w.WriteTrafficBatch(ctx, testInst, []writer.TrafficUpdate{u1}); err != nil {
			t.Fatal(err)
		}
		if err := w.WriteTrafficBatch(ctx, testInst, []writer.TrafficUpdate{u2}); err != nil {
			t.Fatal(err)
		}

		var ips string
		if err := db.ReadDB().QueryRow(`SELECT ips FROM domain_stats WHERE instance_id=? AND domain='d.example.com'`, testInst).Scan(&ips); err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(ips, ",")
		if len(parts) != 2 || parts[0] != "192.0.2.10" || parts[1] != "192.0.2.1" {
			t.Fatalf("expected both distinct IPs stored without substring collision, got %q", ips)
		}
	})

	t.Run("respects explicit connection deltas (connections=0 does not increment)", func(t *testing.T) {
		db, w := newTestWriter(t)
		nowMS := time.Now().UnixMilli()
		base := writer.TrafficUpdate{
			Domain:   "stream.example.com",
			IP:       "203.0.113.9",
			Chain:    "ProxyA",
			Chains:   []string{"ProxyA", "Match"},
			Rule:     "Match",
			SourceIP: "192.168.1.30",
		}
		u1 := base
		u1.Upload, u1.Download, u1.Connections, u1.TimestampMS = 100, 200, writer.Int64Ptr(1), nowMS
		u2 := base
		u2.Upload, u2.Download, u2.Connections, u2.TimestampMS = 50, 80, writer.Int64Ptr(0), nowMS+1000
		if err := w.WriteTrafficBatch(ctx, testInst, []writer.TrafficUpdate{u1, u2}); err != nil {
			t.Fatal(err)
		}

		var up, down, conns int64
		if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id=? AND domain='stream.example.com'`, testInst).Scan(&up, &down, &conns); err != nil {
			t.Fatal(err)
		}
		if up != 150 || down != 280 || conns != 1 {
			t.Fatalf("expected 150/280/1, got %d/%d/%d", up, down, conns)
		}
	})

	t.Run("multi-hop keys by top-level policy group while single-hop keeps rule(payload)", func(t *testing.T) {
		db, w := newTestWriter(t)
		nowMS := time.Now().UnixMilli()
		if err := w.WriteTrafficBatch(ctx, testInst, []writer.TrafficUpdate{
			{
				Domain:      "media.example.com",
				IP:          "203.0.113.8",
				Chain:       "HK 01",
				Chains:      []string{"HK 01", "Media Group"},
				Rule:        "RULE-SET",
				RulePayload: "OpenAI",
				Upload:      120,
				Download:    340,
				SourceIP:    "192.168.1.8",
				TimestampMS: nowMS,
			},
			{
				Domain:      "cn.example.com",
				IP:          "198.51.100.14",
				Chain:       "DIRECT",
				Chains:      []string{"DIRECT"},
				Rule:        "RuleSet",
				RulePayload: "ChinaDomain",
				Upload:      10,
				Download:    20,
				SourceIP:    "192.168.1.9",
				TimestampMS: nowMS,
			},
		}); err != nil {
			t.Fatal(err)
		}

		var fp string
		if err := db.ReadDB().QueryRow(`SELECT final_proxy FROM rule_stats WHERE instance_id=? AND rule='Media Group'`, testInst).Scan(&fp); err != nil || fp != "HK 01" {
			t.Fatalf("expected Media Group -> HK 01, got %q err=%v", fp, err)
		}
		if err := db.ReadDB().QueryRow(`SELECT final_proxy FROM rule_stats WHERE instance_id=? AND rule='RuleSet(ChinaDomain)'`, testInst).Scan(&fp); err != nil || fp != "DIRECT" {
			t.Fatalf("expected RuleSet(ChinaDomain) -> DIRECT, got %q err=%v", fp, err)
		}
	})

	t.Run("mid-transaction failure rolls back every table atomically", func(t *testing.T) {
		db, w := newTestWriter(t)
		w.SetBeforeCommitHookForTest(func(_ *sql.Tx) error {
			return errors.New("simulated disk failure before commit")
		})
		err := w.WriteTrafficBatch(ctx, testInst, []writer.TrafficUpdate{{
			Domain:      "atomic.example.com",
			IP:          "203.0.113.20",
			Chain:       "DIRECT",
			Chains:      []string{"DIRECT"},
			Rule:        "Match",
			Upload:      500,
			Download:    1000,
			SourceIP:    "192.168.1.50",
			TimestampMS: time.Now().UnixMilli(),
		}})
		if err == nil {
			t.Fatalf("expected simulated commit error")
		}

		for _, tbl := range []string{"domain_stats", "ip_stats", "proxy_stats", "minute_stats", "minute_dim_stats", "hourly_stats", "device_stats"} {
			var cnt int
			_ = db.ReadDB().QueryRow(`SELECT COUNT(*) FROM ` + tbl).Scan(&cnt)
			if cnt != 0 {
				t.Fatalf("table %s leaked %d uncommitted rows after rollback", tbl, cnt)
			}
		}

		// 清除故障后重试应干净落库且无双倍计数
		w.SetBeforeCommitHookForTest(nil)
		if err := w.WriteTrafficBatch(ctx, testInst, []writer.TrafficUpdate{{
			Domain:      "atomic.example.com",
			IP:          "203.0.113.20",
			Chain:       "DIRECT",
			Chains:      []string{"DIRECT"},
			Rule:        "Match",
			Upload:      500,
			Download:    1000,
			SourceIP:    "192.168.1.50",
			TimestampMS: time.Now().UnixMilli(),
		}}); err != nil {
			t.Fatal(err)
		}
		var up, down int64
		_ = db.ReadDB().QueryRow(`SELECT total_upload, total_download FROM domain_stats WHERE instance_id=?`, testInst).Scan(&up, &down)
		if up != 500 || down != 1000 {
			t.Fatalf("expected exact retry total 500/1000, got %d/%d", up, down)
		}
	})

	t.Run("DeleteInstanceData removes only target instance in single transaction", func(t *testing.T) {
		db, w := newTestWriter(t)
		nowMS := time.Now().UnixMilli()
		upd := writer.TrafficUpdate{
			Domain: "shared.example.com", IP: "203.0.113.5", Chain: "DIRECT", Chains: []string{"DIRECT"},
			Rule: "Match", Upload: 100, Download: 200, SourceIP: "192.168.1.2", TimestampMS: nowMS,
		}
		_ = w.WriteTrafficBatch(ctx, "inst-A", []writer.TrafficUpdate{upd})
		_ = w.WriteTrafficBatch(ctx, "inst-B", []writer.TrafficUpdate{upd})
		_ = w.WriteCountryBatch(ctx, "inst-A", []writer.CountryUpdate{{Country: "US", CountryName: "United States", Continent: "NA", Upload: 100, Download: 200, TimestampMS: nowMS}})
		_ = w.WriteCountryBatch(ctx, "inst-B", []writer.CountryUpdate{{Country: "US", CountryName: "United States", Continent: "NA", Upload: 100, Download: 200, TimestampMS: nowMS}})

		if err := w.DeleteInstanceData(ctx, "inst-A"); err != nil {
			t.Fatal(err)
		}
		for _, tbl := range storage.AllInstanceTables {
			var cntA int
			_ = db.ReadDB().QueryRow(`SELECT COUNT(*) FROM ` + tbl + ` WHERE instance_id='inst-A'`).Scan(&cntA)
			if cntA != 0 {
				t.Fatalf("expected 0 rows for deleted inst-A in %s, got %d", tbl, cntA)
			}
		}
		var cntB int
		_ = db.ReadDB().QueryRow(`SELECT COUNT(*) FROM domain_stats WHERE instance_id='inst-B'`).Scan(&cntB)
		if cntB != 1 {
			t.Fatalf("expected inst-B untouched, got %d", cntB)
		}
	})

	t.Run("writes canonical UTC last_seen on all cumulative tables and renews rule_proxy_map per edge", func(t *testing.T) {
		t1 := time.Date(2026, 6, 1, 10, 0, 0, 123456000, time.UTC)
		t2 := time.Date(2026, 6, 20, 15, 30, 45, 500000000, time.UTC)
		curNow := t1

		db, err := storage.OpenWithClock(":memory:", func() time.Time { return curNow })
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		w := writer.New(db, func() time.Time { return curNow })
		defer w.Close()

		// 第一次写入：同一规则 ProxyGroup 经由出口 NodeA，同时写国家累计表
		if err := w.WriteTrafficBatch(ctx, testInst, []writer.TrafficUpdate{{
			Domain:      "alpha.example.com",
			IP:          "192.0.2.10",
			Chain:       "NodeA > ProxyGroup",
			Chains:      []string{"NodeA", "ProxyGroup"},
			Rule:        "RULE-SET",
			RulePayload: "Apps",
			Upload:      100,
			Download:    200,
			SourceIP:    "192.168.1.10",
			TimestampMS: t1.UnixMilli(),
		}}); err != nil {
			t.Fatal(err)
		}
		if err := w.WriteCountryBatch(ctx, testInst, []writer.CountryUpdate{{
			Country:     "US",
			CountryName: "United States",
			Continent:   "NA",
			Upload:      100,
			Download:    200,
			TimestampMS: t1.UnixMilli(),
		}}); err != nil {
			t.Fatal(err)
		}

		// 校验全部 14 张累计/映射表均为精确的 30 字节规范 UTC（包含 country_stats 与 rule_proxy_map）
		wantT1 := normalize.FormatCanonicalUTC(t1)
		for _, tbl := range storage.CumulativeRetentionTables {
			var gotTS string
			if err := db.ReadDB().QueryRow(`SELECT CAST(last_seen AS TEXT) FROM ` + tbl + ` WHERE instance_id=? LIMIT 1`, testInst).Scan(&gotTS); err != nil {
				t.Fatalf("query %s.last_seen: %v", tbl, err)
			}
			if gotTS != wantT1 || !normalize.IsCanonicalUTC(gotTS) {
				t.Fatalf("table %s last_seen = %q, want canonical %q", tbl, gotTS, wantT1)
			}
		}

		// 第二次写入（t2）：同一规则 ProxyGroup 经由新出口 NodeB，NodeA 的 last_seen 保持 t1，NodeB 为 t2
		curNow = t2
		if err := w.WriteTrafficBatch(ctx, testInst, []writer.TrafficUpdate{{
			Domain:      "alpha.example.com",
			IP:          "192.0.2.10",
			Chain:       "NodeB > ProxyGroup",
			Chains:      []string{"NodeB", "ProxyGroup"},
			Rule:        "RULE-SET",
			RulePayload: "Apps",
			Upload:      50,
			Download:    60,
			SourceIP:    "192.168.1.10",
			TimestampMS: t2.UnixMilli(),
		}}); err != nil {
			t.Fatal(err)
		}

		wantT2 := normalize.FormatCanonicalUTC(t2)
		var tsA, tsB string
		if err := db.ReadDB().QueryRow(`SELECT CAST(last_seen AS TEXT) FROM rule_proxy_map WHERE instance_id=? AND rule='ProxyGroup' AND proxy='NodeA'`, testInst).Scan(&tsA); err != nil {
			t.Fatal(err)
		}
		if err := db.ReadDB().QueryRow(`SELECT CAST(last_seen AS TEXT) FROM rule_proxy_map WHERE instance_id=? AND rule='ProxyGroup' AND proxy='NodeB'`, testInst).Scan(&tsB); err != nil {
			t.Fatal(err)
		}
		if tsA != wantT1 || tsB != wantT2 {
			t.Fatalf("rule_proxy_map per-edge last_seen mismatch: NodeA=%q (want %q), NodeB=%q (want %q)", tsA, wantT1, tsB, wantT2)
		}
	})
}

// TestWriterEnqueueTimeoutDuringCommitNeverDoubleWrites 验证：
// 当写协程已开始执行事务且调用方 ctx 在提交前到期时，enqueue 必须等待事务的真实结果，
// 防止调用方误判超时并把已提交批次重新放回缓冲导致二次写库。
func TestWriterEnqueueTimeoutDuringCommitNeverDoubleWrites(t *testing.T) {
	db, w := newTestWriter(t)

	hookEntered := make(chan struct{})
	releaseCommit := make(chan struct{})
	w.SetBeforeCommitHookForTest(func(_ *sql.Tx) error {
		close(hookEntered)
		<-releaseCommit
		return nil
	})

	callCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	upd := writer.TrafficUpdate{
		Domain:      "b2.example.com",
		IP:          "203.0.113.77",
		Chain:       "DIRECT",
		Chains:      []string{"DIRECT"},
		Rule:        "Match",
		Upload:      777,
		Download:    888,
		SourceIP:    "192.168.1.77",
		TimestampMS: time.Now().UnixMilli(),
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- w.WriteTrafficBatch(callCtx, testInst, []writer.TrafficUpdate{upd})
	}()

	// 等写协程进入事务提交前钩子，再等调用方 ctx 彻底到期，然后放行提交。
	<-hookEntered
	<-callCtx.Done()
	time.Sleep(20 * time.Millisecond)
	close(releaseCommit)

	if err := <-errCh; err != nil {
		t.Fatalf("expected nil after already-started tx committed past caller deadline, got %v", err)
	}

	var up, down, conns int64
	if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id=? AND domain='b2.example.com'`, testInst).Scan(&up, &down, &conns); err != nil {
		t.Fatal(err)
	}
	if up != 777 || down != 888 || conns != 1 {
		t.Fatalf("expected exact single write (777, 888, 1), got (%d, %d, %d)", up, down, conns)
	}
}

// TestWriterEnqueueCanceledBeforeStartSkipsWrite 验证入队后尚未执行即取消的语义：
// 任务仍在队列等待、尚未被写协程接手前 ctx 已到期，应跳过执行且返回 ctx 错误、不写库。
func TestWriterEnqueueCanceledBeforeStartSkipsWrite(t *testing.T) {
	db, w := newTestWriter(t)

	blockFirst := make(chan struct{})
	firstEntered := make(chan struct{})
	firstOnce := true
	w.SetBeforeCommitHookForTest(func(_ *sql.Tx) error {
		if firstOnce {
			firstOnce = false
			close(firstEntered)
			<-blockFirst
		}
		return nil
	})

	upd1 := writer.TrafficUpdate{
		Domain: "first.example.com", IP: "203.0.113.11", Chain: "DIRECT", Chains: []string{"DIRECT"},
		Rule: "Match", Upload: 100, Download: 200, SourceIP: "192.168.1.11", TimestampMS: time.Now().UnixMilli(),
	}
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- w.WriteTrafficBatch(context.Background(), testInst, []writer.TrafficUpdate{upd1})
	}()
	<-firstEntered

	// 第二批入队时写协程正忙于第一批，第二批 ctx 在 30ms 后超时取消，写协程轮到它时必须跳过。
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	upd2 := writer.TrafficUpdate{
		Domain: "canceled.example.com", IP: "203.0.113.12", Chain: "DIRECT", Chains: []string{"DIRECT"},
		Rule: "Match", Upload: 500, Download: 600, SourceIP: "192.168.1.12", TimestampMS: time.Now().UnixMilli(),
	}
	err2 := w.WriteTrafficBatch(ctx2, testInst, []writer.TrafficUpdate{upd2})
	if !errors.Is(err2, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded for queued job canceled before start, got %v", err2)
	}

	close(blockFirst)
	if err := <-firstDone; err != nil {
		t.Fatalf("first batch failed: %v", err)
	}
	// 等队列排空后确认第二批确实未写库。
	w.Close()

	var cnt int
	if err := db.ReadDB().QueryRow(`SELECT COUNT(*) FROM domain_stats WHERE instance_id=? AND domain='canceled.example.com'`, testInst).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 0 {
		t.Fatalf("expected canceled queued batch to be skipped (0 rows), got %d", cnt)
	}
}

// TestWriterLockWaitMetrics 验证：Writer 准确记录提交锁等待耗时分位数与最大值。
func TestWriterLockWaitMetrics(t *testing.T) {
	_, w := newTestWriter(t)
	w.RecordLockWait(5 * time.Millisecond)
	w.RecordLockWait(25 * time.Millisecond)
	w.RecordLockWait(12 * time.Millisecond)

	m := w.Metrics()
	if m.LastLockWaitMS != 12 || m.MaxLockWaitMS != 25 || m.P95LockWaitMS < 12 {
		t.Fatalf("unexpected lock wait metrics: %+v", m)
	}
}
