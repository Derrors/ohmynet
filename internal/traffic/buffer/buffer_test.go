package buffer_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/buffer"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

func TestBatchBufferMergeAndCrashSafeRetry(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	w := writer.New(db, nil)
	defer w.Close()

	buf := buffer.New()
	nowMS := time.Date(2026, 12, 10, 1, 20, 5, 0, time.UTC).UnixMilli()

	// 同分钟同维度合并两条流量增量（1 条连接计数 + 后续 0 连接计数）
	buf.Add("inst-1", writer.TrafficUpdate{
		Domain:      "app.example.com",
		IP:          "203.0.113.10",
		Chain:       "ProxyA",
		Chains:      []string{"ProxyA", "GroupA"},
		Rule:        "RuleSet",
		RulePayload: "Apps",
		Upload:      100,
		Download:    200,
		Connections: writer.Int64Ptr(1),
		SourceIP:    "192.168.1.5",
		TimestampMS: nowMS,
	})
	buf.Add("inst-1", writer.TrafficUpdate{
		Domain:      "app.example.com",
		IP:          "203.0.113.10",
		Chain:       "ProxyA",
		Chains:      []string{"ProxyA", "GroupA"},
		Rule:        "RuleSet",
		RulePayload: "Apps",
		Upload:      50,
		Download:    80,
		Connections: writer.Int64Ptr(0),
		SourceIP:    "192.168.1.5",
		TimestampMS: nowMS + 1000,
	})
	buf.AddGeoResult(buffer.GeoResult{
		IP:          "203.0.113.10",
		Geo:         &geoip.Location{Country: "US", CountryName: "United States", Continent: "NA"},
		Upload:      150,
		Download:    280,
		Connections: 1,
		TimestampMS: nowMS,
	})

	if buf.Size() != 1 || buf.GeoSize() != 1 {
		t.Fatalf("expected merged size=1 geoSize=1, got %d/%d", buf.Size(), buf.GeoSize())
	}

	// 1. 注入事务提交失败 -> 缓冲绝不丢失，数据库 0 行残留！
	w.SetBeforeCommitHook(func(_ *sql.Tx) error {
		return errors.New("injected tx abort")
	})
	outFail := buf.Flush(context.Background(), w, "inst-1")
	if outFail.TrafficOK || outFail.CountryOK {
		t.Fatalf("expected both traffic and country flush to fail, got %+v", outFail)
	}
	if buf.Size() != 1 || buf.GeoSize() != 1 {
		t.Fatalf("buffer must retain pending data after failed flush, got size=%d geo=%d", buf.Size(), buf.GeoSize())
	}

	// 失败后又新到一条同维度增量，应与保留的旧增量累加！
	buf.Add("inst-1", writer.TrafficUpdate{
		Domain:      "app.example.com",
		IP:          "203.0.113.10",
		Chain:       "ProxyA",
		Chains:      []string{"ProxyA", "GroupA"},
		Rule:        "RuleSet",
		RulePayload: "Apps",
		Upload:      25,
		Download:    20,
		Connections: writer.Int64Ptr(0),
		SourceIP:    "192.168.1.5",
		TimestampMS: nowMS + 2000,
	})

	// 2. 故障恢复后重试刷盘 -> 合并后总额 175/300/1 精确落库，缓冲清空。
	w.SetBeforeCommitHook(nil)
	outOK := buf.Flush(context.Background(), w, "inst-1")
	if !outOK.TrafficOK || !outOK.CountryOK {
		t.Fatalf("expected retry flush to succeed, got %+v", outOK)
	}
	if buf.HasPending() {
		t.Fatalf("expected empty buffer after successful flush")
	}

	var up, down, conns int64
	if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-1'`).Scan(&up, &down, &conns); err != nil {
		t.Fatal(err)
	}
	if up != 175 || down != 300 || conns != 1 {
		t.Fatalf("expected exact merged totals 175/300/1, got %d/%d/%d", up, down, conns)
	}

	var cUp, cDown int64
	if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download FROM country_stats WHERE instance_id='inst-1' AND country='US'`).Scan(&cUp, &cDown); err != nil {
		t.Fatal(err)
	}
	if cUp != 150 || cDown != 280 {
		t.Fatalf("expected country totals 150/280, got %d/%d", cUp, cDown)
	}
}
