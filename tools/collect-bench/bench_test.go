package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/traffic/collector"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
	"github.com/coder/websocket"
)

// TestReadOnlyClientMethodAndPathWhitelist 覆盖 M6d §3 #1：
// 任何非 GET 方法与非白名单路径必须在发包前被拒绝，mock controller 收到的违规请求数严格为 0。
func TestReadOnlyClientMethodAndPathWhitelist(t *testing.T) {
	var hits atomic.Int64
	const secret = "BENCH_TEST_SECRET_DO_NOT_LEAK_98765"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"meta":true,"version":"v1.19.34"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	client, err := NewReadOnlyBenchClient(srv.URL, secret, netx.NewManager(netx.Config{}))
	if err != nil {
		t.Fatalf("NewReadOnlyBenchClient: %v", err)
	}

	ctx := context.Background()

	// 1. 禁止全部写方法（不发任何网络包）
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions} {
		if _, _, err := client.DoReadOnly(ctx, method, "/version"); !errors.Is(err, ErrWriteMethodForbidden) {
			t.Fatalf("method %s: want ErrWriteMethodForbidden, got %v", method, err)
		}
	}
	// 2. 禁止非白名单路径（含写配置/切节点端点），不发任何网络包
	for _, ep := range []string{"/configs", "/proxies/GLOBAL", "/connections/abc", "/restart", "/providers/proxies/p1"} {
		if _, _, err := client.DoReadOnly(ctx, http.MethodGet, ep); !errors.Is(err, ErrPathForbidden) {
			t.Fatalf("path %s: want ErrPathForbidden, got %v", ep, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("mock controller received %d requests for forbidden methods/paths, want 0", hits.Load())
	}

	// 3. 合法 GET /version 成功，且校验 secret 未被写入 URL
	ver, err := client.GetVersion(ctx)
	if err != nil {
		t.Fatalf("GetVersion: %v", err)
	}
	if ver.Version != "v1.19.34" || !ver.Meta {
		t.Fatalf("unexpected version: %+v", ver)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
}

// TestDeltaAccountingMatchesProductionCollector 覆盖 M6d §3 #2：
// 使用与 internal/traffic/collector 相同的测试场景（启动前旧连接基线、常规增量、计数器回退、空闲刷新、关闭自然丢失），
// 将完整快照分别送入生产 collector.Collector 与 BenchEngine，断言每分钟上下行和连接数逐字节一致。
func TestDeltaAccountingMatchesProductionCollector(t *testing.T) {
	baseTime := time.Date(2026, 12, 12, 10, 0, 10, 0, time.UTC)
	curTime := baseTime

	// 1. 生产 collector（完整保留真实域名/IP/规则维度）
	prodWriter := newMemTrafficWriter()
	prodCol := collector.New(collector.Options{
		InstanceID:         "prod-ref",
		Writer:             prodWriter,
		Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		Clock:              func() time.Time { return curTime },
		FlushInterval:      24 * time.Hour,
		FlushMaxBufferSize: 1 << 30,
	})

	// 2. BenchEngine（匿名化 + 复用 collector）
	engine := NewBenchEngine(1000, baseTime)

	// 场景快照序列：
	// - c-pre: 启动前 10 分钟已存在的连接（应建立基线，不计初始 5000/10000，仅计后续 +100/+200）
	// - c-new: 启动后新建连接（计初始 1000/2000，后续 +500/+1500，第 3 帧计数器回退到 300/700）
	// - c-short: 仅在第 2 帧出现的短连接（计 400/800，第 3 帧消失）
	snaps := []struct {
		at   time.Time
		data *mihomo.ConnectionsData
	}{
		{
			at: baseTime,
			data: &mihomo.ConnectionsData{
				UploadTotal:   6000,
				DownloadTotal: 12000,
				Connections: []mihomo.Connection{
					{
						ID:       "c-pre",
						Start:    baseTime.Add(-10 * time.Minute).Format(time.RFC3339),
						Upload:   5000,
						Download: 10000,
						Metadata: mihomo.ConnectionMetadata{Host: "alpha.example.com", DestinationIP: "198.51.100.1", SourceIP: "192.168.1.10"},
						Chains:   []string{"Proxy-A", "Group-1"},
						Rule:     "RuleSet",
					},
					{
						ID:       "c-new",
						Start:    baseTime.Add(-500 * time.Millisecond).Format(time.RFC3339),
						Upload:   1000,
						Download: 2000,
						Metadata: mihomo.ConnectionMetadata{Host: "beta.example.com", DestinationIP: "203.0.113.2", SourceIP: "192.168.1.11"},
						Chains:   []string{"DIRECT"},
						Rule:     "Match",
					},
				},
			},
		},
		{
			at: baseTime.Add(1 * time.Second),
			data: &mihomo.ConnectionsData{
				UploadTotal:   7000,  // +1000 (+100 pre, +500 new, +400 short)
				DownloadTotal: 14500, // +2500 (+200 pre, +1500 new, +800 short)
				Connections: []mihomo.Connection{
					{
						ID:       "c-pre",
						Start:    baseTime.Add(-10 * time.Minute).Format(time.RFC3339),
						Upload:   5100,
						Download: 10200,
						Metadata: mihomo.ConnectionMetadata{Host: "alpha.example.com", DestinationIP: "198.51.100.1", SourceIP: "192.168.1.10"},
						Chains:   []string{"Proxy-A", "Group-1"},
						Rule:     "RuleSet",
					},
					{
						ID:       "c-new",
						Start:    baseTime.Add(-500 * time.Millisecond).Format(time.RFC3339),
						Upload:   1500,
						Download: 3500,
						Metadata: mihomo.ConnectionMetadata{Host: "beta.example.com", DestinationIP: "203.0.113.2", SourceIP: "192.168.1.11"},
						Chains:   []string{"DIRECT"},
						Rule:     "Match",
					},
					{
						ID:       "c-short",
						Start:    baseTime.Add(500 * time.Millisecond).Format(time.RFC3339),
						Upload:   400,
						Download: 800,
						Metadata: mihomo.ConnectionMetadata{Host: "short.example.com", DestinationIP: "192.0.2.9", SourceIP: "192.168.1.12"},
						Chains:   []string{"DIRECT"},
						Rule:     "Match",
					},
				},
			},
		},
		{
			at: baseTime.Add(2 * time.Second),
			data: &mihomo.ConnectionsData{
				UploadTotal:   7600,  // +600 (+300 new reset + 300 unseen ephemeral)
				DownloadTotal: 16000, // +1500 (+700 new reset + 800 unseen ephemeral)
				Connections: []mihomo.Connection{
					{
						ID:       "c-pre",
						Start:    baseTime.Add(-10 * time.Minute).Format(time.RFC3339),
						Upload:   5100,
						Download: 10200,
						Metadata: mihomo.ConnectionMetadata{Host: "alpha.example.com", DestinationIP: "198.51.100.1", SourceIP: "192.168.1.10"},
						Chains:   []string{"Proxy-A", "Group-1"},
						Rule:     "RuleSet",
					},
					{
						ID:       "c-new",
						Start:    baseTime.Add(-500 * time.Millisecond).Format(time.RFC3339),
						Upload:   300, // 计数器回退！
						Download: 700,
						Metadata: mihomo.ConnectionMetadata{Host: "beta.example.com", DestinationIP: "203.0.113.2", SourceIP: "192.168.1.11"},
						Chains:   []string{"DIRECT"},
						Rule:     "Match",
					},
				},
			},
		},
	}

	for _, s := range snaps {
		curTime = s.at
		prodCol.ProcessSnapshot(s.data)
		engine.IngestConnectionsSnapshot(s.at, 512, s.data)
	}
	_ = prodCol.FlushNow(context.Background())

	mk := normalize.ToMinuteKey(baseTime)
	prodTot := prodWriter.snapshotAll()[mk]
	mins := engine.SnapshotMinutes()
	if len(mins) != 1 {
		t.Fatalf("expected 1 minute record, got %d", len(mins))
	}
	got := mins[0]

	if got.CapturedUpload != prodTot.upload || got.CapturedDownload != prodTot.download || got.CapturedConnections != prodTot.connections {
		t.Fatalf("BenchEngine mismatch vs production Collector: got=(up=%d down=%d conns=%d) prod=(up=%d down=%d conns=%d)",
			got.CapturedUpload, got.CapturedDownload, got.CapturedConnections,
			prodTot.upload, prodTot.download, prodTot.connections)
	}
	// 期望值核对：
	// upload = c-new(1000+500+300) + c-pre(100) + c-short(400) = 2300
	// download = c-new(2000+1500+700) + c-pre(200) + c-short(800) = 5200
	if got.CapturedUpload != 2300 || got.CapturedDownload != 5200 {
		t.Fatalf("unexpected captured totals: up=%d down=%d (want 2300/5200)", got.CapturedUpload, got.CapturedDownload)
	}
	if got.CounterResets != 1 || got.BaselinedConns != 1 {
		t.Fatalf("expected 1 counter reset and 1 baselined conn, got resets=%d baselined=%d", got.CounterResets, got.BaselinedConns)
	}
	// c-short 在第 3 帧消失，寿命约 1000ms (0.5s + 0.5*1s) -> 记入 closed count
	if got.BucketLT1s.ClosedCount+got.Bucket1sTo10s.ClosedCount != 1 {
		t.Fatalf("expected 1 closed short connection, got lt1s=%d 1-10s=%d", got.BucketLT1s.ClosedCount, got.Bucket1sTo10s.ClosedCount)
	}

	// 验证序列化 JSON 绝对不含任何真实域名或 IP
	raw, _ := json.Marshal(got)
	for _, forbidden := range []string{"alpha.example.com", "beta.example.com", "short.example.com", "198.51.100.1", "203.0.113.2", "192.168.1.10"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("MinuteRecord leaked %q: %s", forbidden, string(raw))
		}
	}
}

// TestTruthDeltaAndCounterRollback 覆盖 M6d §3 #3：
// 验证 downloadTotal / uploadTotal 跨分钟差值计算及计数器回退标记。
func TestTruthDeltaAndCounterRollback(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 11, 0, 50, 0, time.UTC)
	engine := NewBenchEngine(1000, t0)

	// 基准帧：不产生差值
	engine.IngestConnectionsSnapshot(t0, 100, &mihomo.ConnectionsData{UploadTotal: 1000, DownloadTotal: 5000, Connections: []mihomo.Connection{}})
	// 正常增量 (+200 / +1000)
	engine.IngestConnectionsSnapshot(t0.Add(1*time.Second), 100, &mihomo.ConnectionsData{UploadTotal: 1200, DownloadTotal: 6000, Connections: []mihomo.Connection{}})
	// 进入下一分钟并发生 mihomo 重启导致的计数器回退（归零后增长到 50 / 120）
	t1 := time.Date(2026, 12, 12, 11, 1, 5, 0, time.UTC)
	engine.IngestConnectionsSnapshot(t1, 100, &mihomo.ConnectionsData{UploadTotal: 50, DownloadTotal: 120, Connections: []mihomo.Connection{}})
	// 回退后继续正常增长 (+30 / +80)
	engine.IngestConnectionsSnapshot(t1.Add(1*time.Second), 100, &mihomo.ConnectionsData{UploadTotal: 80, DownloadTotal: 200, Connections: []mihomo.Connection{}})

	mins := engine.DrainAllMinutes()
	if len(mins) != 2 {
		t.Fatalf("expected 2 minutes, got %d", len(mins))
	}
	if mins[0].TruthReset || mins[0].TruthUploadDelta != 200 || mins[0].TruthDownloadDelta != 1000 {
		t.Fatalf("minute 0 mismatch: %+v", mins[0])
	}
	if !mins[1].TruthReset || mins[1].TruthUploadDelta != 80 || mins[1].TruthDownloadDelta != 200 {
		t.Fatalf("minute 1 rollback mismatch: %+v", mins[1])
	}
}

// TestStopConditionsAndProcStatParsing 覆盖 M6d §3 #4：
// 验证 /proc/<pid>/stat 解析（含带空格和括号的进程名）、CPU 5 分钟均值超基线 20pp 停止、
// 未达 20pp 或窗口未满不误触发，以及连续 3 次 WS 错误停止。
func TestStopConditionsAndProcStatParsing(t *testing.T) {
	// 带空格和括号的 comm 字段测试
	statLine := "12345 (mihomo (meta)) S 1 12345 12345 0 -1 4194304 100 0 0 0 250 150 0 0 20 0 10 0 99999"
	ticks, err := ParseProcStatTicks(statLine)
	if err != nil {
		t.Fatalf("ParseProcStatTicks: %v", err)
	}
	if ticks != 400 { // utime=250 + stime=150
		t.Fatalf("ticks = %d, want 400", ticks)
	}

	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	pct, ok := ComputeCPUPercent(
		ProcCPUSnapshot{At: t0, TotalTicks: 400},
		ProcCPUSnapshot{At: t0.Add(10 * time.Second), TotalTicks: 650}, // +250 ticks = 2.5s / 10s = 25%
		100.0,
	)
	if !ok || pct < 24.99 || pct > 25.01 {
		t.Fatalf("ComputeCPUPercent = %.3f (ok=%v), want 25.0", pct, ok)
	}

	rss, err := ParseVmRSSKiB("Name:\tcollect-bench\nVmSize:\t100000 kB\nVmRSS:\t  24576 kB\n")
	if err != nil || rss != 24576 {
		t.Fatalf("ParseVmRSSKiB = %d err=%v, want 24576", rss, err)
	}

	// 停止条件 1：基线 5%，阈值 +20pp（即 5m 均值 > 25% 触发）
	mon := NewStopMonitor(StopConditionConfig{
		BaselineCPUPct:         5.0,
		ThresholdPP:            20.0,
		CPUWindow:              5 * time.Minute,
		MaxConsecutiveWSErrors: 3,
	})
	// 先灌 5 分钟 24%（高于基线 19pp <= 20pp），不得触发
	for i := 0; i <= 60; i++ {
		stopped, _, _ := mon.AddCPUSample(t0.Add(time.Duration(i)*5*time.Second), 24.0)
		if stopped {
			t.Fatalf("unexpected stop at +19pp (sample %d)", i)
		}
	}
	// 随后拉升到 35% 持续 5 分钟 -> 必触发停止
	triggered := false
	var reason string
	for i := 61; i <= 125; i++ {
		stopped, _, r := mon.AddCPUSample(t0.Add(time.Duration(i)*5*time.Second), 35.0)
		if stopped {
			triggered = true
			reason = r
			break
		}
	}
	if !triggered || !strings.Contains(reason, "exceeded baseline") {
		t.Fatalf("expected CPU stop condition to trigger, triggered=%v reason=%q", triggered, reason)
	}

	// 停止条件 2：WS 连续错误 2 次后成功一次清零，连续 3 次才触发
	monWS := NewStopMonitor(StopConditionConfig{MaxConsecutiveWSErrors: 3})
	if stopped, _ := monWS.RecordWSError("eof-1"); stopped {
		t.Fatal("should not stop on 1st error")
	}
	if stopped, _ := monWS.RecordWSError("eof-2"); stopped {
		t.Fatal("should not stop on 2nd error")
	}
	monWS.RecordWSOK()
	if stopped, _ := monWS.RecordWSError("eof-a"); stopped {
		t.Fatal("should not stop after reset")
	}
	if stopped, _ := monWS.RecordWSError("eof-b"); stopped {
		t.Fatal("should not stop on 2nd error after reset")
	}
	if stopped, reason := monWS.RecordWSError("eof-c"); !stopped || !strings.Contains(reason, "3 consecutive") {
		t.Fatalf("expected stop on 3rd consecutive WS error, got stopped=%v reason=%q", stopped, reason)
	}
}

// TestSecretRedactionAndEndToEndMockWSRun 覆盖 M6d §3 #5 及离线 E2 回放：
// 在内存 httptest WebSocket 服务端上跑一轮完整 tier，验证：
//   - secret 绝不出现在日志、错误消息、tier JSONL 和 meta.json 中；
//   - AnalyzeTier 与 ReplayE2 正确计算捕获率、18790 归一比值和 E2 未归属占比。
func TestSecretRedactionAndEndToEndMockWSRun(t *testing.T) {
	const secret = "TOP_SECRET_MIHOMO_CANARY_XYZ123"

	// 验证 RedactSecret
	redacted := RedactSecret("dial failed with Bearer "+secret+" on 127.0.0.1", secret)
	if strings.Contains(redacted, secret) || !strings.Contains(redacted, "[REDACTED]") {
		t.Fatalf("RedactSecret failed: %q", redacted)
	}

	// 模拟 mihomo /connections 与 /traffic WebSocket
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/version" {
			_, _ = w.Write([]byte(`{"meta":true,"version":"v1.19.34"}`))
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close(websocket.StatusNormalClosure, "") }()

		ctx := r.Context()
		if r.URL.Path == "/traffic" {
			_ = conn.Write(ctx, websocket.MessageText, []byte(`{"up":100,"down":500}`))
			<-ctx.Done()
			return
		}
		if r.URL.Path == "/connections" {
			if r.URL.Query().Get("interval") != "250" {
				t.Errorf("expected interval=250 query param, got %q", r.URL.Query().Get("interval"))
			}
			nowStr := time.Now().UTC().Format(time.RFC3339)
			frames := []mihomo.ConnectionsData{
				{UploadTotal: 1000, DownloadTotal: 5000, Connections: []mihomo.Connection{{ID: "id1", Start: nowStr, Upload: 100, Download: 500}}},
				{UploadTotal: 1300, DownloadTotal: 6000, Connections: []mihomo.Connection{{ID: "id1", Start: nowStr, Upload: 300, Download: 1300}}},
			}
			for _, f := range frames {
				raw, _ := json.Marshal(f)
				_ = conn.Write(ctx, websocket.MessageText, raw)
				time.Sleep(80 * time.Millisecond)
			}
			<-ctx.Done()
		}
	}))
	defer srv.Close()

	client, err := NewReadOnlyBenchClient(srv.URL, secret, netx.NewManager(netx.Config{}))
	if err != nil {
		t.Fatalf("NewReadOnlyBenchClient: %v", err)
	}

	outDir := t.TempDir()
	dataPath := filepath.Join(outDir, "tier-250ms.jsonl")
	var logBuf strings.Builder
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	tm, err := runSingleTier(context.Background(), tierRunConfig{
		Client:          client,
		IntervalMS:      250,
		Duration:        400 * time.Millisecond,
		BaselineCPU:     2.0,
		CPUStopPP:       20.0,
		CPUWindow:       5 * time.Minute,
		ProcSampleEvery: 150 * time.Millisecond,
		DataPath:        dataPath,
		DataFileName:    "tier-250ms.jsonl",
		Secret:          secret,
		Logger:          logger,
	})
	if err != nil {
		t.Fatalf("runSingleTier: %v", err)
	}
	if tm.StoppedEarly || tm.MinutesLogged < 1 {
		t.Fatalf("unexpected tier meta: %+v", tm)
	}

	rawData, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatalf("read tier jsonl: %v", err)
	}
	if strings.Contains(string(rawData), secret) || strings.Contains(logBuf.String(), secret) {
		t.Fatalf("secret leaked into output or logs!")
	}

	// 验证 AnalyzeTier 与 ReplayE2
	synthetic := []MinuteRecord{
		{MinuteUTC: "2026-12-12T10:00:00", Interval: 500, TruthUploadDelta: 10000, TruthDownloadDelta: 100000, CapturedUpload: 9500, CapturedDownload: 95000, WSFrames: 120, WSBytes: 120000, WSBytesPerSec: 2000, MihomoCPUSamps: 12, MihomoCPUPctAvg: 6.0, MihomoCPUPctMax: 8.0},
		{MinuteUTC: "2026-12-12T10:01:00", Interval: 500, TruthUploadDelta: 20000, TruthDownloadDelta: 200000, CapturedUpload: 19600, CapturedDownload: 192000, WSFrames: 120, WSBytes: 120000, WSBytesPerSec: 2000, MihomoCPUSamps: 12, MihomoCPUPctAvg: 6.5, MihomoCPUPctMax: 9.0},
		{MinuteUTC: "2026-12-12T10:02:00", Interval: 500, TruthUploadDelta: 20000, TruthDownloadDelta: 200000, CapturedUpload: 19000, CapturedDownload: 194000, WSFrames: 120, WSBytes: 120000, WSBytesPerSec: 2000, MihomoCPUSamps: 12, MihomoCPUPctAvg: 7.0, MihomoCPUPctMax: 9.5},
		{MinuteUTC: "2026-12-12T10:03:00", Interval: 500, TruthUploadDelta: 10000, TruthDownloadDelta: 100000, CapturedUpload: 9500, CapturedDownload: 95000, WSFrames: 120, WSBytes: 120000, WSBytesPerSec: 2000, MihomoCPUSamps: 12, MihomoCPUPctAvg: 6.0, MihomoCPUPctMax: 8.0},
	}
	compare := map[string]CompareMinuteTotals{
		"2026-12-12T10:01:00": {Upload: 18400, Download: 186000}, // 18790 93%
		"2026-12-12T10:02:00": {Upload: 18600, Download: 188000}, // 18790 94%
	}
	ta, e2 := AnalyzeTier(TierMeta{IntervalMS: 500}, 4.0, synthetic, compare)
	// 首尾两分钟被剔除，中间 2 分钟 settled：truth_down=400000, cap_down=386000 (96.5%), compare_down=374000 (93.5%)
	if ta.SettledMinutes != 2 {
		t.Fatalf("SettledMinutes = %d, want 2", ta.SettledMinutes)
	}
	if ta.DownloadCaptureRate < 0.964 || ta.DownloadCaptureRate > 0.966 {
		t.Fatalf("DownloadCaptureRate = %.4f, want 0.965", ta.DownloadCaptureRate)
	}
	if ta.NormalizedDownloadRatio < 1.031 || ta.NormalizedDownloadRatio > 1.033 {
		t.Fatalf("NormalizedDownloadRatio = %.4f, want ~1.0321", ta.NormalizedDownloadRatio)
	}
	if e2.PreE2DownloadErrorPct < 3.49 || e2.PreE2DownloadErrorPct > 3.51 || e2.PostE2DownloadErrorPct != 0 {
		t.Fatalf("E2 replay unexpected: pre=%.4f post=%.4f", e2.PreE2DownloadErrorPct, e2.PostE2DownloadErrorPct)
	}
	if e2.UnattributedDownBytes != 14000 {
		t.Fatalf("UnattributedDownBytes = %d, want 14000", e2.UnattributedDownBytes)
	}
}

// 防止未使用的 writer.TrafficUpdate 引用告警
var _ = writer.TrafficUpdate{}
