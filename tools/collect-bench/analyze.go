package main

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	_ "modernc.org/sqlite"
)

// Percentiles 描述一组观测值的分位数与均值统计。
type Percentiles struct {
	Count int     `json:"count"`
	Mean  float64 `json:"mean"`
	P10   float64 `json:"p10"`
	P25   float64 `json:"p25"`
	P50   float64 `json:"p50"`
	P75   float64 `json:"p75"`
	P90   float64 `json:"p90"`
	P95   float64 `json:"p95"`
	Max   float64 `json:"max"`
}

// TierMeta 记录单个采样档位的运行元数据。
type TierMeta struct {
	IntervalMS    int    `json:"interval_ms"`
	StartedAtUTC  string `json:"started_at_utc"`
	EndedAtUTC    string `json:"ended_at_utc"`
	DataFile      string `json:"data_file"`
	StoppedEarly  bool   `json:"stopped_early"`
	StopReason    string `json:"stop_reason,omitempty"`
	MinutesLogged int    `json:"minutes_logged"`
}

// RunMeta 保存整次 E1 实测的元数据（不含任何 secret、域名、IP 或设备）。
type RunMeta struct {
	MihomoVersion   string     `json:"mihomo_version"`
	MihomoMeta      bool       `json:"mihomo_meta"`
	StartedAtUTC    string     `json:"started_at_utc"`
	EndedAtUTC      string     `json:"ended_at_utc,omitempty"`
	BaselineStart   string     `json:"baseline_start_utc"`
	BaselineEnd     string     `json:"baseline_end_utc"`
	BaselineCPUMean float64    `json:"baseline_cpu_mean_pct"`
	BaselineCPUP95  float64    `json:"baseline_cpu_p95_pct"`
	BaselineCPUMax  float64    `json:"baseline_cpu_max_pct"`
	BaselineSamples int        `json:"baseline_samples"`
	CPUStopPP       float64    `json:"cpu_stop_pp"`
	Tiers           []TierMeta `json:"tiers"`
}

// TierAnalysis 为单档（1000/500/250ms）离线聚合结果（含同期 18790 归一与寿命分组归因）。
type TierAnalysis struct {
	IntervalMS        int     `json:"interval_ms"`
	StartedAtUTC      string  `json:"started_at_utc"`
	EndedAtUTC        string  `json:"ended_at_utc"`
	StoppedEarly      bool    `json:"stopped_early"`
	StopReason        string  `json:"stop_reason,omitempty"`
	TotalMinutes      int     `json:"total_minutes"`
	SettledMinutes    int     `json:"settled_minutes"`
	TruthResetMinutes int     `json:"truth_reset_minutes"`

	// 整体总量与捕获率
	TruthUploadBytes      int64   `json:"truth_upload_bytes"`
	TruthDownloadBytes    int64   `json:"truth_download_bytes"`
	CapturedUploadBytes   int64   `json:"captured_upload_bytes"`
	CapturedDownloadBytes int64   `json:"captured_download_bytes"`
	CapturedConnections   int64   `json:"captured_connections"`
	TrafficWSUpBytes      int64   `json:"traffic_ws_up_bytes"`
	TrafficWSDownBytes    int64   `json:"traffic_ws_down_bytes"`
	UploadCaptureRate     float64 `json:"upload_capture_rate"`
	DownloadCaptureRate   float64 `json:"download_capture_rate"`
	TotalCaptureRate      float64 `json:"total_capture_rate"`

	// 每分钟捕获率分位数（仅纳入真值 >= 10 KiB 的有效分钟，避免近零噪音扭曲分位数）
	MinuteUploadRatePct   Percentiles `json:"minute_upload_rate_pct"`
	MinuteDownloadRatePct Percentiles `json:"minute_download_rate_pct"`

	// 同期 18790（1 秒间隔）对照组归一
	Compare18790MatchedMinutes int     `json:"compare_18790_matched_minutes"`
	Compare18790UploadBytes    int64   `json:"compare_18790_upload_bytes"`
	Compare18790DownloadBytes  int64   `json:"compare_18790_download_bytes"`
	Compare18790UploadRate     float64 `json:"compare_18790_upload_rate"`
	Compare18790DownloadRate   float64 `json:"compare_18790_download_rate"`
	Compare18790TotalRate      float64 `json:"compare_18790_total_rate"`
	NormalizedUploadRatio      float64 `json:"normalized_upload_ratio"`   // 本档捕获率 / 同期 18790 捕获率
	NormalizedDownloadRatio    float64 `json:"normalized_download_ratio"` // 本档捕获率 / 同期 18790 捕获率
	NormalizedTotalRatio       float64 `json:"normalized_total_ratio"`

	// 漏计来源估计（按连接寿命分组：<1s、1-10s、>10s）
	TotalGapDownBytes     int64   `json:"total_gap_down_bytes"`
	LT1sClosedCount       int64   `json:"lt_1s_closed_count"`
	OneTo10sClosedCount   int64   `json:"1s_10s_closed_count"`
	GT10sClosedCount      int64   `json:"gt_10s_closed_count"`
	EstLT1sDownShare      float64 `json:"est_lt_1s_down_gap_share"`      // 已观测 <1s 尾部 + 未见超短连接占比
	EstUnseenDownShare    float64 `json:"est_unseen_down_gap_share"`     // 未见超短连接（<interval）占总差额比例
	Est1sTo10sDownShare   float64 `json:"est_1s_10s_down_gap_share"`     // 1-10s 连接尾部占总差额比例
	EstGT10sDownShare     float64 `json:"est_gt_10s_down_gap_share"`     // >10s 连接尾部占总差额比例

	// WS 负载与资源占用
	WSAvgFrameBytes    float64 `json:"ws_avg_frame_bytes"`
	WSMaxFrameBytes    int64   `json:"ws_max_frame_bytes"`
	WSBytesPerSecMean  float64 `json:"ws_bytes_per_sec_mean"`
	WSBytesPerSecP95   float64 `json:"ws_bytes_per_sec_p95"`
	ActiveConnsMean    float64 `json:"active_conns_mean"`
	ActiveConnsMax     int     `json:"active_conns_max"`
	MihomoCPUMeanPct   float64 `json:"mihomo_cpu_mean_pct"`
	MihomoCPUP95Pct    float64 `json:"mihomo_cpu_p95_pct"`
	MihomoCPUMaxPct    float64 `json:"mihomo_cpu_max_pct"`
	MihomoCPUDeltaPP   float64 `json:"mihomo_cpu_delta_vs_baseline_pp"`
	BenchCPUMeanPct    float64 `json:"bench_cpu_mean_pct"`
	BenchRSSMaxMiB     float64 `json:"bench_rss_max_mib"`
}

// E2ReplaySummary 描述 E2「每分钟把 (真值 - 被捕获量) 记作未归属」的离线回放结果。
type E2ReplaySummary struct {
	IntervalMS              int         `json:"interval_ms"`
	SettledMinutes          int         `json:"settled_minutes"`
	PreE2DownloadErrorPct   float64     `json:"pre_e2_download_error_pct"`
	PostE2DownloadErrorPct  float64     `json:"post_e2_download_error_pct"`
	PreE2UploadErrorPct     float64     `json:"pre_e2_upload_error_pct"`
	PostE2UploadErrorPct    float64     `json:"post_e2_upload_error_pct"`
	PreE2TotalErrorPct      float64     `json:"pre_e2_total_error_pct"`
	PostE2TotalErrorPct     float64     `json:"post_e2_total_error_pct"`
	OvercountMinutes        int         `json:"overcount_minutes"` // captured > truth 的微小边界对齐分钟数
	UnattributedDownBytes   int64       `json:"unattributed_down_bytes"`
	UnattributedUpBytes     int64       `json:"unattributed_up_bytes"`
	UnattributedDownShare   float64     `json:"unattributed_down_share_overall"`
	UnattributedUpShare     float64     `json:"unattributed_up_share_overall"`
	UnattributedTotalShare  float64     `json:"unattributed_total_share_overall"`
	MinuteUnattrDownPct     Percentiles `json:"minute_unattributed_down_pct"`
	MinuteUnattrUpPct       Percentiles `json:"minute_unattributed_up_pct"`
	MinuteUnattrTotalPct    Percentiles `json:"minute_unattributed_total_pct"`
}

// FullAnalysisReport 为 tools/collect-bench analyze 输出的完整只含汇总数字的 JSON 报告。
type FullAnalysisReport struct {
	Meta      RunMeta           `json:"meta"`
	E1Tiers   []TierAnalysis    `json:"e1_tiers"`
	E2Replays []E2ReplaySummary `json:"e2_replays"`
}

// CompareMinuteTotals 保存对照组 18790 某分钟的已落库流量。
type CompareMinuteTotals struct {
	Upload   int64
	Download int64
}

// LoadCompareMinuteStats 从 18790 的 traffic.db 副本只读加载 minute_stats。
func LoadCompareMinuteStats(dbPath string) (map[string]CompareMinuteTotals, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, nil
	}
	dsn := fmt.Sprintf("file:%s?mode=ro", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open compare db: %w", err)
	}
	defer func() { _ = db.Close() }()

	rows, err := db.Query(`SELECT minute, SUM(upload), SUM(download) FROM minute_stats GROUP BY minute`)
	if err != nil {
		return nil, fmt.Errorf("query minute_stats: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make(map[string]CompareMinuteTotals)
	for rows.Next() {
		var mk string
		var up, down int64
		if err := rows.Scan(&mk, &up, &down); err != nil {
			return nil, err
		}
		out[mk] = CompareMinuteTotals{Upload: up, Download: down}
	}
	return out, rows.Err()
}

// ReadMinuteJSONL 读取单档的 JSONL 分钟数据文件。
func ReadMinuteJSONL(path string) ([]MinuteRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var out []MinuteRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec MinuteRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MinuteUTC < out[j].MinuteUTC })
	return out, nil
}

// AnalyzeTier 执行单档 E1 聚合分析与同期 18790 归一。
// 自动剔除首尾不完整分钟（<50% 期望帧数或首尾边界）以及 truth_reset 分钟。
func AnalyzeTier(meta TierMeta, baselineCPU float64, rows []MinuteRecord, compare map[string]CompareMinuteTotals) (TierAnalysis, E2ReplaySummary) {
	ta := TierAnalysis{
		IntervalMS:   meta.IntervalMS,
		StartedAtUTC: meta.StartedAtUTC,
		EndedAtUTC:   meta.EndedAtUTC,
		StoppedEarly: meta.StoppedEarly,
		StopReason:   meta.StopReason,
		TotalMinutes: len(rows),
	}

	// 剔除首尾半分钟边界（若记录 >= 3 分钟）及计数器回退分钟
	settled := make([]MinuteRecord, 0, len(rows))
	for i, r := range rows {
		if r.TruthReset {
			ta.TruthResetMinutes++
			continue
		}
		if len(rows) >= 3 && (i == 0 || i == len(rows)-1) {
			continue
		}
		settled = append(settled, r)
	}
	ta.SettledMinutes = len(settled)

	var (
		upRates, downRates           []float64
		wsBpsList                    []float64
		mihomoCPUs, benchCPUs        []float64
		totalWSBytes, totalWSFrames  int64
		activeConnsSum               float64
		cmpTruthUp, cmpTruthDown     int64
		estLT1sTailDown              float64
		estUnseenDown                float64
		est1sTo10sDown               float64
		estGT10sDown                 float64
	)

	const minTruthForMinuteRatio = 10 * 1024 // 10 KiB：避免极小流量分钟产生极端比率噪音

	for _, r := range settled {
		ta.TruthUploadBytes += r.TruthUploadDelta
		ta.TruthDownloadBytes += r.TruthDownloadDelta
		ta.CapturedUploadBytes += r.CapturedUpload
		ta.CapturedDownloadBytes += r.CapturedDownload
		ta.CapturedConnections += r.CapturedConnections
		ta.TrafficWSUpBytes += r.TrafficWSUp
		ta.TrafficWSDownBytes += r.TrafficWSDown

		if r.TruthUploadDelta >= minTruthForMinuteRatio {
			upRates = append(upRates, float64(r.CapturedUpload)/float64(r.TruthUploadDelta)*100.0)
		}
		if r.TruthDownloadDelta >= minTruthForMinuteRatio {
			downRates = append(downRates, float64(r.CapturedDownload)/float64(r.TruthDownloadDelta)*100.0)
		}

		if compare != nil {
			if c, ok := compare[r.MinuteUTC]; ok {
				ta.Compare18790MatchedMinutes++
				ta.Compare18790UploadBytes += c.Upload
				ta.Compare18790DownloadBytes += c.Download
				cmpTruthUp += r.TruthUploadDelta
				cmpTruthDown += r.TruthDownloadDelta
			}
		}

		ta.LT1sClosedCount += r.BucketLT1s.ClosedCount
		ta.OneTo10sClosedCount += r.Bucket1sTo10s.ClosedCount
		ta.GT10sClosedCount += r.BucketGT10s.ClosedCount
		estLT1sTailDown += r.BucketLT1s.EstTailDownLoss
		estUnseenDown += r.EstUnseenDownLoss
		est1sTo10sDown += r.Bucket1sTo10s.EstTailDownLoss
		estGT10sDown += r.BucketGT10s.EstTailDownLoss

		totalWSBytes += r.WSBytes
		totalWSFrames += r.WSFrames
		if r.WSMaxFrameBytes > ta.WSMaxFrameBytes {
			ta.WSMaxFrameBytes = r.WSMaxFrameBytes
		}
		if r.WSBytesPerSec > 0 {
			wsBpsList = append(wsBpsList, r.WSBytesPerSec)
		}
		activeConnsSum += r.ActiveConnsAvg
		if r.ActiveConnsMax > ta.ActiveConnsMax {
			ta.ActiveConnsMax = r.ActiveConnsMax
		}
		if r.MihomoCPUSamps > 0 {
			mihomoCPUs = append(mihomoCPUs, r.MihomoCPUPctAvg)
			if r.MihomoCPUPctMax > ta.MihomoCPUMaxPct {
				ta.MihomoCPUMaxPct = r.MihomoCPUPctMax
			}
		}
		if r.BenchCPUSamps > 0 {
			benchCPUs = append(benchCPUs, r.BenchCPUPctAvg)
		}
		if rssMiB := float64(r.BenchRSSKiBMax) / 1024.0; rssMiB > ta.BenchRSSMaxMiB {
			ta.BenchRSSMaxMiB = rssMiB
		}
	}

	if ta.TruthUploadBytes > 0 {
		ta.UploadCaptureRate = float64(ta.CapturedUploadBytes) / float64(ta.TruthUploadBytes)
	}
	if ta.TruthDownloadBytes > 0 {
		ta.DownloadCaptureRate = float64(ta.CapturedDownloadBytes) / float64(ta.TruthDownloadBytes)
	}
	totalTruth := ta.TruthUploadBytes + ta.TruthDownloadBytes
	totalCaptured := ta.CapturedUploadBytes + ta.CapturedDownloadBytes
	if totalTruth > 0 {
		ta.TotalCaptureRate = float64(totalCaptured) / float64(totalTruth)
	}

	ta.MinuteUploadRatePct = ComputePercentiles(upRates)
	ta.MinuteDownloadRatePct = ComputePercentiles(downRates)

	if cmpTruthUp > 0 {
		ta.Compare18790UploadRate = float64(ta.Compare18790UploadBytes) / float64(cmpTruthUp)
		if ta.Compare18790UploadRate > 0 {
			ta.NormalizedUploadRatio = ta.UploadCaptureRate / ta.Compare18790UploadRate
		}
	}
	if cmpTruthDown > 0 {
		ta.Compare18790DownloadRate = float64(ta.Compare18790DownloadBytes) / float64(cmpTruthDown)
		if ta.Compare18790DownloadRate > 0 {
			ta.NormalizedDownloadRatio = ta.DownloadCaptureRate / ta.Compare18790DownloadRate
		}
	}
	if cmpTotal := cmpTruthUp + cmpTruthDown; cmpTotal > 0 {
		ta.Compare18790TotalRate = float64(ta.Compare18790UploadBytes+ta.Compare18790DownloadBytes) / float64(cmpTotal)
		if ta.Compare18790TotalRate > 0 {
			ta.NormalizedTotalRatio = ta.TotalCaptureRate / ta.Compare18790TotalRate
		}
	}

	ta.TotalGapDownBytes = ta.TruthDownloadBytes - ta.CapturedDownloadBytes
	estSumDown := estLT1sTailDown + estUnseenDown + est1sTo10sDown + estGT10sDown
	if estSumDown > 0 {
		ta.EstLT1sDownShare = (estLT1sTailDown + estUnseenDown) / estSumDown
		ta.EstUnseenDownShare = estUnseenDown / estSumDown
		ta.Est1sTo10sDownShare = est1sTo10sDown / estSumDown
		ta.EstGT10sDownShare = estGT10sDown / estSumDown
	}

	if totalWSFrames > 0 {
		ta.WSAvgFrameBytes = float64(totalWSBytes) / float64(totalWSFrames)
	}
	if len(settled) > 0 {
		ta.ActiveConnsMean = activeConnsSum / float64(len(settled))
	}
	wsBpsPct := ComputePercentiles(wsBpsList)
	ta.WSBytesPerSecMean = wsBpsPct.Mean
	ta.WSBytesPerSecP95 = wsBpsPct.P95

	mCPU := ComputePercentiles(mihomoCPUs)
	ta.MihomoCPUMeanPct = mCPU.Mean
	ta.MihomoCPUP95Pct = mCPU.P95
	ta.MihomoCPUDeltaPP = ta.MihomoCPUMeanPct - baselineCPU

	bCPU := ComputePercentiles(benchCPUs)
	ta.BenchCPUMeanPct = bCPU.Mean

	e2 := ReplayE2(meta.IntervalMS, settled)
	return ta, e2
}

// ReplayE2 离线模拟 E2 方案：每分钟将 max(0, truth - captured) 记为「未归属」写入总量汇总，
// 评估总量偏差下降幅度与未归属占比分布。
func ReplayE2(intervalMS int, settled []MinuteRecord) E2ReplaySummary {
	res := E2ReplaySummary{
		IntervalMS:     intervalMS,
		SettledMinutes: len(settled),
	}
	var (
		truthUp, truthDown       int64
		capUp, capDown           int64
		postUp, postDown         int64
		unattrUpPcts             []float64
		unattrDownPcts           []float64
		unattrTotalPcts          []float64
	)

	const minTruthForPct = 10 * 1024

	for _, r := range settled {
		truthUp += r.TruthUploadDelta
		truthDown += r.TruthDownloadDelta
		capUp += r.CapturedUpload
		capDown += r.CapturedDownload

		uUp := r.TruthUploadDelta - r.CapturedUpload
		uDown := r.TruthDownloadDelta - r.CapturedDownload
		if uUp < 0 || uDown < 0 {
			res.OvercountMinutes++
		}
		if uUp < 0 {
			uUp = 0
		}
		if uDown < 0 {
			uDown = 0
		}
		res.UnattributedUpBytes += uUp
		res.UnattributedDownBytes += uDown

		pUp := r.CapturedUpload + uUp
		pDown := r.CapturedDownload + uDown
		postUp += pUp
		postDown += pDown

		if r.TruthUploadDelta >= minTruthForPct && pUp > 0 {
			unattrUpPcts = append(unattrUpPcts, float64(uUp)/float64(pUp)*100.0)
		}
		if r.TruthDownloadDelta >= minTruthForPct && pDown > 0 {
			unattrDownPcts = append(unattrDownPcts, float64(uDown)/float64(pDown)*100.0)
		}
		if (r.TruthUploadDelta+r.TruthDownloadDelta) >= minTruthForPct && (pUp+pDown) > 0 {
			unattrTotalPcts = append(unattrTotalPcts, float64(uUp+uDown)/float64(pUp+pDown)*100.0)
		}
	}

	if truthDown > 0 {
		res.PreE2DownloadErrorPct = math.Abs(float64(capDown-truthDown)) / float64(truthDown) * 100.0
		res.PostE2DownloadErrorPct = math.Abs(float64(postDown-truthDown)) / float64(truthDown) * 100.0
	}
	if truthUp > 0 {
		res.PreE2UploadErrorPct = math.Abs(float64(capUp-truthUp)) / float64(truthUp) * 100.0
		res.PostE2UploadErrorPct = math.Abs(float64(postUp-truthUp)) / float64(truthUp) * 100.0
	}
	if totalTruth := truthUp + truthDown; totalTruth > 0 {
		res.PreE2TotalErrorPct = math.Abs(float64((capUp+capDown)-totalTruth)) / float64(totalTruth) * 100.0
		res.PostE2TotalErrorPct = math.Abs(float64((postUp+postDown)-totalTruth)) / float64(totalTruth) * 100.0
	}

	if postDown > 0 {
		res.UnattributedDownShare = float64(res.UnattributedDownBytes) / float64(postDown)
	}
	if postUp > 0 {
		res.UnattributedUpShare = float64(res.UnattributedUpBytes) / float64(postUp)
	}
	if postTotal := postUp + postDown; postTotal > 0 {
		res.UnattributedTotalShare = float64(res.UnattributedUpBytes+res.UnattributedDownBytes) / float64(postTotal)
	}

	res.MinuteUnattrDownPct = ComputePercentiles(unattrDownPcts)
	res.MinuteUnattrUpPct = ComputePercentiles(unattrUpPcts)
	res.MinuteUnattrTotalPct = ComputePercentiles(unattrTotalPcts)
	return res
}

// ComputePercentiles 计算升序线性插值分位数与算术均值。
func ComputePercentiles(vals []float64) Percentiles {
	if len(vals) == 0 {
		return Percentiles{}
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	var sum float64
	for _, v := range cp {
		sum += v
	}
	pct := func(q float64) float64 {
		if len(cp) == 1 {
			return cp[0]
		}
		pos := q * float64(len(cp)-1)
		lo := int(math.Floor(pos))
		hi := int(math.Ceil(pos))
		if lo == hi {
			return cp[lo]
		}
		frac := pos - float64(lo)
		return cp[lo]*(1-frac) + cp[hi]*frac
	}
	return Percentiles{
		Count: len(cp),
		Mean:  sum / float64(len(cp)),
		P10:   pct(0.10),
		P25:   pct(0.25),
		P50:   pct(0.50),
		P75:   pct(0.75),
		P90:   pct(0.90),
		P95:   pct(0.95),
		Max:   cp[len(cp)-1],
	}
}

// RunAnalyze 从 dataDir 与对照组 DB 副本生成完整离线汇总报告。
func RunAnalyze(dataDir, compareDBPath string) (*FullAnalysisReport, error) {
	metaRaw, err := os.ReadFile(filepath.Join(dataDir, "meta.json"))
	if err != nil {
		return nil, fmt.Errorf("read meta.json: %w", err)
	}
	var meta RunMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return nil, fmt.Errorf("decode meta.json: %w", err)
	}

	compare, err := LoadCompareMinuteStats(compareDBPath)
	if err != nil {
		return nil, err
	}

	report := &FullAnalysisReport{
		Meta:      meta,
		E1Tiers:   make([]TierAnalysis, 0, len(meta.Tiers)),
		E2Replays: make([]E2ReplaySummary, 0, len(meta.Tiers)),
	}
	for _, tm := range meta.Tiers {
		dataPath := tm.DataFile
		if !filepath.IsAbs(dataPath) {
			dataPath = filepath.Join(dataDir, dataPath)
		}
		rows, err := ReadMinuteJSONL(dataPath)
		if err != nil {
			return nil, fmt.Errorf("read tier %dms: %w", tm.IntervalMS, err)
		}
		ta, e2 := AnalyzeTier(tm, meta.BaselineCPUMean, rows, compare)
		report.E1Tiers = append(report.E1Tiers, ta)
		report.E2Replays = append(report.E2Replays, e2)
	}
	return report, nil
}
