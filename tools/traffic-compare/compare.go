// Package main 实现 ohmynet traffic.db 与 neko-master stats.db 副本的离线对照工具。
// 重要：--neko 只能传入通过 cp 复制出来的副本文件，绝不能直接指向正在运行的 neko-master 原库。
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	// ThresholdTotalBytesPct §7.3 日总上传/总下载偏差阈值（1%）。
	ThresholdTotalBytesPct = 1.0
	// ThresholdConnectionsPct §7.3 日连接数偏差阈值（2%）。
	ThresholdConnectionsPct = 2.0
	// ThresholdTopOverlapPct §7.3 Top 50 重合率阈值（95%）。
	ThresholdTopOverlapPct = 95.0
	// ThresholdMajorItemPct §7.3 流量占比 >= 1% 项的偏差阈值（2%）。
	ThresholdMajorItemPct = 2.0
	// MajorItemShareThresholdPct 定义“主要项”占总流量的最低比例（1%）。
	MajorItemShareThresholdPct = 1.0
)

// CompareOptions 配置一次离线对照的参数。
type CompareOptions struct {
	NekoDBPath               string
	OhmynetDBPath            string
	TotalsJSONLPath          string // 可选：qa.md Q6 的 mihomo-totals.jsonl 真值采样文件路径
	BackendID                int64
	InstanceID               string
	StartUTC                 time.Time
	EndUTC                   time.Time
	Location                 *time.Location
	TopN                     int
	TableMode                string // auto | minute | hourly
	ExcludeBurstMinutes      bool   // qa.md Q7：启用突发分钟（|ohm - neko| >= 5 MiB）双库排除与重算
	BurstThresholdBytes      int64  // 可选：突发分钟字节阈值（<= 0 时默认 BurstMinuteThresholdBytes = 5 MiB）
	ExcludeFastFewConnEvents bool   // qa.md Q9：启用高速少连接事件（锚点 + 续传行，|Σohm_dn - Σneko_dn| >= 5 MiB）按事件排除与重算
}

// MetricComparison 描述单个标量指标的两侧数值与相对偏差。
type MetricComparison struct {
	Neko       int64   `json:"neko"`
	Ohmynet    int64   `json:"ohmynet"`
	Diff       int64   `json:"diff"`
	RelDiffPct float64 `json:"rel_diff_pct"`
	Threshold  float64 `json:"threshold_pct,omitempty"`
	Pass       bool    `json:"pass"`
}

// TotalsComparison 汇总总上传、总下载、总字节和总连接数对照。
type TotalsComparison struct {
	Upload      MetricComparison `json:"upload"`
	Download    MetricComparison `json:"download"`
	TotalBytes  MetricComparison `json:"total_bytes"`
	Connections MetricComparison `json:"connections"`
}

// DimItemComparison 描述某个维度下单个 Top 项的对照。
type DimItemComparison struct {
	Key        string  `json:"key"`
	NekoBytes  int64   `json:"neko_bytes"`
	OhmBytes   int64   `json:"ohmynet_bytes"`
	NekoShare  float64 `json:"neko_share_pct"`
	OhmShare   float64 `json:"ohmynet_share_pct"`
	RelDiffPct float64 `json:"rel_diff_pct"`
	InNekoTop  bool    `json:"in_neko_top"`
	InOhmTop   bool    `json:"in_ohmynet_top"`
	MajorItem  bool    `json:"major_item"`
	Pass       bool    `json:"pass"`
}

// DimensionComparison 描述某个维度的 Top N 重合率、主要项偏差及明细。
type DimensionComparison struct {
	Dimension      string              `json:"dimension"`
	NekoTopCount   int                 `json:"neko_top_count"`
	OhmTopCount    int                 `json:"ohmynet_top_count"`
	OverlapCount   int                 `json:"overlap_count"`
	OverlapPct     float64             `json:"overlap_pct"`
	OverlapPass    bool                `json:"overlap_pass"`
	MajorItemCount int                 `json:"major_item_count"`
	MajorFailCount int                 `json:"major_fail_count"`
	Pass           bool                `json:"pass"`
	Items          []DimItemComparison `json:"items"`
}

// CountryAdjustment 记录按 qa.md Q1 排除 ohmynet 未知国家 IP 后的国家维度统计与占比。
type CountryAdjustment struct {
	OhmUnknownBytes        int64               `json:"ohmynet_unknown_bytes"`
	OhmTotalIPBytes        int64               `json:"ohmynet_total_ip_bytes"`
	OhmUnknownSharePct     float64             `json:"ohmynet_unknown_share_pct"`
	ExcludedIPCount        int                 `json:"excluded_ip_count"`
	NekoExcludedBytes      int64               `json:"neko_excluded_bytes"`
	NekoTotalIPBytes       int64               `json:"neko_total_ip_bytes"`
	NekoExcludedSharePct   float64             `json:"neko_excluded_share_pct"`
	RawCountryComparison   DimensionComparison `json:"raw_country_comparison"`
	AdjustedCountryCompare DimensionComparison `json:"adjusted_country_comparison"`
}

// HourlyComparison 记录按本地时区小时切片的参考偏差（不设阈值）。
// 当分钟级表可用时，该小时数值严格裁剪到对照窗口 [StartUTC, EndUTC) 内；不完整小时标记 Partial=true。
type HourlyComparison struct {
	HourLocal      string  `json:"hour_local"`
	HourUTC        string  `json:"hour_utc"`
	MinutesCovered int     `json:"minutes_covered,omitempty"`
	Partial        bool    `json:"partial,omitempty"`
	Clipped        bool    `json:"clipped,omitempty"`
	NekoUpload     int64   `json:"neko_upload"`
	OhmUpload      int64   `json:"ohmynet_upload"`
	UploadDiffPct  float64 `json:"upload_diff_pct"`
	NekoDownload   int64   `json:"neko_download"`
	OhmDownload    int64   `json:"ohmynet_download"`
	DownDiffPct    float64 `json:"download_diff_pct"`
	NekoConns      int64   `json:"neko_connections"`
	OhmConns       int64   `json:"ohmynet_connections"`
	ConnsDiffPct   float64 `json:"connections_diff_pct"`
}

// CompareReport 为对照工具完整 JSON 输出结构。
type CompareReport struct {
	GeneratedAtUTC       string                         `json:"generated_at_utc"`
	Timezone             string                         `json:"timezone"`
	WindowStartLocal     string                         `json:"window_start_local"`
	WindowEndLocal       string                         `json:"window_end_local"`
	WindowStartUTC       string                         `json:"window_start_utc"`
	WindowEndUTC         string                         `json:"window_end_utc"`
	TableGranularity     string                         `json:"table_granularity"`
	NekoBackendID        int64                          `json:"neko_backend_id"`
	OhmInstanceID        string                         `json:"ohmynet_instance_id"`
	NekoIntegrityOK      bool                           `json:"neko_integrity_ok"`
	TopN                 int                            `json:"top_n"`
	Totals               TotalsComparison               `json:"totals"`
	Dimensions           map[string]DimensionComparison `json:"dimensions"`
	CountryDetail        CountryAdjustment              `json:"country_detail"`
	Hourly               []HourlyComparison             `json:"hourly"`
	MinuteDiffs          *MinuteDiffSummary             `json:"minute_diffs,omitempty"`
	GroundTruth          *GroundTruthReport             `json:"ground_truth,omitempty"`
	BurstExclusion       *BurstExclusionReport          `json:"burst_exclusion,omitempty"`
	FastFewConnExclusion *FastFewConnExclusionReport    `json:"fast_few_conn_exclusion,omitempty"`
	VerdictSource        string                         `json:"verdict_source"`
	RawAllPassed         bool                           `json:"raw_all_passed"`
	RawFailureReasons    []string                       `json:"raw_failure_reasons,omitempty"`
	AllPassed            bool                           `json:"all_passed"`
	FailureReasons       []string                       `json:"failure_reasons,omitempty"`
}

func openReadOnlySQLite(ctx context.Context, path string) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if st, err := os.Stat(abs); err != nil || st.IsDir() {
		return nil, fmt.Errorf("database file %q not found or is a directory", abs)
	}
	u := url.URL{Scheme: "file", Path: abs}
	q := u.Query()
	q.Set("mode", "ro")
	q.Add("_pragma", "query_only(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()

	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func checkIntegrity(ctx context.Context, db *sql.DB) error {
	var res string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&res); err != nil {
		return fmt.Errorf("PRAGMA integrity_check failed: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(res), "ok") {
		return fmt.Errorf("PRAGMA integrity_check returned %q (re-copy stats.db, -wal, -shm and retry)", res)
	}
	return nil
}

func resolveNekoBackendID(ctx context.Context, db *sql.DB, requested int64) (int64, error) {
	if requested > 0 {
		return requested, nil
	}
	var id int64
	err := db.QueryRowContext(ctx, `SELECT id FROM backend_configs ORDER BY is_active DESC, listening DESC, id ASC LIMIT 1`).Scan(&id)
	if err == nil && id > 0 {
		return id, nil
	}
	err = db.QueryRowContext(ctx, `SELECT backend_id FROM minute_stats GROUP BY backend_id ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&id)
	if err == nil && id > 0 {
		return id, nil
	}
	return 0, errors.New("could not auto-detect neko backend_id; pass --backend-id explicitly")
}

func resolveOhmInstanceID(ctx context.Context, db *sql.DB, requested string) (string, error) {
	if s := strings.TrimSpace(requested); s != "" {
		return s, nil
	}
	var id string
	err := db.QueryRowContext(ctx, `SELECT instance_id FROM minute_stats GROUP BY instance_id ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&id)
	if err == nil && id != "" {
		return id, nil
	}
	err = db.QueryRowContext(ctx, `SELECT instance_id FROM hourly_stats GROUP BY instance_id ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&id)
	if err == nil && id != "" {
		return id, nil
	}
	return "", errors.New("could not auto-detect ohmynet instance_id; pass --instance explicitly")
}

// RunCompare 执行完整的双库离线对照并输出结构化报告。
func RunCompare(ctx context.Context, opts CompareOptions) (*CompareReport, error) {
	if opts.TopN <= 0 {
		opts.TopN = 50
	}
	if opts.Location == nil {
		loc, err := time.LoadLocation("Asia/Shanghai")
		if err != nil {
			loc = time.FixedZone("CST", 8*3600)
		}
		opts.Location = loc
	}
	if !opts.EndUTC.After(opts.StartUTC) {
		return nil, errors.New("window end must be strictly after window start")
	}

	nekoDB, err := openReadOnlySQLite(ctx, opts.NekoDBPath)
	if err != nil {
		return nil, fmt.Errorf("open neko snapshot: %w", err)
	}
	defer nekoDB.Close()

	// §7.2 强制先对 neko 副本做 PRAGMA integrity_check
	if err := checkIntegrity(ctx, nekoDB); err != nil {
		return nil, fmt.Errorf("neko snapshot integrity check failed: %w", err)
	}

	ohmDB, err := openReadOnlySQLite(ctx, opts.OhmynetDBPath)
	if err != nil {
		return nil, fmt.Errorf("open ohmynet traffic.db: %w", err)
	}
	defer ohmDB.Close()

	backendID, err := resolveNekoBackendID(ctx, nekoDB, opts.BackendID)
	if err != nil {
		return nil, err
	}
	instanceID, err := resolveOhmInstanceID(ctx, ohmDB, opts.InstanceID)
	if err != nil {
		return nil, err
	}

	// 决定使用 minute 表还是 hourly 表（半开区间 [start, end) 避免边界重叠）
	useHourly := strings.EqualFold(opts.TableMode, "hourly")
	if !useHourly && !strings.EqualFold(opts.TableMode, "minute") {
		var minCnt int64
		startMin := opts.StartUTC.Format("2006-01-02T15:04:00")
		endMin := opts.EndUTC.Format("2006-01-02T15:04:00")
		_ = ohmDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM minute_stats WHERE instance_id = ? AND minute >= ? AND minute < ?`, instanceID, startMin, endMin).Scan(&minCnt)
		if minCnt == 0 {
			useHourly = true
		}
	}

	granularity := "minute"
	statsTable, dimTable, countryTable, timeCol := "minute_stats", "minute_dim_stats", "minute_country_stats", "minute"
	startKey := opts.StartUTC.Format("2006-01-02T15:04:00")
	endKey := opts.EndUTC.Format("2006-01-02T15:04:00")
	if useHourly {
		granularity = "hourly"
		statsTable, dimTable, countryTable, timeCol = "hourly_stats", "hourly_dim_stats", "hourly_country_stats", "hour"
		startKey = opts.StartUTC.Format("2006-01-02T15:00:00")
		endKey = opts.EndUTC.Format("2006-01-02T15:00:00")
	}

	// 1. 汇总总量对照
	nUp, nDown, nConns, err := queryTotals(ctx, nekoDB, statsTable, "backend_id", backendID, timeCol, startKey, endKey)
	if err != nil {
		return nil, fmt.Errorf("query neko totals: %w", err)
	}
	oUp, oDown, oConns, err := queryTotals(ctx, ohmDB, statsTable, "instance_id", instanceID, timeCol, startKey, endKey)
	if err != nil {
		return nil, fmt.Errorf("query ohmynet totals: %w", err)
	}

	totals := TotalsComparison{
		Upload:      compareMetric(nUp, oUp, ThresholdTotalBytesPct),
		Download:    compareMetric(nDown, oDown, ThresholdTotalBytesPct),
		TotalBytes:  compareMetric(nUp+nDown, oUp+oDown, ThresholdTotalBytesPct),
		Connections: compareMetric(nConns, oConns, ThresholdConnectionsPct),
	}

	// 2. 五个常规维度对照（domain, ip, chain, rule, source_ip）
	dims := make(map[string]DimensionComparison, 6)
	for _, spec := range []struct {
		name string
		col  string
	}{
		{"domain", "domain"},
		{"ip", "ip"},
		{"chain", "chain"},
		{"rule", "rule"},
		{"source_ip", "source_ip"},
	} {
		nMap, err := queryDimTotals(ctx, nekoDB, dimTable, "backend_id", backendID, timeCol, startKey, endKey, spec.col)
		if err != nil {
			return nil, fmt.Errorf("query neko dim %s: %w", spec.name, err)
		}
		oMap, err := queryDimTotals(ctx, ohmDB, dimTable, "instance_id", instanceID, timeCol, startKey, endKey, spec.col)
		if err != nil {
			return nil, fmt.Errorf("query ohmynet dim %s: %w", spec.name, err)
		}
		dims[spec.name] = compareDimension(spec.name, nMap, oMap, opts.TopN)
	}

	// 3. 国家维度对照 + qa.md Q1 特殊处理：
	//    统计 ohmynet 未知国家流量占比，并在排除这些 IP 后重算国家维度偏差再套用阈值。
	countryAdj, err := compareCountryWithUnknownExclusion(ctx, nekoDB, ohmDB, backendID, instanceID, dimTable, countryTable, timeCol, startKey, endKey, opts.TopN)
	if err != nil {
		return nil, fmt.Errorf("compare country dimension: %w", err)
	}
	dims["country"] = countryAdj.AdjustedCountryCompare

	// 4. 加载 minute_stats（供小时参考裁剪、Q6 逐分钟分析、真值核验及 Q7 突发分钟排除共用）
	var (
		nMinMap     map[string]minuteRow
		oMinMap     map[string]minuteRow
		minLoaded   bool
		minuteDiffs *MinuteDiffSummary
	)
	totalsPath := strings.TrimSpace(opts.TotalsJSONLPath)
	if !useHourly || totalsPath != "" {
		minStartKey := opts.StartUTC.UTC().Truncate(time.Minute).Format("2006-01-02T15:04:00")
		minEndKey := opts.EndUTC.UTC().Truncate(time.Minute).Format("2006-01-02T15:04:00")
		var mErr error
		nMinMap, mErr = queryMinuteStatsMap(ctx, nekoDB, "backend_id", backendID, minStartKey, minEndKey)
		if mErr != nil && (totalsPath != "" || opts.ExcludeBurstMinutes) {
			return nil, fmt.Errorf("query neko minute_stats: %w", mErr)
		}
		if mErr == nil {
			oMinMap, mErr = queryMinuteStatsMap(ctx, ohmDB, "instance_id", instanceID, minStartKey, minEndKey)
			if mErr != nil && (totalsPath != "" || opts.ExcludeBurstMinutes) {
				return nil, fmt.Errorf("query ohmynet minute_stats: %w", mErr)
			}
		}
		if mErr == nil {
			minLoaded = true
			if !useHourly {
				minuteDiffs = buildMinuteDiffSummary(ctx, nekoDB, ohmDB, backendID, instanceID, nMinMap, oMinMap, opts.Location)
			}
		}
	}

	// 4.1 小时级参考偏差：分钟表可用时直接按窗口裁剪聚合（qa.md Q7 #4），否则读取 hourly_stats 并标注不完整边界小时。
	var hourly []HourlyComparison
	if !useHourly && minLoaded {
		hourly = buildClippedHourlyComparison(nMinMap, oMinMap, opts.StartUTC, opts.EndUTC, opts.Location)
	} else {
		hourly, err = queryHourlyComparison(ctx, nekoDB, ohmDB, backendID, instanceID, opts.StartUTC, opts.EndUTC, opts.Location)
		if err != nil {
			return nil, fmt.Errorf("query hourly comparison: %w", err)
		}
	}

	// 4.5 qa.md Q6 & Q6 补充：基于采样边界的 minute_stats 真值核验。
	var groundTruth *GroundTruthReport
	if totalsPath != "" {
		gt, gtErr := evaluateGroundTruth(totalsPath, nMinMap, oMinMap, opts.StartUTC, opts.EndUTC, opts.Location)
		if gtErr != nil {
			return nil, fmt.Errorf("evaluate ground truth %q: %w", totalsPath, gtErr)
		}
		groundTruth = gt
	}

	// 5. 原始达标结论
	rawFailures := evaluateCriteria(totals, dims, opts.TopN)
	rawAllPassed := len(rawFailures) == 0

	// 6. qa.md Q7：突发分钟排除（--exclude-burst-minutes）
	var burstExclusion *BurstExclusionReport
	if opts.ExcludeBurstMinutes {
		be, beErr := evaluateBurstExclusion(
			ctx, nekoDB, ohmDB, backendID, instanceID,
			opts.StartUTC, opts.EndUTC, opts.Location, opts.TopN,
			useHourly, opts.BurstThresholdBytes,
			nMinMap, oMinMap,
			totals, dims, countryAdj, rawFailures,
			minuteDiffs, groundTruth,
		)
		if beErr != nil {
			return nil, fmt.Errorf("evaluate burst minute exclusion: %w", beErr)
		}
		burstExclusion = be
	}

	// 7. qa.md Q9：高速少连接按事件排除（--exclude-fast-few-conn-events）
	var fastFewConnExclusion *FastFewConnExclusionReport
	if opts.ExcludeFastFewConnEvents {
		qe, qeErr := evaluateFastFewConnExclusion(
			ctx, nekoDB, ohmDB, backendID, instanceID,
			opts.StartUTC, opts.EndUTC, opts.Location, opts.TopN,
			useHourly,
			totals, dims, countryAdj, rawFailures,
			groundTruth,
		)
		if qeErr != nil {
			return nil, fmt.Errorf("evaluate fast few-connection event exclusion: %w", qeErr)
		}
		fastFewConnExclusion = qe
	}

	// qa.md Q9 #4：适用顺序 原始 -> Q7 -> Q9，取第一个有效且达标的结果；均未达标时保留最后一个有效排障裁定，全部无效回退原始。
	verdictSource := "raw"
	finalAllPassed := rawAllPassed
	finalFailures := rawFailures
	if !rawAllPassed {
		if burstExclusion != nil && burstExclusion.Applied && burstExclusion.AllPassed {
			finalAllPassed = true
			finalFailures = burstExclusion.FailureReasons
			verdictSource = "q7_burst_minutes"
		} else if fastFewConnExclusion != nil && fastFewConnExclusion.Applied {
			finalAllPassed = fastFewConnExclusion.AllPassed
			finalFailures = fastFewConnExclusion.FailureReasons
			verdictSource = "q9_fast_few_conn_events"
		} else if burstExclusion != nil && burstExclusion.Applied {
			finalAllPassed = burstExclusion.AllPassed
			finalFailures = burstExclusion.FailureReasons
			verdictSource = "q7_burst_minutes"
		}
	}

	return &CompareReport{
		GeneratedAtUTC:       time.Now().UTC().Format(time.RFC3339),
		Timezone:             opts.Location.String(),
		WindowStartLocal:     opts.StartUTC.In(opts.Location).Format(time.RFC3339),
		WindowEndLocal:       opts.EndUTC.In(opts.Location).Format(time.RFC3339),
		WindowStartUTC:       opts.StartUTC.UTC().Format(time.RFC3339),
		WindowEndUTC:         opts.EndUTC.UTC().Format(time.RFC3339),
		TableGranularity:     granularity,
		NekoBackendID:        backendID,
		OhmInstanceID:        instanceID,
		NekoIntegrityOK:      true,
		TopN:                 opts.TopN,
		Totals:               totals,
		Dimensions:           dims,
		CountryDetail:        countryAdj,
		Hourly:               hourly,
		MinuteDiffs:          minuteDiffs,
		GroundTruth:          groundTruth,
		BurstExclusion:       burstExclusion,
		FastFewConnExclusion: fastFewConnExclusion,
		VerdictSource:        verdictSource,
		RawAllPassed:         rawAllPassed,
		RawFailureReasons:    rawFailures,
		AllPassed:            finalAllPassed,
		FailureReasons:       finalFailures,
	}, nil
}

func evaluateCriteria(totals TotalsComparison, dims map[string]DimensionComparison, topN int) []string {
	var failures []string
	if !totals.Upload.Pass {
		failures = append(failures, fmt.Sprintf("total upload diff %+.2f%% (|diff| > %.1f%%)", totals.Upload.RelDiffPct, ThresholdTotalBytesPct))
	}
	if !totals.Download.Pass {
		failures = append(failures, fmt.Sprintf("total download diff %+.2f%% (|diff| > %.1f%%)", totals.Download.RelDiffPct, ThresholdTotalBytesPct))
	}
	if !totals.Connections.Pass {
		failures = append(failures, fmt.Sprintf("total connections diff %+.2f%% (|diff| > %.1f%%)", totals.Connections.RelDiffPct, ThresholdConnectionsPct))
	}
	for _, dimName := range []string{"domain", "ip", "chain", "rule", "source_ip", "country"} {
		dc := dims[dimName]
		if !dc.OverlapPass {
			failures = append(failures, fmt.Sprintf("dimension %s top-%d overlap %.2f%% < %.1f%%", dimName, topN, dc.OverlapPct, ThresholdTopOverlapPct))
		}
		if dc.MajorFailCount > 0 {
			failures = append(failures, fmt.Sprintf("dimension %s has %d major item(s) (>=1%% share) exceeding %.1f%% diff", dimName, dc.MajorFailCount, ThresholdMajorItemPct))
		}
	}
	return failures
}

func queryTotals(ctx context.Context, db *sql.DB, table, idCol string, idVal any, timeCol, startKey, endKey string) (int64, int64, int64, error) {
	return queryTotalsExcluding(ctx, db, table, idCol, idVal, timeCol, startKey, endKey, nil)
}

func queryTotalsExcluding(ctx context.Context, db *sql.DB, table, idCol string, idVal any, timeCol, startKey, endKey string, excluded []string) (int64, int64, int64, error) {
	var up, down, conns int64
	clause, extraArgs := buildNotInClause(timeCol, excluded)
	q := fmt.Sprintf(`
		SELECT COALESCE(SUM(upload), 0), COALESCE(SUM(download), 0), COALESCE(SUM(connections), 0)
		FROM %s WHERE %s = ? AND %s >= ? AND %s < ?%s
	`, table, idCol, timeCol, timeCol, clause)
	args := append([]any{idVal, startKey, endKey}, extraArgs...)
	err := db.QueryRowContext(ctx, q, args...).Scan(&up, &down, &conns)
	return up, down, conns, err
}

func queryDimTotals(ctx context.Context, db *sql.DB, table, idCol string, idVal any, timeCol, startKey, endKey, dimCol string) (map[string]int64, error) {
	return queryDimTotalsExcluding(ctx, db, table, idCol, idVal, timeCol, startKey, endKey, dimCol, nil)
}

func queryDimTotalsExcluding(ctx context.Context, db *sql.DB, table, idCol string, idVal any, timeCol, startKey, endKey, dimCol string, excluded []string) (map[string]int64, error) {
	clause, extraArgs := buildNotInClause(timeCol, excluded)
	q := fmt.Sprintf(`
		SELECT %s, COALESCE(SUM(upload + download), 0)
		FROM %s
		WHERE %s = ? AND %s >= ? AND %s < ? AND %s != ''%s
		GROUP BY %s
	`, dimCol, table, idCol, timeCol, timeCol, dimCol, clause, dimCol)
	args := append([]any{idVal, startKey, endKey}, extraArgs...)
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]int64)
	for rows.Next() {
		var k string
		var total int64
		if err := rows.Scan(&k, &total); err != nil {
			return nil, err
		}
		if total > 0 {
			out[k] = total
		}
	}
	return out, rows.Err()
}

func queryCountryRaw(ctx context.Context, db *sql.DB, table, idCol string, idVal any, timeCol, startKey, endKey string) (map[string]int64, error) {
	return queryCountryRawExcluding(ctx, db, table, idCol, idVal, timeCol, startKey, endKey, nil)
}

func queryCountryRawExcluding(ctx context.Context, db *sql.DB, table, idCol string, idVal any, timeCol, startKey, endKey string, excluded []string) (map[string]int64, error) {
	clause, extraArgs := buildNotInClause(timeCol, excluded)
	q := fmt.Sprintf(`
		SELECT country, COALESCE(SUM(upload + download), 0)
		FROM %s
		WHERE %s = ? AND %s >= ? AND %s < ? AND country != ''%s
		GROUP BY country
	`, table, idCol, timeCol, timeCol, clause)
	args := append([]any{idVal, startKey, endKey}, extraArgs...)
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]int64)
	for rows.Next() {
		var k string
		var total int64
		if err := rows.Scan(&k, &total); err != nil {
			return nil, err
		}
		if total > 0 {
			out[normalizeCountryCode(k)] += total
		}
	}
	return out, rows.Err()
}

func normalizeCountryCode(c string) string {
	s := strings.TrimSpace(c)
	if s == "" || strings.EqualFold(s, "unknown") {
		return "Unknown"
	}
	return strings.ToUpper(s)
}

func queryIPCountryBytes(ctx context.Context, db *sql.DB, dimTable, idCol string, idVal any, timeCol, startKey, endKey string) (map[string]struct {
	country string
	bytes   int64
}, error) {
	return queryIPCountryBytesExcluding(ctx, db, dimTable, idCol, idVal, timeCol, startKey, endKey, nil)
}

func queryIPCountryBytesExcluding(ctx context.Context, db *sql.DB, dimTable, idCol string, idVal any, timeCol, startKey, endKey string, excluded []string) (map[string]struct {
	country string
	bytes   int64
}, error) {
	clause, extraArgs := buildNotInClause("m."+timeCol, excluded)
	q := fmt.Sprintf(`
		SELECT m.ip, COALESCE(g.country, 'Unknown'), COALESCE(SUM(m.upload + m.download), 0)
		FROM %s m
		LEFT JOIN geoip_cache g ON m.ip = g.ip
		WHERE m.%s = ? AND m.%s >= ? AND m.%s < ? AND m.ip != ''%s
		GROUP BY m.ip
	`, dimTable, idCol, timeCol, timeCol, clause)
	args := append([]any{idVal, startKey, endKey}, extraArgs...)
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]struct {
		country string
		bytes   int64
	})
	for rows.Next() {
		var ip, country string
		var bytes int64
		if err := rows.Scan(&ip, &country, &bytes); err != nil {
			return nil, err
		}
		if bytes <= 0 {
			continue
		}
		out[ip] = struct {
			country string
			bytes   int64
		}{country: normalizeCountryCode(country), bytes: bytes}
	}
	return out, rows.Err()
}

func compareCountryWithUnknownExclusion(
	ctx context.Context,
	nekoDB, ohmDB *sql.DB,
	backendID int64,
	instanceID string,
	dimTable, countryTable, timeCol, startKey, endKey string,
	topN int,
) (CountryAdjustment, error) {
	return compareCountryWithUnknownExclusionFiltered(ctx, nekoDB, ohmDB, backendID, instanceID, dimTable, countryTable, timeCol, startKey, endKey, topN, nil)
}

func compareCountryWithUnknownExclusionFiltered(
	ctx context.Context,
	nekoDB, ohmDB *sql.DB,
	backendID int64,
	instanceID string,
	dimTable, countryTable, timeCol, startKey, endKey string,
	topN int,
	excluded []string,
) (CountryAdjustment, error) {
	rawNeko, err := queryCountryRawExcluding(ctx, nekoDB, countryTable, "backend_id", backendID, timeCol, startKey, endKey, excluded)
	if err != nil {
		return CountryAdjustment{}, err
	}
	rawOhm, err := queryCountryRawExcluding(ctx, ohmDB, countryTable, "instance_id", instanceID, timeCol, startKey, endKey, excluded)
	if err != nil {
		return CountryAdjustment{}, err
	}
	rawCmp := compareDimension("country_raw", rawNeko, rawOhm, topN)

	// 从 dim_stats LEFT JOIN geoip_cache 精确识别 ohmynet 判为 Unknown 的目标 IP 集合
	ohmIPs, err := queryIPCountryBytesExcluding(ctx, ohmDB, dimTable, "instance_id", instanceID, timeCol, startKey, endKey, excluded)
	if err != nil {
		return CountryAdjustment{}, err
	}
	nekoIPs, err := queryIPCountryBytesExcluding(ctx, nekoDB, dimTable, "backend_id", backendID, timeCol, startKey, endKey, excluded)
	if err != nil {
		return CountryAdjustment{}, err
	}

	unknownIPs := make(map[string]struct{})
	var ohmTotalIPBytes, ohmUnknownBytes int64
	adjOhm := make(map[string]int64)
	for ip, entry := range ohmIPs {
		ohmTotalIPBytes += entry.bytes
		if entry.country == "Unknown" {
			unknownIPs[ip] = struct{}{}
			ohmUnknownBytes += entry.bytes
			continue
		}
		adjOhm[entry.country] += entry.bytes
	}

	var nekoTotalIPBytes, nekoExcludedBytes int64
	adjNeko := make(map[string]int64)
	for ip, entry := range nekoIPs {
		nekoTotalIPBytes += entry.bytes
		if _, excluded := unknownIPs[ip]; excluded {
			nekoExcludedBytes += entry.bytes
			continue
		}
		if entry.country == "Unknown" {
			continue
		}
		adjNeko[entry.country] += entry.bytes
	}

	adjCmp := compareDimension("country", adjNeko, adjOhm, topN)
	// 若两边 dim_stats 均没有 IP 命中 geoip_cache（例如纯 country_stats 场景），回退使用 rawCmp。
	if len(adjNeko) == 0 && len(adjOhm) == 0 && (len(rawNeko) > 0 || len(rawOhm) > 0) {
		adjCmp = rawCmp
		adjCmp.Dimension = "country"
	}

	return CountryAdjustment{
		OhmUnknownBytes:        ohmUnknownBytes,
		OhmTotalIPBytes:        ohmTotalIPBytes,
		OhmUnknownSharePct:     sharePct(ohmUnknownBytes, ohmTotalIPBytes),
		ExcludedIPCount:        len(unknownIPs),
		NekoExcludedBytes:      nekoExcludedBytes,
		NekoTotalIPBytes:       nekoTotalIPBytes,
		NekoExcludedSharePct:   sharePct(nekoExcludedBytes, nekoTotalIPBytes),
		RawCountryComparison:   rawCmp,
		AdjustedCountryCompare: adjCmp,
	}, nil
}

// buildClippedHourlyComparison 由严格落在 [startUTC, endUTC) 内的 minute_stats 按小时汇总，
// 确保第 4 节「小时参考」严格裁剪到窗口内，并标注不足 60 分钟的边界小时（qa.md Q7 #4）。
func buildClippedHourlyComparison(
	nMinMap, oMinMap map[string]minuteRow,
	startUTC, endUTC time.Time,
	loc *time.Location,
) []HourlyComparison {
	minStart := startUTC.UTC().Truncate(time.Minute)
	minEnd := endUTC.UTC().Truncate(time.Minute)

	type agg struct{ up, down, conns int64 }
	nHour := make(map[string]agg)
	oHour := make(map[string]agg)
	hourSet := make(map[string]struct{})

	addMap := func(src map[string]minuteRow, dst map[string]agg) {
		for mKey, r := range src {
			t, err := time.Parse("2006-01-02T15:04:05", mKey)
			if err != nil {
				continue
			}
			hKey := t.UTC().Truncate(time.Hour).Format("2006-01-02T15:00:00")
			cur := dst[hKey]
			cur.up += r.up
			cur.down += r.down
			cur.conns += r.conns
			dst[hKey] = cur
			hourSet[hKey] = struct{}{}
		}
	}
	addMap(nMinMap, nHour)
	addMap(oMinMap, oHour)

	hours := make([]string, 0, len(hourSet))
	for h := range hourSet {
		hours = append(hours, h)
	}
	sort.Strings(hours)

	out := make([]HourlyComparison, 0, len(hours))
	for _, h := range hours {
		n := nHour[h]
		o := oHour[h]
		localStr := h
		covered := 60
		partial := false
		if t, err := time.Parse("2006-01-02T15:04:05", h); err == nil {
			hStart := t.UTC()
			hEnd := hStart.Add(time.Hour)
			localStr = hStart.In(loc).Format("2006-01-02 15:04 MST")
			ovStart := hStart
			if minStart.After(ovStart) {
				ovStart = minStart
			}
			ovEnd := hEnd
			if minEnd.Before(ovEnd) {
				ovEnd = minEnd
			}
			if ovEnd.After(ovStart) {
				covered = int(ovEnd.Sub(ovStart) / time.Minute)
			} else {
				covered = 0
			}
			partial = covered < 60
		}
		out = append(out, HourlyComparison{
			HourLocal:      localStr,
			HourUTC:        h,
			MinutesCovered: covered,
			Partial:        partial,
			Clipped:        true,
			NekoUpload:     n.up,
			OhmUpload:      o.up,
			UploadDiffPct:  relDiffPct(n.up, o.up),
			NekoDownload:   n.down,
			OhmDownload:    o.down,
			DownDiffPct:    relDiffPct(n.down, o.down),
			NekoConns:      n.conns,
			OhmConns:       o.conns,
			ConnsDiffPct:   relDiffPct(n.conns, o.conns),
		})
	}
	return out
}

func queryHourlyComparison(
	ctx context.Context,
	nekoDB, ohmDB *sql.DB,
	backendID int64,
	instanceID string,
	startUTC, endUTC time.Time,
	loc *time.Location,
) ([]HourlyComparison, error) {
	startHourTime := startUTC.UTC().Truncate(time.Hour)
	endHourTime := endUTC.UTC().Truncate(time.Hour)
	if endUTC.UTC().After(endHourTime) {
		endHourTime = endHourTime.Add(time.Hour)
	}
	startHour := startHourTime.Format("2006-01-02T15:00:00")
	endHour := endHourTime.Format("2006-01-02T15:00:00")

	type agg struct{ up, down, conns int64 }
	load := func(db *sql.DB, idCol string, idVal any) (map[string]agg, error) {
		q := fmt.Sprintf(`
			SELECT hour, upload, download, connections
			FROM hourly_stats
			WHERE %s = ? AND hour >= ? AND hour < ?
			ORDER BY hour ASC
		`, idCol)
		rows, err := db.QueryContext(ctx, q, idVal, startHour, endHour)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		m := make(map[string]agg)
		for rows.Next() {
			var h string
			var a agg
			if err := rows.Scan(&h, &a.up, &a.down, &a.conns); err != nil {
				return nil, err
			}
			m[h] = a
		}
		return m, rows.Err()
	}

	nMap, err := load(nekoDB, "backend_id", backendID)
	if err != nil {
		return nil, err
	}
	oMap, err := load(ohmDB, "instance_id", instanceID)
	if err != nil {
		return nil, err
	}

	hourSet := make(map[string]struct{}, len(nMap)+len(oMap))
	for h := range nMap {
		hourSet[h] = struct{}{}
	}
	for h := range oMap {
		hourSet[h] = struct{}{}
	}
	hours := make([]string, 0, len(hourSet))
	for h := range hourSet {
		hours = append(hours, h)
	}
	sort.Strings(hours)

	out := make([]HourlyComparison, 0, len(hours))
	for _, h := range hours {
		n := nMap[h]
		o := oMap[h]
		localStr := h
		covered := 60
		partial := false
		if t, err := time.Parse("2006-01-02T15:04:05", h); err == nil {
			hStart := t.UTC()
			hEnd := hStart.Add(time.Hour)
			localStr = hStart.In(loc).Format("2006-01-02 15:04 MST")
			ovStart := hStart
			if startUTC.UTC().After(ovStart) {
				ovStart = startUTC.UTC()
			}
			ovEnd := hEnd
			if endUTC.UTC().Before(ovEnd) {
				ovEnd = endUTC.UTC()
			}
			if ovEnd.After(ovStart) {
				covered = int(math.Round(ovEnd.Sub(ovStart).Minutes()))
			} else {
				covered = 0
			}
			partial = hStart.Before(startUTC.UTC()) || hEnd.After(endUTC.UTC())
		}
		out = append(out, HourlyComparison{
			HourLocal:      localStr,
			HourUTC:        h,
			MinutesCovered: covered,
			Partial:        partial,
			Clipped:        false,
			NekoUpload:     n.up,
			OhmUpload:      o.up,
			UploadDiffPct:  relDiffPct(n.up, o.up),
			NekoDownload:   n.down,
			OhmDownload:    o.down,
			DownDiffPct:    relDiffPct(n.down, o.down),
			NekoConns:      n.conns,
			OhmConns:       o.conns,
			ConnsDiffPct:   relDiffPct(n.conns, o.conns),
		})
	}
	return out, nil
}

func compareMetric(neko, ohm int64, thresholdPct float64) MetricComparison {
	rel := relDiffPct(neko, ohm)
	return MetricComparison{
		Neko:       neko,
		Ohmynet:    ohm,
		Diff:       ohm - neko,
		RelDiffPct: rel,
		Threshold:  thresholdPct,
		Pass:       math.Abs(rel) <= thresholdPct,
	}
}

func compareDimension(name string, nekoMap, ohmMap map[string]int64, topN int) DimensionComparison {
	type kv struct {
		key string
		val int64
	}
	sortDesc := func(m map[string]int64) ([]kv, int64) {
		var total int64
		items := make([]kv, 0, len(m))
		for k, v := range m {
			total += v
			items = append(items, kv{key: k, val: v})
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].val != items[j].val {
				return items[i].val > items[j].val
			}
			return items[i].key < items[j].key
		})
		return items, total
	}

	nSorted, nTotal := sortDesc(nekoMap)
	oSorted, oTotal := sortDesc(ohmMap)

	nTop := nSorted
	if len(nTop) > topN {
		nTop = nTop[:topN]
	}
	oTop := oSorted
	if len(oTop) > topN {
		oTop = oTop[:topN]
	}

	nTopSet := make(map[string]struct{}, len(nTop))
	for _, it := range nTop {
		nTopSet[it.key] = struct{}{}
	}
	oTopSet := make(map[string]struct{}, len(oTop))
	for _, it := range oTop {
		oTopSet[it.key] = struct{}{}
	}

	overlap := 0
	for k := range nTopSet {
		if _, ok := oTopSet[k]; ok {
			overlap++
		}
	}
	denom := len(nTop)
	if len(oTop) > denom {
		denom = len(oTop)
	}
	overlapPct := 100.0
	if denom > 0 {
		overlapPct = round2(float64(overlap) / float64(denom) * 100.0)
	}

	unionSet := make(map[string]struct{}, len(nTop)+len(oTop))
	for _, it := range nTop {
		unionSet[it.key] = struct{}{}
	}
	for _, it := range oTop {
		unionSet[it.key] = struct{}{}
	}

	items := make([]DimItemComparison, 0, len(unionSet))
	majorCount, majorFail := 0, 0
	for k := range unionSet {
		nv := nekoMap[k]
		ov := ohmMap[k]
		ns := sharePct(nv, nTotal)
		os := sharePct(ov, oTotal)
		rel := relDiffPct(nv, ov)
		major := ns >= MajorItemShareThresholdPct || os >= MajorItemShareThresholdPct
		pass := !major || math.Abs(rel) <= ThresholdMajorItemPct
		if major {
			majorCount++
			if !pass {
				majorFail++
			}
		}
		_, inN := nTopSet[k]
		_, inO := oTopSet[k]
		items = append(items, DimItemComparison{
			Key:        k,
			NekoBytes:  nv,
			OhmBytes:   ov,
			NekoShare:  ns,
			OhmShare:   os,
			RelDiffPct: rel,
			InNekoTop:  inN,
			InOhmTop:   inO,
			MajorItem:  major,
			Pass:       pass,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		mi := maxInt64(items[i].NekoBytes, items[i].OhmBytes)
		mj := maxInt64(items[j].NekoBytes, items[j].OhmBytes)
		if mi != mj {
			return mi > mj
		}
		return items[i].Key < items[j].Key
	})

	overlapPass := overlapPct >= ThresholdTopOverlapPct
	return DimensionComparison{
		Dimension:      name,
		NekoTopCount:   len(nTop),
		OhmTopCount:    len(oTop),
		OverlapCount:   overlap,
		OverlapPct:     overlapPct,
		OverlapPass:    overlapPass,
		MajorItemCount: majorCount,
		MajorFailCount: majorFail,
		Pass:           overlapPass && majorFail == 0,
		Items:          items,
	}
}

// relDiffPct 返回带符号的相对偏差百分比 (ohm - neko) / |neko| * 100；
// 正值表示 ohmynet 高于 neko，负值表示 ohmynet 低于 neko。
func relDiffPct(neko, ohm int64) float64 {
	if neko == ohm {
		return 0
	}
	base := math.Abs(float64(neko))
	if base == 0 {
		if ohm > 0 {
			return 100.0
		}
		return -100.0
	}
	v := round2(float64(ohm-neko) / base * 100.0)
	if v == 0 {
		return 0 // 消除 IEEE 754 -0.0
	}
	return v
}

func sharePct(part, total int64) float64 {
	if total <= 0 || part <= 0 {
		return 0
	}
	return round2(float64(part) / float64(total) * 100.0)
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// FormatTextSummary 输出简洁可读的对照摘要（不含额外敏感信息，详细域名/IP 仅存在 JSON 输出中）。
func (r *CompareReport) FormatTextSummary() string {
	var sb strings.Builder
	verdict := passTag(r.AllPassed)
	if r.FastFewConnExclusion != nil {
		var parts []string
		parts = append(parts, fmt.Sprintf("source=%s", r.VerdictSource))
		parts = append(parts, fmt.Sprintf("raw=%s", passTag(r.RawAllPassed)))
		if r.BurstExclusion != nil {
			if r.BurstExclusion.Applied {
				parts = append(parts, fmt.Sprintf("q7=%s", passTag(r.BurstExclusion.AllPassed)))
			} else {
				parts = append(parts, "q7=INVALID")
			}
		}
		if r.FastFewConnExclusion.Applied {
			parts = append(parts, fmt.Sprintf("q9=%s", passTag(r.FastFewConnExclusion.AllPassed)))
		} else {
			parts = append(parts, "q9=INVALID")
		}
		fmt.Fprintf(&sb, "=== Traffic Comparison Report [%s] (%s) ===\n", verdict, strings.Join(parts, ", "))
	} else if r.BurstExclusion != nil {
		if r.BurstExclusion.Applied {
			fmt.Fprintf(&sb, "=== Traffic Comparison Report [%s] (raw=%s, after_burst_exclusion=%s) ===\n",
				verdict, passTag(r.RawAllPassed), passTag(r.BurstExclusion.AllPassed))
		} else {
			fmt.Fprintf(&sb, "=== Traffic Comparison Report [%s] (raw=%s, burst_exclusion=INVALID) ===\n",
				verdict, passTag(r.RawAllPassed))
		}
	} else {
		fmt.Fprintf(&sb, "=== Traffic Comparison Report [%s] ===\n", verdict)
	}
	fmt.Fprintf(&sb, "Window (%s): %s -> %s (granularity=%s)\n", r.Timezone, r.WindowStartLocal, r.WindowEndLocal, r.TableGranularity)
	fmt.Fprintf(&sb, "Sources: neko backend_id=%d (integrity=ok) vs ohmynet instance_id=%s\n\n", r.NekoBackendID, r.OhmInstanceID)

	if r.BurstExclusion != nil || r.FastFewConnExclusion != nil {
		fmt.Fprintf(&sb, "1. Totals (Raw / Before Exclusion):\n")
	} else {
		fmt.Fprintf(&sb, "1. Totals:\n")
	}
	fmt.Fprintf(&sb, "   Upload      : neko=%d  ohmynet=%d  diff=%+.2f%% (<=%.1f%%) [%s]\n",
		r.Totals.Upload.Neko, r.Totals.Upload.Ohmynet, r.Totals.Upload.RelDiffPct, r.Totals.Upload.Threshold, passTag(r.Totals.Upload.Pass))
	fmt.Fprintf(&sb, "   Download    : neko=%d  ohmynet=%d  diff=%+.2f%% (<=%.1f%%) [%s]\n",
		r.Totals.Download.Neko, r.Totals.Download.Ohmynet, r.Totals.Download.RelDiffPct, r.Totals.Download.Threshold, passTag(r.Totals.Download.Pass))
	fmt.Fprintf(&sb, "   Total Bytes : neko=%d  ohmynet=%d  diff=%+.2f%%\n",
		r.Totals.TotalBytes.Neko, r.Totals.TotalBytes.Ohmynet, r.Totals.TotalBytes.RelDiffPct)
	fmt.Fprintf(&sb, "   Connections : neko=%d  ohmynet=%d  diff=%+.2f%% (<=%.1f%%) [%s]\n\n",
		r.Totals.Connections.Neko, r.Totals.Connections.Ohmynet, r.Totals.Connections.RelDiffPct, r.Totals.Connections.Threshold, passTag(r.Totals.Connections.Pass))

	fmt.Fprintf(&sb, "2. Dimensions (Top %d, overlap >=%.1f%%, major item >=1%% share diff <=%.1f%%):\n",
		r.TopN, ThresholdTopOverlapPct, ThresholdMajorItemPct)
	for _, dimName := range []string{"domain", "ip", "chain", "rule", "source_ip", "country"} {
		dc := r.Dimensions[dimName]
		fmt.Fprintf(&sb, "   %-10s overlap=%d/%d (%.2f%%)  major_items=%d (failed=%d)  [%s]\n",
			dimName, dc.OverlapCount, maxInt(dc.NekoTopCount, dc.OhmTopCount), dc.OverlapPct, dc.MajorItemCount, dc.MajorFailCount, passTag(dc.Pass))
	}

	fmt.Fprintf(&sb, "\n3. Country Unknown-IP Adjustment (qa.md Q1):\n")
	fmt.Fprintf(&sb, "   ohmynet Unknown-country share : %.2f%% (%d / %d bytes, %d unique IPs)\n",
		r.CountryDetail.OhmUnknownSharePct, r.CountryDetail.OhmUnknownBytes, r.CountryDetail.OhmTotalIPBytes, r.CountryDetail.ExcludedIPCount)
	fmt.Fprintf(&sb, "   neko excluded share           : %.2f%% (%d / %d bytes)\n",
		r.CountryDetail.NekoExcludedSharePct, r.CountryDetail.NekoExcludedBytes, r.CountryDetail.NekoTotalIPBytes)
	fmt.Fprintf(&sb, "   raw country overlap=%.2f%% (major_fail=%d) -> adjusted overlap=%.2f%% (major_fail=%d)\n",
		r.CountryDetail.RawCountryComparison.OverlapPct, r.CountryDetail.RawCountryComparison.MajorFailCount,
		r.CountryDetail.AdjustedCountryCompare.OverlapPct, r.CountryDetail.AdjustedCountryCompare.MajorFailCount)

	if len(r.Hourly) > 0 {
		fmt.Fprintf(&sb, "\n4. Hourly Reference (window-clipped, no threshold):\n")
		for _, h := range r.Hourly {
			tag := ""
			if h.Partial {
				if h.Clipped {
					tag = fmt.Sprintf(" [partial: %dm]", h.MinutesCovered)
				} else {
					tag = fmt.Sprintf(" [partial: unclipped hourly row, window covers %dm]", h.MinutesCovered)
				}
			}
			fmt.Fprintf(&sb, "   %s%s : up=%+.2f%% (%d vs %d)  down=%+.2f%% (%d vs %d)  conns=%+.2f%% (%d vs %d)\n",
				h.HourLocal, tag, h.UploadDiffPct, h.NekoUpload, h.OhmUpload, h.DownDiffPct, h.NekoDownload, h.OhmDownload, h.ConnsDiffPct, h.NekoConns, h.OhmConns)
		}
	}

	formatQ6TextSection(&sb, r)
	formatBurstExclusionTextSection(&sb, r)
	formatFastFewConnExclusionTextSection(&sb, r)

	if r.VerdictSource != "" && r.VerdictSource != "raw" && len(r.RawFailureReasons) > 0 {
		fmt.Fprintf(&sb, "\nRaw Failures (before exclusion):\n")
		for _, f := range r.RawFailureReasons {
			fmt.Fprintf(&sb, "   - %s\n", f)
		}
	}
	if len(r.FailureReasons) > 0 {
		fmt.Fprintf(&sb, "\nFailures:\n")
		for _, f := range r.FailureReasons {
			fmt.Fprintf(&sb, "   - %s\n", f)
		}
	}
	return sb.String()
}

func passTag(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
