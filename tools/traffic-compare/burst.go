package main

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

const (
	// BurstMinuteThresholdBytes 定义 qa.md Q7 突发分钟阈值：单分钟 |ohmynet - neko| 总字节数 >= 5 MiB（5,242,880 B）。
	BurstMinuteThresholdBytes int64 = 5 * 1024 * 1024
	// BurstMaxMinutesPer24h 定义 qa.md Q7 约束：每 24h 最多排除 10 个突发分钟。
	BurstMaxMinutesPer24h = 10
	// BurstMaxExcludedSharePct 定义 qa.md Q7 约束：被排除分钟的总字节数不超过窗口总字节数的 5%。
	BurstMaxExcludedSharePct = 5.0
)

// BurstTruthWindowRef 描述被排除突发分钟所在 Q6 真值采样窗口的上限判据结果。
type BurstTruthWindowRef struct {
	StartLocal          string  `json:"start_local"`
	EndLocal            string  `json:"end_local"`
	Valid               bool    `json:"valid"`
	InvalidReason       string  `json:"invalid_reason,omitempty"`
	IsBoundaryMinute    bool    `json:"is_boundary_minute"`
	WithinCeiling       bool    `json:"within_ceiling"`
	OhmCeilingUpRatio   float64 `json:"ohmynet_ceiling_upload_ratio_pct"`
	OhmCeilingDownRatio float64 `json:"ohmynet_ceiling_download_ratio_pct"`
}

// BurstMinuteDetail 记录单个被判为突发分钟（|ohm - neko| >= 5 MiB）的详细统计与真值关联。
type BurstMinuteDetail struct {
	MinuteLocal    string               `json:"minute_local"`
	MinuteUTC      string               `json:"minute_utc"`
	HourLocal      string               `json:"hour_local"`
	NekoUpload     int64                `json:"neko_upload"`
	NekoDownload   int64                `json:"neko_download"`
	NekoTotalBytes int64                `json:"neko_total_bytes"`
	OhmUpload      int64                `json:"ohmynet_upload"`
	OhmDownload    int64                `json:"ohmynet_download"`
	OhmTotalBytes  int64                `json:"ohmynet_total_bytes"`
	UploadDiff     int64                `json:"upload_diff"`
	DownloadDiff   int64                `json:"download_diff"`
	TotalDiff      int64                `json:"total_diff"`
	AbsTotalDiff   int64                `json:"abs_total_diff"`
	NekoConns      int64                `json:"neko_connections"`
	OhmConns       int64                `json:"ohmynet_connections"`
	TruthWindow    *BurstTruthWindowRef `json:"truth_window,omitempty"`
}

// BurstExclusionReport 记录 qa.md Q7 突发分钟排除的判定过程、约束校验与排除后的重算结果。
type BurstExclusionReport struct {
	Enabled              bool                           `json:"enabled"`
	Applied              bool                           `json:"applied"`
	ConstraintsMet       bool                           `json:"constraints_met"`
	ConstraintViolations []string                       `json:"constraint_violations,omitempty"`
	ThresholdBytes       int64                          `json:"threshold_bytes"`
	MaxMinutesPer24h     int                            `json:"max_minutes_per_24h"`
	MaxMinutesForWindow  int                            `json:"max_minutes_for_window"`
	MaxExcludedSharePct  float64                        `json:"max_excluded_share_pct"`
	WindowHours          float64                        `json:"window_hours"`
	ExcludedCount        int                            `json:"excluded_count"`
	MaxCountInAny24h     int                            `json:"max_count_in_any_24h"`
	NekoExcludedBytes    int64                          `json:"neko_excluded_bytes"`
	NekoWindowTotalBytes int64                          `json:"neko_window_total_bytes"`
	NekoExcludedSharePct float64                        `json:"neko_excluded_share_pct"`
	OhmExcludedBytes     int64                          `json:"ohmynet_excluded_bytes"`
	OhmWindowTotalBytes  int64                          `json:"ohmynet_window_total_bytes"`
	OhmExcludedSharePct  float64                        `json:"ohmynet_excluded_share_pct"`
	Minutes              []BurstMinuteDetail            `json:"minutes"`
	Phase                PhaseEvidence                  `json:"phase_evidence"`
	Totals               *TotalsComparison              `json:"totals,omitempty"`
	Dimensions           map[string]DimensionComparison `json:"dimensions,omitempty"`
	CountryDetail        *CountryAdjustment             `json:"country_detail,omitempty"`
	AllPassed            bool                           `json:"all_passed"`
	FailureReasons       []string                       `json:"failure_reasons,omitempty"`
}

func buildNotInClause(col string, excluded []string) (string, []any) {
	if len(excluded) == 0 {
		return "", nil
	}
	placeholders := make([]string, len(excluded))
	args := make([]any, len(excluded))
	for i, m := range excluded {
		placeholders[i] = "?"
		args[i] = m
	}
	return fmt.Sprintf(" AND %s NOT IN (%s)", col, strings.Join(placeholders, ",")), args
}

func exceedsFivePercent(part, total int64) bool {
	if part <= 0 {
		return false
	}
	if total <= 0 {
		return true
	}
	if part <= math.MaxInt64/100 && total <= math.MaxInt64/5 {
		return part*100 > total*5
	}
	return float64(part)/float64(total) > BurstMaxExcludedSharePct/100.0
}

func findTruthWindowForMinute(gt *GroundTruthReport, minuteUTC string) *BurstTruthWindowRef {
	if gt == nil {
		return nil
	}
	for i := range gt.Windows {
		w := &gt.Windows[i]
		if minuteUTC >= w.CaptureStartMinUTC && minuteUTC < w.CaptureEndMinUTC {
			return &BurstTruthWindowRef{
				StartLocal:          w.StartLocal,
				EndLocal:            w.EndLocal,
				Valid:               w.Valid,
				InvalidReason:       w.InvalidReason,
				IsBoundaryMinute:    minuteUTC == w.CaptureStartMinUTC,
				WithinCeiling:       w.WithinCeiling,
				OhmCeilingUpRatio:   w.OhmCeilingUpRatio,
				OhmCeilingDownRatio: w.OhmCeilingDownRatio,
			}
		}
	}
	return nil
}

func evaluateBurstExclusion(
	ctx context.Context,
	nekoDB, ohmDB *sql.DB,
	backendID int64,
	instanceID string,
	startUTC, endUTC time.Time,
	loc *time.Location,
	topN int,
	useHourly bool,
	thresholdBytes int64,
	nMinMap, oMinMap map[string]minuteRow,
	rawTotals TotalsComparison,
	rawDims map[string]DimensionComparison,
	rawCountry CountryAdjustment,
	rawFailures []string,
	minuteDiffs *MinuteDiffSummary,
	groundTruth *GroundTruthReport,
) (*BurstExclusionReport, error) {
	if thresholdBytes <= 0 {
		thresholdBytes = BurstMinuteThresholdBytes
	}
	windowDur := endUTC.Sub(startUTC)
	windowDaysCeil := int(math.Ceil(windowDur.Hours() / 24.0))
	if windowDaysCeil < 1 {
		windowDaysCeil = 1
	}
	maxForWindow := windowDaysCeil * BurstMaxMinutesPer24h

	var phase PhaseEvidence
	if minuteDiffs != nil {
		phase = minuteDiffs.Phase
	}

	rep := &BurstExclusionReport{
		Enabled:              true,
		ThresholdBytes:       thresholdBytes,
		MaxMinutesPer24h:     BurstMaxMinutesPer24h,
		MaxMinutesForWindow:  maxForWindow,
		MaxExcludedSharePct:  BurstMaxExcludedSharePct,
		WindowHours:          round2(windowDur.Hours()),
		NekoWindowTotalBytes: rawTotals.TotalBytes.Neko,
		OhmWindowTotalBytes:  rawTotals.TotalBytes.Ohmynet,
		Minutes:              make([]BurstMinuteDetail, 0),
		Phase:                phase,
	}

	if useHourly {
		rep.ConstraintsMet = false
		rep.Applied = false
		rep.ConstraintViolations = []string{"burst minute exclusion requires minute-level tables (unavailable in hourly granularity)"}
		return rep, nil
	}

	// 1. 识别所有 |ohmynet - neko| 总字节数 >= 阈值的突发分钟（双向对称）。
	keySet := make(map[string]struct{}, len(nMinMap)+len(oMinMap))
	for k := range nMinMap {
		keySet[k] = struct{}{}
	}
	for k := range oMinMap {
		keySet[k] = struct{}{}
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var excludedKeys []string
	var burstTimes []time.Time
	for _, k := range keys {
		nr := nMinMap[k]
		or := oMinMap[k]
		nTot := nr.up + nr.down
		oTot := or.up + or.down
		totDiff := oTot - nTot
		absDiff := absInt64(totDiff)
		if absDiff < thresholdBytes {
			continue
		}

		localStr := k
		hourLocal := k
		if t, err := time.Parse("2006-01-02T15:04:05", k); err == nil {
			tUTC := t.UTC()
			burstTimes = append(burstTimes, tUTC)
			tLoc := tUTC.In(loc)
			localStr = tLoc.Format("2006-01-02 15:04 MST")
			hourLocal = tLoc.Truncate(time.Hour).Format("2006-01-02 15:00 MST")
		}

		excludedKeys = append(excludedKeys, k)
		rep.NekoExcludedBytes += nTot
		rep.OhmExcludedBytes += oTot
		rep.Minutes = append(rep.Minutes, BurstMinuteDetail{
			MinuteLocal:    localStr,
			MinuteUTC:      k,
			HourLocal:      hourLocal,
			NekoUpload:     nr.up,
			NekoDownload:   nr.down,
			NekoTotalBytes: nTot,
			OhmUpload:      or.up,
			OhmDownload:    or.down,
			OhmTotalBytes:  oTot,
			UploadDiff:     or.up - nr.up,
			DownloadDiff:   or.down - nr.down,
			TotalDiff:      totDiff,
			AbsTotalDiff:   absDiff,
			NekoConns:      nr.conns,
			OhmConns:       or.conns,
			TruthWindow:    findTruthWindowForMinute(groundTruth, k),
		})
	}

	rep.ExcludedCount = len(excludedKeys)
	rep.NekoExcludedSharePct = sharePct(rep.NekoExcludedBytes, rep.NekoWindowTotalBytes)
	rep.OhmExcludedSharePct = sharePct(rep.OhmExcludedBytes, rep.OhmWindowTotalBytes)

	// 2. 校验两项硬约束：
	//    (a) 任意连续 24h 内排除分钟数 <= 10（且总量 <= ceil(window/24h)*10）；
	//    (b) 两侧被排除字节数均 <= 对应窗口总字节数的 5%。
	maxIn24h := 0
	left := 0
	for right := 0; right < len(burstTimes); right++ {
		for burstTimes[right].Sub(burstTimes[left]) >= 24*time.Hour {
			left++
		}
		if span := right - left + 1; span > maxIn24h {
			maxIn24h = span
		}
	}
	rep.MaxCountInAny24h = maxIn24h

	if maxIn24h > BurstMaxMinutesPer24h {
		rep.ConstraintViolations = append(rep.ConstraintViolations, fmt.Sprintf(
			"burst minutes in a 24h span = %d > max %d", maxIn24h, BurstMaxMinutesPer24h,
		))
	}
	if rep.ExcludedCount > maxForWindow {
		rep.ConstraintViolations = append(rep.ConstraintViolations, fmt.Sprintf(
			"total burst minutes = %d > window max %d (%.2fh)", rep.ExcludedCount, maxForWindow, rep.WindowHours,
		))
	}
	if exceedsFivePercent(rep.NekoExcludedBytes, rep.NekoWindowTotalBytes) {
		rep.ConstraintViolations = append(rep.ConstraintViolations, fmt.Sprintf(
			"neko excluded bytes %.2f%% (%d / %d) > %.1f%%",
			rep.NekoExcludedSharePct, rep.NekoExcludedBytes, rep.NekoWindowTotalBytes, BurstMaxExcludedSharePct,
		))
	}
	if exceedsFivePercent(rep.OhmExcludedBytes, rep.OhmWindowTotalBytes) {
		rep.ConstraintViolations = append(rep.ConstraintViolations, fmt.Sprintf(
			"ohmynet excluded bytes %.2f%% (%d / %d) > %.1f%%",
			rep.OhmExcludedSharePct, rep.OhmExcludedBytes, rep.OhmWindowTotalBytes, BurstMaxExcludedSharePct,
		))
	}

	rep.ConstraintsMet = len(rep.ConstraintViolations) == 0
	rep.Applied = rep.ConstraintsMet

	// 3. 若未发现任何突发分钟，排除后结果与原始结果一致，无需二次查询。
	if len(excludedKeys) == 0 {
		tCopy := rawTotals
		cCopy := rawCountry
		dimsCopy := make(map[string]DimensionComparison, len(rawDims))
		for k, v := range rawDims {
			dimsCopy[k] = v
		}
		rep.Totals = &tCopy
		rep.Dimensions = dimsCopy
		rep.CountryDetail = &cCopy
		rep.FailureReasons = append([]string(nil), rawFailures...)
		rep.AllPassed = len(rawFailures) == 0
		return rep, nil
	}

	// 若违反约束，仍可在分钟数适中时重算排除后参考指标供排障，但 Applied=false，最终裁定回退原始结果。
	const maxQueryExcludeParams = 500
	if !rep.ConstraintsMet && len(excludedKeys) > maxQueryExcludeParams {
		return rep, nil
	}

	startKey := startUTC.UTC().Truncate(time.Minute).Format("2006-01-02T15:04:00")
	endKey := endUTC.UTC().Truncate(time.Minute).Format("2006-01-02T15:04:00")

	nUp, nDown, nConns, err := queryTotalsExcluding(ctx, nekoDB, "minute_stats", "backend_id", backendID, "minute", startKey, endKey, excludedKeys)
	if err != nil {
		return nil, fmt.Errorf("query post-exclusion neko totals: %w", err)
	}
	oUp, oDown, oConns, err := queryTotalsExcluding(ctx, ohmDB, "minute_stats", "instance_id", instanceID, "minute", startKey, endKey, excludedKeys)
	if err != nil {
		return nil, fmt.Errorf("query post-exclusion ohmynet totals: %w", err)
	}
	postTotals := TotalsComparison{
		Upload:      compareMetric(nUp, oUp, ThresholdTotalBytesPct),
		Download:    compareMetric(nDown, oDown, ThresholdTotalBytesPct),
		TotalBytes:  compareMetric(nUp+nDown, oUp+oDown, ThresholdTotalBytesPct),
		Connections: compareMetric(nConns, oConns, ThresholdConnectionsPct),
	}

	postDims := make(map[string]DimensionComparison, 6)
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
		nMap, err := queryDimTotalsExcluding(ctx, nekoDB, "minute_dim_stats", "backend_id", backendID, "minute", startKey, endKey, spec.col, excludedKeys)
		if err != nil {
			return nil, fmt.Errorf("query post-exclusion neko dim %s: %w", spec.name, err)
		}
		oMap, err := queryDimTotalsExcluding(ctx, ohmDB, "minute_dim_stats", "instance_id", instanceID, "minute", startKey, endKey, spec.col, excludedKeys)
		if err != nil {
			return nil, fmt.Errorf("query post-exclusion ohmynet dim %s: %w", spec.name, err)
		}
		postDims[spec.name] = compareDimension(spec.name, nMap, oMap, topN)
	}

	postCountry, err := compareCountryWithUnknownExclusionFiltered(
		ctx, nekoDB, ohmDB, backendID, instanceID,
		"minute_dim_stats", "minute_country_stats", "minute", startKey, endKey, topN, excludedKeys,
	)
	if err != nil {
		return nil, fmt.Errorf("compare post-exclusion country dimension: %w", err)
	}
	postDims["country"] = postCountry.AdjustedCountryCompare

	postFailures := evaluateCriteria(postTotals, postDims, topN)
	rep.Totals = &postTotals
	rep.Dimensions = postDims
	rep.CountryDetail = &postCountry
	rep.FailureReasons = postFailures
	rep.AllPassed = len(postFailures) == 0

	return rep, nil
}

func formatBurstExclusionTextSection(sb *strings.Builder, r *CompareReport) {
	be := r.BurstExclusion
	if be == nil {
		return
	}

	statusTag := fmt.Sprintf("APPLIED -> %s", passTag(be.AllPassed))
	if !be.Applied {
		statusTag = "INVALID -> FALLBACK TO RAW"
	}
	fmt.Fprintf(sb, "\n7. Burst-Minute Exclusion (qa.md Q7) [%s]:\n", statusTag)
	fmt.Fprintf(sb, "   rule          : |ohmynet - neko| >= %d bytes (5 MiB), <= %d min/24h (window max %d), excluded bytes <= %.1f%%\n",
		be.ThresholdBytes, be.MaxMinutesPer24h, be.MaxMinutesForWindow, be.MaxExcludedSharePct)
	fmt.Fprintf(sb, "   excluded mins : count=%d (max_in_24h=%d) | neko=%d bytes (%.2f%%) | ohmynet=%d bytes (%.2f%%)\n",
		be.ExcludedCount, be.MaxCountInAny24h,
		be.NekoExcludedBytes, be.NekoExcludedSharePct,
		be.OhmExcludedBytes, be.OhmExcludedSharePct)
	fmt.Fprintf(sb, "   phase evidence: neko=%v  ohmynet=%v\n", be.Phase.NekoMsBuckets, be.Phase.OhmMsBuckets)

	if len(be.ConstraintViolations) > 0 {
		fmt.Fprintf(sb, "   Constraint Violations (exclusion invalid, raw verdict used):\n")
		for _, v := range be.ConstraintViolations {
			fmt.Fprintf(sb, "     - %s\n", v)
		}
	}

	if len(be.Minutes) > 0 {
		fmt.Fprintf(sb, "   Excluded Burst Minutes (%d):\n", len(be.Minutes))
		for _, m := range be.Minutes {
			truthNote := ""
			if m.TruthWindow != nil {
				tw := m.TruthWindow
				if !tw.Valid {
					truthNote = fmt.Sprintf(" | truth[%s->%s]: INVALID (%s)", tw.StartLocal, tw.EndLocal, tw.InvalidReason)
				} else {
					role := "interior"
					if tw.IsBoundaryMinute {
						role = "boundary"
					}
					ceilTag := "OK"
					if !tw.WithinCeiling {
						ceilTag = "EXCEEDED>100.1%"
					}
					truthNote = fmt.Sprintf(" | truth[%s->%s, %s]: ceil=%s (up=%.2f%% down=%.2f%%)",
						tw.StartLocal, tw.EndLocal, role, ceilTag, tw.OhmCeilingUpRatio, tw.OhmCeilingDownRatio)
				}
			}
			fmt.Fprintf(sb, "     %s (hour=%s) : neko=%d (up=%d dn=%d)  ohm=%d (up=%d dn=%d)  diff=%+d  conns=%d/%d%s\n",
				m.MinuteLocal, m.HourLocal,
				m.NekoTotalBytes, m.NekoUpload, m.NekoDownload,
				m.OhmTotalBytes, m.OhmUpload, m.OhmDownload,
				m.TotalDiff, m.NekoConns, m.OhmConns, truthNote)
		}
	}

	if be.Totals != nil {
		label := "Post-Exclusion Totals"
		if !be.Applied {
			label = "Post-Exclusion Totals (reference only — exclusion INVALID)"
		}
		fmt.Fprintf(sb, "   %s:\n", label)
		fmt.Fprintf(sb, "     Upload      : neko=%d  ohmynet=%d  diff=%+.2f%% (<=%.1f%%) [%s]\n",
			be.Totals.Upload.Neko, be.Totals.Upload.Ohmynet, be.Totals.Upload.RelDiffPct, be.Totals.Upload.Threshold, passTag(be.Totals.Upload.Pass))
		fmt.Fprintf(sb, "     Download    : neko=%d  ohmynet=%d  diff=%+.2f%% (<=%.1f%%) [%s]\n",
			be.Totals.Download.Neko, be.Totals.Download.Ohmynet, be.Totals.Download.RelDiffPct, be.Totals.Download.Threshold, passTag(be.Totals.Download.Pass))
		fmt.Fprintf(sb, "     Total Bytes : neko=%d  ohmynet=%d  diff=%+.2f%%\n",
			be.Totals.TotalBytes.Neko, be.Totals.TotalBytes.Ohmynet, be.Totals.TotalBytes.RelDiffPct)
		fmt.Fprintf(sb, "     Connections : neko=%d  ohmynet=%d  diff=%+.2f%% (<=%.1f%%) [%s]\n",
			be.Totals.Connections.Neko, be.Totals.Connections.Ohmynet, be.Totals.Connections.RelDiffPct, be.Totals.Connections.Threshold, passTag(be.Totals.Connections.Pass))
	}

	if len(be.Dimensions) > 0 {
		fmt.Fprintf(sb, "   Post-Exclusion Dimensions (Top %d, overlap >=%.1f%%, major item >=1%% share diff <=%.1f%%):\n",
			r.TopN, ThresholdTopOverlapPct, ThresholdMajorItemPct)
		for _, dimName := range []string{"domain", "ip", "chain", "rule", "source_ip", "country"} {
			dc := be.Dimensions[dimName]
			fmt.Fprintf(sb, "     %-10s overlap=%d/%d (%.2f%%)  major_items=%d (failed=%d)  [%s]\n",
				dimName, dc.OverlapCount, maxInt(dc.NekoTopCount, dc.OhmTopCount), dc.OverlapPct, dc.MajorItemCount, dc.MajorFailCount, passTag(dc.Pass))
		}
	}

	if be.CountryDetail != nil {
		cd := be.CountryDetail
		fmt.Fprintf(sb, "   Post-Exclusion Country Unknown-IP Adjustment:\n")
		fmt.Fprintf(sb, "     ohmynet Unknown-country share : %.2f%% (%d / %d bytes, %d unique IPs)\n",
			cd.OhmUnknownSharePct, cd.OhmUnknownBytes, cd.OhmTotalIPBytes, cd.ExcludedIPCount)
		fmt.Fprintf(sb, "     neko excluded share           : %.2f%% (%d / %d bytes)\n",
			cd.NekoExcludedSharePct, cd.NekoExcludedBytes, cd.NekoTotalIPBytes)
		fmt.Fprintf(sb, "     raw country overlap=%.2f%% (major_fail=%d) -> adjusted overlap=%.2f%% (major_fail=%d)\n",
			cd.RawCountryComparison.OverlapPct, cd.RawCountryComparison.MajorFailCount,
			cd.AdjustedCountryCompare.OverlapPct, cd.AdjustedCountryCompare.MajorFailCount)
	}
}
