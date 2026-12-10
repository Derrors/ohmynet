package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	// Q6CeilingRatio 为 qa.md Q6 定义的整小时真值上限倍率（ohmynet <= truth * 1.001，容差 0.1%）。
	Q6CeilingRatio = 1.001
	// Q6CaptureFloorDeltaPP 为 qa.md Q6 定义的捕获率下限（ohmynet >= neko - 0.5pp）。
	Q6CaptureFloorDeltaPP = -0.5
	// truthBoundaryTolerance 允许采样时刻与整小时边界的最大偏差（90s）。
	truthBoundaryTolerance = 90 * time.Second
)

// MinuteDiffItem 记录单分钟 ohmynet 与 neko 的流量差值（ohmynet - neko，供 qa.md Q6 分析）。
type MinuteDiffItem struct {
	MinuteLocal  string `json:"minute_local"`
	MinuteUTC    string `json:"minute_utc"`
	NekoUpload   int64  `json:"neko_upload"`
	OhmUpload    int64  `json:"ohmynet_upload"`
	UploadDiff   int64  `json:"upload_diff"`
	NekoDownload int64  `json:"neko_download"`
	OhmDownload  int64  `json:"ohmynet_download"`
	DownloadDiff int64  `json:"download_diff"`
	TotalDiff    int64  `json:"total_diff"`
	NekoConns    int64  `json:"neko_connections"`
	OhmConns     int64  `json:"ohmynet_connections"`
}

// PhaseEvidence 记录双库最近 domain_stats.last_seen 的 100ms 采样相位分布（用于证实相位差）。
type PhaseEvidence struct {
	NekoMsBuckets map[int]int `json:"neko_ms_buckets"`
	OhmMsBuckets  map[int]int `json:"ohmynet_ms_buckets"`
}

// MinuteDiffSummary 汇总窗口内逐分钟偏差：按 |偏差| 降序 Top 20 与 neko > ohmynet 分钟列表。
type MinuteDiffSummary struct {
	TotalMinutes    int              `json:"total_minutes"`
	OhmHigherCount  int              `json:"ohmynet_higher_minutes"`
	NekoHigherCount int              `json:"neko_higher_minutes"`
	EqualCount      int              `json:"equal_minutes"`
	TopAbsDiffs     []MinuteDiffItem `json:"top_abs_diffs"`
	TopNekoHigher   []MinuteDiffItem `json:"top_neko_higher"`
	Phase           PhaseEvidence    `json:"phase_evidence"`
}

// TruthSample 对应 ~/ohmynet-compare/mihomo-totals.jsonl 中的单条只读真值采样。
type TruthSample struct {
	TSUTC             string `json:"ts_utc"`
	OK                bool   `json:"ok"`
	UploadTotal       int64  `json:"uploadTotal"`
	DownloadTotal     int64  `json:"downloadTotal"`
	ActiveConnections int    `json:"active_connections"`
	Reset             bool   `json:"reset"`

	parsedUTC time.Time
}

// HourlyTruthComparison 记录单个整小时窗口对照 mihomo 全局累计真值的捕获率与上限核验（qa.md Q6）。
type HourlyTruthComparison struct {
	HourLocal           string  `json:"hour_local"`
	HourUTC             string  `json:"hour_utc"`
	Valid               bool    `json:"valid"`
	InvalidReason       string  `json:"invalid_reason,omitempty"`
	TruthUpload         int64   `json:"truth_upload"`
	TruthDownload       int64   `json:"truth_download"`
	NekoUpload          int64   `json:"neko_upload"`
	NekoDownload        int64   `json:"neko_download"`
	OhmUpload           int64   `json:"ohmynet_upload"`
	OhmDownload         int64   `json:"ohmynet_download"`
	OhmUploadRatio      float64 `json:"ohmynet_upload_ratio_pct"`
	OhmDownloadRatio    float64 `json:"ohmynet_download_ratio_pct"`
	NekoUploadRatio     float64 `json:"neko_upload_ratio_pct"`
	NekoDownloadRatio   float64 `json:"neko_download_ratio_pct"`
	OhmTotalCapturePct  float64 `json:"ohmynet_total_capture_pct"`
	NekoTotalCapturePct float64 `json:"neko_total_capture_pct"`
	WithinCeiling       bool    `json:"within_ceiling"`
}

// GroundTruthReport 汇总时间窗口内所有有效真值整小时的捕获率与上限判据结果（qa.md Q6）。
type GroundTruthReport struct {
	TotalsPath             string                  `json:"totals_path"`
	SamplesLoaded          int                     `json:"samples_loaded"`
	ValidHours             int                     `json:"valid_hours"`
	InvalidHours           int                     `json:"invalid_hours"`
	TruthUpload            int64                   `json:"truth_upload"`
	TruthDownload          int64                   `json:"truth_download"`
	NekoUpload             int64                   `json:"neko_upload"`
	NekoDownload           int64                   `json:"neko_download"`
	OhmUpload              int64                   `json:"ohmynet_upload"`
	OhmDownload            int64                   `json:"ohmynet_download"`
	OhmUploadCapturePct    float64                 `json:"ohmynet_upload_capture_pct"`
	OhmDownloadCapturePct  float64                 `json:"ohmynet_download_capture_pct"`
	OhmTotalCapturePct     float64                 `json:"ohmynet_total_capture_pct"`
	NekoUploadCapturePct   float64                 `json:"neko_upload_capture_pct"`
	NekoDownloadCapturePct float64                 `json:"neko_download_capture_pct"`
	NekoTotalCapturePct    float64                 `json:"neko_total_capture_pct"`
	CaptureDeltaPP         float64                 `json:"capture_delta_pp"`
	AllHoursWithinCeiling  bool                    `json:"all_hours_within_ceiling"`
	ExceededHours          []string                `json:"exceeded_hours,omitempty"`
	Q6CriteriaPass         bool                    `json:"q6_criteria_pass"`
	Hours                  []HourlyTruthComparison `json:"hours"`
}

type minuteRow struct {
	up, down, conns int64
}

func queryMinuteDiffSummary(
	ctx context.Context,
	nekoDB, ohmDB *sql.DB,
	backendID int64,
	instanceID string,
	startUTC, endUTC time.Time,
	loc *time.Location,
) (*MinuteDiffSummary, error) {
	startKey := startUTC.UTC().Format("2006-01-02T15:04:00")
	endKey := endUTC.UTC().Format("2006-01-02T15:04:00")

	nMap, err := queryMinuteStatsMap(ctx, nekoDB, "backend_id", backendID, startKey, endKey)
	if err != nil {
		return nil, err
	}
	oMap, err := queryMinuteStatsMap(ctx, ohmDB, "instance_id", instanceID, startKey, endKey)
	if err != nil {
		return nil, err
	}

	keys := make(map[string]struct{}, len(nMap)+len(oMap))
	for k := range nMap {
		keys[k] = struct{}{}
	}
	for k := range oMap {
		keys[k] = struct{}{}
	}

	all := make([]MinuteDiffItem, 0, len(keys))
	ohmHigher, nekoHigher, equal := 0, 0, 0
	for k := range keys {
		nr := nMap[k]
		or := oMap[k]
		upDiff := or.up - nr.up
		dnDiff := or.down - nr.down
		totDiff := upDiff + dnDiff
		if totDiff > 0 {
			ohmHigher++
		} else if totDiff < 0 {
			nekoHigher++
		} else {
			equal++
		}
		localStr := k
		if t, parseErr := time.Parse("2006-01-02T15:04:00", k); parseErr == nil {
			localStr = t.UTC().In(loc).Format("2006-01-02 15:04 MST")
		}
		all = append(all, MinuteDiffItem{
			MinuteLocal:  localStr,
			MinuteUTC:    k,
			NekoUpload:   nr.up,
			OhmUpload:    or.up,
			UploadDiff:   upDiff,
			NekoDownload: nr.down,
			OhmDownload:  or.down,
			DownloadDiff: dnDiff,
			TotalDiff:    totDiff,
			NekoConns:    nr.conns,
			OhmConns:     or.conns,
		})
	}

	topAbs := append([]MinuteDiffItem(nil), all...)
	sort.Slice(topAbs, func(i, j int) bool {
		ai := absInt64(topAbs[i].TotalDiff)
		aj := absInt64(topAbs[j].TotalDiff)
		if ai != aj {
			return ai > aj
		}
		return topAbs[i].MinuteUTC < topAbs[j].MinuteUTC
	})
	if len(topAbs) > 20 {
		topAbs = topAbs[:20]
	}

	var nekoHigh []MinuteDiffItem
	for _, it := range all {
		if it.TotalDiff < 0 {
			nekoHigh = append(nekoHigh, it)
		}
	}
	sort.Slice(nekoHigh, func(i, j int) bool {
		if nekoHigh[i].TotalDiff != nekoHigh[j].TotalDiff {
			return nekoHigh[i].TotalDiff < nekoHigh[j].TotalDiff
		}
		return nekoHigh[i].MinuteUTC < nekoHigh[j].MinuteUTC
	})
	if len(nekoHigh) > 10 {
		nekoHigh = nekoHigh[:10]
	}

	phase := PhaseEvidence{
		NekoMsBuckets: queryLastSeenPhaseBuckets(ctx, nekoDB, "backend_id", backendID),
		OhmMsBuckets:  queryLastSeenPhaseBuckets(ctx, ohmDB, "instance_id", instanceID),
	}

	return &MinuteDiffSummary{
		TotalMinutes:    len(all),
		OhmHigherCount:  ohmHigher,
		NekoHigherCount: nekoHigher,
		EqualCount:      equal,
		TopAbsDiffs:     topAbs,
		TopNekoHigher:   nekoHigh,
		Phase:           phase,
	}, nil
}

func queryMinuteStatsMap(ctx context.Context, db *sql.DB, idCol string, idVal any, startKey, endKey string) (map[string]minuteRow, error) {
	q := fmt.Sprintf(`SELECT minute, upload, download, connections FROM minute_stats WHERE %s = ? AND minute >= ? AND minute < ?`, idCol)
	rows, err := db.QueryContext(ctx, q, idVal, startKey, endKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]minuteRow)
	for rows.Next() {
		var m string
		var r minuteRow
		if err := rows.Scan(&m, &r.up, &r.down, &r.conns); err != nil {
			return nil, err
		}
		out[m] = r
	}
	return out, rows.Err()
}

func queryLastSeenPhaseBuckets(ctx context.Context, db *sql.DB, idCol string, idVal any) map[int]int {
	buckets := make(map[int]int)
	q := fmt.Sprintf(`SELECT last_seen FROM domain_stats WHERE %s = ? ORDER BY last_seen DESC LIMIT 100`, idCol)
	rows, err := db.QueryContext(ctx, q, idVal)
	if err != nil {
		return buckets
	}
	defer rows.Close()
	for rows.Next() {
		var ts string
		if err := rows.Scan(&ts); err != nil {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			continue
		}
		ms := t.Nanosecond() / 1_000_000
		buckets[(ms/100)*100]++
	}
	return buckets
}

func loadTruthSamples(path string) ([]TruthSample, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []TruthSample
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var s TruthSample
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			continue
		}
		if !s.OK {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, s.TSUTC)
		if err != nil {
			t, err = time.Parse(time.RFC3339, s.TSUTC)
			if err != nil {
				continue
			}
		}
		s.parsedUTC = t.UTC()
		out = append(out, s)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].parsedUTC.Before(out[j].parsedUTC)
	})
	return out, nil
}

func evaluateGroundTruth(
	path string,
	hourly []HourlyComparison,
	loc *time.Location,
) (*GroundTruthReport, error) {
	samples, err := loadTruthSamples(path)
	if err != nil {
		return nil, err
	}
	rep := &GroundTruthReport{
		TotalsPath:            path,
		SamplesLoaded:         len(samples),
		AllHoursWithinCeiling: true,
		Hours:                 make([]HourlyTruthComparison, 0, len(hourly)),
	}

	// 预先标记采样序列中所有累计值回退点，按 Q6 要求相邻的两个采样窗口作废。
	resetIdx := make(map[int]bool)
	for i, s := range samples {
		if s.Reset {
			resetIdx[i] = true
		}
		if i > 0 && (s.UploadTotal < samples[i-1].UploadTotal || s.DownloadTotal < samples[i-1].DownloadTotal) {
			resetIdx[i] = true
		}
	}

	findNearest := func(target time.Time) (int, bool) {
		bestIdx := -1
		bestDelta := truthBoundaryTolerance + time.Nanosecond
		for i, s := range samples {
			d := s.parsedUTC.Sub(target)
			if d < 0 {
				d = -d
			}
			if d <= truthBoundaryTolerance && d < bestDelta {
				bestDelta = d
				bestIdx = i
			}
		}
		return bestIdx, bestIdx >= 0
	}

	for _, h := range hourly {
		tStart, err := time.Parse("2006-01-02T15:00:00", h.HourUTC)
		if err != nil {
			continue
		}
		tStart = tStart.UTC()
		tEnd := tStart.Add(time.Hour)

		iStart, okStart := findNearest(tStart)
		iEnd, okEnd := findNearest(tEnd)
		if !okStart || !okEnd || iEnd <= iStart {
			continue
		}

		hc := HourlyTruthComparison{
			HourLocal:    h.HourLocal,
			HourUTC:      h.HourUTC,
			NekoUpload:   h.NekoUpload,
			NekoDownload: h.NekoDownload,
			OhmUpload:    h.OhmUpload,
			OhmDownload:  h.OhmDownload,
		}

		// 检查 [iStart, iEnd] 区间（含两端整点边界采样点）是否存在累计值回退：
		// 若回退发生在整点边界采样点上，则其前后相邻的两个整小时窗口均包含该边界并自动双双作废；
		// 若回退发生在某小时内部，则该小时自动作废。
		hasReset := false
		for idx := iStart; idx <= iEnd; idx++ {
			if resetIdx[idx] {
				hasReset = true
				break
			}
		}
		if hasReset {
			hc.Valid = false
			hc.InvalidReason = "mihomo counter reset detected in or adjacent to hour window"
			rep.InvalidHours++
			rep.Hours = append(rep.Hours, hc)
			continue
		}

		truthUp := samples[iEnd].UploadTotal - samples[iStart].UploadTotal
		truthDown := samples[iEnd].DownloadTotal - samples[iStart].DownloadTotal
		if truthUp < 0 || truthDown < 0 {
			hc.Valid = false
			hc.InvalidReason = "negative truth delta"
			rep.InvalidHours++
			rep.Hours = append(rep.Hours, hc)
			continue
		}

		hc.Valid = true
		hc.TruthUpload = truthUp
		hc.TruthDownload = truthDown
		hc.OhmUploadRatio = ratioPct(h.OhmUpload, truthUp)
		hc.OhmDownloadRatio = ratioPct(h.OhmDownload, truthDown)
		hc.NekoUploadRatio = ratioPct(h.NekoUpload, truthUp)
		hc.NekoDownloadRatio = ratioPct(h.NekoDownload, truthDown)
		hc.OhmTotalCapturePct = ratioPct(h.OhmUpload+h.OhmDownload, truthUp+truthDown)
		hc.NekoTotalCapturePct = ratioPct(h.NekoUpload+h.NekoDownload, truthUp+truthDown)

		upCeilingOK := truthUp == 0 && h.OhmUpload == 0 || float64(h.OhmUpload) <= float64(truthUp)*Q6CeilingRatio
		downCeilingOK := truthDown == 0 && h.OhmDownload == 0 || float64(h.OhmDownload) <= float64(truthDown)*Q6CeilingRatio
		hc.WithinCeiling = upCeilingOK && downCeilingOK
		if !hc.WithinCeiling {
			rep.AllHoursWithinCeiling = false
			rep.ExceededHours = append(rep.ExceededHours, h.HourLocal)
		}

		rep.ValidHours++
		rep.TruthUpload += truthUp
		rep.TruthDownload += truthDown
		rep.NekoUpload += h.NekoUpload
		rep.NekoDownload += h.NekoDownload
		rep.OhmUpload += h.OhmUpload
		rep.OhmDownload += h.OhmDownload
		rep.Hours = append(rep.Hours, hc)
	}

	rep.OhmUploadCapturePct = ratioPct(rep.OhmUpload, rep.TruthUpload)
	rep.OhmDownloadCapturePct = ratioPct(rep.OhmDownload, rep.TruthDownload)
	rep.OhmTotalCapturePct = ratioPct(rep.OhmUpload+rep.OhmDownload, rep.TruthUpload+rep.TruthDownload)
	rep.NekoUploadCapturePct = ratioPct(rep.NekoUpload, rep.TruthUpload)
	rep.NekoDownloadCapturePct = ratioPct(rep.NekoDownload, rep.TruthDownload)
	rep.NekoTotalCapturePct = ratioPct(rep.NekoUpload+rep.NekoDownload, rep.TruthUpload+rep.TruthDownload)
	rep.CaptureDeltaPP = round2(rep.OhmTotalCapturePct - rep.NekoTotalCapturePct)
	rep.Q6CriteriaPass = rep.ValidHours > 0 && rep.AllHoursWithinCeiling && rep.CaptureDeltaPP >= Q6CaptureFloorDeltaPP

	_ = loc
	return rep, nil
}

func ratioPct(part, truth int64) float64 {
	if truth <= 0 {
		if part == 0 {
			return 100.0
		}
		return 0
	}
	return round2(float64(part) / float64(truth) * 100.0)
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func formatQ6TextSection(sb *strings.Builder, r *CompareReport) {
	if r.MinuteDiffs != nil {
		md := r.MinuteDiffs
		fmt.Fprintf(sb, "\n5. Minute-Level Diff & Phase Evidence (qa.md Q6):\n")
		fmt.Fprintf(sb, "   minutes=%d (ohm>neko=%d, neko>ohm=%d, equal=%d)\n",
			md.TotalMinutes, md.OhmHigherCount, md.NekoHigherCount, md.EqualCount)
		fmt.Fprintf(sb, "   phase last_seen ms buckets: neko=%v  ohmynet=%v\n", md.Phase.NekoMsBuckets, md.Phase.OhmMsBuckets)
		limit := len(md.TopAbsDiffs)
		if limit > 10 {
			limit = 10
		}
		if limit > 0 {
			fmt.Fprintf(sb, "   Top %d minutes by |ohm - neko| bytes:\n", limit)
			for _, it := range md.TopAbsDiffs[:limit] {
				fmt.Fprintf(sb, "     %s : total_diff=%+d (down %+d: neko=%d ohm=%d; up %+d) conns=%d/%d\n",
					it.MinuteLocal, it.TotalDiff, it.DownloadDiff, it.NekoDownload, it.OhmDownload, it.UploadDiff, it.NekoConns, it.OhmConns)
			}
		}
		if len(md.TopNekoHigher) > 0 {
			nLim := len(md.TopNekoHigher)
			if nLim > 5 {
				nLim = 5
			}
			fmt.Fprintf(sb, "   Top %d minutes where neko > ohmynet:\n", nLim)
			for _, it := range md.TopNekoHigher[:nLim] {
				fmt.Fprintf(sb, "     %s : total_diff=%+d (down %+d: neko=%d ohm=%d)\n",
					it.MinuteLocal, it.TotalDiff, it.DownloadDiff, it.NekoDownload, it.OhmDownload)
			}
		}
	}

	if r.GroundTruth != nil {
		gt := r.GroundTruth
		verdict := "PASS"
		if !gt.Q6CriteriaPass {
			verdict = "FAIL"
		}
		fmt.Fprintf(sb, "\n6. Ground-Truth Capture & Ceiling Check (qa.md Q6) [%s]:\n", verdict)
		fmt.Fprintf(sb, "   valid_hours=%d invalid_hours=%d samples=%d all_within_100.1%%=%v\n",
			gt.ValidHours, gt.InvalidHours, gt.SamplesLoaded, gt.AllHoursWithinCeiling)
		if gt.ValidHours > 0 {
			fmt.Fprintf(sb, "   Total Capture : ohmynet=%.2f%% (up=%.2f%% down=%.2f%%) vs neko=%.2f%% (up=%.2f%% down=%.2f%%) | delta=%+.2fpp (>=-0.50pp)\n",
				gt.OhmTotalCapturePct, gt.OhmUploadCapturePct, gt.OhmDownloadCapturePct,
				gt.NekoTotalCapturePct, gt.NekoUploadCapturePct, gt.NekoDownloadCapturePct,
				gt.CaptureDeltaPP)
			for _, h := range gt.Hours {
				if !h.Valid {
					fmt.Fprintf(sb, "     %s : INVALID (%s)\n", h.HourLocal, h.InvalidReason)
					continue
				}
				tag := "OK"
				if !h.WithinCeiling {
					tag = "EXCEEDED>100.1%"
				}
				fmt.Fprintf(sb, "     %s : truth_dn=%d ohm=%.2f%% neko=%.2f%% | truth_up=%d ohm=%.2f%% neko=%.2f%% [%s]\n",
					h.HourLocal, h.TruthDownload, h.OhmDownloadRatio, h.NekoDownloadRatio,
					h.TruthUpload, h.OhmUploadRatio, h.NekoUploadRatio, tag)
			}
		}
	}
	_ = math.Abs
}
