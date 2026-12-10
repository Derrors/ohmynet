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
	// Q6CeilingRatio 为 qa.md Q6 定义的真值上限倍率（内部分钟 ohmynet <= truth * 1.001，容差 0.1%）。
	Q6CeilingRatio = 1.001
	// Q6CaptureFloorDeltaPP 为 qa.md Q6 定义的捕获率下限（ohmynet >= neko - 0.5pp）。
	Q6CaptureFloorDeltaPP = -0.5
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

// TruthWindowComparison 记录相邻两个有效真值采样 (A, B) 构成的单窗口核验结果（qa.md Q6 补充）：
//   - 上限判据仅统计严格位于 A、B 之间的内部分钟 (minA, minB)，不含 A 和 B 所在分钟；
//   - 捕获率按无重叠半开区间 [minA, minB) 累加，跨窗口求和时中间边界误差互相抵消。
type TruthWindowComparison struct {
	StartUTC            string  `json:"start_utc"`
	EndUTC              string  `json:"end_utc"`
	StartLocal          string  `json:"start_local"`
	EndLocal            string  `json:"end_local"`
	HourLocal           string  `json:"hour_local"`
	HourUTC             string  `json:"hour_utc"`
	CaptureStartMinUTC  string  `json:"capture_start_min_utc"`
	CaptureEndMinUTC    string  `json:"capture_end_min_utc"`
	InteriorMinutes     int     `json:"interior_minutes"`
	CaptureMinutes      int     `json:"capture_minutes"`
	Valid               bool    `json:"valid"`
	InvalidReason       string  `json:"invalid_reason,omitempty"`
	TruthUpload         int64   `json:"truth_upload"`
	TruthDownload       int64   `json:"truth_download"`
	OhmInteriorUpload   int64   `json:"ohmynet_interior_upload"`
	OhmInteriorDownload int64   `json:"ohmynet_interior_download"`
	OhmCeilingUpRatio   float64 `json:"ohmynet_ceiling_upload_ratio_pct"`
	OhmCeilingDownRatio float64 `json:"ohmynet_ceiling_download_ratio_pct"`
	WithinCeiling       bool    `json:"within_ceiling"`
	OhmCaptureUpload    int64   `json:"ohmynet_capture_upload"`
	OhmCaptureDownload  int64   `json:"ohmynet_capture_download"`
	NekoCaptureUpload   int64   `json:"neko_capture_upload"`
	NekoCaptureDownload int64   `json:"neko_capture_download"`
}

// HourlyTruthComparison 按小时汇总采样窗口的真值上限核验与捕获率（供汇总表展示，qa.md Q6 补充）。
type HourlyTruthComparison struct {
	HourLocal           string  `json:"hour_local"`
	HourUTC             string  `json:"hour_utc"`
	Valid               bool    `json:"valid"`
	ValidWindows        int     `json:"valid_windows"`
	InvalidWindows      int     `json:"invalid_windows"`
	ExceededWindows     int     `json:"exceeded_windows"`
	InvalidReason       string  `json:"invalid_reason,omitempty"`
	TruthUpload         int64   `json:"truth_upload"`
	TruthDownload       int64   `json:"truth_download"`
	OhmInteriorUpload   int64   `json:"ohmynet_interior_upload"`
	OhmInteriorDownload int64   `json:"ohmynet_interior_download"`
	MaxWindowCeilingPct float64 `json:"max_window_ceiling_pct"`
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

// GroundTruthReport 汇总时间窗口内所有真值采样窗口的上限判据与捕获率结果（qa.md Q6 & Q6 补充）。
type GroundTruthReport struct {
	TotalsPath              string                  `json:"totals_path"`
	SamplesLoaded           int                     `json:"samples_loaded"`
	ValidWindows            int                     `json:"valid_windows"`
	InvalidWindows          int                     `json:"invalid_windows"`
	ValidHours              int                     `json:"valid_hours"`
	InvalidHours            int                     `json:"invalid_hours"`
	TruthUpload             int64                   `json:"truth_upload"`
	TruthDownload           int64                   `json:"truth_download"`
	OhmInteriorUpload       int64                   `json:"ohmynet_interior_upload"`
	OhmInteriorDownload     int64                   `json:"ohmynet_interior_download"`
	NekoUpload              int64                   `json:"neko_upload"`
	NekoDownload            int64                   `json:"neko_download"`
	OhmUpload               int64                   `json:"ohmynet_upload"`
	OhmDownload             int64                   `json:"ohmynet_download"`
	OhmUploadCapturePct     float64                 `json:"ohmynet_upload_capture_pct"`
	OhmDownloadCapturePct   float64                 `json:"ohmynet_download_capture_pct"`
	OhmTotalCapturePct      float64                 `json:"ohmynet_total_capture_pct"`
	NekoUploadCapturePct    float64                 `json:"neko_upload_capture_pct"`
	NekoDownloadCapturePct  float64                 `json:"neko_download_capture_pct"`
	NekoTotalCapturePct     float64                 `json:"neko_total_capture_pct"`
	CaptureDeltaPP          float64                 `json:"capture_delta_pp"`
	AllWindowsWithinCeiling bool                    `json:"all_windows_within_ceiling"`
	ExceededWindows         []string                `json:"exceeded_windows,omitempty"`
	Q6CriteriaPass          bool                    `json:"q6_criteria_pass"`
	Hours                   []HourlyTruthComparison `json:"hours"`
	Windows                 []TruthWindowComparison `json:"windows"`
}

type minuteRow struct {
	up, down, conns int64
}

func buildMinuteDiffSummary(
	ctx context.Context,
	nekoDB, ohmDB *sql.DB,
	backendID int64,
	instanceID string,
	nMap, oMap map[string]minuteRow,
	loc *time.Location,
) *MinuteDiffSummary {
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
	}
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

// evaluateGroundTruth 按 qa.md Q6 及 Q6 补充执行基于真值采样边界的分钟级核验：
//  1. 窗口由相邻两个有效采样 (A, B) 构成（偏离 :x0 超过 30s 的采样点照常使用，不丢弃）；
//  2. 在完整采样序列上识别累计值回退点，含回退的窗口以及回退点两侧的窗口全部作废；
//  3. 上限判据仅汇总严格位于 A、B 之间的内部分钟 (minA, minB)（不含 minA 与 minB），
//     要求 ohmynet <= truth(B-A) * 1.001，任一有效窗口超出即判不通过；
//  4. 捕获率按无重叠半开区间 [minA, minB) 累加并在整段/整周求和，相邻窗口边界误差互相抵消；
//  5. 按 minA 所在小时汇总为 Hours 列表供汇总表展示。
func evaluateGroundTruth(
	path string,
	nekoMinutes, ohmMinutes map[string]minuteRow,
	startUTC, endUTC time.Time,
	loc *time.Location,
) (*GroundTruthReport, error) {
	if loc == nil {
		loc = time.UTC
	}
	samples, err := loadTruthSamples(path)
	if err != nil {
		return nil, err
	}

	rep := &GroundTruthReport{
		TotalsPath:              path,
		SamplesLoaded:           len(samples),
		AllWindowsWithinCeiling: true,
		Hours:                   make([]HourlyTruthComparison, 0),
		Windows:                 make([]TruthWindowComparison, 0),
	}

	// 在完整排序后的采样序列上预先标记所有累计值回退点（含跨目标窗口起始边界的回退）。
	resetSample := make([]bool, len(samples))
	for i, s := range samples {
		if s.Reset {
			resetSample[i] = true
		}
		if i > 0 && (s.UploadTotal < samples[i-1].UploadTotal || s.DownloadTotal < samples[i-1].DownloadTotal) {
			resetSample[i] = true
		}
	}

	minStart := startUTC.UTC().Truncate(time.Minute)
	minEnd := endUTC.UTC().Truncate(time.Minute)

	type hourBucket struct {
		key     string
		summary HourlyTruthComparison
	}
	hourIndex := make(map[string]int)
	var buckets []hourBucket

	getHourBucket := func(minA time.Time) *HourlyTruthComparison {
		hourUTC := minA.UTC().Truncate(time.Hour)
		key := hourUTC.Format("2006-01-02T15:00:00")
		if idx, ok := hourIndex[key]; ok {
			return &buckets[idx].summary
		}
		hourIndex[key] = len(buckets)
		buckets = append(buckets, hourBucket{
			key: key,
			summary: HourlyTruthComparison{
				HourLocal:     hourUTC.In(loc).Format("2006-01-02 15:00 MST"),
				HourUTC:       key,
				WithinCeiling: true,
			},
		})
		return &buckets[len(buckets)-1].summary
	}

	for i := 0; i+1 < len(samples); i++ {
		a := samples[i]
		b := samples[i+1]
		minA := a.parsedUTC.UTC().Truncate(time.Minute)
		minB := b.parsedUTC.UTC().Truncate(time.Minute)

		// 仅纳入捕获区间 [minA, minB) 完全落入查询范围 [minStart, minEnd] 内的采样窗口。
		if minA.Before(minStart) || minB.After(minEnd) {
			continue
		}

		hourUTC := minA.UTC().Truncate(time.Hour)
		w := TruthWindowComparison{
			StartUTC:           a.parsedUTC.UTC().Format(time.RFC3339Nano),
			EndUTC:             b.parsedUTC.UTC().Format(time.RFC3339Nano),
			StartLocal:         a.parsedUTC.In(loc).Format("2006-01-02 15:04:05 MST"),
			EndLocal:           b.parsedUTC.In(loc).Format("2006-01-02 15:04:05 MST"),
			HourLocal:          hourUTC.In(loc).Format("2006-01-02 15:00 MST"),
			HourUTC:            hourUTC.Format("2006-01-02T15:00:00"),
			CaptureStartMinUTC: minA.Format("2006-01-02T15:04:00"),
			CaptureEndMinUTC:   minB.Format("2006-01-02T15:04:00"),
		}
		hb := getHourBucket(minA)

		// 同一窗口内发生累计值回退（resetSample[i+1]）或紧邻前一窗口的回退点（resetSample[i]），
		// 回退窗口及其两侧窗口均作废。
		if resetSample[i] || resetSample[i+1] {
			w.Valid = false
			if resetSample[i+1] {
				w.InvalidReason = "mihomo counter reset occurred within sampling window"
			} else {
				w.InvalidReason = "adjacent to preceding mihomo counter reset"
			}
			rep.InvalidWindows++
			hb.InvalidWindows++
			rep.Windows = append(rep.Windows, w)
			continue
		}

		truthUp := b.UploadTotal - a.UploadTotal
		truthDown := b.DownloadTotal - a.DownloadTotal
		if truthUp < 0 || truthDown < 0 {
			w.Valid = false
			w.InvalidReason = "negative truth delta"
			rep.InvalidWindows++
			hb.InvalidWindows++
			rep.Windows = append(rep.Windows, w)
			continue
		}

		// 上限判据：仅统计严格位于 A、B 之间的内部分钟 (minA, minB)，即 [minA+1m, minB)。
		interiorStart := minA.Add(time.Minute)
		ohmIntUp, ohmIntDown, intMins := sumMinuteRange(ohmMinutes, interiorStart, minB)

		// 捕获率判据：按无重叠半开区间 [minA, minB) 汇总 ohmynet 和 neko 的 minute_stats。
		ohmCapUp, ohmCapDown, capMins := sumMinuteRange(ohmMinutes, minA, minB)
		nekoCapUp, nekoCapDown, _ := sumMinuteRange(nekoMinutes, minA, minB)

		w.Valid = true
		w.InteriorMinutes = intMins
		w.CaptureMinutes = capMins
		w.TruthUpload = truthUp
		w.TruthDownload = truthDown
		w.OhmInteriorUpload = ohmIntUp
		w.OhmInteriorDownload = ohmIntDown
		w.OhmCeilingUpRatio = ceilingRatioPct(ohmIntUp, truthUp)
		w.OhmCeilingDownRatio = ceilingRatioPct(ohmIntDown, truthDown)
		w.WithinCeiling = withinCeiling(ohmIntUp, truthUp) && withinCeiling(ohmIntDown, truthDown)
		w.OhmCaptureUpload = ohmCapUp
		w.OhmCaptureDownload = ohmCapDown
		w.NekoCaptureUpload = nekoCapUp
		w.NekoCaptureDownload = nekoCapDown

		if !w.WithinCeiling {
			rep.AllWindowsWithinCeiling = false
			hb.WithinCeiling = false
			hb.ExceededWindows++
			rep.ExceededWindows = append(rep.ExceededWindows, fmt.Sprintf(
				"%s -> %s (interior=%dmin, up=%d/%d %.2f%%, down=%d/%d %.2f%%)",
				w.StartLocal, w.EndLocal, w.InteriorMinutes,
				w.OhmInteriorUpload, w.TruthUpload, w.OhmCeilingUpRatio,
				w.OhmInteriorDownload, w.TruthDownload, w.OhmCeilingDownRatio,
			))
		}

		maxWinCeil := math.Max(w.OhmCeilingUpRatio, w.OhmCeilingDownRatio)
		if maxWinCeil > hb.MaxWindowCeilingPct {
			hb.MaxWindowCeilingPct = maxWinCeil
		}

		hb.ValidWindows++
		hb.TruthUpload += truthUp
		hb.TruthDownload += truthDown
		hb.OhmInteriorUpload += ohmIntUp
		hb.OhmInteriorDownload += ohmIntDown
		hb.OhmUpload += ohmCapUp
		hb.OhmDownload += ohmCapDown
		hb.NekoUpload += nekoCapUp
		hb.NekoDownload += nekoCapDown

		rep.ValidWindows++
		rep.TruthUpload += truthUp
		rep.TruthDownload += truthDown
		rep.OhmInteriorUpload += ohmIntUp
		rep.OhmInteriorDownload += ohmIntDown
		rep.OhmUpload += ohmCapUp
		rep.OhmDownload += ohmCapDown
		rep.NekoUpload += nekoCapUp
		rep.NekoDownload += nekoCapDown
		rep.Windows = append(rep.Windows, w)
	}

	for i := range buckets {
		hb := buckets[i].summary
		if hb.ValidWindows == 0 {
			hb.Valid = false
			hb.WithinCeiling = true
			hb.InvalidReason = fmt.Sprintf("all %d window(s) invalidated by mihomo counter reset", hb.InvalidWindows)
			rep.InvalidHours++
		} else {
			hb.Valid = true
			if hb.InvalidWindows > 0 {
				hb.InvalidReason = fmt.Sprintf("%d/%d window(s) invalidated by mihomo counter reset", hb.InvalidWindows, hb.ValidWindows+hb.InvalidWindows)
			}
			hb.OhmUploadRatio = ratioPct(hb.OhmUpload, hb.TruthUpload)
			hb.OhmDownloadRatio = ratioPct(hb.OhmDownload, hb.TruthDownload)
			hb.NekoUploadRatio = ratioPct(hb.NekoUpload, hb.TruthUpload)
			hb.NekoDownloadRatio = ratioPct(hb.NekoDownload, hb.TruthDownload)
			hb.OhmTotalCapturePct = ratioPct(hb.OhmUpload+hb.OhmDownload, hb.TruthUpload+hb.TruthDownload)
			hb.NekoTotalCapturePct = ratioPct(hb.NekoUpload+hb.NekoDownload, hb.TruthUpload+hb.TruthDownload)
			rep.ValidHours++
		}
		rep.Hours = append(rep.Hours, hb)
	}

	if rep.ValidWindows > 0 {
		rep.OhmUploadCapturePct = ratioPct(rep.OhmUpload, rep.TruthUpload)
		rep.OhmDownloadCapturePct = ratioPct(rep.OhmDownload, rep.TruthDownload)
		rep.OhmTotalCapturePct = ratioPct(rep.OhmUpload+rep.OhmDownload, rep.TruthUpload+rep.TruthDownload)
		rep.NekoUploadCapturePct = ratioPct(rep.NekoUpload, rep.TruthUpload)
		rep.NekoDownloadCapturePct = ratioPct(rep.NekoDownload, rep.TruthDownload)
		rep.NekoTotalCapturePct = ratioPct(rep.NekoUpload+rep.NekoDownload, rep.TruthUpload+rep.TruthDownload)
		rep.CaptureDeltaPP = round2(rep.OhmTotalCapturePct - rep.NekoTotalCapturePct)
	}
	rep.Q6CriteriaPass = rep.ValidWindows > 0 && rep.AllWindowsWithinCeiling && rep.CaptureDeltaPP >= Q6CaptureFloorDeltaPP

	return rep, nil
}

func sumMinuteRange(m map[string]minuteRow, startMin, endMin time.Time) (up, down int64, count int) {
	if !endMin.After(startMin) {
		return 0, 0, 0
	}
	count = int(endMin.Sub(startMin) / time.Minute)
	if len(m) == 0 {
		return 0, 0, count
	}
	if count <= len(m) {
		for cur := startMin.UTC(); cur.Before(endMin); cur = cur.Add(time.Minute) {
			if r, ok := m[cur.Format("2006-01-02T15:04:00")]; ok {
				up += r.up
				down += r.down
			}
		}
		return up, down, count
	}
	startKey := startMin.UTC().Format("2006-01-02T15:04:00")
	endKey := endMin.UTC().Format("2006-01-02T15:04:00")
	for k, r := range m {
		if k >= startKey && k < endKey {
			up += r.up
			down += r.down
		}
	}
	return up, down, count
}

func withinCeiling(interior, truth int64) bool {
	if truth < 0 || interior < 0 {
		return false
	}
	if truth == 0 {
		return interior == 0
	}
	if truth <= math.MaxInt64/1001 && interior <= math.MaxInt64/1000 {
		return interior*1000 <= truth*1001
	}
	return float64(interior) <= float64(truth)*Q6CeilingRatio
}

func ceilingRatioPct(interior, truth int64) float64 {
	if truth <= 0 {
		if interior <= 0 {
			return 0
		}
		return 999.99
	}
	return round2(float64(interior) / float64(truth) * 100.0)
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
		if gt.ValidWindows == 0 && gt.InvalidWindows == 0 {
			verdict = "NO_DATA"
		} else if !gt.Q6CriteriaPass {
			verdict = "FAIL"
		}
		fmt.Fprintf(sb, "\n6. Ground-Truth Capture & Ceiling Check (qa.md Q6) [%s]:\n", verdict)
		fmt.Fprintf(sb, "   windows: valid=%d invalid=%d (hours: valid=%d invalid=%d) samples=%d all_within_100.1%%=%v\n",
			gt.ValidWindows, gt.InvalidWindows, gt.ValidHours, gt.InvalidHours, gt.SamplesLoaded, gt.AllWindowsWithinCeiling)
		if gt.ValidWindows > 0 {
			fmt.Fprintf(sb, "   Total Capture : ohmynet=%.2f%% (up=%.2f%% down=%.2f%%) vs neko=%.2f%% (up=%.2f%% down=%.2f%%) | delta=%+.2fpp (>=-0.50pp)\n",
				gt.OhmTotalCapturePct, gt.OhmUploadCapturePct, gt.OhmDownloadCapturePct,
				gt.NekoTotalCapturePct, gt.NekoUploadCapturePct, gt.NekoDownloadCapturePct,
				gt.CaptureDeltaPP)
			for _, h := range gt.Hours {
				totalW := h.ValidWindows + h.InvalidWindows
				if !h.Valid {
					fmt.Fprintf(sb, "     %s (w=0/%d) : INVALID (%s)\n", h.HourLocal, totalW, h.InvalidReason)
					continue
				}
				tag := "OK"
				if !h.WithinCeiling {
					tag = fmt.Sprintf("EXCEEDED>100.1%% (%d win)", h.ExceededWindows)
				}
				fmt.Fprintf(sb, "     %s (w=%d/%d) : truth_dn=%d ohm=%.2f%% neko=%.2f%% | truth_up=%d ohm=%.2f%% neko=%.2f%% | max_ceil=%.2f%% [%s]\n",
					h.HourLocal, h.ValidWindows, totalW, h.TruthDownload, h.OhmDownloadRatio, h.NekoDownloadRatio,
					h.TruthUpload, h.OhmUploadRatio, h.NekoUploadRatio, h.MaxWindowCeilingPct, tag)
			}
		}
		if len(gt.ExceededWindows) > 0 {
			fmt.Fprintf(sb, "   Exceeded Windows (>100.1%% interior ceiling):\n")
			for _, ew := range gt.ExceededWindows {
				fmt.Fprintf(sb, "     - %s\n", ew)
			}
		}
	}
}
