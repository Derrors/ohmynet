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
	// FastFewConnMaxConnections 定义 qa.md Q9 锚点行的连接数上限（1 <= connections <= 5）。
	FastFewConnMaxConnections int64 = 5
	// FastFewConnMinDownloadPerConn 定义 qa.md Q9 锚点单连接平均下载量下限（10 MiB = 10,485,760 B）。
	FastFewConnMinDownloadPerConn int64 = 10 * 1024 * 1024
	// FastFewConnEventMinDiffBytes 定义 qa.md Q9 事件排除阈值：|Σohm_download - Σneko_download| >= 5 MiB。
	FastFewConnEventMinDiffBytes int64 = 5 * 1024 * 1024
	// FastFewConnMaxEventsPer24h 定义 qa.md Q9 约束：每 24h 最多排除 10 个事件。
	FastFewConnMaxEventsPer24h = 10
	// FastFewConnMaxDownloadSharePct 定义 qa.md Q9 约束：排除的下载字节 <= 两边各自下载总量的 20%。
	FastFewConnMaxDownloadSharePct = 20.0
)

type dimRowKey struct {
	Minute   string
	Domain   string
	IP       string
	SourceIP string
	Chain    string
	Rule     string
}

type dimRowTriple struct {
	Minute   string
	Domain   string
	SourceIP string
}

type eventKey struct {
	Domain   string
	SourceIP string
}

type minuteDimRow struct {
	dimRowKey
	Upload      int64
	Download    int64
	Connections int64
}

type keyMinuteAgg struct {
	Upload      int64
	Download    int64
	Connections int64
}

// FastFewConnTruthWindowRef 描述被排除事件所在 Q6 10 分钟真值窗口的两侧捕获率与上限状态。
type FastFewConnTruthWindowRef struct {
	StartLocal             string  `json:"start_local"`
	EndLocal               string  `json:"end_local"`
	Valid                  bool    `json:"valid"`
	InvalidReason          string  `json:"invalid_reason,omitempty"`
	WithinCeiling          bool    `json:"within_ceiling"`
	TruthTotalBytes        int64   `json:"truth_total_bytes"`
	TruthDownload          int64   `json:"truth_download"`
	OhmTotalCapturePct     float64 `json:"ohmynet_total_capture_pct"`
	NekoTotalCapturePct    float64 `json:"neko_total_capture_pct"`
	OhmDownloadCapturePct  float64 `json:"ohmynet_download_capture_pct"`
	NekoDownloadCapturePct float64 `json:"neko_download_capture_pct"`
}

// FastFewConnEventMinute 记录 Q9 事件内单个分钟（锚点或续传行）在双侧的合计流量与连接数。
type FastFewConnEventMinute struct {
	MinuteLocal  string                     `json:"minute_local"`
	MinuteUTC    string                     `json:"minute_utc"`
	Role         string                     `json:"role"`                   // "anchor" | "continuation"
	AnchorSides  string                     `json:"anchor_sides,omitempty"` // "both" | "ohmynet" | "neko"
	OhmUpload    int64                      `json:"ohmynet_upload"`
	OhmDownload  int64                      `json:"ohmynet_download"`
	OhmConns     int64                      `json:"ohmynet_connections"`
	NekoUpload   int64                      `json:"neko_upload"`
	NekoDownload int64                      `json:"neko_download"`
	NekoConns    int64                      `json:"neko_connections"`
	DownloadDiff int64                      `json:"download_diff"`
	TruthWindow  *FastFewConnTruthWindowRef `json:"truth_window,omitempty"`
}

// FastFewConnEventDetail 记录 qa.md Q9 识别出的单个高速少连接事件（包含已排除与未排除的锚点事件）。
type FastFewConnEventDetail struct {
	Domain          string                      `json:"domain"`
	SourceIP        string                      `json:"source_ip"`
	StartLocal      string                      `json:"start_local"`
	EndLocal        string                      `json:"end_local"`
	StartUTC        string                      `json:"start_utc"`
	EndUTC          string                      `json:"end_utc"`
	MinuteCount     int                         `json:"minute_count"`
	AnchorCount     int                         `json:"anchor_count"`
	OhmUpload       int64                       `json:"ohmynet_upload"`
	OhmDownload     int64                       `json:"ohmynet_download"`
	OhmTotalBytes   int64                       `json:"ohmynet_total_bytes"`
	OhmConns        int64                       `json:"ohmynet_connections"`
	NekoUpload      int64                       `json:"neko_upload"`
	NekoDownload    int64                       `json:"neko_download"`
	NekoTotalBytes  int64                       `json:"neko_total_bytes"`
	NekoConns       int64                       `json:"neko_connections"`
	DownloadDiff    int64                       `json:"download_diff"`
	AbsDownloadDiff int64                       `json:"abs_download_diff"`
	Excluded        bool                        `json:"excluded"`
	Reason          string                      `json:"reason"`
	Minutes         []FastFewConnEventMinute    `json:"minutes"`
	TruthWindows    []FastFewConnTruthWindowRef `json:"truth_windows,omitempty"`
}

// Q9TruthAdjustment 记录扣除 Q9 被排除事件后、真值不变时重算的 Q6 捕获率差与不豁免上限判据。
type Q9TruthAdjustment struct {
	ValidWindows             int     `json:"valid_windows"`
	RawCeilingPass           bool    `json:"raw_ceiling_pass"`
	TruthTotalBytes          int64   `json:"truth_total_bytes"`
	TruthDownload            int64   `json:"truth_download"`
	OhmExcludedInTruthBytes  int64   `json:"ohmynet_excluded_in_truth_bytes"`
	NekoExcludedInTruthBytes int64   `json:"neko_excluded_in_truth_bytes"`
	AdjustedOhmCapturePct    float64 `json:"adjusted_ohmynet_capture_pct"`
	AdjustedNekoCapturePct   float64 `json:"adjusted_neko_capture_pct"`
	AdjustedOhmDownloadPct   float64 `json:"adjusted_ohmynet_download_capture_pct"`
	AdjustedNekoDownloadPct  float64 `json:"adjusted_neko_download_capture_pct"`
	AdjustedCaptureDeltaPP   float64 `json:"adjusted_capture_delta_pp"`
	CaptureDeltaPass         bool    `json:"capture_delta_pass"`
	Pass                     bool    `json:"pass"`
}

// FastFewConnExclusionReport 记录 qa.md Q9 高速少连接按事件排除的判定过程、约束校验、不豁免核验与重算结果。
type FastFewConnExclusionReport struct {
	Enabled                      bool                           `json:"enabled"`
	Applied                      bool                           `json:"applied"`
	ConstraintsMet               bool                           `json:"constraints_met"`
	ConstraintViolations         []string                       `json:"constraint_violations,omitempty"`
	MatchingStrategy             string                         `json:"matching_strategy"`
	MaxConnections               int64                          `json:"max_connections"`
	MinDownloadPerConnBytes      int64                          `json:"min_download_per_conn_bytes"`
	MinEventDiffBytes            int64                          `json:"min_event_diff_bytes"`
	MaxEventsPer24h              int                            `json:"max_events_per_24h"`
	MaxEventsForWindow           int                            `json:"max_events_for_window"`
	MaxExcludedDownloadSharePct  float64                        `json:"max_excluded_download_share_pct"`
	WindowHours                  float64                        `json:"window_hours"`
	DetectedEventCount           int                            `json:"detected_event_count"`
	ExcludedEventCount           int                            `json:"excluded_event_count"`
	SkippedEventCount            int                            `json:"skipped_event_count"`
	MaxEventsInAny24h            int                            `json:"max_events_in_any_24h"`
	ExcludedMinuteKeyCount       int                            `json:"excluded_minute_key_count"`
	OhmExcludedRowCount          int                            `json:"ohmynet_excluded_row_count"`
	NekoExcludedRowCount         int                            `json:"neko_excluded_row_count"`
	OhmWindowDownload            int64                          `json:"ohmynet_window_download"`
	NekoWindowDownload           int64                          `json:"neko_window_download"`
	OhmExcludedUpload            int64                          `json:"ohmynet_excluded_upload"`
	OhmExcludedDownload          int64                          `json:"ohmynet_excluded_download"`
	OhmExcludedBytes             int64                          `json:"ohmynet_excluded_bytes"`
	OhmExcludedDownloadSharePct  float64                        `json:"ohmynet_excluded_download_share_pct"`
	NekoExcludedUpload           int64                          `json:"neko_excluded_upload"`
	NekoExcludedDownload         int64                          `json:"neko_excluded_download"`
	NekoExcludedBytes            int64                          `json:"neko_excluded_bytes"`
	NekoExcludedDownloadSharePct float64                        `json:"neko_excluded_download_share_pct"`
	Events                       []FastFewConnEventDetail       `json:"events"`
	Totals                       *TotalsComparison              `json:"totals,omitempty"`
	Dimensions                   map[string]DimensionComparison `json:"dimensions,omitempty"`
	CountryDetail                *CountryAdjustment             `json:"country_detail,omitempty"`
	RawUploadPass                bool                           `json:"non_exempt_raw_upload_pass"`
	RawConnectionsPass           bool                           `json:"non_exempt_raw_connections_pass"`
	TruthAdjustment              *Q9TruthAdjustment             `json:"truth_adjustment,omitempty"`
	AllPassed                    bool                           `json:"all_passed"`
	FailureReasons               []string                       `json:"failure_reasons,omitempty"`
}

func exceedsTwentyPercent(part, total int64) bool {
	if part <= 0 {
		return false
	}
	if total <= 0 {
		return true
	}
	if part <= math.MaxInt64/100 && total <= math.MaxInt64/20 {
		return part*100 > total*20
	}
	return float64(part)/float64(total) > FastFewConnMaxDownloadSharePct/100.0
}

func maxCountIn24h(times []time.Time) int {
	if len(times) == 0 {
		return 0
	}
	sorted := append([]time.Time(nil), times...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Before(sorted[j]) })
	maxSpan := 0
	left := 0
	for right := 0; right < len(sorted); right++ {
		for sorted[right].Sub(sorted[left]) >= 24*time.Hour {
			left++
		}
		if span := right - left + 1; span > maxSpan {
			maxSpan = span
		}
	}
	return maxSpan
}

func isAnchorAgg(agg keyMinuteAgg, maxConns, minDownPerConn int64) bool {
	if agg.Connections < 1 || agg.Connections > maxConns {
		return false
	}
	if agg.Connections <= math.MaxInt64/minDownPerConn {
		return agg.Download >= agg.Connections*minDownPerConn
	}
	return float64(agg.Download)/float64(agg.Connections) >= float64(minDownPerConn)
}

func findQ9TruthWindowForMinute(gt *GroundTruthReport, minuteUTC string) *FastFewConnTruthWindowRef {
	if gt == nil {
		return nil
	}
	for i := range gt.Windows {
		w := &gt.Windows[i]
		if minuteUTC >= w.CaptureStartMinUTC && minuteUTC < w.CaptureEndMinUTC {
			truthTot := w.TruthUpload + w.TruthDownload
			return &FastFewConnTruthWindowRef{
				StartLocal:             w.StartLocal,
				EndLocal:               w.EndLocal,
				Valid:                  w.Valid,
				InvalidReason:          w.InvalidReason,
				WithinCeiling:          w.WithinCeiling,
				TruthTotalBytes:        truthTot,
				TruthDownload:          w.TruthDownload,
				OhmTotalCapturePct:     ratioPct(w.OhmCaptureUpload+w.OhmCaptureDownload, truthTot),
				NekoTotalCapturePct:    ratioPct(w.NekoCaptureUpload+w.NekoCaptureDownload, truthTot),
				OhmDownloadCapturePct:  ratioPct(w.OhmCaptureDownload, w.TruthDownload),
				NekoDownloadCapturePct: ratioPct(w.NekoCaptureDownload, w.TruthDownload),
			}
		}
	}
	return nil
}

func queryAnchorKeys(
	ctx context.Context,
	db *sql.DB,
	idCol string,
	idVal any,
	startKey, endKey string,
	maxConns, minDownPerConn int64,
) ([]eventKey, error) {
	q := fmt.Sprintf(`
		SELECT DISTINCT domain, source_ip
		FROM (
			SELECT minute, domain, source_ip,
			       COALESCE(SUM(download), 0) AS dl,
			       COALESCE(SUM(connections), 0) AS conns
			FROM minute_dim_stats
			WHERE %s = ? AND minute >= ? AND minute < ?
			GROUP BY minute, domain, source_ip
			HAVING conns >= 1 AND conns <= ? AND dl >= conns * ?
		)
	`, idCol)
	rows, err := db.QueryContext(ctx, q, idVal, startKey, endKey, maxConns, minDownPerConn)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []eventKey
	for rows.Next() {
		var k eventKey
		if err := rows.Scan(&k.Domain, &k.SourceIP); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func queryKeyMinuteAggs(
	ctx context.Context,
	db *sql.DB,
	idCol string,
	idVal any,
	startKey, endKey string,
	key eventKey,
) (map[string]keyMinuteAgg, error) {
	q := fmt.Sprintf(`
		SELECT minute, COALESCE(SUM(upload), 0), COALESCE(SUM(download), 0), COALESCE(SUM(connections), 0)
		FROM minute_dim_stats
		WHERE %s = ? AND minute >= ? AND minute < ? AND domain = ? AND source_ip = ?
		GROUP BY minute
		ORDER BY minute ASC
	`, idCol)
	rows, err := db.QueryContext(ctx, q, idVal, startKey, endKey, key.Domain, key.SourceIP)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]keyMinuteAgg)
	for rows.Next() {
		var m string
		var a keyMinuteAgg
		if err := rows.Scan(&m, &a.Upload, &a.Download, &a.Connections); err != nil {
			return nil, err
		}
		out[m] = a
	}
	return out, rows.Err()
}

func queryRowsByTriple(
	ctx context.Context,
	db *sql.DB,
	idCol string,
	idVal any,
	triple dimRowTriple,
) ([]minuteDimRow, error) {
	q := fmt.Sprintf(`
		SELECT minute, domain, ip, source_ip, chain, rule, upload, download, connections
		FROM minute_dim_stats
		WHERE %s = ? AND minute = ? AND domain = ? AND source_ip = ?
		ORDER BY download DESC, ip ASC, chain ASC, rule ASC
	`, idCol)
	rows, err := db.QueryContext(ctx, q, idVal, triple.Minute, triple.Domain, triple.SourceIP)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []minuteDimRow
	for rows.Next() {
		var r minuteDimRow
		if err := rows.Scan(&r.Minute, &r.Domain, &r.IP, &r.SourceIP, &r.Chain, &r.Rule, &r.Upload, &r.Download, &r.Connections); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func evaluateFastFewConnExclusion(
	ctx context.Context,
	nekoDB, ohmDB *sql.DB,
	backendID int64,
	instanceID string,
	startUTC, endUTC time.Time,
	loc *time.Location,
	topN int,
	useHourly bool,
	rawTotals TotalsComparison,
	rawDims map[string]DimensionComparison,
	rawCountry CountryAdjustment,
	rawFailures []string,
	groundTruth *GroundTruthReport,
) (*FastFewConnExclusionReport, error) {
	windowDur := endUTC.Sub(startUTC)
	windowDaysCeil := int(math.Ceil(windowDur.Hours() / 24.0))
	if windowDaysCeil < 1 {
		windowDaysCeil = 1
	}
	maxEventsForWindow := windowDaysCeil * FastFewConnMaxEventsPer24h

	rep := &FastFewConnExclusionReport{
		Enabled:                     true,
		MatchingStrategy:            "per-DB aggregation by (minute, domain, source_ip); anchor if either DB has 1<=connections<=5 and download/connections>=10MiB; maximal contiguous segment of anchor or 0/0-conn continuation minutes; exclude both DBs iff |Σohm_download - Σneko_download| >= 5MiB",
		MaxConnections:              FastFewConnMaxConnections,
		MinDownloadPerConnBytes:     FastFewConnMinDownloadPerConn,
		MinEventDiffBytes:           FastFewConnEventMinDiffBytes,
		MaxEventsPer24h:             FastFewConnMaxEventsPer24h,
		MaxEventsForWindow:          maxEventsForWindow,
		MaxExcludedDownloadSharePct: FastFewConnMaxDownloadSharePct,
		WindowHours:                 round2(windowDur.Hours()),
		OhmWindowDownload:           rawTotals.Download.Ohmynet,
		NekoWindowDownload:          rawTotals.Download.Neko,
		Events:                      make([]FastFewConnEventDetail, 0),
		RawUploadPass:               rawTotals.Upload.Pass,
		RawConnectionsPass:          rawTotals.Connections.Pass,
	}

	if useHourly {
		rep.ConstraintsMet = false
		rep.Applied = false
		rep.ConstraintViolations = []string{"fast few-connection event exclusion requires minute-level tables (unavailable in hourly granularity)"}
		return rep, nil
	}

	startKey := startUTC.UTC().Truncate(time.Minute).Format("2006-01-02T15:04:00")
	endKey := endUTC.UTC().Truncate(time.Minute).Format("2006-01-02T15:04:00")

	// 1. 从任一库中找出所有存在锚点分钟的 (domain, source_ip) 键（支持仅 neko 侧满足锚点条件）。
	ohmKeys, err := queryAnchorKeys(ctx, ohmDB, "instance_id", instanceID, startKey, endKey, FastFewConnMaxConnections, FastFewConnMinDownloadPerConn)
	if err != nil {
		return nil, fmt.Errorf("query ohmynet Q9 anchor keys: %w", err)
	}
	nekoKeys, err := queryAnchorKeys(ctx, nekoDB, "backend_id", backendID, startKey, endKey, FastFewConnMaxConnections, FastFewConnMinDownloadPerConn)
	if err != nil {
		return nil, fmt.Errorf("query neko Q9 anchor keys: %w", err)
	}

	keySet := make(map[eventKey]struct{}, len(ohmKeys)+len(nekoKeys))
	for _, k := range ohmKeys {
		keySet[k] = struct{}{}
	}
	for _, k := range nekoKeys {
		keySet[k] = struct{}{}
	}
	keys := make([]eventKey, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Domain != keys[j].Domain {
			return keys[i].Domain < keys[j].Domain
		}
		return keys[i].SourceIP < keys[j].SourceIP
	})

	// 2. 逐键对齐双库分钟序列，切分包含至少一个锚点的最长连续事件段（段内仅含锚点或两边 connections=0 的续传行）。
	type builtEvent struct {
		detail    FastFewConnEventDetail
		startTime time.Time
		triples   []dimRowTriple
	}
	var allEvents []builtEvent

	for _, key := range keys {
		ohmMins, err := queryKeyMinuteAggs(ctx, ohmDB, "instance_id", instanceID, startKey, endKey, key)
		if err != nil {
			return nil, fmt.Errorf("query ohmynet minute aggs for (%s, %s): %w", key.Domain, key.SourceIP, err)
		}
		nekoMins, err := queryKeyMinuteAggs(ctx, nekoDB, "backend_id", backendID, startKey, endKey, key)
		if err != nil {
			return nil, fmt.Errorf("query neko minute aggs for (%s, %s): %w", key.Domain, key.SourceIP, err)
		}

		minUnion := make(map[string]struct{}, len(ohmMins)+len(nekoMins))
		for m := range ohmMins {
			minUnion[m] = struct{}{}
		}
		for m := range nekoMins {
			minUnion[m] = struct{}{}
		}
		sortedMins := make([]string, 0, len(minUnion))
		for m := range minUnion {
			sortedMins = append(sortedMins, m)
		}
		sort.Strings(sortedMins)

		type segItem struct {
			minuteUTC   string
			ts          time.Time
			ohm         keyMinuteAgg
			neko        keyMinuteAgg
			isAnchor    bool
			anchorSides string
		}
		var seg []segItem
		var prevTS time.Time

		flushSegment := func() {
			if len(seg) == 0 {
				return
			}
			anchorCount := 0
			for _, it := range seg {
				if it.isAnchor {
					anchorCount++
				}
			}
			if anchorCount == 0 {
				seg = seg[:0]
				return
			}

			var sumOhmUp, sumOhmDn, sumOhmConns int64
			var sumNekoUp, sumNekoDn, sumNekoConns int64
			minutes := make([]FastFewConnEventMinute, 0, len(seg))
			triples := make([]dimRowTriple, 0, len(seg))
			twSeen := make(map[string]struct{})
			var truthWindows []FastFewConnTruthWindowRef

			for _, it := range seg {
				sumOhmUp += it.ohm.Upload
				sumOhmDn += it.ohm.Download
				sumOhmConns += it.ohm.Connections
				sumNekoUp += it.neko.Upload
				sumNekoDn += it.neko.Download
				sumNekoConns += it.neko.Connections

				role := "continuation"
				if it.isAnchor {
					role = "anchor"
				}
				tw := findQ9TruthWindowForMinute(groundTruth, it.minuteUTC)
				if tw != nil {
					twKey := tw.StartLocal + "->" + tw.EndLocal
					if _, exists := twSeen[twKey]; !exists {
						twSeen[twKey] = struct{}{}
						truthWindows = append(truthWindows, *tw)
					}
				}
				minutes = append(minutes, FastFewConnEventMinute{
					MinuteLocal:  it.ts.In(loc).Format("2006-01-02 15:04 MST"),
					MinuteUTC:    it.minuteUTC,
					Role:         role,
					AnchorSides:  it.anchorSides,
					OhmUpload:    it.ohm.Upload,
					OhmDownload:  it.ohm.Download,
					OhmConns:     it.ohm.Connections,
					NekoUpload:   it.neko.Upload,
					NekoDownload: it.neko.Download,
					NekoConns:    it.neko.Connections,
					DownloadDiff: it.ohm.Download - it.neko.Download,
					TruthWindow:  tw,
				})
				triples = append(triples, dimRowTriple{
					Minute:   it.minuteUTC,
					Domain:   key.Domain,
					SourceIP: key.SourceIP,
				})
			}

			dnDiff := sumOhmDn - sumNekoDn
			absDnDiff := absInt64(dnDiff)
			excluded := absDnDiff >= FastFewConnEventMinDiffBytes
			reason := fmt.Sprintf("diff < 5 MiB (%+d B), not excluded", dnDiff)
			if excluded {
				reason = fmt.Sprintf("|ohm_download - neko_download| = %d B >= 5 MiB, excluded", absDnDiff)
			}

			first := seg[0]
			last := seg[len(seg)-1]
			ev := FastFewConnEventDetail{
				Domain:          key.Domain,
				SourceIP:        key.SourceIP,
				StartLocal:      first.ts.In(loc).Format("2006-01-02 15:04 MST"),
				EndLocal:        last.ts.In(loc).Format("2006-01-02 15:04 MST"),
				StartUTC:        first.minuteUTC,
				EndUTC:          last.minuteUTC,
				MinuteCount:     len(seg),
				AnchorCount:     anchorCount,
				OhmUpload:       sumOhmUp,
				OhmDownload:     sumOhmDn,
				OhmTotalBytes:   sumOhmUp + sumOhmDn,
				OhmConns:        sumOhmConns,
				NekoUpload:      sumNekoUp,
				NekoDownload:    sumNekoDn,
				NekoTotalBytes:  sumNekoUp + sumNekoDn,
				NekoConns:       sumNekoConns,
				DownloadDiff:    dnDiff,
				AbsDownloadDiff: absDnDiff,
				Excluded:        excluded,
				Reason:          reason,
				Minutes:         minutes,
				TruthWindows:    truthWindows,
			}
			allEvents = append(allEvents, builtEvent{
				detail:    ev,
				startTime: first.ts,
				triples:   triples,
			})
			seg = seg[:0]
		}

		for _, m := range sortedMins {
			ts, parseErr := time.Parse("2006-01-02T15:04:05", m)
			if parseErr != nil {
				flushSegment()
				continue
			}
			tsUTC := ts.UTC()
			oAgg := ohmMins[m]
			nAgg := nekoMins[m]
			ohmAnchor := isAnchorAgg(oAgg, FastFewConnMaxConnections, FastFewConnMinDownloadPerConn)
			nekoAnchor := isAnchorAgg(nAgg, FastFewConnMaxConnections, FastFewConnMinDownloadPerConn)
			isAnchor := ohmAnchor || nekoAnchor
			isCont := !isAnchor && oAgg.Connections == 0 && nAgg.Connections == 0

			if !isAnchor && !isCont {
				flushSegment()
				continue
			}

			if len(seg) > 0 && tsUTC.Sub(prevTS) != time.Minute {
				flushSegment()
			}

			anchorSides := ""
			switch {
			case ohmAnchor && nekoAnchor:
				anchorSides = "both"
			case ohmAnchor:
				anchorSides = "ohmynet"
			case nekoAnchor:
				anchorSides = "neko"
			}
			seg = append(seg, segItem{
				minuteUTC:   m,
				ts:          tsUTC,
				ohm:         oAgg,
				neko:        nAgg,
				isAnchor:    isAnchor,
				anchorSides: anchorSides,
			})
			prevTS = tsUTC
		}
		flushSegment()
	}

	sort.Slice(allEvents, func(i, j int) bool {
		if allEvents[i].detail.StartUTC != allEvents[j].detail.StartUTC {
			return allEvents[i].detail.StartUTC < allEvents[j].detail.StartUTC
		}
		if allEvents[i].detail.Domain != allEvents[j].detail.Domain {
			return allEvents[i].detail.Domain < allEvents[j].detail.Domain
		}
		return allEvents[i].detail.SourceIP < allEvents[j].detail.SourceIP
	})

	var excludedStartTimes []time.Time
	var excludedTriples []dimRowTriple
	for _, ev := range allEvents {
		rep.Events = append(rep.Events, ev.detail)
		if ev.detail.Excluded {
			rep.ExcludedEventCount++
			excludedStartTimes = append(excludedStartTimes, ev.startTime)
			excludedTriples = append(excludedTriples, ev.triples...)
			rep.OhmExcludedUpload += ev.detail.OhmUpload
			rep.OhmExcludedDownload += ev.detail.OhmDownload
			rep.OhmExcludedBytes += ev.detail.OhmTotalBytes
			rep.NekoExcludedUpload += ev.detail.NekoUpload
			rep.NekoExcludedDownload += ev.detail.NekoDownload
			rep.NekoExcludedBytes += ev.detail.NekoTotalBytes
		} else {
			rep.SkippedEventCount++
		}
	}
	rep.DetectedEventCount = len(allEvents)
	rep.ExcludedMinuteKeyCount = len(excludedTriples)
	rep.MaxEventsInAny24h = maxCountIn24h(excludedStartTimes)
	rep.OhmExcludedDownloadSharePct = sharePct(rep.OhmExcludedDownload, rep.OhmWindowDownload)
	rep.NekoExcludedDownloadSharePct = sharePct(rep.NekoExcludedDownload, rep.NekoWindowDownload)

	// 3. 校验 qa.md Q9 两项硬约束：
	//    (a) 每 24h 最多排除 10 个事件（且总量 <= ceil(window/24h)*10）；
	//    (b) 排除的下载字节 <= 两边各自下载总量的 20%。
	if rep.MaxEventsInAny24h > FastFewConnMaxEventsPer24h {
		rep.ConstraintViolations = append(rep.ConstraintViolations, fmt.Sprintf(
			"excluded fast few-conn events in a 24h span = %d > max %d", rep.MaxEventsInAny24h, FastFewConnMaxEventsPer24h,
		))
	}
	if rep.ExcludedEventCount > maxEventsForWindow {
		rep.ConstraintViolations = append(rep.ConstraintViolations, fmt.Sprintf(
			"total excluded fast few-conn events = %d > window max %d (%.2fh)", rep.ExcludedEventCount, maxEventsForWindow, rep.WindowHours,
		))
	}
	if exceedsTwentyPercent(rep.OhmExcludedDownload, rep.OhmWindowDownload) {
		rep.ConstraintViolations = append(rep.ConstraintViolations, fmt.Sprintf(
			"ohmynet excluded download %.2f%% (%d / %d) > %.1f%%",
			rep.OhmExcludedDownloadSharePct, rep.OhmExcludedDownload, rep.OhmWindowDownload, FastFewConnMaxDownloadSharePct,
		))
	}
	if exceedsTwentyPercent(rep.NekoExcludedDownload, rep.NekoWindowDownload) {
		rep.ConstraintViolations = append(rep.ConstraintViolations, fmt.Sprintf(
			"neko excluded download %.2f%% (%d / %d) > %.1f%%",
			rep.NekoExcludedDownloadSharePct, rep.NekoExcludedDownload, rep.NekoWindowDownload, FastFewConnMaxDownloadSharePct,
		))
	}

	rep.ConstraintsMet = len(rep.ConstraintViolations) == 0
	rep.Applied = rep.ConstraintsMet

	// 4. 若无任何需要排除的事件，则排除后总量与维度等于原始值；仍需校验不豁免项。
	if len(excludedTriples) == 0 {
		tCopy := rawTotals
		cCopy := rawCountry
		dimsCopy := make(map[string]DimensionComparison, len(rawDims))
		for k, v := range rawDims {
			dimsCopy[k] = v
		}
		rep.Totals = &tCopy
		rep.Dimensions = dimsCopy
		rep.CountryDetail = &cCopy
		rep.TruthAdjustment = evaluateQ9TruthAdjustment(groundTruth, nil, nil)
		rep.FailureReasons = appendQ9NonExemptFailures(append([]string(nil), rawFailures...), rawTotals, rep.TruthAdjustment)
		rep.AllPassed = len(rep.FailureReasons) == 0
		return rep, nil
	}

	const maxQueryExcludeTriples = 500
	if !rep.ConstraintsMet && len(excludedTriples) > maxQueryExcludeTriples {
		return rep, nil
	}

	// 5. 拉取被排除事件对应在两个库中的全部底层 minute_dim_stats 行（用于精确扣减全部 6 个维度和国家维度）。
	ohmDedup := make(map[dimRowKey]minuteDimRow)
	nekoDedup := make(map[dimRowKey]minuteDimRow)
	for _, tr := range excludedTriples {
		oRows, err := queryRowsByTriple(ctx, ohmDB, "instance_id", instanceID, tr)
		if err != nil {
			return nil, fmt.Errorf("query ohmynet rows for excluded Q9 triple (%s, %s, %s): %w", tr.Minute, tr.Domain, tr.SourceIP, err)
		}
		for _, r := range oRows {
			ohmDedup[r.dimRowKey] = r
		}
		nRows, err := queryRowsByTriple(ctx, nekoDB, "backend_id", backendID, tr)
		if err != nil {
			return nil, fmt.Errorf("query neko rows for excluded Q9 triple (%s, %s, %s): %w", tr.Minute, tr.Domain, tr.SourceIP, err)
		}
		for _, r := range nRows {
			nekoDedup[r.dimRowKey] = r
		}
	}

	ohmExcludedList := make([]minuteDimRow, 0, len(ohmDedup))
	var ohmExclConns int64
	for _, r := range ohmDedup {
		ohmExcludedList = append(ohmExcludedList, r)
		ohmExclConns += r.Connections
	}
	nekoExcludedList := make([]minuteDimRow, 0, len(nekoDedup))
	var nekoExclConns int64
	for _, r := range nekoDedup {
		nekoExcludedList = append(nekoExcludedList, r)
		nekoExclConns += r.Connections
	}
	rep.OhmExcludedRowCount = len(ohmExcludedList)
	rep.NekoExcludedRowCount = len(nekoExcludedList)

	// 6. 重算排除后总量。
	postNUp := clampNonNegative(rawTotals.Upload.Neko - rep.NekoExcludedUpload)
	postNDown := clampNonNegative(rawTotals.Download.Neko - rep.NekoExcludedDownload)
	postNConns := clampNonNegative(rawTotals.Connections.Neko - nekoExclConns)
	postOUp := clampNonNegative(rawTotals.Upload.Ohmynet - rep.OhmExcludedUpload)
	postODown := clampNonNegative(rawTotals.Download.Ohmynet - rep.OhmExcludedDownload)
	postOConns := clampNonNegative(rawTotals.Connections.Ohmynet - ohmExclConns)

	postTotals := TotalsComparison{
		Upload:      compareMetric(postNUp, postOUp, ThresholdTotalBytesPct),
		Download:    compareMetric(postNDown, postODown, ThresholdTotalBytesPct),
		TotalBytes:  compareMetric(postNUp+postNDown, postOUp+postODown, ThresholdTotalBytesPct),
		Connections: compareMetric(postNConns, postOConns, ThresholdConnectionsPct),
	}

	// 7. 重算五个常规维度。
	postDims := make(map[string]DimensionComparison, 6)
	for _, spec := range []struct {
		name  string
		col   string
		field func(minuteDimRow) string
	}{
		{"domain", "domain", func(r minuteDimRow) string { return r.Domain }},
		{"ip", "ip", func(r minuteDimRow) string { return r.IP }},
		{"chain", "chain", func(r minuteDimRow) string { return r.Chain }},
		{"rule", "rule", func(r minuteDimRow) string { return r.Rule }},
		{"source_ip", "source_ip", func(r minuteDimRow) string { return r.SourceIP }},
	} {
		nMap, err := queryDimTotals(ctx, nekoDB, "minute_dim_stats", "backend_id", backendID, "minute", startKey, endKey, spec.col)
		if err != nil {
			return nil, fmt.Errorf("query Q9 post-exclusion neko dim %s: %w", spec.name, err)
		}
		oMap, err := queryDimTotals(ctx, ohmDB, "minute_dim_stats", "instance_id", instanceID, "minute", startKey, endKey, spec.col)
		if err != nil {
			return nil, fmt.Errorf("query Q9 post-exclusion ohmynet dim %s: %w", spec.name, err)
		}
		subtractRowsFromDimMap(nMap, nekoExcludedList, spec.field)
		subtractRowsFromDimMap(oMap, ohmExcludedList, spec.field)
		postDims[spec.name] = compareDimension(spec.name, nMap, oMap, topN)
	}

	// 8. 重算国家维度（保留 Q1 排除 ohmynet Unknown IP 规则）。
	postCountry, err := compareCountryExcludingDimRows(
		ctx, nekoDB, ohmDB, backendID, instanceID,
		startKey, endKey, topN,
		nekoExcludedList, ohmExcludedList,
	)
	if err != nil {
		return nil, fmt.Errorf("compare Q9 post-exclusion country dimension: %w", err)
	}
	postDims["country"] = postCountry.AdjustedCountryCompare

	// 9. 重算 Q6 捕获率差并检验全部不豁免项。
	truthAdj := evaluateQ9TruthAdjustment(groundTruth, nekoExcludedList, ohmExcludedList)
	postFailures := evaluateCriteria(postTotals, postDims, topN)
	postFailures = appendQ9NonExemptFailures(postFailures, rawTotals, truthAdj)

	rep.Totals = &postTotals
	rep.Dimensions = postDims
	rep.CountryDetail = &postCountry
	rep.TruthAdjustment = truthAdj
	rep.FailureReasons = postFailures
	rep.AllPassed = len(postFailures) == 0

	return rep, nil
}

func clampNonNegative(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func subtractRowsFromDimMap(m map[string]int64, rows []minuteDimRow, field func(minuteDimRow) string) {
	for _, r := range rows {
		k := field(r)
		if k == "" {
			continue
		}
		cur, ok := m[k]
		if !ok {
			continue
		}
		rem := cur - (r.Upload + r.Download)
		if rem <= 0 {
			delete(m, k)
		} else {
			m[k] = rem
		}
	}
}

func compareCountryExcludingDimRows(
	ctx context.Context,
	nekoDB, ohmDB *sql.DB,
	backendID int64,
	instanceID string,
	startKey, endKey string,
	topN int,
	nekoExcluded, ohmExcluded []minuteDimRow,
) (CountryAdjustment, error) {
	rawNeko, err := queryCountryRaw(ctx, nekoDB, "minute_country_stats", "backend_id", backendID, "minute", startKey, endKey)
	if err != nil {
		return CountryAdjustment{}, err
	}
	rawOhm, err := queryCountryRaw(ctx, ohmDB, "minute_country_stats", "instance_id", instanceID, "minute", startKey, endKey)
	if err != nil {
		return CountryAdjustment{}, err
	}

	ohmIPs, err := queryIPCountryBytes(ctx, ohmDB, "minute_dim_stats", "instance_id", instanceID, "minute", startKey, endKey)
	if err != nil {
		return CountryAdjustment{}, err
	}
	nekoIPs, err := queryIPCountryBytes(ctx, nekoDB, "minute_dim_stats", "backend_id", backendID, "minute", startKey, endKey)
	if err != nil {
		return CountryAdjustment{}, err
	}

	deductIPAndCountry := func(
		ipMap map[string]struct {
			country string
			bytes   int64
		},
		rawCountryMap map[string]int64,
		rows []minuteDimRow,
	) {
		for _, r := range rows {
			if r.IP == "" {
				continue
			}
			b := r.Upload + r.Download
			if entry, ok := ipMap[r.IP]; ok {
				rem := entry.bytes - b
				if rem <= 0 {
					delete(ipMap, r.IP)
				} else {
					entry.bytes = rem
					ipMap[r.IP] = entry
				}
				if cur, ok2 := rawCountryMap[entry.country]; ok2 {
					if cur-b <= 0 {
						delete(rawCountryMap, entry.country)
					} else {
						rawCountryMap[entry.country] = cur - b
					}
				}
			}
		}
	}
	deductIPAndCountry(ohmIPs, rawOhm, ohmExcluded)
	deductIPAndCountry(nekoIPs, rawNeko, nekoExcluded)

	rawCmp := compareDimension("country_raw", rawNeko, rawOhm, topN)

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

func evaluateQ9TruthAdjustment(
	gt *GroundTruthReport,
	nekoExcluded, ohmExcluded []minuteDimRow,
) *Q9TruthAdjustment {
	if gt == nil || gt.ValidWindows == 0 {
		return nil
	}

	inValidTruthWindow := func(minuteUTC string) bool {
		for i := range gt.Windows {
			w := &gt.Windows[i]
			if w.Valid && minuteUTC >= w.CaptureStartMinUTC && minuteUTC < w.CaptureEndMinUTC {
				return true
			}
		}
		return false
	}

	var ohmExclUp, ohmExclDown int64
	for _, r := range ohmExcluded {
		if inValidTruthWindow(r.Minute) {
			ohmExclUp += r.Upload
			ohmExclDown += r.Download
		}
	}
	var nekoExclUp, nekoExclDown int64
	for _, r := range nekoExcluded {
		if inValidTruthWindow(r.Minute) {
			nekoExclUp += r.Upload
			nekoExclDown += r.Download
		}
	}

	adjOhmUp := clampNonNegative(gt.OhmUpload - ohmExclUp)
	adjOhmDown := clampNonNegative(gt.OhmDownload - ohmExclDown)
	adjNekoUp := clampNonNegative(gt.NekoUpload - nekoExclUp)
	adjNekoDown := clampNonNegative(gt.NekoDownload - nekoExclDown)

	truthTot := gt.TruthUpload + gt.TruthDownload
	adjOhmCap := ratioPct(adjOhmUp+adjOhmDown, truthTot)
	adjNekoCap := ratioPct(adjNekoUp+adjNekoDown, truthTot)
	deltaPP := round2(adjOhmCap - adjNekoCap)
	capPass := deltaPP >= Q6CaptureFloorDeltaPP

	return &Q9TruthAdjustment{
		ValidWindows:             gt.ValidWindows,
		RawCeilingPass:           gt.AllWindowsWithinCeiling,
		TruthTotalBytes:          truthTot,
		TruthDownload:            gt.TruthDownload,
		OhmExcludedInTruthBytes:  ohmExclUp + ohmExclDown,
		NekoExcludedInTruthBytes: nekoExclUp + nekoExclDown,
		AdjustedOhmCapturePct:    adjOhmCap,
		AdjustedNekoCapturePct:   adjNekoCap,
		AdjustedOhmDownloadPct:   ratioPct(adjOhmDown, gt.TruthDownload),
		AdjustedNekoDownloadPct:  ratioPct(adjNekoDown, gt.TruthDownload),
		AdjustedCaptureDeltaPP:   deltaPP,
		CaptureDeltaPass:         capPass,
		Pass:                     gt.AllWindowsWithinCeiling && capPass,
	}
}

func appendQ9NonExemptFailures(failures []string, rawTotals TotalsComparison, truthAdj *Q9TruthAdjustment) []string {
	if !rawTotals.Upload.Pass {
		failures = append(failures, fmt.Sprintf(
			"non-exempt raw upload diff %+.2f%% (|diff| > %.1f%%)", rawTotals.Upload.RelDiffPct, ThresholdTotalBytesPct,
		))
	}
	if !rawTotals.Connections.Pass {
		failures = append(failures, fmt.Sprintf(
			"non-exempt raw connections diff %+.2f%% (|diff| > %.1f%%)", rawTotals.Connections.RelDiffPct, ThresholdConnectionsPct,
		))
	}
	if truthAdj != nil {
		if !truthAdj.RawCeilingPass {
			failures = append(failures, "non-exempt Q6 ground-truth interior ceiling exceeded (>100.1% on raw data)")
		}
		if !truthAdj.CaptureDeltaPass {
			failures = append(failures, fmt.Sprintf(
				"non-exempt Q6 adjusted capture delta %+.2fpp < %.2fpp (ohm=%.2f%% vs neko=%.2f%%)",
				truthAdj.AdjustedCaptureDeltaPP, Q6CaptureFloorDeltaPP,
				truthAdj.AdjustedOhmCapturePct, truthAdj.AdjustedNekoCapturePct,
			))
		}
	}
	return failures
}

func formatFastFewConnExclusionTextSection(sb *strings.Builder, r *CompareReport) {
	qe := r.FastFewConnExclusion
	if qe == nil {
		return
	}

	statusTag := fmt.Sprintf("APPLIED -> %s", passTag(qe.AllPassed))
	if !qe.Applied {
		statusTag = "INVALID -> FALLBACK TO RAW"
	}
	fmt.Fprintf(sb, "\n8. Fast Few-Connection Event Exclusion (qa.md Q9) [%s]:\n", statusTag)
	fmt.Fprintf(sb, "   rule            : anchor in either DB (1<=conns<=%d and dn/conns>=10 MiB) + contiguous 0/0-conn continuation mins; exclude iff |Σohm_dn - Σneko_dn|>=5 MiB; <=%d events/24h (win max %d), excluded_dn<=%.1f%%\n",
		qe.MaxConnections, qe.MaxEventsPer24h, qe.MaxEventsForWindow, qe.MaxExcludedDownloadSharePct)
	fmt.Fprintf(sb, "   matching        : %s\n", qe.MatchingStrategy)
	fmt.Fprintf(sb, "   events summary  : detected=%d  excluded=%d (max_24h=%d, minute_keys=%d, ohm_rows=%d, neko_rows=%d)  not_excluded=%d\n",
		qe.DetectedEventCount, qe.ExcludedEventCount, qe.MaxEventsInAny24h, qe.ExcludedMinuteKeyCount,
		qe.OhmExcludedRowCount, qe.NekoExcludedRowCount, qe.SkippedEventCount)
	fmt.Fprintf(sb, "   excluded bytes  : ohm_dn=%d B (%.2f%% of %d B; total=%d B) | neko_dn=%d B (%.2f%% of %d B; total=%d B)\n",
		qe.OhmExcludedDownload, qe.OhmExcludedDownloadSharePct, qe.OhmWindowDownload, qe.OhmExcludedBytes,
		qe.NekoExcludedDownload, qe.NekoExcludedDownloadSharePct, qe.NekoWindowDownload, qe.NekoExcludedBytes)

	if len(qe.ConstraintViolations) > 0 {
		fmt.Fprintf(sb, "   Constraint Violations (exclusion invalid, raw verdict used):\n")
		for _, v := range qe.ConstraintViolations {
			fmt.Fprintf(sb, "     - %s\n", v)
		}
	}

	if len(qe.Events) > 0 {
		fmt.Fprintf(sb, "   Detected Anchor Events (%d total; excluded=%d, skipped=%d):\n",
			len(qe.Events), qe.ExcludedEventCount, qe.SkippedEventCount)
		for _, ev := range qe.Events {
			tag := "SKIPPED"
			if ev.Excluded {
				tag = "EXCLUDED"
			}
			span := ev.StartLocal
			if ev.EndLocal != ev.StartLocal {
				span = fmt.Sprintf("%s -> %s (%dm)", ev.StartLocal, ev.EndLocal, ev.MinuteCount)
			}
			fmt.Fprintf(sb, "     [%s] %s | key=(%s, %s) | ohm_dn=%d (c=%d) neko_dn=%d (c=%d) dn_diff=%+d | %s\n",
				tag, span, ev.Domain, ev.SourceIP,
				ev.OhmDownload, ev.OhmConns, ev.NekoDownload, ev.NekoConns, ev.DownloadDiff, ev.Reason)
			for _, m := range ev.Minutes {
				roleTag := m.Role
				if m.AnchorSides != "" {
					roleTag = fmt.Sprintf("anchor:%s", m.AnchorSides)
				}
				truthNote := ""
				if m.TruthWindow != nil {
					tw := m.TruthWindow
					if !tw.Valid {
						truthNote = fmt.Sprintf(" | truth[%s->%s]: INVALID (%s)", tw.StartLocal, tw.EndLocal, tw.InvalidReason)
					} else {
						truthNote = fmt.Sprintf(" | truth[%s->%s]: cap ohm=%.2f%% (dn=%.2f%%) neko=%.2f%% (dn=%.2f%%)",
							tw.StartLocal, tw.EndLocal,
							tw.OhmTotalCapturePct, tw.OhmDownloadCapturePct,
							tw.NekoTotalCapturePct, tw.NekoDownloadCapturePct)
					}
				}
				fmt.Fprintf(sb, "       - %s [%s] : ohm_dn=%d (up=%d c=%d) neko_dn=%d (up=%d c=%d) dn_diff=%+d%s\n",
					m.MinuteLocal, roleTag,
					m.OhmDownload, m.OhmUpload, m.OhmConns,
					m.NekoDownload, m.NekoUpload, m.NekoConns,
					m.DownloadDiff, truthNote)
			}
		}
	}

	fmt.Fprintf(sb, "   Non-Exempt Checks: raw_upload=%s  raw_connections=%s",
		passTag(qe.RawUploadPass), passTag(qe.RawConnectionsPass))
	if qe.TruthAdjustment != nil {
		ta := qe.TruthAdjustment
		fmt.Fprintf(sb, "  q6_raw_ceiling=%s  q6_adj_capture_delta=%+.2fpp (ohm=%.2f%% vs neko=%.2f%%, >=-0.50pp) [%s]",
			passTag(ta.RawCeilingPass), ta.AdjustedCaptureDeltaPP,
			ta.AdjustedOhmCapturePct, ta.AdjustedNekoCapturePct, passTag(ta.CaptureDeltaPass))
	}
	fmt.Fprintf(sb, "\n")

	if qe.Totals != nil {
		label := "Post-Q9 Totals"
		if !qe.Applied {
			label = "Post-Q9 Totals (reference only — exclusion INVALID)"
		}
		fmt.Fprintf(sb, "   %s:\n", label)
		fmt.Fprintf(sb, "     Upload      : neko=%d  ohmynet=%d  diff=%+.2f%% (<=%.1f%%) [%s]\n",
			qe.Totals.Upload.Neko, qe.Totals.Upload.Ohmynet, qe.Totals.Upload.RelDiffPct, qe.Totals.Upload.Threshold, passTag(qe.Totals.Upload.Pass))
		fmt.Fprintf(sb, "     Download    : neko=%d  ohmynet=%d  diff=%+.2f%% (<=%.1f%%) [%s]\n",
			qe.Totals.Download.Neko, qe.Totals.Download.Ohmynet, qe.Totals.Download.RelDiffPct, qe.Totals.Download.Threshold, passTag(qe.Totals.Download.Pass))
		fmt.Fprintf(sb, "     Total Bytes : neko=%d  ohmynet=%d  diff=%+.2f%%\n",
			qe.Totals.TotalBytes.Neko, qe.Totals.TotalBytes.Ohmynet, qe.Totals.TotalBytes.RelDiffPct)
		fmt.Fprintf(sb, "     Connections : neko=%d  ohmynet=%d  diff=%+.2f%% (<=%.1f%%) [%s]\n",
			qe.Totals.Connections.Neko, qe.Totals.Connections.Ohmynet, qe.Totals.Connections.RelDiffPct, qe.Totals.Connections.Threshold, passTag(qe.Totals.Connections.Pass))
	}

	if len(qe.Dimensions) > 0 {
		fmt.Fprintf(sb, "   Post-Q9 Dimensions (Top %d, overlap >=%.1f%%, major item >=1%% share diff <=%.1f%%):\n",
			r.TopN, ThresholdTopOverlapPct, ThresholdMajorItemPct)
		for _, dimName := range []string{"domain", "ip", "chain", "rule", "source_ip", "country"} {
			dc := qe.Dimensions[dimName]
			fmt.Fprintf(sb, "     %-10s overlap=%d/%d (%.2f%%)  major_items=%d (failed=%d)  [%s]\n",
				dimName, dc.OverlapCount, maxInt(dc.NekoTopCount, dc.OhmTopCount), dc.OverlapPct, dc.MajorItemCount, dc.MajorFailCount, passTag(dc.Pass))
		}
	}

	if qe.CountryDetail != nil {
		cd := qe.CountryDetail
		fmt.Fprintf(sb, "   Post-Q9 Country Unknown-IP Adjustment:\n")
		fmt.Fprintf(sb, "     ohmynet Unknown-country share : %.2f%% (%d / %d bytes, %d unique IPs)\n",
			cd.OhmUnknownSharePct, cd.OhmUnknownBytes, cd.OhmTotalIPBytes, cd.ExcludedIPCount)
		fmt.Fprintf(sb, "     neko excluded share           : %.2f%% (%d / %d bytes)\n",
			cd.NekoExcludedSharePct, cd.NekoExcludedBytes, cd.NekoTotalIPBytes)
		fmt.Fprintf(sb, "     raw country overlap=%.2f%% (major_fail=%d) -> adjusted overlap=%.2f%% (major_fail=%d)\n",
			cd.RawCountryComparison.OverlapPct, cd.RawCountryComparison.MajorFailCount,
			cd.AdjustedCountryCompare.OverlapPct, cd.AdjustedCountryCompare.MajorFailCount)
	}
}
