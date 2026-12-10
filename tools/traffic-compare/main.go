package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	var (
		nekoPath                 string
		ohmPath                  string
		totalsJSONLPath          string
		backendID                int64
		instanceID               string
		dateStr                  string
		startStr                 string
		endStr                   string
		tzName                   string
		topN                     int
		tableMode                string
		excludeBurstMinutes      bool
		excludeFastFewConnEvents bool
		outJSON                  string
		outText                  string
	)

	flag.StringVar(&nekoPath, "neko", "", "path to a COPIED neko-master stats.db file (never the live file)")
	flag.StringVar(&ohmPath, "ohmynet", "", "path to ohmynet traffic.db")
	flag.StringVar(&totalsJSONLPath, "totals-jsonl", "", "optional path to mihomo-totals.jsonl ground-truth samples (qa.md Q6)")
	flag.Int64Var(&backendID, "backend-id", 0, "neko-master backend_id (0 = auto-detect from backend_configs)")
	flag.StringVar(&instanceID, "instance", "", "ohmynet instance_id (empty = auto-detect)")
	flag.StringVar(&dateStr, "date", "", "full local day YYYY-MM-DD in --tz (mutually exclusive with --start/--end)")
	flag.StringVar(&startStr, "start", "", "window start (RFC3339 or YYYY-MM-DD HH:MM:SS in --tz)")
	flag.StringVar(&endStr, "end", "", "window end (RFC3339 or YYYY-MM-DD HH:MM:SS in --tz)")
	flag.StringVar(&tzName, "tz", "Asia/Shanghai", "IANA timezone for slicing daily/hourly windows")
	flag.IntVar(&topN, "top", 50, "Top N items per dimension")
	flag.StringVar(&tableMode, "table", "auto", "fact table granularity: auto | minute | hourly")
	flag.BoolVar(&excludeBurstMinutes, "exclude-burst-minutes", false, "exclude burst minutes where |ohmynet - neko| total bytes >= 5 MiB (<=10/24h, <=5% bytes) and re-evaluate totals & all dimensions (qa.md Q7)")
	flag.BoolVar(&excludeFastFewConnEvents, "exclude-fast-few-conn-events", false, "exclude fast few-connection events (anchor 1<=conns<=5 & dn/conns>=10 MiB in either DB + contiguous 0/0-conn continuations, |Σohm_dn - Σneko_dn|>=5 MiB; <=10 events/24h, <=20% download) and re-evaluate totals & all dimensions (qa.md Q9)")
	flag.StringVar(&outJSON, "out-json", "", "optional path to write JSON report")
	flag.StringVar(&outText, "out-text", "", "optional path to write text summary")
	flag.Parse()

	if strings.TrimSpace(nekoPath) == "" || strings.TrimSpace(ohmPath) == "" {
		fmt.Fprintln(os.Stderr, "error: --neko and --ohmynet are required")
		os.Exit(2)
	}

	loc, err := time.LoadLocation(tzName)
	if err != nil {
		if tzName == "Asia/Shanghai" {
			loc = time.FixedZone("CST", 8*3600)
		} else {
			fmt.Fprintf(os.Stderr, "error: invalid timezone %q: %v\n", tzName, err)
			os.Exit(2)
		}
	}

	startUTC, endUTC, err := resolveWindow(dateStr, startStr, endStr, loc)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	report, err := RunCompare(ctx, CompareOptions{
		NekoDBPath:               nekoPath,
		OhmynetDBPath:            ohmPath,
		TotalsJSONLPath:          totalsJSONLPath,
		BackendID:                backendID,
		InstanceID:               instanceID,
		StartUTC:                 startUTC,
		EndUTC:                   endUTC,
		Location:                 loc,
		TopN:                     topN,
		TableMode:                tableMode,
		ExcludeBurstMinutes:      excludeBurstMinutes,
		ExcludeFastFewConnEvents: excludeFastFewConnEvents,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	summary := report.FormatTextSummary()
	fmt.Print(summary)

	if outText != "" {
		if err := writeFileSafe(outText, []byte(summary)); err != nil {
			fmt.Fprintf(os.Stderr, "error writing text report: %v\n", err)
			os.Exit(1)
		}
	}
	if outJSON != "" {
		raw, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error encoding JSON report: %v\n", err)
			os.Exit(1)
		}
		if err := writeFileSafe(outJSON, append(raw, '\n')); err != nil {
			fmt.Fprintf(os.Stderr, "error writing JSON report: %v\n", err)
			os.Exit(1)
		}
	}
}

func resolveWindow(dateStr, startStr, endStr string, loc *time.Location) (time.Time, time.Time, error) {
	dateStr = strings.TrimSpace(dateStr)
	startStr = strings.TrimSpace(startStr)
	endStr = strings.TrimSpace(endStr)

	if dateStr != "" {
		if startStr != "" || endStr != "" {
			return time.Time{}, time.Time{}, fmt.Errorf("--date cannot be combined with --start/--end")
		}
		d, err := time.ParseInLocation("2006-01-02", dateStr, loc)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid --date %q (expected YYYY-MM-DD): %w", dateStr, err)
		}
		return d.UTC(), d.AddDate(0, 0, 1).UTC(), nil
	}

	if startStr == "" || endStr == "" {
		return time.Time{}, time.Time{}, fmt.Errorf("provide either --date YYYY-MM-DD or both --start and --end")
	}
	st, err := parseFlexibleTime(startStr, loc)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("invalid --start %q: %w", startStr, err)
	}
	et, err := parseFlexibleTime(endStr, loc)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("invalid --end %q: %w", endStr, err)
	}
	return st.UTC(), et.UTC(), nil
}

func parseFlexibleTime(raw string, loc *time.Location) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t, nil
		}
	}
	for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02 15:04", "2006-01-02T15:04"} {
		if t, err := time.ParseInLocation(layout, raw, loc); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized timestamp format")
}

func writeFileSafe(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o600)
}
