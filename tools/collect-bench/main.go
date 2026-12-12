package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/coder/websocket"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: collect-bench <run|analyze> [flags]\n")
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]
	var err error
	switch sub {
	case "run":
		err = cmdRun(args)
	case "analyze":
		err = cmdAnalyze(args)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected run or analyze)\n", sub)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "collect-bench %s error: %v\n", sub, err)
		os.Exit(1)
	}
}

func parseIntervalsCSV(raw string) ([]int, error) {
	parts := strings.Split(raw, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s == "" {
			continue
		}
		v, err := strconv.Atoi(s)
		if err != nil || v < minIntervalMS || v > maxIntervalMS {
			return nil, fmt.Errorf("invalid interval %q (must be integer in [%d, %d])", s, minIntervalMS, maxIntervalMS)
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one interval must be provided")
	}
	return out, nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	controllerURL := fs.String("controller", "http://127.0.0.1:9090", "mihomo read-only controller base URL")
	mihomoPID := fs.Int("mihomo-pid", 0, "mihomo PID for read-only /proc/<pid>/stat CPU monitoring")
	outDir := fs.String("out-dir", "", "output directory for anonymous count-only JSONL and meta.json")
	baselineDur := fs.Duration("baseline-duration", 10*time.Minute, "baseline CPU observation duration before WS subscription")
	tierDur := fs.Duration("tier-duration", 2*time.Hour, "duration per sampling interval tier")
	intervalsCSV := fs.String("intervals", "1000,500,250", "comma-separated /connections interval values in ms")
	cpuStopPP := fs.Float64("cpu-stop-pp", 20.0, "stop tier if 5m avg mihomo CPU exceeds baseline by this many single-core percentage points")
	cpuWindow := fs.Duration("cpu-window", 5*time.Minute, "rolling window for mihomo CPU stop condition")
	procSampleEvery := fs.Duration("proc-sample-every", 5*time.Second, "interval for /proc/<pid>/stat sampling")
	// 严格不提供 --secret 参数：仅从环境变量 MIHOMO_SECRET 读取（M6d §1 E1）。

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*outDir) == "" {
		return errors.New("--out-dir is required")
	}
	intervals, err := parseIntervalsCSV(*intervalsCSV)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return fmt.Errorf("mkdir out-dir: %w", err)
	}

	secret := os.Getenv(envMihomoSecret)
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	client, err := NewReadOnlyBenchClient(*controllerURL, secret, netx.NewManager(netx.Config{}))
	if err != nil {
		return err
	}

	ctx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	ver, err := client.GetVersion(ctx)
	if err != nil {
		return fmt.Errorf("GET /version failed: %w", err)
	}
	logger.Info("connected to mihomo controller (read-only)",
		"version", ver.Version,
		"meta", ver.Meta,
		"intervals_ms", intervals,
		"baseline_duration", baselineDur.String(),
		"tier_duration", tierDur.String(),
		"mihomo_pid", *mihomoPID,
	)

	meta := RunMeta{
		MihomoVersion: ver.Version,
		MihomoMeta:    ver.Meta,
		StartedAtUTC:  time.Now().UTC().Format(time.RFC3339),
		CPUStopPP:     *cpuStopPP,
		Tiers:         make([]TierMeta, 0, len(intervals)),
	}
	if err := writeMetaJSON(*outDir, meta); err != nil {
		return err
	}

	// 1. 10 分钟基线期：仅只读 /proc/<pid>/stat，不对 mihomo 发起任何 WS 订阅。
	mihomoStatPath := ""
	if *mihomoPID > 0 {
		mihomoStatPath = fmt.Sprintf("/proc/%d/stat", *mihomoPID)
	}
	meta.BaselineStart = time.Now().UTC().Format(time.RFC3339)
	if *baselineDur > 0 && mihomoStatPath != "" {
		logger.Info("starting mihomo CPU baseline phase", "duration", baselineDur.String(), "stat_path", mihomoStatPath)
		samples, err := collectBaselineCPU(ctx, mihomoStatPath, *baselineDur, *procSampleEvery, filepath.Join(*outDir, "baseline.jsonl"))
		if err != nil && !errors.Is(err, context.Canceled) {
			return fmt.Errorf("baseline CPU collection: %w", err)
		}
		pct := ComputePercentiles(samples)
		meta.BaselineCPUMean = pct.Mean
		meta.BaselineCPUP95 = pct.P95
		meta.BaselineCPUMax = pct.Max
		meta.BaselineSamples = pct.Count
		logger.Info("baseline CPU complete",
			"samples", pct.Count,
			"mean_pct", pct.Mean,
			"p95_pct", pct.P95,
			"max_pct", pct.Max,
		)
	}
	meta.BaselineEnd = time.Now().UTC().Format(time.RFC3339)
	if err := writeMetaJSON(*outDir, meta); err != nil {
		return err
	}

	// 2. 依次运行各档（1000 / 500 / 250 ms），任一档触发停止条件立即中止，不再尝试更短间隔。
	for idx, intervalMS := range intervals {
		if ctx.Err() != nil {
			break
		}
		if idx > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
			}
			if ctx.Err() != nil {
				break
			}
		}

		dataName := fmt.Sprintf("tier-%dms.jsonl", intervalMS)
		dataPath := filepath.Join(*outDir, dataName)
		logger.Info("starting E1 tier", "interval_ms", intervalMS, "duration", tierDur.String(), "out", dataName)

		tm, err := runSingleTier(ctx, tierRunConfig{
			Client:          client,
			IntervalMS:      intervalMS,
			Duration:        *tierDur,
			MihomoStatPath:  mihomoStatPath,
			BaselineCPU:     meta.BaselineCPUMean,
			CPUStopPP:       *cpuStopPP,
			CPUWindow:       *cpuWindow,
			ProcSampleEvery: *procSampleEvery,
			DataPath:        dataPath,
			DataFileName:    dataName,
			Secret:          secret,
			Logger:          logger,
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			logger.Error("tier exited with error", "interval_ms", intervalMS, "error", RedactSecret(err.Error(), secret))
		}
		meta.Tiers = append(meta.Tiers, tm)
		if wErr := writeMetaJSON(*outDir, meta); wErr != nil {
			return wErr
		}
		logger.Info("finished E1 tier",
			"interval_ms", intervalMS,
			"minutes_logged", tm.MinutesLogged,
			"stopped_early", tm.StoppedEarly,
			"stop_reason", tm.StopReason,
		)
		if tm.StoppedEarly {
			logger.Warn("stop condition triggered; halting remaining shorter tiers per M6d E1 rule",
				"interval_ms", intervalMS, "reason", tm.StopReason)
			break
		}
	}

	meta.EndedAtUTC = time.Now().UTC().Format(time.RFC3339)
	return writeMetaJSON(*outDir, meta)
}

type baselineSampleRecord struct {
	TSUTC        string  `json:"ts_utc"`
	MihomoCPUPct float64 `json:"mihomo_cpu_pct"`
}

func collectBaselineCPU(ctx context.Context, statPath string, dur, every time.Duration, outPath string) ([]float64, error) {
	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	bCtx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()

	prev, err := ReadProcCPUSnapshot(statPath, time.Now().UTC())
	if err != nil {
		return nil, err
	}

	var samples []float64
	ticker := time.NewTicker(every)
	defer ticker.Stop()

	for {
		select {
		case <-bCtx.Done():
			return samples, ctx.Err()
		case <-ticker.C:
			cur, rErr := ReadProcCPUSnapshot(statPath, time.Now().UTC())
			if rErr != nil {
				continue
			}
			if pct, ok := ComputeCPUPercent(prev, cur, linuxUserHZ); ok {
				samples = append(samples, pct)
				rec := baselineSampleRecord{
					TSUTC:        cur.At.Format(time.RFC3339),
					MihomoCPUPct: pct,
				}
				if raw, mErr := json.Marshal(rec); mErr == nil {
					_, _ = f.Write(append(raw, '\n'))
				}
			}
			prev = cur
		}
	}
}

type tierRunConfig struct {
	Client          *ReadOnlyBenchClient
	IntervalMS      int
	Duration        time.Duration
	MihomoStatPath  string
	BaselineCPU     float64
	CPUStopPP       float64
	CPUWindow       time.Duration
	ProcSampleEvery time.Duration
	DataPath        string
	DataFileName    string
	Secret          string
	Logger          *slog.Logger
}

func runSingleTier(parentCtx context.Context, cfg tierRunConfig) (TierMeta, error) {
	started := time.Now().UTC()
	tm := TierMeta{
		IntervalMS:   cfg.IntervalMS,
		StartedAtUTC: started.Format(time.RFC3339),
		DataFile:     cfg.DataFileName,
	}

	outFile, err := os.OpenFile(cfg.DataPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return tm, err
	}
	defer func() { _ = outFile.Close() }()

	tierCtx, cancelTier := context.WithTimeout(parentCtx, cfg.Duration)
	defer cancelTier()

	engine := NewBenchEngine(cfg.IntervalMS, started)
	monitor := NewStopMonitor(StopConditionConfig{
		BaselineCPUPct:         cfg.BaselineCPU,
		ThresholdPP:            cfg.CPUStopPP,
		CPUWindow:              cfg.CPUWindow,
		MaxConsecutiveWSErrors: 3,
	})

	var (
		stopMu     sync.Mutex
		stopReason string
	)
	triggerStop := func(reason string) {
		stopMu.Lock()
		if stopReason == "" {
			stopReason = RedactSecret(reason, cfg.Secret)
		}
		stopMu.Unlock()
		cancelTier()
	}

	var wg sync.WaitGroup

	// Goroutine 1: 订阅 /connections?interval=<ms>
	wg.Add(1)
	go func() {
		defer wg.Done()
		for tierCtx.Err() == nil {
			conn, err := cfg.Client.DialConnections(tierCtx, cfg.IntervalMS)
			if err != nil {
				if tierCtx.Err() != nil {
					return
				}
				if stopped, reason := monitor.RecordWSError(RedactSecret(err.Error(), cfg.Secret)); stopped {
					triggerStop(reason)
					return
				}
				select {
				case <-tierCtx.Done():
					return
				case <-time.After(2 * time.Second):
				}
				continue
			}

			for tierCtx.Err() == nil {
				msgType, raw, rErr := conn.Read(tierCtx)
				if rErr != nil {
					_ = conn.Close(websocket.StatusNormalClosure, "")
					if tierCtx.Err() != nil {
						return
					}
					if stopped, reason := monitor.RecordWSError(RedactSecret(rErr.Error(), cfg.Secret)); stopped {
						triggerStop(reason)
						return
					}
					select {
					case <-tierCtx.Done():
						return
					case <-time.After(2 * time.Second):
					}
					break
				}
				if msgType != websocket.MessageText && msgType != websocket.MessageBinary {
					continue
				}
				var snap mihomo.ConnectionsData
				if uErr := json.Unmarshal(raw, &snap); uErr != nil {
					continue
				}
				monitor.RecordWSOK()
				engine.IngestConnectionsSnapshot(time.Now().UTC(), len(raw), &snap)
			}
		}
	}()

	// Goroutine 2: 订阅 /traffic 作为辅助速率参照（断线仅静默重连，不影响停止条件主判定）
	wg.Add(1)
	go func() {
		defer wg.Done()
		for tierCtx.Err() == nil {
			conn, err := cfg.Client.DialTraffic(tierCtx)
			if err != nil {
				if tierCtx.Err() != nil {
					return
				}
				select {
				case <-tierCtx.Done():
					return
				case <-time.After(3 * time.Second):
				}
				continue
			}
			for tierCtx.Err() == nil {
				_, raw, rErr := conn.Read(tierCtx)
				if rErr != nil {
					_ = conn.Close(websocket.StatusNormalClosure, "")
					if tierCtx.Err() != nil {
						return
					}
					select {
					case <-tierCtx.Done():
						return
					case <-time.After(3 * time.Second):
					}
					break
				}
				var tick TrafficTick
				if err := json.Unmarshal(raw, &tick); err == nil {
					engine.IngestTrafficTick(time.Now().UTC(), tick)
				}
			}
		}
	}()

	// Goroutine 3: 只读 /proc/<pid>/stat 与 /proc/self/* 资源采样与停止条件检查 + 定期落盘已完成分钟
	var writeMu sync.Mutex
	minutesWritten := 0
	writeRecords := func(recs []MinuteRecord) {
		if len(recs) == 0 {
			return
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		for _, r := range recs {
			raw, mErr := json.Marshal(r)
			if mErr != nil {
				continue
			}
			if _, wErr := outFile.Write(append(raw, '\n')); wErr == nil {
				minutesWritten++
			}
		}
		_ = outFile.Sync()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		var prevMihomo, prevSelf ProcCPUSnapshot
		hasPrevMihomo := false
		hasPrevSelf := false
		if cfg.MihomoStatPath != "" {
			if s, err := ReadProcCPUSnapshot(cfg.MihomoStatPath, time.Now().UTC()); err == nil {
				prevMihomo = s
				hasPrevMihomo = true
			}
		}
		if s, err := ReadProcCPUSnapshot("/proc/self/stat", time.Now().UTC()); err == nil {
			prevSelf = s
			hasPrevSelf = true
		}

		procTicker := time.NewTicker(cfg.ProcSampleEvery)
		defer procTicker.Stop()
		flushTicker := time.NewTicker(10 * time.Second)
		defer flushTicker.Stop()

		for {
			select {
			case <-tierCtx.Done():
				return
			case <-procTicker.C:
				now := time.Now().UTC()
				var mPct, bPct float64
				hasM, hasB := false, false
				if cfg.MihomoStatPath != "" {
					if cur, err := ReadProcCPUSnapshot(cfg.MihomoStatPath, now); err == nil {
						if hasPrevMihomo {
							if pct, ok := ComputeCPUPercent(prevMihomo, cur, linuxUserHZ); ok {
								mPct = pct
								hasM = true
							}
						}
						prevMihomo = cur
						hasPrevMihomo = true
					}
				}
				if cur, err := ReadProcCPUSnapshot("/proc/self/stat", now); err == nil {
					if hasPrevSelf {
						if pct, ok := ComputeCPUPercent(prevSelf, cur, linuxUserHZ); ok {
							bPct = pct
							hasB = true
						}
					}
					prevSelf = cur
					hasPrevSelf = true
				}
				rssKiB, _ := ReadSelfRSSKiB("/proc/self/status")
				engine.IngestResourceSample(now, mPct, hasM, bPct, hasB, rssKiB)

				if hasM {
					if stopped, _, reason := monitor.AddCPUSample(now, mPct); stopped {
						triggerStop(reason)
						return
					}
				}
			case <-flushTicker.C:
				writeRecords(engine.DrainCompletedMinutes(time.Now().UTC()))
			}
		}
	}()

	wg.Wait()
	writeRecords(engine.DrainAllMinutes())

	tm.EndedAtUTC = time.Now().UTC().Format(time.RFC3339)
	tm.MinutesLogged = minutesWritten
	stopMu.Lock()
	if stopReason != "" {
		tm.StoppedEarly = true
		tm.StopReason = stopReason
	}
	stopMu.Unlock()
	return tm, nil
}

func writeMetaJSON(outDir string, meta RunMeta) error {
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := filepath.Join(outDir, "meta.json.tmp")
	dst := filepath.Join(outDir, "meta.json")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func cmdAnalyze(args []string) error {
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "directory containing meta.json and tier-*.jsonl")
	compareDB := fs.String("compare-db", "", "optional path to read-only snapshot copy of 18790 traffic.db")
	outJSON := fs.String("out-json", "", "optional output JSON file path (stdout if empty)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*dataDir) == "" {
		return errors.New("--data-dir is required")
	}

	report, err := RunAnalyze(*dataDir, *compareDB)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	if strings.TrimSpace(*outJSON) != "" {
		if err := os.WriteFile(*outJSON, raw, 0o600); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "wrote analysis report to %s\n", *outJSON)
		return nil
	}
	_, err = io.Copy(os.Stdout, strings.NewReader(string(raw)))
	return err
}
