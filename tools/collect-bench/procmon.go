package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// linuxUserHZ 为 Linux x86_64/arm64 标准用户态时钟节拍（getconf CLK_TCK = 100）。
	linuxUserHZ = 100.0
)

// ProcCPUSnapshot 记录某时刻从 /proc/<pid>/stat 只读读取的进程用户态+内核态时钟节拍。
type ProcCPUSnapshot struct {
	At         time.Time
	TotalTicks uint64
}

// ReadProcCPUSnapshot 从 /proc/<pid>/stat 只读读取进程 CPU 累计节拍（utime + stime）。
// 不调用任何外部命令、不进入容器。
func ReadProcCPUSnapshot(statPath string, now time.Time) (ProcCPUSnapshot, error) {
	raw, err := os.ReadFile(statPath)
	if err != nil {
		return ProcCPUSnapshot{}, err
	}
	ticks, err := ParseProcStatTicks(string(raw))
	if err != nil {
		return ProcCPUSnapshot{}, err
	}
	return ProcCPUSnapshot{At: now, TotalTicks: ticks}, nil
}

// ParseProcStatTicks 解析 /proc/<pid>/stat 中的 utime（第 14 列）与 stime（第 15 列）之和。
// 先定位最后一个 ')' 跳过含空格或括号的 comm 字段，保证解析不受进程名干扰。
func ParseProcStatTicks(content string) (uint64, error) {
	idx := strings.LastIndexByte(content, ')')
	if idx < 0 || idx+2 >= len(content) {
		return 0, fmt.Errorf("malformed /proc/stat line")
	}
	fields := strings.Fields(content[idx+1:])
	// fields[0] = state (第 3 列), ..., fields[11] = utime (第 14 列), fields[12] = stime (第 15 列)
	if len(fields) < 13 {
		return 0, fmt.Errorf("malformed /proc/stat fields: got %d", len(fields))
	}
	utime, err := strconv.ParseUint(fields[11], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse utime: %w", err)
	}
	stime, err := strconv.ParseUint(fields[12], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse stime: %w", err)
	}
	return utime + stime, nil
}

// ComputeCPUPercent 计算两次采样之间的单核 CPU 占用百分比（100.0 = 占满 1 个逻辑核）。
func ComputeCPUPercent(prev, cur ProcCPUSnapshot, clkTck float64) (float64, bool) {
	if clkTck <= 0 {
		clkTck = linuxUserHZ
	}
	elapsed := cur.At.Sub(prev.At).Seconds()
	if elapsed <= 0 || cur.TotalTicks < prev.TotalTicks {
		return 0, false
	}
	deltaSec := float64(cur.TotalTicks-prev.TotalTicks) / clkTck
	return (deltaSec / elapsed) * 100.0, true
}

// ReadSelfRSSKiB 从 /proc/self/status 只读读取当前进程 VmRSS（KiB）。
func ReadSelfRSSKiB(statusPath string) (int64, error) {
	if statusPath == "" {
		statusPath = "/proc/self/status"
	}
	raw, err := os.ReadFile(statusPath)
	if err != nil {
		return 0, err
	}
	return ParseVmRSSKiB(string(raw))
}

// ParseVmRSSKiB 解析 /proc/<pid>/status 中的 VmRSS 数值（KiB）。
func ParseVmRSSKiB(content string) (int64, error) {
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, err := strconv.ParseInt(fields[1], 10, 64)
				if err != nil {
					return 0, err
				}
				return v, nil
			}
		}
	}
	return 0, fmt.Errorf("VmRSS not found in proc status")
}

// CPUSample 为滑动窗口中的单次 CPU 采样点。
type CPUSample struct {
	At  time.Time
	Pct float64
}

// StopConditionConfig 配置 E1 安全停止条件：
//   - mihomo CPU 的 5 分钟移动平均高于基线 ThresholdPP（默认 20 个百分点，按单核计）立即停止；
//   - /connections WS 连续错误达到 MaxConsecutiveWSErrors（默认 3 次）立即停止。
type StopConditionConfig struct {
	BaselineCPUPct         float64
	ThresholdPP            float64
	CPUWindow              time.Duration
	MinWindowSpan          time.Duration
	MaxConsecutiveWSErrors int
}

// StopMonitor 评估运行期安全停止条件（纯内存状态机，便于单测）。
type StopMonitor struct {
	cfg            StopConditionConfig
	cpuSamples     []CPUSample
	consecWSErrors int
}

// NewStopMonitor 创建 E1 停止条件监控器。
func NewStopMonitor(cfg StopConditionConfig) *StopMonitor {
	if cfg.ThresholdPP <= 0 {
		cfg.ThresholdPP = 20.0
	}
	if cfg.CPUWindow <= 0 {
		cfg.CPUWindow = 5 * time.Minute
	}
	if cfg.MinWindowSpan <= 0 {
		cfg.MinWindowSpan = cfg.CPUWindow - 10*time.Second
		if cfg.MinWindowSpan < 0 {
			cfg.MinWindowSpan = 0
		}
	}
	if cfg.MaxConsecutiveWSErrors <= 0 {
		cfg.MaxConsecutiveWSErrors = 3
	}
	return &StopMonitor{cfg: cfg}
}

// AddCPUSample 追加 mihomo CPU 采样，返回是否触发停止条件、当前窗口均值与原因。
func (m *StopMonitor) AddCPUSample(at time.Time, pct float64) (stopped bool, rollingAvg float64, reason string) {
	m.cpuSamples = append(m.cpuSamples, CPUSample{At: at, Pct: pct})
	cutoff := at.Add(-m.cfg.CPUWindow)
	trim := 0
	for trim < len(m.cpuSamples) && m.cpuSamples[trim].At.Before(cutoff) {
		trim++
	}
	if trim > 0 {
		m.cpuSamples = append([]CPUSample(nil), m.cpuSamples[trim:]...)
	}
	var sum float64
	for _, s := range m.cpuSamples {
		sum += s.Pct
	}
	rollingAvg = sum / float64(len(m.cpuSamples))

	span := m.cpuSamples[len(m.cpuSamples)-1].At.Sub(m.cpuSamples[0].At)
	if len(m.cpuSamples) >= 2 && span >= m.cfg.MinWindowSpan {
		delta := rollingAvg - m.cfg.BaselineCPUPct
		if delta > m.cfg.ThresholdPP {
			return true, rollingAvg, fmt.Sprintf(
				"mihomo 5m avg CPU %.2f%% exceeded baseline %.2f%% by %.2fpp (> %.1fpp threshold)",
				rollingAvg, m.cfg.BaselineCPUPct, delta, m.cfg.ThresholdPP,
			)
		}
	}
	return false, rollingAvg, ""
}

// RecordWSError 记录一次 /connections WebSocket 错误或异常断线；连续达到阈值立即触发停止。
func (m *StopMonitor) RecordWSError(detail string) (stopped bool, reason string) {
	m.consecWSErrors++
	if m.consecWSErrors >= m.cfg.MaxConsecutiveWSErrors {
		return true, fmt.Sprintf(
			"mihomo /connections WS failed %d consecutive times (last: %s)",
			m.consecWSErrors, detail,
		)
	}
	return false, ""
}

// RecordWSOK 在成功收到正常快照帧后清零连续错误计数。
func (m *StopMonitor) RecordWSOK() {
	m.consecWSErrors = 0
}
