package update

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
)

const (
	// DefaultDataDir 为 systemd 原生部署下的数据根目录（M8 §3.4 / §5.1）。
	DefaultDataDir = "/var/lib/ohmynet"
	// DefaultBinPath 为 systemd 原生部署下的二进制安装路径。
	DefaultBinPath = "/usr/local/bin/ohmynet"
	// DefaultEnvFile 为 systemd 原生部署下的环境配置文件路径。
	DefaultEnvFile = "/etc/ohmynet/ohmynet.env"

	// StatusFileName 为自更新状态文件名，供 Web 只读展示。
	StatusFileName = "update-status.json"
	// PendingAuditFileName 为待服务重启后补写进 audit_logs 的更新记录文件。
	PendingAuditFileName = "update-audit-pending.json"
	// LockFileName 为防止并发执行 update apply 的进程锁文件。
	LockFileName = ".update.lock"
	// SnapshotsDirName 为升级前数据快照目录名。
	SnapshotsDirName = "snapshots"
	// MaxRetainedSnapshots 为最多保留的升级前快照份数（M8 §5.4）。
	MaxRetainedSnapshots = 2

	DeploymentSystemd   = "systemd"
	DeploymentContainer = "container"
	DeploymentUnknown   = "unknown"

	PolicyOff   = "off"
	PolicyCheck = "check"
	PolicyAuto  = "auto"

	ApplyResultOK         = "ok"
	ApplyResultRolledBack = "rolled_back"
	ApplyResultError      = "error"
)

// StatusFile 持久化到 <data_dir>/update-status.json，供 ohmynet update status 和 Web 只读展示。
type StatusFile struct {
	CheckedAt       string `json:"checked_at,omitempty"`
	CurrentVersion  string `json:"current_version,omitempty"`
	LatestVersion   string `json:"latest_version,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	CheckError      string `json:"check_error,omitempty"`
	Note            string `json:"note,omitempty"`
	LastApplyAt     string `json:"last_apply_at,omitempty"`
	LastApplyFrom   string `json:"last_apply_from,omitempty"`
	LastApplyTo     string `json:"last_apply_to,omitempty"`
	LastApplyResult string `json:"last_apply_result,omitempty"`
	LastApplyError  string `json:"last_apply_error,omitempty"`
	LastSnapshotID  string `json:"last_snapshot_id,omitempty"`
}

// PendingAudit 记录一次 apply 操作的审计信息，由服务重启后的 ohmynet serve 补写入 audit_logs（M8 §5.6）。
type PendingAudit struct {
	Time        time.Time `json:"time"`
	FromVersion string    `json:"from_version"`
	ToVersion   string    `json:"to_version"`
	Result      string    `json:"result"`
	Reason      string    `json:"reason,omitempty"`
	SnapshotID  string    `json:"snapshot_id,omitempty"`
	Source      string    `json:"source,omitempty"`
}

// IsRunningInContainer 判断当前进程是否运行在容器环境中（M8 §5.2 / §6）。
// OHMYNET_IN_CONTAINER=1（Dockerfile 内置）永远返回 true 且不可绕过；
// 仅在隔离集成测试容器（未设置 OHMYNET_IN_CONTAINER）且显式设置
// OHMYNET_ALLOW_CONTAINER_TEST_HARNESS=1 时跳过 /.dockerenv 检测。
func IsRunningInContainer() bool {
	if envTruthy("OHMYNET_IN_CONTAINER") {
		return true
	}
	if envTruthy("OHMYNET_ALLOW_CONTAINER_TEST_HARNESS") {
		return false
	}
	if fileExists("/.dockerenv") || fileExists("/run/.containerenv") {
		return true
	}
	return false
}

// DetectDeployment 识别当前部署方式：container / systemd / unknown。
func DetectDeployment() string {
	if IsRunningInContainer() {
		return DeploymentContainer
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("OHMYNET_DEPLOYMENT")), DeploymentSystemd) {
		return DeploymentSystemd
	}
	if strings.TrimSpace(os.Getenv("INVOCATION_ID")) != "" || fileExists("/etc/systemd/system/ohmynet.service") {
		return DeploymentSystemd
	}
	return DeploymentUnknown
}

// ReadEnvFile 宽容解析 systemd EnvironmentFile 格式（KEY=VALUE，支持注释和引号）。
// 文件不存在时返回空 map，不报错。
func ReadEnvFile(path string) map[string]string {
	out := make(map[string]string)
	if strings.TrimSpace(path) == "" {
		return out
	}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if k != "" {
			out[k] = v
		}
	}
	return out
}

// ReadUpdatePolicy 读取当前生效的更新策略（优先环境变量，其次 envFile，默认 check）。
func ReadUpdatePolicy(envFile string) string {
	candidates := []string{
		strings.TrimSpace(os.Getenv("OHMYNET_UPDATE_POLICY")),
		ReadEnvFile(envFile)["OHMYNET_UPDATE_POLICY"],
	}
	for _, raw := range candidates {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case PolicyOff:
			return PolicyOff
		case PolicyCheck:
			return PolicyCheck
		case PolicyAuto:
			return PolicyAuto
		}
	}
	return PolicyCheck
}

// ReadListenAddr 读取当前配置的监听地址（优先 envFile 中的 OHMYNET_LISTEN，其次环境变量，默认 127.0.0.1:8787）。
func ReadListenAddr(envFile string) string {
	if v := strings.TrimSpace(ReadEnvFile(envFile)["OHMYNET_LISTEN"]); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("OHMYNET_LISTEN")); v != "" {
		return v
	}
	return "127.0.0.1:8787"
}

// ReadStatusFile 读取 <dataDir>/update-status.json；文件不存在时返回 nil, nil。
func ReadStatusFile(dataDir string) (*StatusFile, error) {
	p := filepath.Join(dataDir, StatusFileName)
	data, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", p, err)
	}
	var st StatusFile
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parse %s: %w", p, err)
	}
	return &st, nil
}

// WriteStatusFile 原子写入 <dataDir>/update-status.json，并匹配 dataDir 属主以便非 root 服务进程只读。
func WriteStatusFile(dataDir string, st StatusFile) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal update status: %w", err)
	}
	raw = append(raw, '\n')
	return writeFileAtomicMatchDirOwner(dataDir, StatusFileName, raw, 0o644)
}

// AppendPendingAudit 追加一条待补写的更新审计记录到 <dataDir>/update-audit-pending.json。
func AppendPendingAudit(dataDir string, ev PendingAudit) error {
	p := filepath.Join(dataDir, PendingAuditFileName)
	var list []PendingAudit
	if existing, err := os.ReadFile(p); err == nil && len(existing) > 0 {
		_ = json.Unmarshal(existing, &list)
	}
	list = append(list, ev)
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal pending audit: %w", err)
	}
	raw = append(raw, '\n')
	return writeFileAtomicMatchDirOwner(dataDir, PendingAuditFileName, raw, 0o600)
}

// DrainPendingAudits 在服务重启后将 <dataDir>/update-audit-pending.json 中的全部记录补写入 audit_logs 并清理文件（M8 §5.6）。
func DrainPendingAudits(ctx context.Context, dataDir string, rec audit.Recorder, logger *slog.Logger) int {
	if rec == nil || strings.TrimSpace(dataDir) == "" {
		return 0
	}
	p := filepath.Join(dataDir, PendingAuditFileName)
	data, err := os.ReadFile(p)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && logger != nil {
			logger.Warn("failed to read pending update audit file", "path", p, "error", err)
		}
		return 0
	}
	var list []PendingAudit
	if err := json.Unmarshal(data, &list); err != nil {
		if logger != nil {
			logger.Warn("failed to parse pending update audit file", "path", p, "error", err)
		}
		return 0
	}
	if len(list) == 0 {
		_ = os.Remove(p)
		return 0
	}

	written := 0
	var remaining []PendingAudit
	for _, ev := range list {
		res := audit.ResultOK
		if ev.Result != ApplyResultOK {
			res = audit.ResultError
		}
		detail := map[string]any{
			"from_version": ev.FromVersion,
			"to_version":   ev.ToVersion,
			"outcome":      ev.Result,
		}
		if ev.Reason != "" {
			detail["reason"] = ev.Reason
		}
		if ev.SnapshotID != "" {
			detail["snapshot_id"] = ev.SnapshotID
		}
		if ev.Source != "" {
			detail["source"] = ev.Source
		}
		auditEv := audit.Event{
			Time:   ev.Time,
			Actor:  audit.SystemActor("update"),
			Action: audit.ActionSystemUpdate,
			Target: ev.ToVersion,
			Result: res,
			Detail: detail,
		}
		if err := rec.Record(ctx, auditEv); err != nil {
			if logger != nil {
				logger.Warn("failed to record pending update audit event", "error", err)
			}
			remaining = append(remaining, ev)
			continue
		}
		written++
	}

	if len(remaining) == 0 {
		_ = os.Remove(p)
	} else {
		if raw, mErr := json.MarshalIndent(remaining, "", "  "); mErr == nil {
			_ = writeFileAtomicMatchDirOwner(dataDir, PendingAuditFileName, append(raw, '\n'), 0o600)
		}
	}
	return written
}

func dirOwnerUIDGID(dir string) (uid, gid int, ok bool) {
	info, err := os.Stat(dir)
	if err != nil {
		return 0, 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

func matchDirOwner(path, refDir string) {
	if os.Geteuid() != 0 {
		return
	}
	uid, gid, ok := dirOwnerUIDGID(refDir)
	if !ok {
		return
	}
	_ = os.Chown(path, uid, gid)
}

func writeFileAtomicMatchDirOwner(dir, name string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("ensure dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, name+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %s: %w", tmpPath, err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpPath, err)
	}
	matchDirOwner(tmpPath, dir)

	dest := filepath.Join(dir, name)
	if err := os.Rename(tmpPath, dest); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpPath, dest, err)
	}
	cleanup = false
	return nil
}

func envTruthy(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
