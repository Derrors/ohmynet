package update

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/redact"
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
	// auditLockFileName 为保护 update-audit-pending.json 追加与原子认领改名的进程间短锁。
	auditLockFileName = ".update-audit.lock"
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

// IsRunningInContainer 判断当前进程是否运行在容器环境中（M8 §5.2 / §6 / R1 S1）。
// 检测到 OHMYNET_IN_CONTAINER=1（Dockerfile 内置）或存在 /.dockerenv / /run/.containerenv 即返回 true。
func IsRunningInContainer() bool {
	if envTruthy("OHMYNET_IN_CONTAINER") {
		return true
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

// ReadEnvFile 宽容解析 systemd EnvironmentFile 格式（支持 # 和 ; 注释、尾部反斜杠续行、单/双引号及双引号内转义）。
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

	var pending strings.Builder
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		raw := sc.Text()
		if pending.Len() == 0 {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
				continue
			}
			raw = trimmed
		}
		// systemd EnvironmentFile 行尾反斜杠表示与下一行拼接。
		if strings.HasSuffix(raw, "\\") && !strings.HasSuffix(raw, "\\\\") {
			pending.WriteString(strings.TrimSuffix(raw, "\\"))
			continue
		}
		pending.WriteString(raw)
		line := strings.TrimSpace(pending.String())
		pending.Reset()

		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = unquoteEnvValue(strings.TrimSpace(v))
		if k != "" {
			out[k] = v
		}
	}
	if pending.Len() > 0 {
		if k, v, ok := strings.Cut(strings.TrimSpace(pending.String()), "="); ok {
			k = strings.TrimSpace(k)
			if k != "" {
				out[k] = unquoteEnvValue(strings.TrimSpace(v))
			}
		}
	}
	return out
}

func unquoteEnvValue(v string) string {
	if len(v) < 2 {
		return v
	}
	if v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1]
	}
	if v[0] == '"' && v[len(v)-1] == '"' {
		inner := v[1 : len(v)-1]
		var sb strings.Builder
		sb.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
				switch inner[i] {
				case 'n':
					sb.WriteByte('\n')
				case 't':
					sb.WriteByte('\t')
				case '"', '\\', '$', '`':
					sb.WriteByte(inner[i])
				default:
					sb.WriteByte('\\')
					sb.WriteByte(inner[i])
				}
				continue
			}
			sb.WriteByte(inner[i])
		}
		return sb.String()
	}
	return v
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

func acquireAuditFileLock(dataDir string) (func(), error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("ensure dir %s: %w", dataDir, err)
	}
	lockPath := filepath.Join(dataDir, auditLockFileName)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit lock %s: %w", lockPath, err)
	}
	matchDirOwner(lockPath, dataDir)
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("flock %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// AppendPendingAudit 并发安全地向 <dataDir>/update-audit-pending.json 追加待补写的更新审计记录（M8 R1 M2）。
func AppendPendingAudit(dataDir string, ev PendingAudit) error {
	return appendPendingAudits(dataDir, []PendingAudit{ev})
}

func appendPendingAudits(dataDir string, events []PendingAudit) error {
	if len(events) == 0 {
		return nil
	}
	unlock, err := acquireAuditFileLock(dataDir)
	if err != nil {
		return err
	}
	defer unlock()

	p := filepath.Join(dataDir, PendingAuditFileName)
	var list []PendingAudit
	if existing, err := os.ReadFile(p); err == nil && len(existing) > 0 {
		_ = json.Unmarshal(existing, &list)
	}
	list = append(list, events...)
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal pending audit: %w", err)
	}
	raw = append(raw, '\n')
	return writeFileAtomicMatchDirOwner(dataDir, PendingAuditFileName, raw, 0o600)
}

func newDrainClaimPath(dataDir string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return filepath.Join(dataDir, fmt.Sprintf("%s.draining-%d-%s", PendingAuditFileName, os.Getpid(), hex.EncodeToString(b[:])))
}

// RecoverOrphanDrainingAudits 扫描 <dataDir> 下因进程意外崩溃残留的 update-audit-pending.json.draining-<pid>-* 文件，
// 若归属进程已不存在（ESRCH）或文件陈旧超过 maxAge（默认 5 分钟），则安全并回待处理审计队列并删除残留文件（M8 review-2 N1）。
func RecoverOrphanDrainingAudits(dataDir string, maxAge time.Duration, logger *slog.Logger) int {
	if strings.TrimSpace(dataDir) == "" {
		return 0
	}
	if maxAge <= 0 {
		maxAge = 5 * time.Minute
	}
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return 0
	}
	prefix := PendingAuditFileName + ".draining-"
	var candidates []string
	now := time.Now()
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		rest := strings.TrimPrefix(e.Name(), prefix)
		pidPart, _, _ := strings.Cut(rest, "-")
		dead := false
		if pid, convErr := strconv.Atoi(pidPart); convErr == nil && pid > 0 {
			if pid != os.Getpid() {
				if killErr := syscall.Kill(pid, 0); errors.Is(killErr, syscall.ESRCH) {
					dead = true
				}
			}
		}
		stale := false
		if info, iErr := e.Info(); iErr == nil && now.Sub(info.ModTime()) >= maxAge {
			stale = true
		}
		if dead || stale {
			candidates = append(candidates, filepath.Join(dataDir, e.Name()))
		}
	}
	if len(candidates) == 0 {
		return 0
	}

	unlock, err := acquireAuditFileLock(dataDir)
	if err != nil {
		if logger != nil {
			logger.Warn("failed to acquire audit lock for orphan drain recovery", "error", err)
		}
		return 0
	}
	defer unlock()

	var recovered []PendingAudit
	var removePaths []string
	for _, p := range candidates {
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			continue
		}
		var list []PendingAudit
		if uErr := json.Unmarshal(raw, &list); uErr != nil {
			if logger != nil {
				logger.Warn("discarding corrupt orphan draining audit file", "path", p, "error", uErr)
			}
			_ = os.Remove(p)
			continue
		}
		recovered = append(recovered, list...)
		removePaths = append(removePaths, p)
	}
	if len(recovered) == 0 {
		for _, p := range removePaths {
			_ = os.Remove(p)
		}
		return 0
	}

	srcPath := filepath.Join(dataDir, PendingAuditFileName)
	var existingList []PendingAudit
	if existing, err := os.ReadFile(srcPath); err == nil && len(existing) > 0 {
		_ = json.Unmarshal(existing, &existingList)
	}
	merged := append(recovered, existingList...)
	rawMerged, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return 0
	}
	rawMerged = append(rawMerged, '\n')
	if err := writeFileAtomicMatchDirOwner(dataDir, PendingAuditFileName, rawMerged, 0o600); err != nil {
		if logger != nil {
			logger.Warn("failed to merge orphan draining audits back into pending queue", "error", err)
		}
		return 0
	}
	for _, p := range removePaths {
		_ = os.Remove(p)
	}
	return len(recovered)
}

// DrainPendingAudits 以原子 rename 独占认领 <dataDir>/update-audit-pending.json 后补写入 audit_logs（M8 §5.6 / R1 M2）：
//   - 短锁保护下的 os.Rename 确保多个并发调用方中至多一个认领成功（避免重复写审计）；
//   - 认领后立即释放锁，期间 updater 追加的新记录会落入全新的 update-audit-pending.json，
//     本轮处理结束仅删除独占临时文件，绝不丢失并发追加的新记录；
//   - 单条写审计失败时，仅将失败条目安全重追加回待处理队列。
func DrainPendingAudits(ctx context.Context, dataDir string, rec audit.Recorder, logger *slog.Logger) int {
	if rec == nil || strings.TrimSpace(dataDir) == "" {
		return 0
	}
	srcPath := filepath.Join(dataDir, PendingAuditFileName)
	// 快速路径：无待处理文件时不触碰锁文件。
	if !fileExists(srcPath) {
		return 0
	}

	unlock, err := acquireAuditFileLock(dataDir)
	if err != nil {
		if logger != nil {
			logger.Warn("failed to acquire pending audit lock", "error", err)
		}
		return 0
	}
	claimPath := newDrainClaimPath(dataDir)
	renameErr := os.Rename(srcPath, claimPath)
	unlock()

	if renameErr != nil {
		if !errors.Is(renameErr, os.ErrNotExist) && logger != nil {
			logger.Warn("failed to claim pending update audit file", "path", srcPath, "error", renameErr)
		}
		return 0
	}
	defer func() { _ = os.Remove(claimPath) }()

	data, err := os.ReadFile(claimPath)
	if err != nil {
		if logger != nil {
			logger.Warn("failed to read claimed pending update audit file", "path", claimPath, "error", err)
		}
		return 0
	}
	var list []PendingAudit
	if err := json.Unmarshal(data, &list); err != nil {
		if logger != nil {
			logger.Warn("failed to parse claimed pending update audit file", "path", claimPath, "error", err)
		}
		return 0
	}
	if len(list) == 0 {
		return 0
	}

	written := 0
	var failed []PendingAudit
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
				logger.Warn("failed to record pending update audit event",
					"action", auditEv.Action,
					"actor", auditEv.Actor,
					"error", redact.TextWithKey(nil, err.Error()),
				)
			}
			failed = append(failed, ev)
			continue
		}
		written++
	}

	if len(failed) > 0 {
		if rErr := appendPendingAudits(dataDir, failed); rErr != nil && logger != nil {
			logger.Warn("failed to re-enqueue unrecorded update audit events", "error", redact.TextWithKey(nil, rErr.Error()))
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
