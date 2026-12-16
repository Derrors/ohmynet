package update

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/core/datalock"
	"github.com/Derrors/ohmynet/internal/core/version"
	"github.com/Derrors/ohmynet/internal/netx"

	"golang.org/x/mod/semver"
)

const (
	// UpdaterUserAgent 为向 GitHub 发起检查与下载时使用的通用 User-Agent，不携带任何本机信息（M8 §5.3）。
	UpdaterUserAgent = "ohmynet-updater/1"

	defaultGitHubAPIBase     = "https://api.github.com"
	defaultGitHubReleaseBase = "https://github.com"
	maxRedirectHops          = 5
	defaultDataLockTimeout   = 15 * time.Second
)

var (
	ErrNotRoot            = errors.New("ohmynet update must be run as root (try: sudo ohmynet update ...)")
	ErrRunningInContainer = errors.New("ohmynet is running inside a container; update by pulling a newer image tag and recreating the container")
	ErrUpdateInProgress   = errors.New("another ohmynet update apply is already in progress")
)

// Updater 封装签名自更新的 check / apply / status / run 核心流程（M8 D4）。
type Updater struct {
	CurrentVersion         string
	CurrentTrafficDBSchema int
	CurrentPBMigration     string
	Publisher              string
	PublicKeys             []ed25519.PublicKey
	Target                 string
	DataDir                string
	BinPath                string
	EnvFile                string
	ServiceMgr             ServiceManager
	NetMgr                 *netx.Manager
	HTTPClient             *http.Client
	ValidateURLFn          func(string) error
	Now                    func() time.Time
	GetEUID                func() int
	IsInContainer          func() bool
	FreeSpaceFn            func(string) (uint64, error)
	HealthTimeout          time.Duration
	DataLockTimeout        time.Duration
	RollbackStopTimeout    time.Duration
	RollbackStartTimeout   time.Duration

	// restoreSnapshotFn 仅用于单元测试拦截或注入快照恢复错误，生产默认 nil（走 restoreSnapshotLocked）。
	restoreSnapshotFn func(dataDir, snapshotID string) (RestoreOutcome, error)

	// 以下地址仅在单元测试覆盖，默认指向官方 GitHub API 与 Release 域名。
	GitHubAPIBase     string
	GitHubReleaseBase string
}

func (u *Updater) dataLockTimeout() time.Duration {
	if u.DataLockTimeout > 0 {
		return u.DataLockTimeout
	}
	return defaultDataLockTimeout
}

const defaultRollbackStopTimeout = 75 * time.Second

func (u *Updater) rollbackStopTimeout() time.Duration {
	if u.RollbackStopTimeout > 0 {
		return u.RollbackStopTimeout
	}
	return defaultRollbackStopTimeout
}

func (u *Updater) rollbackStartTimeout() time.Duration {
	if u.RollbackStartTimeout > 0 {
		return u.RollbackStartTimeout
	}
	return 30 * time.Second
}

func (u *Updater) restoreDataSnapshotLocked(snapshotID string) (RestoreOutcome, error) {
	if u.restoreSnapshotFn != nil {
		return u.restoreSnapshotFn(u.DataDir, snapshotID)
	}
	return restoreSnapshotLocked(u.DataDir, snapshotID)
}

// CheckOptions 控制 ohmynet update check 行为。
type CheckOptions struct {
	FromDir string
}

// ApplyOptions 控制 ohmynet update apply 行为。
type ApplyOptions struct {
	Version         string
	FromDir         string
	AllowDowngrade  bool
	RestoreSnapshot string
	NoStart         bool
}

// ApplyResult 描述一次 apply 完成后的结果摘要。
type ApplyResult struct {
	FromVersion string
	ToVersion   string
	SnapshotID  string
	Outcome     string
	NoStart     bool
}

// StatusSummary 为 ohmynet update status 与只读 Web API 返回的统一结构。
type StatusSummary struct {
	CurrentVersion  string      `json:"current_version"`
	Commit          string      `json:"commit"`
	BuildTime       string      `json:"build_time"`
	Deployment      string      `json:"deployment"`
	UpdatePolicy    string      `json:"update_policy"`
	CheckedAt       string      `json:"checked_at,omitempty"`
	LatestVersion   string      `json:"latest_version,omitempty"`
	UpdateAvailable bool        `json:"update_available"`
	CheckError      string      `json:"check_error,omitempty"`
	Note            string      `json:"note,omitempty"`
	LastApplyAt     string      `json:"last_apply_at,omitempty"`
	LastApplyFrom   string      `json:"last_apply_from,omitempty"`
	LastApplyTo     string      `json:"last_apply_to,omitempty"`
	LastApplyResult string      `json:"last_apply_result,omitempty"`
	LastApplyError  string      `json:"last_apply_error,omitempty"`
	LastSnapshotID  string      `json:"last_snapshot_id,omitempty"`
	StatusRaw       *StatusFile `json:"-"`
}

// NewDefaultUpdater 构建生产默认配置的 Updater（使用系统默认路由出站与 systemd 服务管理器）。
func NewDefaultUpdater(dataDir, binPath, envFile, healthURL string) (*Updater, error) {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = DefaultDataDir
	}
	if strings.TrimSpace(binPath) == "" {
		binPath = DefaultBinPath
	}
	if strings.TrimSpace(envFile) == "" {
		envFile = DefaultEnvFile
	}
	pubKeys, err := version.ParsedUpdatePublicKeys()
	if err != nil {
		return nil, fmt.Errorf("parse embedded update public keys: %w", err)
	}
	netMgr := netx.NewManager(netx.Config{})
	if strings.TrimSpace(healthURL) == "" {
		healthURL = HealthURLFromListenAddr(ReadListenAddr(envFile))
	}

	u := &Updater{
		CurrentVersion:         version.Version,
		CurrentTrafficDBSchema: CurrentTrafficDBSchema,
		CurrentPBMigration:     CurrentPBMigration,
		Publisher:              version.UpdatePublisher,
		PublicKeys:             pubKeys,
		Target:                 runtime.GOOS + "_" + runtime.GOARCH,
		DataDir:                dataDir,
		BinPath:                binPath,
		EnvFile:                envFile,
		NetMgr:                 netMgr,
		ValidateURLFn:          ValidateDownloadURL,
		Now:                    time.Now,
		GetEUID:                os.Geteuid,
		IsInContainer:          IsRunningInContainer,
		FreeSpaceFn:            statfsAvailableBytes,
		HealthTimeout:          DefaultHealthCheckTimeout,
		GitHubAPIBase:          defaultGitHubAPIBase,
		GitHubReleaseBase:      defaultGitHubReleaseBase,
	}
	u.HTTPClient = u.buildDownloadHTTPClient()
	u.ServiceMgr = &SystemdServiceManager{
		UnitName:   "ohmynet.service",
		HealthURL:  healthURL,
		HTTPClient: buildHealthCheckHTTPClient(),
	}
	return u, nil
}

func (u *Updater) normalize() {
	if u.CurrentVersion == "" {
		u.CurrentVersion = version.Version
	}
	if u.CurrentTrafficDBSchema == 0 {
		u.CurrentTrafficDBSchema = CurrentTrafficDBSchema
	}
	if u.CurrentPBMigration == "" {
		u.CurrentPBMigration = CurrentPBMigration
	}
	if u.Publisher == "" {
		u.Publisher = version.UpdatePublisher
	}
	if u.Target == "" {
		u.Target = runtime.GOOS + "_" + runtime.GOARCH
	}
	if u.DataDir == "" {
		u.DataDir = DefaultDataDir
	}
	if u.BinPath == "" {
		u.BinPath = DefaultBinPath
	}
	if u.EnvFile == "" {
		u.EnvFile = DefaultEnvFile
	}
	if u.ValidateURLFn == nil {
		u.ValidateURLFn = ValidateDownloadURL
	}
	if u.Now == nil {
		u.Now = time.Now
	}
	if u.GetEUID == nil {
		u.GetEUID = os.Geteuid
	}
	if u.IsInContainer == nil {
		u.IsInContainer = IsRunningInContainer
	}
	if u.FreeSpaceFn == nil {
		u.FreeSpaceFn = statfsAvailableBytes
	}
	if u.HealthTimeout <= 0 {
		u.HealthTimeout = DefaultHealthCheckTimeout
	}
	if u.GitHubAPIBase == "" {
		u.GitHubAPIBase = defaultGitHubAPIBase
	}
	if u.GitHubReleaseBase == "" {
		u.GitHubReleaseBase = defaultGitHubReleaseBase
	}
	if u.NetMgr == nil {
		u.NetMgr = netx.NewManager(netx.Config{})
	}
	if u.HTTPClient == nil {
		u.HTTPClient = u.buildDownloadHTTPClient()
	}
}

// buildHealthCheckHTTPClient 构造升级后本机健康检查专用 HTTP 客户端：
// 显式关闭代理（Proxy: nil），避免 OHMYNET_LISTEN 配置为局域网地址且环境存在代理变量时
// 本机健康检查绕经代理导致误回滚。
func buildHealthCheckHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   3 * time.Second,
				KeepAlive: 15 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   3 * time.Second,
			ResponseHeaderTimeout: 5 * time.Second,
		},
	}
}

// buildDownloadHTTPClient 通过 netx.NewSystemHTTPClient 构造遵循系统路由、不绑定物理网卡、
// 并在每一跳重定向校验域名白名单的出站 HTTP 客户端（M8 §5.3）。
func (u *Updater) buildDownloadHTTPClient() *http.Client {
	validateFn := u.ValidateURLFn
	if validateFn == nil {
		validateFn = ValidateDownloadURL
	}
	netMgr := u.NetMgr
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{})
	}
	return netMgr.NewSystemHTTPClient(netx.HTTPClientOptions{
		Timeout: 120 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirectHops {
				return fmt.Errorf("too many redirects (%d)", len(via))
			}
			if err := validateFn(req.URL.String()); err != nil {
				return fmt.Errorf("redirect refused: %w", err)
			}
			req.Header.Set("User-Agent", UpdaterUserAgent)
			return nil
		},
	})
}

func (u *Updater) checkEnvironment(requireKeys bool) error {
	u.normalize()
	if u.IsInContainer() {
		return ErrRunningInContainer
	}
	if u.GetEUID() != 0 {
		return ErrNotRoot
	}
	if requireKeys && len(u.PublicKeys) == 0 {
		return ErrNoTrustedKeys
	}
	return nil
}

// ReadOnlyStatus 汇总只读状态（供 Web GET /api/system/update-status 使用，不做权限或容器拒绝，也不联网）。
func ReadOnlyStatus(dataDir, envFile string) StatusSummary {
	info := version.Current()
	summary := StatusSummary{
		CurrentVersion: info.Version,
		Commit:         info.Commit,
		BuildTime:      info.BuildTime,
		Deployment:     DetectDeployment(),
		UpdatePolicy:   ReadUpdatePolicy(envFile),
	}
	if st, err := ReadStatusFile(dataDir); err == nil && st != nil {
		summary.CheckedAt = st.CheckedAt
		summary.LatestVersion = st.LatestVersion
		summary.UpdateAvailable = st.UpdateAvailable
		summary.CheckError = st.CheckError
		summary.Note = st.Note
		summary.LastApplyAt = st.LastApplyAt
		summary.LastApplyFrom = st.LastApplyFrom
		summary.LastApplyTo = st.LastApplyTo
		summary.LastApplyResult = st.LastApplyResult
		summary.LastApplyError = st.LastApplyError
		summary.LastSnapshotID = st.LastSnapshotID
		summary.StatusRaw = st
		// 若二进制版本已经与记录的最新版一致或更新，重新校准 update_available 展示标记。
		if semver.IsValid(info.Version) && semver.IsValid(st.LatestVersion) {
			summary.UpdateAvailable = semver.Compare(st.LatestVersion, info.Version) > 0
		}
	}
	return summary
}

// Status 检查运行权限与环境后返回当前更新状态（M8 §5.1 / §5.2）。
func (u *Updater) Status() (*StatusSummary, error) {
	if err := u.checkEnvironment(false); err != nil {
		return nil, err
	}
	s := ReadOnlyStatus(u.DataDir, u.EnvFile)
	s.CurrentVersion = u.CurrentVersion
	return &s, nil
}

// Check 拉取并验签最新清单，把结果写入 <DataDir>/update-status.json。
func (u *Updater) Check(ctx context.Context, opts CheckOptions) (*StatusFile, error) {
	if err := u.checkEnvironment(true); err != nil {
		return nil, err
	}
	if HasPendingRestoreState(u.DataDir) {
		rel, lockErr := datalock.AcquireWithTimeout(ctx, u.DataDir, u.dataLockTimeout())
		if lockErr != nil {
			return nil, fmt.Errorf("acquire data lock to recover interrupted restore journal: %w", lockErr)
		}
		recErr := RecoverRestoreJournalLocked(u.DataDir, nil)
		rel()
		if recErr != nil {
			return nil, fmt.Errorf("recover interrupted snapshot restore: %w", recErr)
		}
	}

	now := u.Now().UTC()
	st := StatusFile{
		CheckedAt:      now.Format(time.RFC3339),
		CurrentVersion: u.CurrentVersion,
	}
	if prev, err := ReadStatusFile(u.DataDir); err == nil && prev != nil {
		st.LastApplyAt = prev.LastApplyAt
		st.LastApplyFrom = prev.LastApplyFrom
		st.LastApplyTo = prev.LastApplyTo
		st.LastApplyResult = prev.LastApplyResult
		st.LastApplyError = prev.LastApplyError
		st.LastSnapshotID = prev.LastSnapshotID
	}

	manifest, err := u.fetchAndVerifyManifest(ctx, opts.FromDir, "")
	if err != nil {
		st.CheckError = err.Error()
		_ = WriteStatusFile(u.DataDir, st)
		return &st, err
	}

	st.LatestVersion = manifest.Version
	st.CheckError = ""
	if !semver.IsValid(u.CurrentVersion) {
		st.UpdateAvailable = false
		st.Note = fmt.Sprintf("development build (%s): automatic version comparison disabled; pass --version %s to apply", u.CurrentVersion, manifest.Version)
	} else {
		st.UpdateAvailable = semver.Compare(manifest.Version, u.CurrentVersion) > 0
		st.Note = ""
	}

	if err := WriteStatusFile(u.DataDir, st); err != nil {
		return &st, err
	}
	return &st, nil
}

// Run 供 systemd timer 调用，按 OHMYNET_UPDATE_POLICY（off / check / auto）执行检查或自动安装（M8 §5.1）。
func (u *Updater) Run(ctx context.Context) (*StatusFile, error) {
	if err := u.checkEnvironment(false); err != nil {
		return nil, err
	}
	policy := ReadUpdatePolicy(u.EnvFile)
	switch policy {
	case PolicyOff:
		return nil, nil
	case PolicyCheck:
		return u.Check(ctx, CheckOptions{})
	case PolicyAuto:
		st, err := u.Check(ctx, CheckOptions{})
		if err != nil {
			return st, err
		}
		if st.UpdateAvailable && st.LatestVersion != "" {
			if _, applyErr := u.Apply(ctx, ApplyOptions{Version: st.LatestVersion}); applyErr != nil {
				return st, applyErr
			}
			updated, _ := ReadStatusFile(u.DataDir)
			if updated != nil {
				return updated, nil
			}
		}
		return st, nil
	default:
		return nil, fmt.Errorf("unknown update policy %q", policy)
	}
}

// Apply 执行完整的 7 步签名自更新流程，包含并发锁、降级守卫、数据快照、原子替换、60 秒健康检查与自动回滚（M8 §5.4–§5.6）。
func (u *Updater) Apply(ctx context.Context, opts ApplyOptions) (*ApplyResult, error) {
	if err := u.checkEnvironment(true); err != nil {
		return nil, err
	}
	if u.ServiceMgr == nil {
		return nil, errors.New("service manager is not configured")
	}

	// 1. 排他锁防止并发执行 apply。
	unlock, err := acquireUpdateLock(u.DataDir)
	if err != nil {
		return nil, err
	}
	defer unlock()

	// 若上一次快照恢复中途崩溃留下残留 journal 或遗留备份目录，先在独占锁下恢复或拒绝，避免后续读 schema 或快照看到半成品。
	if HasPendingRestoreState(u.DataDir) {
		relJournalLock, lockErr := datalock.AcquireWithTimeout(ctx, u.DataDir, u.dataLockTimeout())
		if lockErr != nil {
			return nil, fmt.Errorf("acquire data lock to recover interrupted restore journal: %w", lockErr)
		}
		recErr := RecoverRestoreJournalLocked(u.DataDir, nil)
		relJournalLock()
		if recErr != nil {
			return nil, fmt.Errorf("recover interrupted snapshot restore: %w", recErr)
		}
	}

	// 开发构建禁止自动比较，apply 必须显式指定 --version（qa.md Q2）。
	if !semver.IsValid(u.CurrentVersion) && strings.TrimSpace(opts.Version) == "" {
		return nil, fmt.Errorf("current version %q is a development build; pass --version explicitly to apply", u.CurrentVersion)
	}

	// 在数据目录下创建受保护临时工作目录，失败时自动清空不留半成品。
	tmpDir, err := os.MkdirTemp(u.DataDir, ".update-tmp-*")
	if err != nil {
		return nil, fmt.Errorf("create update staging dir in %s: %w", u.DataDir, err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	_ = os.Chmod(tmpDir, 0o700)

	// 2. 获取并验签清单（先验签，后解析字段）。
	manifest, err := u.fetchAndVerifyManifest(ctx, opts.FromDir, strings.TrimSpace(opts.Version))
	if err != nil {
		return nil, err
	}

	// 3. 检测当前数据结构版本（取运行中二进制内置 schema 与数据目录实测 schema 的较高值）并执行升降级守卫（M8 §5.5）。
	liveTrafficSchema, livePBMig, err := ReadDataDirSchema(u.DataDir)
	if err != nil {
		return nil, err
	}
	curTrafficSchema := u.CurrentTrafficDBSchema
	if liveTrafficSchema > curTrafficSchema {
		curTrafficSchema = liveTrafficSchema
	}
	curPBMig := u.CurrentPBMigration
	if livePBMig != "" && (curPBMig == "" || compareMigrationID(livePBMig, curPBMig) > 0) {
		curPBMig = livePBMig
	}

	if err := CheckVersionTransition(u.CurrentVersion, manifest, VersionTransitionOptions{
		ExplicitVersion:        strings.TrimSpace(opts.Version) != "",
		AllowDowngrade:         opts.AllowDowngrade,
		RestoreSnapshotID:      opts.RestoreSnapshot,
		CurrentTrafficDBSchema: curTrafficSchema,
		CurrentPBMigration:     curPBMig,
	}); err != nil {
		return nil, err
	}

	// 若指定了 --restore-snapshot，提前验证快照存在且数据结构不新于目标版本。
	if strings.TrimSpace(opts.RestoreSnapshot) != "" {
		snapMeta, sErr := ReadSnapshotMeta(u.DataDir, opts.RestoreSnapshot)
		if sErr != nil {
			return nil, fmt.Errorf("validate --restore-snapshot: %w", sErr)
		}
		if snapMeta.TrafficDBSchema > manifest.TrafficDBSchema {
			return nil, fmt.Errorf("snapshot %q traffic_db_schema (%d) is newer than target version (%d)",
				snapMeta.ID, snapMeta.TrafficDBSchema, manifest.TrafficDBSchema)
		}
		if snapMeta.PBMigration != "" && compareMigrationID(snapMeta.PBMigration, manifest.PBMigration) > 0 {
			return nil, fmt.Errorf("snapshot %q pb_migration (%s) is newer than target version (%s)",
				snapMeta.ID, snapMeta.PBMigration, manifest.PBMigration)
		}
	}

	// 4. 下载或复制归档到数据目录临时路径，严格校验大小、SHA-256 及安全解压。
	archivePath := filepath.Join(tmpDir, manifest.Asset)
	sourceLabel := "online"
	if strings.TrimSpace(opts.FromDir) != "" {
		sourceLabel = "from-dir"
		srcArchive := filepath.Join(opts.FromDir, manifest.Asset)
		if err := copyFileExact(srcArchive, archivePath, 0o600); err != nil {
			return nil, fmt.Errorf("copy archive %s: %w", srcArchive, err)
		}
	} else {
		archiveURL := fmt.Sprintf("%s/%s/releases/download/%s/%s",
			strings.TrimRight(u.GitHubReleaseBase, "/"), u.Publisher, manifest.Version, manifest.Asset)
		if err := u.downloadToFile(ctx, archiveURL, archivePath, MaxArchiveSizeBytes); err != nil {
			return nil, fmt.Errorf("download archive %s: %w", manifest.Asset, err)
		}
	}

	if err := VerifyArchiveFile(archivePath, manifest.Size, manifest.SHA256); err != nil {
		return nil, err
	}

	extractDir := filepath.Join(tmpDir, "extract")
	if _, err := SafeExtractTarGz(archivePath, extractDir, MaxInflatedArchiveBytes); err != nil {
		return nil, fmt.Errorf("extract archive: %w", err)
	}
	newBinPath := filepath.Join(extractDir, "ohmynet")
	info, err := os.Lstat(newBinPath)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("extracted archive is missing regular ohmynet binary")
	}

	// 5. 记录服务原状态后停止服务，并获取数据目录独占锁（与 serve、import-neko 共用 .ohmynet.lock），
	// 一直持有到启动新服务（或恢复旧服务）之前；等待超时或上下文取消即中止升级并恢复原服务状态。
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("update canceled before stopping service: %w", err)
	}
	wasActive, activeErr := u.ServiceMgr.IsActive(ctx)
	if activeErr != nil {
		if err := ctx.Err(); err != nil {
			u.recordApplyOutcome(u.CurrentVersion, manifest.Version, "", ApplyResultError, err.Error(), sourceLabel)
			return nil, fmt.Errorf("update canceled while checking service status: %w", err)
		}
		u.recordApplyOutcome(u.CurrentVersion, manifest.Version, "", ApplyResultError, activeErr.Error(), sourceLabel)
		return nil, fmt.Errorf("check service status before update: %w", activeErr)
	}
	var unlockData func()
	releaseDataLock := func() {
		if unlockData != nil {
			fn := unlockData
			unlockData = nil
			fn()
		}
	}
	defer releaseDataLock()

	restoreServiceState := func() error {
		// 启动前必须先释放数据目录独占锁，确保 serve 能正常持锁启动。
		releaseDataLock()
		if !wasActive {
			return nil
		}
		startCtx, cancelStart := context.WithTimeout(context.Background(), u.rollbackStartTimeout())
		defer cancelStart()
		return u.ServiceMgr.Start(startCtx)
	}

	if err := u.ServiceMgr.Stop(ctx); err != nil {
		// 无论 ctx 当时是否已取消，Stop 失败时只要原本在运行都必须无条件调用 Start：
		// 若服务仍在运行，systemctl start 为幂等空操作；若 stop 正在执行，start 会排在其后恢复；
		// 若 stop 仅已排队尚未生效，start 会替换该排队任务，避免重查 IsActive 时误判仍运行而遗漏拉起。
		if wasActive {
			if startErr := restoreServiceState(); startErr != nil {
				reason := fmt.Sprintf("stop service failed (%v); restore service failed: %v", err, startErr)
				u.recordApplyOutcome(u.CurrentVersion, manifest.Version, "", ApplyResultError, reason, sourceLabel)
				return nil, fmt.Errorf("stop service before update: %w (restore service failed: %v)", err, startErr)
			}
		}
		u.recordApplyOutcome(u.CurrentVersion, manifest.Version, "", ApplyResultError, err.Error(), sourceLabel)
		return nil, fmt.Errorf("stop service before update: %w", err)
	}
	if err := ctx.Err(); err != nil {
		if startErr := restoreServiceState(); startErr != nil {
			reason := fmt.Sprintf("update canceled after stopping service (%v); restore service failed: %v", err, startErr)
			u.recordApplyOutcome(u.CurrentVersion, manifest.Version, "", ApplyResultError, reason, sourceLabel)
			return nil, fmt.Errorf("update canceled after stopping service: %w (restore service failed: %v)", err, startErr)
		}
		u.recordApplyOutcome(u.CurrentVersion, manifest.Version, "", ApplyResultError, err.Error(), sourceLabel)
		return nil, fmt.Errorf("update canceled after stopping service: %w", err)
	}

	unlockData, err = datalock.AcquireWithTimeout(ctx, u.DataDir, u.dataLockTimeout())
	if err != nil {
		_ = restoreServiceState()
		u.recordApplyOutcome(u.CurrentVersion, manifest.Version, "", ApplyResultError, err.Error(), sourceLabel)
		return nil, fmt.Errorf("acquire data directory lock before snapshot: %w", err)
	}

	if err := RecoverRestoreJournalLocked(u.DataDir, nil); err != nil {
		releaseDataLock()
		u.recordApplyOutcome(u.CurrentVersion, manifest.Version, "", ApplyResultError, err.Error(), sourceLabel)
		return nil, fmt.Errorf("recover interrupted snapshot restore before snapshot: %w", err)
	}
	if err := ctx.Err(); err != nil {
		_ = restoreServiceState()
		u.recordApplyOutcome(u.CurrentVersion, manifest.Version, "", ApplyResultError, err.Error(), sourceLabel)
		return nil, fmt.Errorf("update canceled before pre-update snapshot: %w", err)
	}

	// 6. 创建升级前快照（含 WAL checkpoint 与磁盘空间检查；保护 opts.RestoreSnapshot 避免被清理；失败时中止并恢复原服务状态）。
	snap, err := createSnapshotLocked(ctx, u.DataDir, u.CurrentVersion, u.Now(), u.FreeSpaceFn, opts.RestoreSnapshot)
	if err != nil {
		_ = restoreServiceState()
		u.recordApplyOutcome(u.CurrentVersion, manifest.Version, "", ApplyResultError, err.Error(), sourceLabel)
		return nil, fmt.Errorf("create pre-update snapshot: %w", err)
	}

	// 仅在数据确实被改动过（已按 --restore-snapshot 恢复，或已启动过新版本）时才恢复数据快照。
	dataModified := false
	rollbackPreStart := func(cause error, restoreOldBin, hadPrevBin bool, prevBinPath string) error {
		var rbErrs []error
		if restoreOldBin {
			if hadPrevBin {
				if bErr := atomicReplaceBinary(prevBinPath, u.BinPath); bErr != nil {
					rbErrs = append(rbErrs, fmt.Errorf("restore previous binary %s: %w", prevBinPath, bErr))
				}
			} else if rErr := os.Remove(u.BinPath); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
				rbErrs = append(rbErrs, fmt.Errorf("remove newly placed binary %s: %w", u.BinPath, rErr))
			}
		}
		if dataModified {
			if _, sErr := u.restoreDataSnapshotLocked(snap.ID); sErr != nil {
				rbErrs = append(rbErrs, fmt.Errorf("restore pre-update snapshot %s: %w", snap.ID, sErr))
			}
		}
		if len(rbErrs) > 0 {
			releaseDataLock()
			rbJoined := errors.Join(rbErrs...)
			reason := fmt.Sprintf("%s (rollback errors: %v)", cause.Error(), rbJoined)
			u.recordApplyOutcome(u.CurrentVersion, manifest.Version, snap.ID, ApplyResultError, reason, sourceLabel)
			return fmt.Errorf("%w (rollback failed; refusing to restart service: %v)", cause, rbJoined)
		}
		outcome := ApplyResultError
		if restoreOldBin || dataModified {
			outcome = ApplyResultRolledBack
		}
		if startErr := restoreServiceState(); startErr != nil {
			reason := fmt.Sprintf("%s (restart service warning: %v)", cause.Error(), startErr)
			u.recordApplyOutcome(u.CurrentVersion, manifest.Version, snap.ID, outcome, reason, sourceLabel)
			return fmt.Errorf("%w (restart service warning: %v)", cause, startErr)
		}
		u.recordApplyOutcome(u.CurrentVersion, manifest.Version, snap.ID, outcome, cause.Error(), sourceLabel)
		return cause
	}

	if err := ctx.Err(); err != nil {
		return nil, rollbackPreStart(fmt.Errorf("update canceled after snapshot: %w", err), false, false, "")
	}

	// 若跨数据结构降级指定了 --restore-snapshot，在替换二进制前恢复指定快照。
	// 仅在恢复已提交或数据状态不确定时标记 dataModified；若在写入 journal 前失败或已完整回滚，则数据未动。
	if strings.TrimSpace(opts.RestoreSnapshot) != "" {
		outcome, rErr := u.restoreDataSnapshotLocked(opts.RestoreSnapshot)
		if outcome != RestoreDataUnchanged {
			dataModified = true
		}
		if rErr != nil {
			return nil, rollbackPreStart(fmt.Errorf("restore requested snapshot %q: %w", opts.RestoreSnapshot, rErr), false, false, "")
		}
		if err := ctx.Err(); err != nil {
			return nil, rollbackPreStart(fmt.Errorf("update canceled after restoring requested snapshot: %w", err), false, false, "")
		}
	}

	// 7. 原子替换二进制，旧版保存为 ohmynet.prev。
	prevBinPath := u.BinPath + ".prev"
	hadOldBin := fileExists(u.BinPath)
	if hadOldBin {
		prevTmp := prevBinPath + ".tmp"
		if err := copyFileExact(u.BinPath, prevTmp, 0o755); err != nil {
			_ = os.Remove(prevTmp)
			return nil, rollbackPreStart(fmt.Errorf("backup previous binary to %s: %w", prevBinPath, err), false, false, "")
		}
		if err := os.Rename(prevTmp, prevBinPath); err != nil {
			_ = os.Remove(prevTmp)
			return nil, rollbackPreStart(fmt.Errorf("commit previous binary backup %s: %w", prevBinPath, err), false, false, "")
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, rollbackPreStart(fmt.Errorf("update canceled before replacing binary: %w", err), false, false, "")
	}

	if err := atomicReplaceBinary(newBinPath, u.BinPath); err != nil {
		// atomicReplaceBinary 失败时目标 u.BinPath 尚未被原子替换，无需再写回旧二进制。
		return nil, rollbackPreStart(fmt.Errorf("replace binary %s: %w", u.BinPath, err), false, false, "")
	}

	if err := ctx.Err(); err != nil {
		return nil, rollbackPreStart(fmt.Errorf("update canceled after replacing binary: %w", err), true, hadOldBin, prevBinPath)
	}

	// 8. 若未指定 --no-start，先释放数据目录独占锁，再启动新服务并在 60 秒内完成版本健康检查；失败或取消则自动回滚。
	if !opts.NoStart {
		releaseDataLock()
		dataModified = true
		startErr := u.ServiceMgr.Start(ctx)
		if startErr == nil {
			if cErr := ctx.Err(); cErr != nil {
				startErr = fmt.Errorf("update canceled after starting new service: %w", cErr)
			}
		}
		var healthErr error
		if startErr == nil {
			// HealthCheck 通过即视为升级提交点，不再在通过后二次检查 ctx.Err()，避免误回滚已成功的新版本及新写入数据；
			// 若在 HealthCheck 进行中被取消，HealthCheck 本身会返回取消错误并触发自动回滚。
			healthErr = u.ServiceMgr.HealthCheck(ctx, manifest.Version, u.HealthTimeout)
		}
		if startErr != nil || healthErr != nil {
			cause := startErr
			if cause == nil {
				cause = healthErr
			}
			rollbackErr := u.rollback(hadOldBin, prevBinPath, snap.ID, wasActive, dataModified)
			reason := cause.Error()
			if rollbackErr != nil {
				reason = fmt.Sprintf("%s (rollback warnings: %v)", reason, rollbackErr)
			}
			u.recordApplyOutcome(u.CurrentVersion, manifest.Version, snap.ID, ApplyResultRolledBack, reason, sourceLabel)
			if rollbackErr != nil {
				return nil, fmt.Errorf("update to %s failed (%w) and rollback encountered errors: %v", manifest.Version, cause, rollbackErr)
			}
			return nil, fmt.Errorf("update to %s failed (%w); automatically rolled back binary and data to %s (snapshot %s)",
				manifest.Version, cause, u.CurrentVersion, snap.ID)
		}
	}

	u.recordApplyOutcome(u.CurrentVersion, manifest.Version, snap.ID, ApplyResultOK, "", sourceLabel)
	return &ApplyResult{
		FromVersion: u.CurrentVersion,
		ToVersion:   manifest.Version,
		SnapshotID:  snap.ID,
		Outcome:     ApplyResultOK,
		NoStart:     opts.NoStart,
	}, nil
}

func (u *Updater) rollback(hadOldBin bool, prevBinPath, snapshotID string, restartOld, restoreData bool) error {
	var errs []error
	restoreFailed := false

	stopCtx, cancelStop := context.WithTimeout(context.Background(), u.rollbackStopTimeout())
	stopErr := u.ServiceMgr.Stop(stopCtx)
	cancelStop()
	if stopErr != nil {
		errs = append(errs, fmt.Errorf("stop failed service: %w", stopErr))
	}

	lockTimeout := u.dataLockTimeout()
	lockCtx, cancelLock := context.WithTimeout(context.Background(), lockTimeout)
	unlockData, lockErr := datalock.AcquireWithTimeout(lockCtx, u.DataDir, lockTimeout)
	cancelLock()
	if lockErr != nil {
		restoreFailed = true
		errs = append(errs, fmt.Errorf("acquire data directory lock for rollback: %w", lockErr))
	}
	releaseDataLock := func() {
		if unlockData != nil {
			fn := unlockData
			unlockData = nil
			fn()
		}
	}
	defer releaseDataLock()

	if hadOldBin {
		if err := atomicReplaceBinary(prevBinPath, u.BinPath); err != nil {
			restoreFailed = true
			errs = append(errs, fmt.Errorf("restore previous binary %s: %w", prevBinPath, err))
		}
	}
	if restoreData && lockErr == nil {
		if _, err := u.restoreDataSnapshotLocked(snapshotID); err != nil {
			restoreFailed = true
			errs = append(errs, fmt.Errorf("restore snapshot %s: %w", snapshotID, err))
		}
	}
	releaseDataLock()
	if restartOld {
		if restoreFailed {
			// 二进制或数据快照任一恢复失败时严禁盲目拉起服务，防止版本错配导致数据库损坏。
			errs = append(errs, errors.New("refusing to restart service because binary or snapshot restore failed; manual recovery required"))
		} else {
			startCtx, cancelStart := context.WithTimeout(context.Background(), u.rollbackStartTimeout())
			startErr := u.ServiceMgr.Start(startCtx)
			cancelStart()
			if startErr != nil {
				errs = append(errs, fmt.Errorf("restart rolled-back service: %w", startErr))
			}
		}
	}
	return errors.Join(errs...)
}

func (u *Updater) recordApplyOutcome(fromVer, toVer, snapshotID, outcome, reason, source string) {
	now := u.Now().UTC()
	var st StatusFile
	if prev, err := ReadStatusFile(u.DataDir); err == nil && prev != nil {
		st = *prev
	}
	st.LastApplyAt = now.Format(time.RFC3339)
	st.LastApplyFrom = fromVer
	st.LastApplyTo = toVer
	st.LastApplyResult = outcome
	st.LastApplyError = reason
	if snapshotID != "" {
		st.LastSnapshotID = snapshotID
	}
	if outcome == ApplyResultOK {
		st.CurrentVersion = toVer
		if semver.IsValid(toVer) && semver.IsValid(st.LatestVersion) {
			st.UpdateAvailable = semver.Compare(st.LatestVersion, toVer) > 0
		} else {
			st.UpdateAvailable = false
		}
	} else {
		st.CurrentVersion = fromVer
	}
	_ = WriteStatusFile(u.DataDir, st)

	_ = AppendPendingAudit(u.DataDir, PendingAudit{
		Time:        now,
		FromVersion: fromVer,
		ToVersion:   toVer,
		Result:      outcome,
		Reason:      reason,
		SnapshotID:  snapshotID,
		Source:      source,
	})
}

func (u *Updater) fetchAndVerifyManifest(ctx context.Context, fromDir, requestedVersion string) (*Manifest, error) {
	manifestName := fmt.Sprintf("manifest-%s.json", u.Target)
	sigName := manifestName + ".sig"

	var rawManifest, rawSig []byte
	var err error
	if strings.TrimSpace(fromDir) != "" {
		rawManifest, err = readFileBounded(filepath.Join(fromDir, manifestName), MaxManifestSizeBytes)
		if err != nil {
			return nil, fmt.Errorf("read %s from %s: %w", manifestName, fromDir, err)
		}
		rawSig, err = readFileBounded(filepath.Join(fromDir, sigName), MaxManifestSizeBytes)
		if err != nil {
			return nil, fmt.Errorf("read %s from %s: %w", sigName, fromDir, err)
		}
	} else {
		tag := requestedVersion
		if tag == "" {
			tag, err = u.resolveLatestReleaseTag(ctx)
			if err != nil {
				return nil, err
			}
		}
		baseURL := fmt.Sprintf("%s/%s/releases/download/%s",
			strings.TrimRight(u.GitHubReleaseBase, "/"), u.Publisher, tag)
		rawManifest, err = u.fetchBytes(ctx, baseURL+"/"+manifestName, MaxManifestSizeBytes, "")
		if err != nil {
			return nil, fmt.Errorf("download %s: %w", manifestName, err)
		}
		rawSig, err = u.fetchBytes(ctx, baseURL+"/"+sigName, MaxManifestSizeBytes, "")
		if err != nil {
			return nil, fmt.Errorf("download %s: %w", sigName, err)
		}
		if requestedVersion == "" {
			requestedVersion = tag
		}
	}

	return VerifyManifestRaw(rawManifest, rawSig, u.PublicKeys, u.Publisher, u.Target, requestedVersion)
}

func (u *Updater) resolveLatestReleaseTag(ctx context.Context) (string, error) {
	apiURL := fmt.Sprintf("%s/repos/%s/releases/latest",
		strings.TrimRight(u.GitHubAPIBase, "/"), u.Publisher)
	body, err := u.fetchBytes(ctx, apiURL, MaxManifestSizeBytes, "application/vnd.github+json")
	if err != nil {
		return "", fmt.Errorf("query latest release: %w", err)
	}
	var resp struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("parse latest release response: %w", err)
	}
	tag := strings.TrimSpace(resp.TagName)
	if tag == "" {
		return "", errors.New("latest release response missing tag_name")
	}
	return tag, nil
}

func (u *Updater) fetchBytes(ctx context.Context, rawURL string, maxBytes int64, accept string) ([]byte, error) {
	if err := u.ValidateURLFn(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UpdaterUserAgent)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}

	resp, err := u.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("%w: Content-Length %d > %d", ErrSizeLimitExceeded, resp.ContentLength, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: response exceeded %d bytes", ErrSizeLimitExceeded, maxBytes)
	}
	return data, nil
}

func (u *Updater) downloadToFile(ctx context.Context, rawURL, destPath string, maxBytes int64) error {
	if err := u.ValidateURLFn(rawURL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UpdaterUserAgent)

	resp, err := u.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	if resp.ContentLength > maxBytes {
		return fmt.Errorf("%w: Content-Length %d > %d", ErrSizeLimitExceeded, resp.ContentLength, maxBytes)
	}

	out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		_ = out.Close()
		_ = os.Remove(destPath)
		return err
	}
	if n > maxBytes {
		_ = out.Close()
		_ = os.Remove(destPath)
		return fmt.Errorf("%w: downloaded %d > %d bytes", ErrSizeLimitExceeded, n, maxBytes)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(destPath)
		return err
	}
	return out.Close()
}

func readFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: file %s is %d bytes (limit %d)", ErrSizeLimitExceeded, path, info.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: file %s exceeded %d bytes", ErrSizeLimitExceeded, path, maxBytes)
	}
	return data, nil
}

func atomicReplaceBinary(srcPath, destBinPath string) error {
	if err := os.MkdirAll(filepath.Dir(destBinPath), 0o755); err != nil {
		return err
	}
	stagePath := destBinPath + ".new"
	_ = os.Remove(stagePath)
	if err := copyFileExact(srcPath, stagePath, 0o755); err != nil {
		_ = os.Remove(stagePath)
		return err
	}
	if err := os.Rename(stagePath, destBinPath); err != nil {
		_ = os.Remove(stagePath)
		return err
	}
	return nil
}

func acquireUpdateLock(dataDir string) (func(), error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("ensure data dir %s: %w", dataDir, err)
	}
	lockPath := filepath.Join(dataDir, LockFileName)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open update lock %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrUpdateInProgress
		}
		return nil, fmt.Errorf("lock %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
