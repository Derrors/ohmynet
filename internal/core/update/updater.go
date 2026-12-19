package update

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/version"
	"github.com/Derrors/ohmynet/internal/netx"

	"golang.org/x/mod/semver"
)

const (
	// UpdaterUserAgent 为向 GitHub 发起检查与下载时使用的通用 User-Agent，不携带任何本机信息。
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

// Updater 封装签名自更新的 check / apply / status / run 核心流程。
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
		UnitName:  "ohmynet.service",
		HealthURL: healthURL,
		HTTPClient: netMgr.NewSystemHTTPClient(netx.HTTPClientOptions{
			Timeout:      5 * time.Second,
			DisableProxy: true,
		}),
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

// buildDownloadHTTPClient 通过 netx.NewSystemHTTPClient 构造遵循系统路由、不绑定物理网卡、
// 并在每一跳重定向校验域名白名单的出站 HTTP 客户端。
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

// Status 检查运行权限与环境后返回当前更新状态。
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
	if err := u.recoverPendingRestoreIfNeeded(ctx); err != nil {
		return nil, err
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

// Run 供 systemd timer 调用，按 OHMYNET_UPDATE_POLICY（off / check / auto）执行检查或自动安装。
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
