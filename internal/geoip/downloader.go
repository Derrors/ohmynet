package geoip

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	defaultMaxMindBaseURL = "https://download.maxmind.com/geoip/databases"
	maxMMDBDownloadBytes  = 256 * 1024 * 1024 // 256 MiB 安全上限
	maxSHA256BodyBytes    = 4 * 1024
	maxTarEntries         = 64
)

// DownloadResult 记录一次 MMDB 更新下载的结果。
type DownloadResult struct {
	Updated []string `json:"updated"`
	Skipped []string `json:"skipped,omitempty"`
}

func (s *Service) resolveMaxMindLicense(ctx context.Context, cfg Config) (string, [32]byte, error) {
	accountID := strings.TrimSpace(cfg.MaxMindAccountID)
	secID := strings.TrimSpace(cfg.MaxMindLicenseKeySecretID)
	if accountID == "" || secID == "" {
		return "", [32]byte{}, errors.New("maxmind download requires account_id and license_key secret")
	}
	if s.secrets == nil {
		return "", [32]byte{}, errors.New("secret store unavailable")
	}
	if getter, ok := s.secrets.(interface {
		Get(ctx context.Context, id string) (*secret.Metadata, error)
	}); ok {
		meta, err := getter.Get(ctx, secID)
		if err != nil || meta == nil {
			return "", [32]byte{}, fmt.Errorf("lookup maxmind license secret: %w", err)
		}
		if !secret.IsKindAllowedForModule(ModuleName, meta.Kind) {
			return "", [32]byte{}, secret.ScopeMismatchError(ModuleName, secID, meta.Kind)
		}
	}
	licenseKey, err := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), secID)
	if err != nil {
		return "", [32]byte{}, fmt.Errorf("resolve maxmind license key: %w", err)
	}
	return licenseKey, sha256.Sum256([]byte(licenseKey)), nil
}

// DownloadMMDB 根据配置从 MaxMind 官方接口或自定义 URL 下载 MMDB，
// 先写入临时文件并通过 maxminddb.Open 校验后原子替换，最后触发热加载。
// 并发调用共享同一次在途下载（单飞互斥），且整轮下载受整体截止时间约束；
// 若在途期间配置或密钥库中的许可证值发生变化，后续调用方会等待当前下载结束后按新配置重新发起下载。
func (s *Service) DownloadMMDB(ctx context.Context) (*DownloadResult, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cfg, wantGen := s.configSnapshot()

		var (
			licenseKey     string
			wantHasSecret  bool
			wantSecretHash [32]byte
		)
		if cfg.DownloadSource != DownloadSourceCustom {
			var err error
			licenseKey, wantSecretHash, err = s.resolveMaxMindLicense(ctx, cfg)
			if err != nil {
				return nil, err
			}
			wantHasSecret = true
		}

		s.downloadMu.Lock()
		if s.downloadClosed {
			s.downloadMu.Unlock()
			return nil, context.Canceled
		}
		call := s.downloadInflight
		var joinHook func()
		if call == nil {
			call = &downloadCall{
				done:       make(chan struct{}),
				gen:        wantGen,
				hasSecret:  wantHasSecret,
				secretHash: wantSecretHash,
			}
			s.downloadInflight = call
			s.workerWG.Add(1)
			go func(c *downloadCall, runCfg Config, runLicenseKey string) {
				defer s.workerWG.Done()
				timeout := s.downloadTimeout
				if timeout <= 0 {
					timeout = DefaultDownloadTimeout
				}
				dlCtx, cancel := context.WithTimeout(s.workerCtx, timeout)
				defer cancel()

				res, err := s.executeDownloadMMDB(dlCtx, runCfg, runLicenseKey)
				c.res = res
				c.err = err

				s.downloadMu.Lock()
				if s.downloadInflight == c {
					s.downloadInflight = nil
				}
				s.downloadMu.Unlock()
				close(c.done)
			}(call, cfg, licenseKey)
		} else {
			joinHook = s.testOnDownloadJoin
		}
		s.downloadMu.Unlock()
		if joinHook != nil {
			joinHook()
		}

		select {
		case <-call.done:
			if call.gen < wantGen || call.hasSecret != wantHasSecret || call.secretHash != wantSecretHash {
				continue
			}
			return cloneDownloadResult(call.res), call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func cloneDownloadResult(src *DownloadResult) *DownloadResult {
	if src == nil {
		return nil
	}
	out := &DownloadResult{}
	if len(src.Updated) > 0 {
		out.Updated = append([]string(nil), src.Updated...)
	}
	if len(src.Skipped) > 0 {
		out.Skipped = append([]string(nil), src.Skipped...)
	}
	return out
}

func (s *Service) executeDownloadMMDB(ctx context.Context, cfg Config, resolvedLicenseKey string) (*DownloadResult, error) {
	if cfg.MMDBDir == "" {
		return nil, errors.New("geoip mmdb directory is not configured")
	}
	if err := os.MkdirAll(cfg.MMDBDir, 0o755); err != nil {
		return nil, fmt.Errorf("create mmdb dir: %w", err)
	}

	type downloadTarget struct {
		fileName  string
		url       string
		sha256URL string
		httpsOnly bool
		basicUser string
		basicPass string
		optional  bool
	}

	var targets []downloadTarget
	switch cfg.DownloadSource {
	case DownloadSourceCustom:
		if u := strings.TrimSpace(cfg.CustomCityURL); u != "" {
			targets = append(targets, downloadTarget{fileName: CityMMDBFile, url: u, httpsOnly: true})
		}
		if u := strings.TrimSpace(cfg.CustomASNURL); u != "" {
			targets = append(targets, downloadTarget{fileName: ASNMMDBFile, url: u, httpsOnly: true})
		}
		if u := strings.TrimSpace(cfg.CustomCountryURL); u != "" {
			targets = append(targets, downloadTarget{fileName: CountryMMDBFile, url: u, httpsOnly: true, optional: true})
		}
		if len(targets) == 0 {
			return nil, errors.New("custom download source requires at least one MMDB URL")
		}
	default: // DownloadSourceMaxMind
		accountID := strings.TrimSpace(cfg.MaxMindAccountID)
		licenseKey := resolvedLicenseKey
		if licenseKey == "" {
			var err error
			licenseKey, _, err = s.resolveMaxMindLicense(ctx, cfg)
			if err != nil {
				return nil, err
			}
		}
		base := strings.TrimRight(s.maxMindBaseURL, "/")
		httpsOnly := false
		if base == "" {
			base = defaultMaxMindBaseURL
			httpsOnly = true
		}
		targets = []downloadTarget{
			{
				fileName:  CityMMDBFile,
				url:       base + "/GeoLite2-City/download?suffix=tar.gz",
				sha256URL: base + "/GeoLite2-City/download?suffix=tar.gz.sha256",
				httpsOnly: httpsOnly,
				basicUser: accountID,
				basicPass: licenseKey,
			},
			{
				fileName:  ASNMMDBFile,
				url:       base + "/GeoLite2-ASN/download?suffix=tar.gz",
				sha256URL: base + "/GeoLite2-ASN/download?suffix=tar.gz.sha256",
				httpsOnly: httpsOnly,
				basicUser: accountID,
				basicPass: licenseKey,
			},
			{
				fileName:  CountryMMDBFile,
				url:       base + "/GeoLite2-Country/download?suffix=tar.gz",
				sha256URL: base + "/GeoLite2-Country/download?suffix=tar.gz.sha256",
				httpsOnly: httpsOnly,
				basicUser: accountID,
				basicPass: licenseKey,
				optional:  true,
			},
		}
	}

	res := &DownloadResult{}
	for _, tgt := range targets {
		if err := s.downloadAndInstallSingleMMDB(ctx, cfg.MMDBDir, tgt.fileName, tgt.url, tgt.sha256URL, tgt.httpsOnly, tgt.basicUser, tgt.basicPass); err != nil {
			if tgt.optional {
				s.logger.Warn("optional GeoIP MMDB download failed", "file", tgt.fileName, "error", err)
				res.Skipped = append(res.Skipped, tgt.fileName)
				continue
			}
			return res, fmt.Errorf("download %s: %w", tgt.fileName, err)
		}
		res.Updated = append(res.Updated, tgt.fileName)
	}

	if len(res.Updated) > 0 {
		if err := s.mmdb.Reload(cfg.MMDBDir); err != nil {
			return res, fmt.Errorf("reload MMDB after download: %w", err)
		}
		s.purgeUnknownFromMemCache()
	}
	return res, nil
}

func (s *Service) fetchExpectedSHA256(ctx context.Context, httpClient *http.Client, shaURL, basicUser, basicPass string, httpsOnly bool) (string, error) {
	safeURL, err := ValidateSafeURL("mmdb_sha256_url", shaURL, httpsOnly)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, safeURL, nil)
	if err != nil {
		return "", sanitizeHTTPError(err)
	}
	if basicUser != "" || basicPass != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch sha256 checksum: %w", sanitizeHTTPError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("sha256 checksum server returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSHA256BodyBytes))
	if err != nil {
		return "", fmt.Errorf("read sha256 checksum: %w", err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return "", errors.New("sha256 checksum response is empty")
	}
	digest := strings.ToLower(strings.TrimSpace(fields[0]))
	if len(digest) != sha256.Size*2 {
		return "", errors.New("invalid sha256 checksum length")
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return "", errors.New("invalid sha256 checksum encoding")
	}
	return digest, nil
}

func (s *Service) downloadAndInstallSingleMMDB(
	ctx context.Context,
	dir, fileName, rawURL, sha256URL string,
	httpsOnly bool,
	basicUser, basicPass string,
) error {
	safeURL, err := ValidateSafeURL("mmdb_download_url", rawURL, httpsOnly)
	if err != nil {
		return err
	}

	parsedURL, err := url.Parse(safeURL)
	if err != nil {
		return sanitizeHTTPError(err)
	}
	httpClient := s.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:              30 * time.Second,
		DisableClientTimeout: true,
		RootCAs:              s.testRootCAs,
		CheckTargetIP:        s.targetIPChecker(),
		CheckRedirect:        buildSafeCheckRedirect(parsedURL.Scheme, httpsOnly),
	})

	var expectedSHA string
	if sha256URL != "" {
		expectedSHA, err = s.fetchExpectedSHA256(ctx, httpClient, sha256URL, basicUser, basicPass, httpsOnly)
		if err != nil {
			return err
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, safeURL, nil)
	if err != nil {
		return sanitizeHTTPError(err)
	}
	if basicUser != "" || basicPass != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return sanitizeHTTPError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("download server returned HTTP %d", resp.StatusCode)
	}

	randBytes := make([]byte, 6)
	_, _ = rand.Read(randBytes)
	tmpPath := filepath.Join(dir, "."+fileName+".tmp."+hex.EncodeToString(randBytes))
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, maxMMDBDownloadBytes+1)
	stream := io.TeeReader(limited, hasher)
	bufReader := bufio.NewReader(stream)
	magic, err := bufReader.Peek(2)
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("peek download stream: %w", err)
	}

	outFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("create temp mmdb file: %w", err)
	}

	var written int64
	if len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		// gzip 压缩包：按 tar.gz 解包并仅提取其中的 .mmdb 文件（不解压其他条目）
		written, err = extractMMDBFromTarGz(bufReader, outFile, maxMMDBDownloadBytes)
		if err == nil && expectedSHA != "" {
			// 读完剩余压缩流尾部（tar 零块与 gzip trailer），确保 SHA-256 覆盖完整响应体。
			_, _ = io.Copy(io.Discard, bufReader)
		}
	} else {
		written, err = io.Copy(outFile, io.LimitReader(bufReader, maxMMDBDownloadBytes+1))
		if err == nil && written > maxMMDBDownloadBytes {
			err = errors.New("downloaded mmdb file exceeds size limit")
		}
	}
	closeErr := outFile.Close()
	if err != nil {
		if ctx.Err() != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			return ctx.Err()
		}
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if closeErr != nil {
		return closeErr
	}
	if written == 0 {
		return errors.New("downloaded mmdb file is empty")
	}

	if expectedSHA != "" {
		actualSHA := hex.EncodeToString(hasher.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedSHA)) != 1 {
			return fmt.Errorf("sha256 checksum mismatch for %s", fileName)
		}
	}

	// 校验临时文件能够被 maxminddb 正常打开，避免损坏文件覆盖现有库。
	if err := ValidateMMDBFile(tmpPath); err != nil {
		return err
	}

	finalPath := filepath.Join(dir, fileName)
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return fmt.Errorf("replace %s: %w", fileName, err)
	}
	cleanupTmp = false
	return nil
}

func sanitizeHTTPError(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s %s: %w", ue.Op, SanitizeURLForError(ue.URL), sanitizeHTTPError(ue.Err))
	}
	return err
}

func extractMMDBFromTarGz(r io.Reader, dst io.Writer, maxBytes int64) (int64, error) {
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("open gzip stream: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return 0, errors.New("no .mmdb file found inside tar.gz archive")
		}
		if err != nil {
			return 0, fmt.Errorf("read tar entry: %w", err)
		}
		entries++
		if entries > maxTarEntries {
			return 0, fmt.Errorf("tar.gz archive exceeds maximum entry limit (%d)", maxTarEntries)
		}
		// 仅允许普通文件，跳过目录/符号链接等非普通条目，且不解压任何非 .mmdb 条目。
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		cleanName := filepath.ToSlash(filepath.Clean(hdr.Name))
		if strings.HasPrefix(cleanName, "/") || strings.HasPrefix(cleanName, "..") || strings.Contains(cleanName, "/../") {
			return 0, errors.New("tar.gz archive contains unsafe entry path")
		}
		if strings.HasSuffix(strings.ToLower(cleanName), ".mmdb") {
			n, copyErr := io.Copy(dst, io.LimitReader(tr, maxBytes+1))
			if copyErr != nil {
				return 0, fmt.Errorf("extract %s: %w", filepath.Base(cleanName), copyErr)
			}
			if n > maxBytes {
				return 0, errors.New("extracted mmdb exceeds size limit")
			}
			return n, nil
		}
	}
}
