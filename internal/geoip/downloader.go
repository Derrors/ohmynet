package geoip

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/rand"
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
)

// DownloadResult 记录一次 MMDB 更新下载的结果。
type DownloadResult struct {
	Updated []string `json:"updated"`
	Skipped []string `json:"skipped,omitempty"`
}

// DownloadMMDB 根据配置从 MaxMind 官方接口或自定义 URL 下载 MMDB，
// 先写入临时文件并通过 maxminddb.Open 校验后原子替换，最后触发热加载。
func (s *Service) DownloadMMDB(ctx context.Context) (*DownloadResult, error) {
	cfg := s.Config()
	if cfg.MMDBDir == "" {
		return nil, errors.New("geoip mmdb directory is not configured")
	}
	if err := os.MkdirAll(cfg.MMDBDir, 0o755); err != nil {
		return nil, fmt.Errorf("create mmdb dir: %w", err)
	}

	type downloadTarget struct {
		fileName  string
		url       string
		basicUser string
		basicPass string
		optional  bool
	}

	var targets []downloadTarget
	switch cfg.DownloadSource {
	case DownloadSourceCustom:
		if u := strings.TrimSpace(cfg.CustomCityURL); u != "" {
			targets = append(targets, downloadTarget{fileName: CityMMDBFile, url: u})
		}
		if u := strings.TrimSpace(cfg.CustomASNURL); u != "" {
			targets = append(targets, downloadTarget{fileName: ASNMMDBFile, url: u})
		}
		if u := strings.TrimSpace(cfg.CustomCountryURL); u != "" {
			targets = append(targets, downloadTarget{fileName: CountryMMDBFile, url: u, optional: true})
		}
		if len(targets) == 0 {
			return nil, errors.New("custom download source requires at least one MMDB URL")
		}
	default: // DownloadSourceMaxMind
		accountID := strings.TrimSpace(cfg.MaxMindAccountID)
		secID := strings.TrimSpace(cfg.MaxMindLicenseKeySecretID)
		if accountID == "" || secID == "" {
			return nil, errors.New("maxmind download requires account_id and license_key secret")
		}
		if s.secrets == nil {
			return nil, errors.New("secret store unavailable")
		}
		licenseKey, err := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), secID)
		if err != nil {
			return nil, fmt.Errorf("resolve maxmind license key: %w", err)
		}
		base := strings.TrimRight(s.maxMindBaseURL, "/")
		if base == "" {
			base = defaultMaxMindBaseURL
		}
		targets = []downloadTarget{
			{
				fileName:  CityMMDBFile,
				url:       base + "/GeoLite2-City/download?suffix=tar.gz",
				basicUser: accountID,
				basicPass: licenseKey,
			},
			{
				fileName:  ASNMMDBFile,
				url:       base + "/GeoLite2-ASN/download?suffix=tar.gz",
				basicUser: accountID,
				basicPass: licenseKey,
			},
			{
				fileName:  CountryMMDBFile,
				url:       base + "/GeoLite2-Country/download?suffix=tar.gz",
				basicUser: accountID,
				basicPass: licenseKey,
				optional:  true,
			},
		}
	}

	res := &DownloadResult{}
	for _, tgt := range targets {
		if err := s.downloadAndInstallSingleMMDB(ctx, cfg.MMDBDir, tgt.fileName, tgt.url, tgt.basicUser, tgt.basicPass); err != nil {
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
	}
	return res, nil
}

func (s *Service) downloadAndInstallSingleMMDB(
	ctx context.Context,
	dir, fileName, rawURL, basicUser, basicPass string,
) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("invalid download URL %q", rawURL)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return err
	}
	if basicUser != "" || basicPass != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}

	httpClient := s.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:              30 * time.Second,
		DisableClientTimeout: true,
	})
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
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

	limited := io.LimitReader(resp.Body, maxMMDBDownloadBytes+1)
	bufReader := bufio.NewReader(limited)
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
		// gzip 压缩包：按 tar.gz 解包并提取其中的 .mmdb 文件
		written, err = extractMMDBFromTarGz(bufReader, outFile, maxMMDBDownloadBytes)
	} else {
		written, err = io.Copy(outFile, io.LimitReader(bufReader, maxMMDBDownloadBytes+1))
		if err == nil && written > maxMMDBDownloadBytes {
			err = errors.New("downloaded mmdb file exceeds size limit")
		}
	}
	closeErr := outFile.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if written == 0 {
		return errors.New("downloaded mmdb file is empty")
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

func extractMMDBFromTarGz(r io.Reader, dst io.Writer, maxBytes int64) (int64, error) {
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("open gzip stream: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return 0, errors.New("no .mmdb file found inside tar.gz archive")
		}
		if err != nil {
			return 0, fmt.Errorf("read tar entry: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if strings.HasSuffix(strings.ToLower(hdr.Name), ".mmdb") {
			n, copyErr := io.Copy(dst, io.LimitReader(tr, maxBytes+1))
			if copyErr != nil {
				return 0, fmt.Errorf("extract %s: %w", hdr.Name, copyErr)
			}
			if n > maxBytes {
				return 0, errors.New("extracted mmdb exceeds size limit")
			}
			return n, nil
		}
	}
}
