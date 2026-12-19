package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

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
