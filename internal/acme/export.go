package acme

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ValidateExportDirRelative 对 export_dir 执行纯静态安全校验（不含文件系统检查）：
// 必须为非空相对路径，拒绝绝对路径、Windows 盘符前缀、空字节与 ".." 段。
func ValidateExportDirRelative(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", fmt.Errorf("%w: export_dir contains NUL byte", ErrUnsafeExportPath)
	}
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) || filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("%w: export_dir must be a relative path under %s", ErrUnsafeExportPath, EnvCertExportRoot)
	}
	if strings.Contains(trimmed, `\`) || (len(trimmed) >= 2 && trimmed[1] == ':') {
		return "", fmt.Errorf("%w: export_dir must use POSIX relative path segments", ErrUnsafeExportPath)
	}
	parts := strings.Split(trimmed, "/")
	cleanParts := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return "", fmt.Errorf("%w: export_dir must not contain '..'", ErrUnsafeExportPath)
		}
		cleanParts = append(cleanParts, p)
	}
	if len(cleanParts) == 0 {
		return "", fmt.Errorf("%w: export_dir must specify a subdirectory name", ErrUnsafeExportPath)
	}
	return strings.Join(cleanParts, "/"), nil
}

// ResolveSafeExportDir 将 exportDir 严格限定在 exportRoot 之下并校验所有已存在目录段不存在逃逸符号链接。
func ResolveSafeExportDir(exportRoot, exportDir string) (string, error) {
	rootRaw := strings.TrimSpace(exportRoot)
	if rootRaw == "" {
		return "", ErrExportDisabled
	}
	rel, err := ValidateExportDirRelative(exportDir)
	if err != nil {
		return "", err
	}
	if rel == "" {
		return "", fmt.Errorf("%w: export_dir is empty", ErrUnsafeExportPath)
	}

	absRoot, err := filepath.Abs(rootRaw)
	if err != nil {
		return "", fmt.Errorf("%w: resolve export root: %v", ErrUnsafeExportPath, err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("%w: export root does not exist or cannot be resolved: %v", ErrUnsafeExportPath, err)
	}
	rootInfo, err := os.Stat(realRoot)
	if err != nil || !rootInfo.IsDir() {
		return "", fmt.Errorf("%w: export root must be an existing directory", ErrUnsafeExportPath)
	}

	segments := strings.Split(rel, "/")
	cur := realRoot
	for _, seg := range segments {
		cur = filepath.Join(cur, seg)
		fi, lstatErr := os.Lstat(cur)
		if lstatErr != nil {
			if errors.Is(lstatErr, os.ErrNotExist) {
				break
			}
			return "", fmt.Errorf("%w: stat export path segment: %v", ErrUnsafeExportPath, lstatErr)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			resolved, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				return "", fmt.Errorf("%w: symlink in export path cannot be resolved: %v", ErrUnsafeExportPath, evalErr)
			}
			if !isPathWithinRoot(realRoot, resolved) {
				return "", fmt.Errorf("%w: symlink escapes %s", ErrUnsafeExportPath, EnvCertExportRoot)
			}
		}
	}

	candidate := filepath.Join(realRoot, filepath.FromSlash(rel))
	if !isPathWithinRoot(realRoot, candidate) {
		return "", fmt.Errorf("%w: export_dir escapes %s", ErrUnsafeExportPath, EnvCertExportRoot)
	}
	return candidate, nil
}

// ExportCertificate 将证书链（fullchain.pem）与私钥（privkey.pem）原子写入受限导出目录，权限严格为 0600。
func ExportCertificate(exportRoot, exportDir string, certPEM, keyPEM []byte) (string, error) {
	targetDir, err := ResolveSafeExportDir(exportRoot, exportDir)
	if err != nil {
		return "", err
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return "", fmt.Errorf("%w: cert and key PEM must be non-empty", ErrInvalidInput)
	}

	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return "", fmt.Errorf("create export directory: %w", err)
	}

	absRoot, _ := filepath.Abs(strings.TrimSpace(exportRoot))
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("%w: resolve export root: %v", ErrUnsafeExportPath, err)
	}
	realTarget, err := filepath.EvalSymlinks(targetDir)
	if err != nil {
		return "", fmt.Errorf("%w: resolve target export directory: %v", ErrUnsafeExportPath, err)
	}
	if !isPathWithinRoot(realRoot, realTarget) {
		return "", fmt.Errorf("%w: target directory escapes export root", ErrUnsafeExportPath)
	}

	for _, name := range []string{"fullchain.pem", "privkey.pem"} {
		dest := filepath.Join(realTarget, name)
		if fi, lerr := os.Lstat(dest); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: %s must not be a symlink", ErrUnsafeExportPath, name)
		}
	}

	if err := atomicWriteFileMode(filepath.Join(realTarget, "fullchain.pem"), certPEM, 0o600); err != nil {
		return "", fmt.Errorf("write fullchain.pem: %w", err)
	}
	if err := atomicWriteFileMode(filepath.Join(realTarget, "privkey.pem"), keyPEM, 0o600); err != nil {
		return "", fmt.Errorf("write privkey.pem: %w", err)
	}
	return realTarget, nil
}

func isPathWithinRoot(realRoot, candidate string) bool {
	rel, err := filepath.Rel(realRoot, candidate)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." {
		return false
	}
	if strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return !filepath.IsAbs(rel)
}

func atomicWriteFileMode(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ohmynet-cert-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
