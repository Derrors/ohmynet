package acme

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// exportRenameFn 允许包内单元测试在两次原子替换之间注入故障，验证成对回滚语义。
var exportRenameFn = os.Rename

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

// ExportCertificate 将证书链（fullchain.pem）与私钥（privkey.pem）成对原子替换写入受限导出目录（权限严格 0600）。
// 两个新文件先写入同目录临时文件并 fsync，对原文件建立可恢复副本后再依次替换；任一步失败立即恢复原配对，完成后 fsync 目录并清理副本。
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

	certPath := filepath.Join(realTarget, "fullchain.pem")
	keyPath := filepath.Join(realTarget, "privkey.pem")
	for _, p := range []string{certPath, keyPath} {
		if fi, lerr := os.Lstat(p); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: %s must not be a symlink", ErrUnsafeExportPath, filepath.Base(p))
		}
	}

	// 1. 先把新证书链与新私钥分别写入同目录临时文件并 fsync。
	newCertTmp, err := writeSyncedTempFile(realTarget, ".ohmynet-fullchain-*.tmp", certPEM, 0o600)
	if err != nil {
		return "", fmt.Errorf("stage fullchain.pem: %w", err)
	}
	keepNewCertTmp := true
	defer func() {
		if keepNewCertTmp {
			_ = os.Remove(newCertTmp)
		}
	}()

	newKeyTmp, err := writeSyncedTempFile(realTarget, ".ohmynet-privkey-*.tmp", keyPEM, 0o600)
	if err != nil {
		return "", fmt.Errorf("stage privkey.pem: %w", err)
	}
	keepNewKeyTmp := true
	defer func() {
		if keepNewKeyTmp {
			_ = os.Remove(newKeyTmp)
		}
	}()

	// 2. 替换前为已存在的原文件建立同目录可恢复副本（优先硬链接，不支持硬链接时回退到同目录落盘副本）。
	certBackup, err := createRollbackBackup(certPath, realTarget, ".ohmynet-fullchain-*.bak")
	if err != nil {
		return "", fmt.Errorf("backup existing fullchain.pem: %w", err)
	}
	defer func() {
		if certBackup != "" {
			_ = os.Remove(certBackup)
		}
	}()

	keyBackup, err := createRollbackBackup(keyPath, realTarget, ".ohmynet-privkey-*.bak")
	if err != nil {
		return "", fmt.Errorf("backup existing privkey.pem: %w", err)
	}
	defer func() {
		if keyBackup != "" {
			_ = os.Remove(keyBackup)
		}
	}()

	// 3. 依次 rename 两个目标文件；任一步失败立即恢复原有一对。
	if err := exportRenameFn(newCertTmp, certPath); err != nil {
		return "", fmt.Errorf("replace fullchain.pem: %w", err)
	}
	keepNewCertTmp = false

	if err := exportRenameFn(newKeyTmp, keyPath); err != nil {
		var rbErr error
		if certBackup != "" {
			if rErr := os.Rename(certBackup, certPath); rErr != nil {
				rbErr = fmt.Errorf("restore fullchain.pem: %w", rErr)
			} else {
				certBackup = ""
			}
		} else {
			if rErr := os.Remove(certPath); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
				rbErr = fmt.Errorf("remove staged fullchain.pem: %w", rErr)
			}
		}
		_ = fsyncExportDir(realTarget)
		if rbErr != nil {
			return "", fmt.Errorf("replace privkey.pem: %w (rollback failed: %v)", err, rbErr)
		}
		return "", fmt.Errorf("replace privkey.pem: %w", err)
	}
	keepNewKeyTmp = false

	// 4. 清理副本并对导出目录执行 fsync，确保成对替换在崩溃后持久可见。
	if certBackup != "" {
		_ = os.Remove(certBackup)
		certBackup = ""
	}
	if keyBackup != "" {
		_ = os.Remove(keyBackup)
		keyBackup = ""
	}
	if err := fsyncExportDir(realTarget); err != nil {
		return "", fmt.Errorf("fsync export directory: %w", err)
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

func writeSyncedTempFile(dir, pattern string, data []byte, mode os.FileMode) (string, error) {
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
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
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	cleanup = false
	return tmpPath, nil
}

func createRollbackBackup(origPath, dir, pattern string) (string, error) {
	fi, err := os.Lstat(origPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %s must not be a symlink", ErrUnsafeExportPath, filepath.Base(origPath))
	}
	probe, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	backupPath := probe.Name()
	_ = probe.Close()
	_ = os.Remove(backupPath)

	if err := os.Link(origPath, backupPath); err == nil {
		return backupPath, nil
	} else if !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.ENOSYS) && !errors.Is(err, syscall.EOPNOTSUPP) {
		return "", err
	}

	// 文件系统不支持硬链接时，回退为同目录独立落盘副本。
	src, err := os.Open(origPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = src.Close() }()
	data, err := io.ReadAll(src)
	if err != nil {
		return "", err
	}
	return writeSyncedTempFile(dir, pattern, data, fi.Mode().Perm())
}

func fsyncExportDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
