package managed

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

const (
	// ManagedProvidersDirName 是托管 provider 文件在 config_path 同级目录下的固定子目录名（M4a §5 #4）。
	ManagedProvidersDirName = "ohmynet-providers"
)

var validProviderFilenameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}\.yaml$`)

// FileSystem 抽象 mihomo_config 模块的磁盘读写、目录同步与符号链接检查操作，
// 便于单元测试注入故障并严格断言多文件写入与目录 fsync 的调用顺序。
type FileSystem interface {
	Open(path string) (io.ReadCloser, error)
	ReadFile(path string) ([]byte, error)
	Lstat(path string) (os.FileInfo, error)
	MkdirAll(path string, perm os.FileMode) error
	ReadDir(path string) ([]os.DirEntry, error)
	Remove(path string) error
	AtomicWritePreserveMode(path string, data []byte, mode os.FileMode, uid, gid int, hasOwner bool) error
	SyncDir(dir string) error
}

// osFileSystem 是基于真实操作系统的 FileSystem 实现，每次原子 rename 与删除后均执行目录 fsync。
type osFileSystem struct{}

func (osFileSystem) Open(path string) (io.ReadCloser, error) {
	return os.Open(path)
}

func (osFileSystem) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (osFileSystem) Lstat(path string) (os.FileInfo, error) {
	return os.Lstat(path)
}

func (osFileSystem) MkdirAll(path string, perm os.FileMode) error {
	return os.MkdirAll(path, perm)
}

func (osFileSystem) ReadDir(path string) ([]os.DirEntry, error) {
	return os.ReadDir(path)
}

func (osFileSystem) Remove(path string) error {
	return os.Remove(path)
}

func (osFileSystem) AtomicWritePreserveMode(path string, data []byte, mode os.FileMode, uid, gid int, hasOwner bool) error {
	if err := atomicWriteFilePreserveMode(path, data, mode, uid, gid, hasOwner); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func (osFileSystem) SyncDir(dir string) error {
	return syncDirectory(dir)
}

func syncDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open directory %s for fsync: %w", dir, err)
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return fmt.Errorf("fsync directory %s: %w", dir, syncErr)
	}
	return closeErr
}

// ValidateProviderFilename 校验托管 provider 文件名仅包含来源 ID 与 .yaml 后缀（禁止路径分隔符与 ..）。
func ValidateProviderFilename(filename string) error {
	if !validProviderFilenameRe.MatchString(filename) {
		return fmt.Errorf("%w: invalid provider filename %q (must be <source_id>.yaml)", ErrInvalidInput, filename)
	}
	return nil
}

// ProviderDirForConfig 返回 config_path 所在目录下的 ohmynet-providers 路径，并校验 config_path 及父目录无符号链接。
func ProviderDirForConfig(fs FileSystem, configPath string) (string, error) {
	cleanCfg := filepath.Clean(strings.TrimSpace(configPath))
	if cleanCfg == "" || cleanCfg == "." || !filepath.IsAbs(cleanCfg) {
		return "", fmt.Errorf("%w: config_path must be an absolute path", ErrInvalidInput)
	}
	info, err := fs.Lstat(cleanCfg)
	if err != nil {
		return "", fmt.Errorf("stat config file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: config_path %q must not be a symbolic link", ErrInvalidInput, cleanCfg)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: config_path %q must be a regular file", ErrInvalidInput, cleanCfg)
	}
	provDir := filepath.Join(filepath.Dir(cleanCfg), ManagedProvidersDirName)
	if pInfo, err := fs.Lstat(provDir); err == nil {
		if pInfo.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: provider directory %q must not be a symbolic link", ErrInvalidInput, provDir)
		}
		if !pInfo.IsDir() {
			return "", fmt.Errorf("%w: provider path %q exists and is not a directory", ErrInvalidInput, provDir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("stat provider directory: %w", err)
	}
	return provDir, nil
}

// ValidateProviderTargetPath 严格校验 provider 目标文件位于 <config_dir>/ohmynet-providers/ 内且无路径逃逸与符号链接（§5 #4）。
func ValidateProviderTargetPath(fs FileSystem, configPath, filename string) (providerDir string, fullPath string, err error) {
	if err := ValidateProviderFilename(filename); err != nil {
		return "", "", err
	}
	providerDir, err = ProviderDirForConfig(fs, configPath)
	if err != nil {
		return "", "", err
	}
	fullPath = filepath.Join(providerDir, filename)
	rel, err := filepath.Rel(providerDir, fullPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || strings.Contains(rel, string(filepath.Separator)) {
		return "", "", fmt.Errorf("%w: provider path escape rejected for %q", ErrInvalidInput, filename)
	}
	if fInfo, err := fs.Lstat(fullPath); err == nil {
		if fInfo.Mode()&os.ModeSymlink != 0 {
			return "", "", fmt.Errorf("%w: provider file %q must not be a symbolic link", ErrInvalidInput, fullPath)
		}
		if !fInfo.Mode().IsRegular() {
			return "", "", fmt.Errorf("%w: provider file %q must be a regular file", ErrInvalidInput, fullPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", "", fmt.Errorf("stat provider file %q: %w", filename, err)
	}
	return providerDir, fullPath, nil
}

// ReadRegularConfigWithFS 使用注入的 FileSystem 只读读取常规 config.yaml（拒绝符号链接）。
func ReadRegularConfigWithFS(fs FileSystem, configPath string) ([]byte, os.FileInfo, error) {
	clean := filepath.Clean(strings.TrimSpace(configPath))
	if clean == "" || clean == "." {
		return nil, nil, fmt.Errorf("%w: config_path is empty", ErrInvalidInput)
	}
	info, err := fs.Lstat(clean)
	if err != nil {
		return nil, nil, fmt.Errorf("stat config file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("%w: config_path must not be a symbolic link", ErrInvalidInput)
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: config_path must be a regular file", ErrInvalidInput)
	}
	raw, err := fs.ReadFile(clean)
	if err != nil {
		return nil, nil, fmt.Errorf("read config file: %w", err)
	}
	return raw, info, nil
}

// ReadAllManagedProviderFiles 读取 <config_dir>/ohmynet-providers/ 下全部常规 .yaml 文件及其 SHA-256（拒绝符号链接）。
func ReadAllManagedProviderFiles(fs FileSystem, configPath string) (map[string][]byte, map[string]string, error) {
	provDir, err := ProviderDirForConfig(fs, configPath)
	if err != nil {
		return nil, nil, err
	}
	entries, err := fs.ReadDir(provDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string][]byte{}, map[string]string{}, nil
		}
		return nil, nil, fmt.Errorf("read provider directory: %w", err)
	}

	files := make(map[string][]byte, len(entries))
	hashes := make(map[string]string, len(entries))
	names := make([]string, 0, len(entries))
	for _, ent := range entries {
		names = append(names, ent.Name())
	}
	sort.Strings(names)

	for _, name := range names {
		if !strings.HasSuffix(name, ".yaml") {
			continue
		}
		if err := ValidateProviderFilename(name); err != nil {
			continue
		}
		_, fullPath, err := ValidateProviderTargetPath(fs, configPath, name)
		if err != nil {
			return nil, nil, err
		}
		raw, err := fs.ReadFile(fullPath)
		if err != nil {
			return nil, nil, fmt.Errorf("read provider file %s: %w", name, err)
		}
		files[name] = raw
		hashes[name] = SHA256Hex(raw)
	}
	return files, hashes, nil
}

func hashFileStream(fs FileSystem, path string) (string, error) {
	rc, err := fs.Open(path)
	if err != nil {
		return "", err
	}
	defer rc.Close()
	h := sha256.New()
	if _, err := io.Copy(h, rc); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// HashRegularConfigWithFS 流式计算常规 config.yaml 的 SHA-256（拒绝符号链接，不保留文件内容）。
func HashRegularConfigWithFS(fs FileSystem, configPath string) (string, os.FileInfo, error) {
	clean := filepath.Clean(strings.TrimSpace(configPath))
	if clean == "" || clean == "." {
		return "", nil, fmt.Errorf("%w: config_path is empty", ErrInvalidInput)
	}
	info, err := fs.Lstat(clean)
	if err != nil {
		return "", nil, fmt.Errorf("stat config file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("%w: config_path must not be a symbolic link", ErrInvalidInput)
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("%w: config_path must be a regular file", ErrInvalidInput)
	}
	sum, err := hashFileStream(fs, clean)
	if err != nil {
		return "", nil, fmt.Errorf("hash config file: %w", err)
	}
	return sum, info, nil
}

// HashAllManagedProviderFiles 流式计算 <config_dir>/ohmynet-providers/ 下全部常规 .yaml 文件的 SHA-256（拒绝符号链接，不保留内容）。
func HashAllManagedProviderFiles(fs FileSystem, configPath string) (map[string]string, error) {
	provDir, err := ProviderDirForConfig(fs, configPath)
	if err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(provDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("read provider directory: %w", err)
	}

	hashes := make(map[string]string, len(entries))
	names := make([]string, 0, len(entries))
	for _, ent := range entries {
		names = append(names, ent.Name())
	}
	sort.Strings(names)

	for _, name := range names {
		if !strings.HasSuffix(name, ".yaml") {
			continue
		}
		if err := ValidateProviderFilename(name); err != nil {
			continue
		}
		_, fullPath, err := ValidateProviderTargetPath(fs, configPath, name)
		if err != nil {
			return nil, err
		}
		sum, err := hashFileStream(fs, fullPath)
		if err != nil {
			return nil, fmt.Errorf("hash provider file %s: %w", name, err)
		}
		hashes[name] = sum
	}
	return hashes, nil
}

// ListUnknownProviderDirFiles 列出 <config_dir>/ohmynet-providers/ 中不在 knownManaged 集合内的文件（含非标准命名），
// 供预览告警提示用户「目录中存在未知文件，ohmynet 不会删除它们」（M9）。
func ListUnknownProviderDirFiles(fs FileSystem, configPath string, knownManaged map[string]bool) ([]string, error) {
	provDir, err := ProviderDirForConfig(fs, configPath)
	if err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(provDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read provider directory: %w", err)
	}
	var unknown []string
	for _, ent := range entries {
		name := ent.Name()
		if knownManaged[name] {
			continue
		}
		unknown = append(unknown, name)
	}
	sort.Strings(unknown)
	return unknown, nil
}

func atomicWriteFilePreserveMode(path string, data []byte, mode os.FileMode, uid, gid int, hasOwner bool) error {
	if mode == 0 {
		mode = 0o600
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ohmynet-mihomo-*.tmp")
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

	if err := tmp.Chmod(mode.Perm()); err != nil {
		_ = tmp.Close()
		return err
	}
	if hasOwner {
		// S11: 尽力保留原文件属主（非 root 环境下忽略 EPERM）
		_ = tmp.Chown(uid, gid)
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

func extractFileOwner(info os.FileInfo) (uid, gid int, ok bool) {
	if info == nil {
		return 0, 0, false
	}
	if st, matched := info.Sys().(*syscall.Stat_t); matched && st != nil {
		return int(st.Uid), int(st.Gid), true
	}
	return 0, 0, false
}

func readRegularConfigFile(path string) ([]byte, os.FileInfo, error) {
	cleaned := strings.TrimSpace(path)
	if cleaned == "" {
		return nil, nil, fmt.Errorf("%w: config_path is empty", ErrInvalidInput)
	}
	// S11: 使用 Lstat 明确拒绝符号链接，防止原子 rename 破坏符号链接或跨目录篡改
	info, err := os.Lstat(cleaned)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: stat config_path %q: %v", ErrInvalidInput, cleaned, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("%w: config_path %q must not be a symlink; configure the real file path directly", ErrInvalidInput, cleaned)
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: config_path %q is not a regular file", ErrInvalidInput, cleaned)
	}
	raw, err := os.ReadFile(cleaned)
	if err != nil {
		return nil, nil, fmt.Errorf("read config_path %q: %w", cleaned, err)
	}
	return raw, info, nil
}
