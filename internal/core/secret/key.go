// Package secret 提供基于 AES-256-GCM 的密钥库管理与主密钥加载能力。
package secret

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ErrMissingMasterKey 表示密钥库中已有加密记录，但找不到任何主密钥来源，拒绝自动生成新密钥。
var ErrMissingMasterKey = errors.New("master key is missing while encrypted secrets already exist")

const (
	// MasterKeySize 为 AES-256 所需的 32 字节主密钥长度。
	MasterKeySize = 32
	// CurrentKeyVersion 为当前主密钥版本号，为未来轮换预留。
	CurrentKeyVersion = 1

	// EnvMasterKey 是直接传入 base64 编码主密钥的环境变量名。
	EnvMasterKey = "OHMYNET_MASTER_KEY"
	// EnvMasterKeyFile 是指定主密钥文件路径的环境变量名。
	EnvMasterKeyFile = "OHMYNET_MASTER_KEY_FILE"
	// DefaultMasterKeyFilename 是数据根目录下默认的主密钥文件名。
	DefaultMasterKeyFilename = "master.key"
)

// KeyConfig 指定主密钥加载参数。
type KeyConfig struct {
	// DataRootDir 为 ohmynet 数据根目录，默认主密钥位于 <DataRootDir>/master.key。
	DataRootDir string
	// EnvKey 可在测试中覆盖 OHMYNET_MASTER_KEY；为空时从环境变量读取（仅当 UseExplicitEnv 为 false）。
	EnvKey string
	// EnvKeyFile 可在测试中覆盖 OHMYNET_MASTER_KEY_FILE。
	EnvKeyFile string
	// UseExplicitEnv 为 true 时直接使用 EnvKey/EnvKeyFile 字段，不读取进程环境变量。
	UseExplicitEnv bool
	// DisallowAutoGenerate 为 true 时（如 secrets 集合非空），找不到主密钥来源时直接报错而不自动生成新密钥。
	DisallowAutoGenerate bool
	// Logger 用于输出自动生成主密钥的告警日志（只输出路径，不输出密钥内容）。
	Logger *slog.Logger
}

// HasStoredSecrets 返回 secrets 集合中是否已存在加密记录。
func HasStoredSecrets(app core.App) (bool, error) {
	var count int
	if err := app.DB().Select("COUNT(*)").From(collections.CollectionSecrets).Row(&count); err != nil {
		return false, fmt.Errorf("count stored secrets: %w", err)
	}
	return count > 0, nil
}

// LoadMasterKeyForApp 结合数据库当前是否已有密钥记录加载主密钥。
// 当 secrets 集合非空时，严禁自动生成新主密钥，防止静默进入混合密钥状态。
func LoadMasterKeyForApp(app core.App, cfg KeyConfig) (*MasterKey, error) {
	hasSecrets, err := HasStoredSecrets(app)
	if err != nil {
		return nil, err
	}
	cfg.DisallowAutoGenerate = hasSecrets
	return LoadOrGenerateMasterKey(cfg)
}

// MasterKey 保存已验证的 32 字节主密钥及其来源说明（不含明文）。
type MasterKey struct {
	Bytes   []byte
	Version int
	Source  string
}

// LoadOrGenerateMasterKey 按优先级加载主密钥：
// 1. OHMYNET_MASTER_KEY（base64 编码的 32 字节）
// 2. OHMYNET_MASTER_KEY_FILE（权限不宽于 0600 的 base64 文本文件）
// 3. <DataRootDir>/master.key（都不存在时以 O_CREATE|O_EXCL 和 0600 自动生成）
func LoadOrGenerateMasterKey(cfg KeyConfig) (*MasterKey, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	envKey := cfg.EnvKey
	envKeyFile := cfg.EnvKeyFile
	if !cfg.UseExplicitEnv {
		envKey = os.Getenv(EnvMasterKey)
		envKeyFile = os.Getenv(EnvMasterKeyFile)
	}

	if strings.TrimSpace(envKey) != "" {
		raw, err := decodeMasterKeyText(envKey)
		if err != nil {
			return nil, fmt.Errorf("invalid %s: %w", EnvMasterKey, err)
		}
		return &MasterKey{
			Bytes:   raw,
			Version: CurrentKeyVersion,
			Source:  "env:" + EnvMasterKey,
		}, nil
	}

	defaultPath := filepath.Join(cfg.DataRootDir, DefaultMasterKeyFilename)

	if strings.TrimSpace(envKeyFile) != "" {
		keyPath := strings.TrimSpace(envKeyFile)
		if _, err := os.Stat(keyPath); err == nil {
			raw, err := readMasterKeyFile(keyPath)
			if err != nil {
				return nil, err
			}
			return &MasterKey{
				Bytes:   raw,
				Version: CurrentKeyVersion,
				Source:  "file:" + keyPath,
			}, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("stat master key file %q: %w", keyPath, err)
		} else if !sameCleanPath(keyPath, defaultPath) {
			return nil, fmt.Errorf("master key file configured by %s does not exist: %q", EnvMasterKeyFile, keyPath)
		}
		// 若 OHMYNET_MASTER_KEY_FILE 恰好指向默认 <dir>/master.key 且尚未创建，则走自动生成流程。
	}

	if cfg.DataRootDir == "" {
		return nil, errors.New("data root directory is required when master key env vars are not set")
	}

	if _, err := os.Stat(defaultPath); err == nil {
		raw, err := readMasterKeyFile(defaultPath)
		if err != nil {
			return nil, err
		}
		return &MasterKey{
			Bytes:   raw,
			Version: CurrentKeyVersion,
			Source:  "file:" + defaultPath,
		}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat master key file %q: %w", defaultPath, err)
	}

	if cfg.DisallowAutoGenerate {
		return nil, fmt.Errorf("%w: restore %q or configure %s / %s before starting", ErrMissingMasterKey, defaultPath, EnvMasterKeyFile, EnvMasterKey)
	}

	raw, created, err := generateMasterKeyFile(defaultPath)
	if err != nil {
		return nil, err
	}
	if created {
		logger.Warn("auto-generated master key file; back it up safely because losing it makes stored secrets unrecoverable",
			"path", defaultPath,
		)
	}
	return &MasterKey{
		Bytes:   raw,
		Version: CurrentKeyVersion,
		Source:  "file:" + defaultPath,
	}, nil
}

func sameCleanPath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA == nil && errB == nil {
		return absA == absB
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func readMasterKeyFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat master key file %q: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("master key path %q is a directory", path)
	}
	// 禁止权限宽于 0600（如 group/other 任意权限或 owner 可执行位）。
	perm := info.Mode().Perm()
	if perm&^0o600 != 0 {
		return nil, fmt.Errorf("master key file %q has insecure permissions %04o (must be 0600 or stricter)", path, perm)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read master key file %q: %w", path, err)
	}

	raw, err := decodeMasterKeyText(string(data))
	if err != nil {
		return nil, fmt.Errorf("invalid master key file %q: %w", path, err)
	}
	return raw, nil
}

func decodeMasterKeyText(text string) ([]byte, error) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return nil, errors.New("master key is empty")
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, errors.New("master key must be valid base64 encoding of 32 bytes")
	}
	if len(raw) != MasterKeySize {
		return nil, fmt.Errorf("master key length is %d bytes, expected %d bytes", len(raw), MasterKeySize)
	}
	return raw, nil
}

// generateMasterKeyFile 使用 crypto/rand 生成主密钥并以 O_CREATE|O_EXCL 与 0600 写入文件。
// 若并发启动时文件已被抢先创建，绝不覆盖，转而读取并校验已存在文件。
func generateMasterKeyFile(path string) ([]byte, bool, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, fmt.Errorf("create master key directory: %w", err)
	}

	raw := make([]byte, MasterKeySize)
	if _, err := rand.Read(raw); err != nil {
		return nil, false, fmt.Errorf("generate random master key: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(raw) + "\n"

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			existing, readErr := readMasterKeyFile(path)
			if readErr != nil {
				return nil, false, readErr
			}
			return existing, false, nil
		}
		return nil, false, fmt.Errorf("create master key file %q: %w", path, err)
	}

	writeErr := func() error {
		if err := f.Chmod(0o600); err != nil {
			return err
		}
		if _, err := f.WriteString(encoded); err != nil {
			return err
		}
		return f.Sync()
	}()
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(path)
		return nil, false, fmt.Errorf("write master key file %q: %w", path, writeErr)
	}
	if closeErr != nil {
		return nil, false, fmt.Errorf("close master key file %q: %w", path, closeErr)
	}
	return raw, true, nil
}
