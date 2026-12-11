package managed

import (
	"encoding/json"
	"strings"
)

// SnapshotBundle 表示加密存入 snapshots 集合的 M4a 多文件快照包（A4 #2）。
// 保持对 M3a 纯文本 config.yaml 快照的完全向后兼容：解码时若非合法的 v1 Bundle JSON，
// 自动视为纯文本 config.yaml 快照且 ProviderFiles 为 nil。
type SnapshotBundle struct {
	Version       int               `json:"ohmynet_snapshot_bundle_version"`
	ConfigYAML    string            `json:"config_yaml"`
	ProviderFiles map[string]string `json:"provider_files,omitempty"`
	ManagedFiles  []string          `json:"managed_files,omitempty"`
}

// EncodeSnapshotBundle 将 config.yaml 原文与所有托管 provider 文件编码为可加密存储的快照 Bundle。
func EncodeSnapshotBundle(configYAML []byte, providerFiles map[string][]byte) (string, error) {
	return EncodeSnapshotBundleWithManaged(configYAML, providerFiles, nil)
}

// EncodeSnapshotBundleWithManaged 将 config.yaml、provider 文件及受 ohmynet 管理的 provider 文件清单编码为 Bundle（M9）。
func EncodeSnapshotBundleWithManaged(configYAML []byte, providerFiles map[string][]byte, managedFiles []string) (string, error) {
	pf := make(map[string]string, len(providerFiles))
	for k, v := range providerFiles {
		pf[k] = string(v)
	}
	var mf []string
	if len(managedFiles) > 0 {
		mf = append([]string(nil), managedFiles...)
	}
	b := SnapshotBundle{
		Version:       1,
		ConfigYAML:    string(configYAML),
		ProviderFiles: pf,
		ManagedFiles:  mf,
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// DecodeSnapshotBundle 解码快照正文：返回是否为 M4a Bundle；若是 M3a 纯文本快照则自动封装进 ConfigYAML。
func DecodeSnapshotBundle(raw string) (*SnapshotBundle, bool) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, `"ohmynet_snapshot_bundle_version"`) {
		var b SnapshotBundle
		if err := json.Unmarshal([]byte(trimmed), &b); err == nil && b.Version == 1 {
			if b.ProviderFiles == nil {
				b.ProviderFiles = map[string]string{}
			}
			return &b, true
		}
	}
	return &SnapshotBundle{
		Version:       0,
		ConfigYAML:    raw,
		ProviderFiles: nil,
	}, false
}
