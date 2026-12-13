// Package version 保存构建时通过 -ldflags 注入的版本信息与发布签名信任根。
package version

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"
)

var (
	// Version 语义化版本号（如 v0.1.0，或开发构建 dev/m7），构建时通过 -ldflags 注入。
	Version = "dev"
	// Commit Git 提交哈希，构建时通过 -ldflags 注入。
	Commit = "unknown"
	// BuildTime 构建时间（RFC3339），构建时通过 -ldflags 注入。
	BuildTime = "unknown"
	// UpdatePublisher 签名发布者标识（owner/repo），构建时通过 -ldflags 注入。
	UpdatePublisher = "Derrors/ohmynet"
	// UpdatePublicKeys 逗号分隔的 Ed25519 公钥（每把 64 位小写 hex），构建时通过 -ldflags 注入。
	// 未注入公钥的构建执行 ohmynet update 时必须拒绝。
	UpdatePublicKeys = ""
)

// Info 表示对外返回的版本元数据。
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"build_time"`
}

// Current 返回当前二进制的版本元数据。
func Current() Info {
	return Info{
		Version:   Version,
		Commit:    Commit,
		BuildTime: BuildTime,
	}
}

// ParsePublicKeysHex 解析逗号分隔的 64 位十六进制 Ed25519 公钥列表。
func ParsePublicKeysHex(csv string) ([]ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(csv)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]ed25519.PublicKey, 0, len(parts))
	for _, raw := range parts {
		h := strings.ToLower(strings.TrimSpace(raw))
		if h == "" {
			continue
		}
		if len(h) != ed25519.PublicKeySize*2 {
			return nil, fmt.Errorf("invalid Ed25519 public key length (%d hex chars, want %d)", len(h), ed25519.PublicKeySize*2)
		}
		b, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("invalid Ed25519 public key hex: %w", err)
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, ed25519.PublicKey(b))
	}
	return out, nil
}

// ParsedUpdatePublicKeys 返回当前二进制内置的 Ed25519 更新验签公钥列表。
func ParsedUpdatePublicKeys() ([]ed25519.PublicKey, error) {
	return ParsePublicKeysHex(UpdatePublicKeys)
}
