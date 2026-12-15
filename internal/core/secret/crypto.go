package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	masterKeyCheckMessage = "ohmynet-master-key-check"
	fingerprintBytes      = 16
)

// MasterKeyFingerprint 计算主密钥的单向校验指纹（HMAC-SHA256 前 16 字节的 32 位十六进制字符串）。
// 用于检测启动时主密钥是否与历史加密密钥一致，且不暴露主密钥材料。
func MasterKeyFingerprint(key []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(masterKeyCheckMessage))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:fingerprintBytes])
}

var (
	// ErrDecryptFailed 表示无法用当前主密钥解密密文（主密钥不匹配或密文/AAD 被篡改）。
	ErrDecryptFailed = errors.New("failed to decrypt secret with current master key")
)

type encryptedPayload struct {
	Ciphertext string
	Nonce      string
	KeyVersion int
}

// encryptValue 使用 AES-256-GCM 加密明文，每次生成随机 nonce，并将记录 ID 绑定为 AAD。
func encryptValue(key []byte, keyVersion int, recordID string, plaintext string) (*encryptedPayload, error) {
	if len(key) != MasterKeySize {
		return nil, fmt.Errorf("invalid master key length: %d", len(key))
	}
	if recordID == "" {
		return nil, errors.New("record ID is required for AAD binding")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	sealed := gcm.Seal(nil, nonce, []byte(plaintext), []byte(recordID))
	return &encryptedPayload{
		Ciphertext: base64.StdEncoding.EncodeToString(sealed),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		KeyVersion: keyVersion,
	}, nil
}

// decryptValue 使用 AES-256-GCM 解密密文，强制校验 AAD 与记录 ID 一致。
func decryptValue(key []byte, recordID string, ciphertextB64 string, nonceB64 string) (string, error) {
	if len(key) != MasterKeySize {
		return "", ErrDecryptFailed
	}
	if recordID == "" {
		return "", ErrDecryptFailed
	}

	ciphertext, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return "", ErrDecryptFailed
	}
	nonce, err := base64.StdEncoding.DecodeString(nonceB64)
	if err != nil {
		return "", ErrDecryptFailed
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", ErrDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", ErrDecryptFailed
	}
	if len(nonce) != gcm.NonceSize() {
		return "", ErrDecryptFailed
	}

	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(recordID))
	if err != nil {
		return "", ErrDecryptFailed
	}
	return string(plain), nil
}

// RecordDomain 表示加密记录的 AAD 命名空间，用于隔离不同集合或用途的密文，防止跨表密文替换。
// 底层字段与预定义域实例均未导出，外部包只能通过只读访问函数获取有效域值，既无法构造自定义域也无法篡改全局域值。
type RecordDomain struct {
	prefix string
}

var (
	recordDomainSnapshot        = RecordDomain{prefix: "snapshot"}
	recordDomainProxySnapshot   = RecordDomain{prefix: "proxy_snapshot"}
	recordDomainProxyManualNode = RecordDomain{prefix: "proxy_manual_node"}
)

// SnapshotDomain 返回 core/snapshot 加密配置快照的 AAD 域（格式 "snapshot:<id>"）。
func SnapshotDomain() RecordDomain { return recordDomainSnapshot }

// ProxySnapshotDomain 返回 proxy 订阅/本地文件源快照的 AAD 域（格式 "proxy_snapshot:<id>"）。
func ProxySnapshotDomain() RecordDomain { return recordDomainProxySnapshot }

// ProxyManualNodeDomain 返回 proxy 手动节点密文定义的 AAD 域（格式 "proxy_manual_node:<id>"）。
func ProxyManualNodeDomain() RecordDomain { return recordDomainProxyManualNode }

func buildRecordAAD(domain RecordDomain, recordID string) (string, error) {
	if domain.prefix == "" {
		return "", errors.New("valid record domain is required for AAD binding")
	}
	if recordID == "" {
		return "", errors.New("record ID is required for AAD binding")
	}
	return domain.prefix + ":" + recordID, nil
}

// SealRecord 使用主密钥对指定域的记录载荷做 AES-256-GCM 加密，并将 "<domain>:<recordID>" 绑定为 AAD。
func SealRecord(key *MasterKey, domain RecordDomain, recordID, plaintext string) (ciphertextB64, nonceB64 string, keyVersion int, err error) {
	if key == nil || len(key.Bytes) != MasterKeySize {
		return "", "", 0, errors.New("valid 32-byte master key is required")
	}
	aad, err := buildRecordAAD(domain, recordID)
	if err != nil {
		return "", "", 0, err
	}
	enc, err := encryptValue(key.Bytes, key.Version, aad, plaintext)
	if err != nil {
		return "", "", 0, err
	}
	return enc.Ciphertext, enc.Nonce, enc.KeyVersion, nil
}

// OpenRecord 使用主密钥解密由 SealRecord 加密的记录载荷，强制校验 "<domain>:<recordID>" AAD。
func OpenRecord(key *MasterKey, domain RecordDomain, recordID, ciphertextB64, nonceB64 string) (string, error) {
	if key == nil || len(key.Bytes) != MasterKeySize {
		return "", ErrDecryptFailed
	}
	aad, err := buildRecordAAD(domain, recordID)
	if err != nil {
		return "", ErrDecryptFailed
	}
	return decryptValue(key.Bytes, aad, ciphertextB64, nonceB64)
}
