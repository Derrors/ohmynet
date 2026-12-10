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

// SealRecord 使用主密钥对任意记录载荷做 AES-256-GCM 加密，并将 recordID 绑定为 AAD。
// 供 core/snapshot 等内部模块复用主密钥加密敏感全文快照（D4）。
func SealRecord(key *MasterKey, recordID, plaintext string) (ciphertextB64, nonceB64 string, keyVersion int, err error) {
	if key == nil || len(key.Bytes) != MasterKeySize {
		return "", "", 0, errors.New("valid 32-byte master key is required")
	}
	enc, err := encryptValue(key.Bytes, key.Version, recordID, plaintext)
	if err != nil {
		return "", "", 0, err
	}
	return enc.Ciphertext, enc.Nonce, enc.KeyVersion, nil
}

// OpenRecord 使用主密钥解密由 SealRecord 加密的记录载荷，强制校验 recordID AAD。
func OpenRecord(key *MasterKey, recordID, ciphertextB64, nonceB64 string) (string, error) {
	if key == nil || len(key.Bytes) != MasterKeySize {
		return "", ErrDecryptFailed
	}
	return decryptValue(key.Bytes, recordID, ciphertextB64, nonceB64)
}
