package agentproto

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrInvalidSPKI 表示输入的 SPKI SHA-256 指纹格式非法。
	ErrInvalidSPKI = errors.New("invalid SPKI SHA-256 fingerprint")
	// ErrSPKIMismatch 表示对端 TLS 证书的 SPKI SHA-256 与固定指纹不匹配。
	ErrSPKIMismatch = errors.New("peer SPKI SHA-256 fingerprint mismatch")
)

// SPKIMismatchError 携带实际与期望的公开指纹，便于上层区分「指纹不符」与普通网络离线（M3c §5.3）。
type SPKIMismatchError struct {
	Expected string
	Actual   string
}

func (e *SPKIMismatchError) Error() string {
	return fmt.Sprintf("%s: expected %s, got %s", ErrSPKIMismatch.Error(), e.Expected, e.Actual)
}

func (e *SPKIMismatchError) Unwrap() error {
	return ErrSPKIMismatch
}

// ComputeSPKISHA256 计算 x509 证书 SubjectPublicKeyInfo 的规范 SHA-256 指纹（"sha256:<64位小写hex>"）。
func ComputeSPKISHA256(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ComputeSPKISHA256FromDER 从 DER 编码叶子证书计算规范 SPKI SHA-256 指纹。
func ComputeSPKISHA256FromDER(rawCert []byte) (string, error) {
	if len(rawCert) == 0 {
		return "", errors.New("empty peer certificate")
	}
	cert, err := x509.ParseCertificate(rawCert)
	if err != nil {
		return "", fmt.Errorf("parse peer certificate: %w", err)
	}
	return ComputeSPKISHA256(cert), nil
}

// CertSHA256 计算 x509 证书整体 DER 的 SHA-256 指纹（用于 ingress TLS 探针比对证书身份，§4.2）。
func CertSHA256(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// NormalizeSPKISHA256 校验并归一化用户输入的 SPKI SHA-256 指纹。
// 支持带或不带 "sha256:" 前缀、冒号/空格/连字符分隔、大小写十六进制，输出统一为 "sha256:<64位小写hex>"。
func NormalizeSPKISHA256(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%w: fingerprint is required", ErrInvalidSPKI)
	}
	lower := strings.ToLower(s)
	lower = strings.TrimPrefix(lower, "sha256:")
	lower = strings.TrimPrefix(lower, "sha-256:")
	var b strings.Builder
	b.Grow(64)
	for _, r := range lower {
		switch {
		case r == ':' || r == ' ' || r == '\t' || r == '-':
			continue
		case (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f'):
			b.WriteRune(r)
		default:
			return "", fmt.Errorf("%w: unexpected character %q", ErrInvalidSPKI, r)
		}
	}
	hexStr := b.String()
	if len(hexStr) != 64 {
		return "", fmt.Errorf("%w: expected 64 hex characters, got %d", ErrInvalidSPKI, len(hexStr))
	}
	return "sha256:" + hexStr, nil
}

// NewSPKIVerifier 返回供 tls.Config.VerifyPeerCertificate 使用的 SPKI 固定校验回调。
// 握手阶段即强制比对对端叶子证书公钥指纹（常量时间），不匹配时在任何 HTTP 字节发出前终止连接（§3 #2）。
func NewSPKIVerifier(expectedFingerprint string) (func(rawCerts [][]byte, _ [][]*x509.Certificate) error, error) {
	norm, err := NormalizeSPKISHA256(expectedFingerprint)
	if err != nil {
		return nil, err
	}
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return &SPKIMismatchError{Expected: norm, Actual: "<none>"}
		}
		actual, err := ComputeSPKISHA256FromDER(rawCerts[0])
		if err != nil {
			return fmt.Errorf("%w: %v", ErrSPKIMismatch, err)
		}
		if subtle.ConstantTimeCompare([]byte(norm), []byte(actual)) != 1 {
			return &SPKIMismatchError{Expected: norm, Actual: actual}
		}
		return nil
	}, nil
}
