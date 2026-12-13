// Package tlsutil 提供跨模块共用的公开证书 PEM 校验与私钥阻断辅助函数，
// 使 agent、tunnel、frpengine 等模块无需相互耦合即可执行统一的安全校验。
package tlsutil

import (
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// ContainsPrivateKeyPEM 判断文本中是否包含任意私钥 PEM 头部或块标记。
func ContainsPrivateKeyPEM(s string) bool {
	upper := strings.ToUpper(s)
	return strings.Contains(upper, "PRIVATE KEY") && strings.Contains(upper, "-----BEGIN")
}

// ValidatePublicCertificatePEM 校验公开证书/CA PEM 字段：
//   - 空值允许；
//   - 严禁包含私钥 PEM；
//   - 必须至少包含一个有效 PEM 块，且所有 PEM 块类型均必须为 "CERTIFICATE"；
//   - 不允许尾部残留未闭合的 "-----BEGIN" 块。
func ValidatePublicCertificatePEM(s string) error {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil
	}
	if ContainsPrivateKeyPEM(trimmed) {
		return errors.New("private key PEM is forbidden in public certificate field")
	}
	rest := []byte(trimmed)
	blocks := 0
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			if strings.Contains(strings.ToUpper(string(rest)), "-----BEGIN") {
				return errors.New("malformed or unclosed PEM block in public certificate field")
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("public certificate field only accepts CERTIFICATE PEM blocks, got %q", block.Type)
		}
		blocks++
		rest = next
	}
	if blocks == 0 {
		return errors.New("public certificate field must contain valid CERTIFICATE PEM")
	}
	return nil
}
