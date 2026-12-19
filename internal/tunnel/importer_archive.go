// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/application/importer/normalize.go
//   - internal/application/importer/service.go
package tunnel

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/pelletier/go-toml/v2"
)

// poduxRecordIDSuffixRe 匹配 podux 导出时拼在代理名/访问者 serverName 末尾的 "-<15位PocketBase ID>" 后缀。
var poduxRecordIDSuffixRe = regexp.MustCompile(`^(.+)-([a-z0-9]{15})$`)

// stripPoduxSuffix 去掉 podux 运行期/导出附加的 "-<15位小写字母数字ID>" 后缀。
func stripPoduxSuffix(name string) (cleaned string, stripped bool) {
	trimmed := strings.TrimSpace(name)
	m := poduxRecordIDSuffixRe.FindStringSubmatch(trimmed)
	if len(m) == 3 && strings.TrimSpace(m[1]) != "" {
		return m[1], true
	}
	return trimmed, false
}

// ==================== 载荷解包（.toml / .zip 安全防穿越与防炸弹） ====================

func parseImportPayload(raw []byte, filename string) (*parsedImportBundle, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty import payload", ErrInvalidInput)
	}
	if len(raw) > MaxImportUploadBytes {
		return nil, fmt.Errorf("%w: import payload exceeds 1 MiB limit", ErrInvalidInput)
	}

	var tomlBytes []byte
	certs := map[string]string{}
	format := "toml"

	isZip := (len(raw) >= 4 && raw[0] == 'P' && raw[1] == 'K' && raw[2] == 3 && raw[3] == 4) ||
		strings.HasSuffix(strings.ToLower(strings.TrimSpace(filename)), ".zip")
	if isZip {
		format = "zip"
		var err error
		tomlBytes, certs, err = extractImportZip(raw)
		if err != nil {
			return nil, err
		}
	} else {
		tomlBytes = raw
	}

	return parseTomlToBundle(format, tomlBytes, certs)
}

func extractImportZip(raw []byte) ([]byte, map[string]string, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid zip archive: %v", ErrInvalidInput, err)
	}
	if len(zr.File) > MaxImportZipEntries {
		return nil, nil, fmt.Errorf("%w: zip archive has too many entries (max %d)", ErrInvalidInput, MaxImportZipEntries)
	}

	var totalBytes int64
	files := make(map[string][]byte, len(zr.File))

	for _, f := range zr.File {
		// 严格拒绝符号链接与其他非普通文件（fs.FileMode 不使用 0o170000 掩码，直接判断 IsDir / IsRegular）
		if f.FileInfo().IsDir() {
			continue
		}
		if !f.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("%w: zip archive contains non-regular entry %q", ErrInvalidInput, f.Name)
		}
		cleanName, err := sanitizeZipEntryPath(f.Name)
		if err != nil {
			return nil, nil, err
		}
		rc, err := f.Open()
		if err != nil {
			return nil, nil, fmt.Errorf("%w: open zip entry %q: %v", ErrInvalidInput, cleanName, err)
		}
		remaining := MaxImportZipExtractedBytes - totalBytes
		if remaining <= 0 {
			_ = rc.Close()
			return nil, nil, fmt.Errorf("%w: zip extracted size exceeds 4 MiB limit", ErrInvalidInput)
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, remaining+1))
		_ = rc.Close()
		if readErr != nil {
			return nil, nil, fmt.Errorf("%w: read zip entry %q: %v", ErrInvalidInput, cleanName, readErr)
		}
		totalBytes += int64(len(data))
		if totalBytes > MaxImportZipExtractedBytes {
			return nil, nil, fmt.Errorf("%w: zip extracted size exceeds 4 MiB limit", ErrInvalidInput)
		}
		files[cleanName] = data
	}

	// 查找 frpc.toml（根目录或单层子目录）
	tomlPath := ""
	for p := range files {
		if path.Base(p) == "frpc.toml" {
			if tomlPath == "" || len(p) < len(tomlPath) {
				tomlPath = p
			}
		}
	}
	if tomlPath == "" {
		return nil, nil, fmt.Errorf("%w: zip archive does not contain frpc.toml", ErrInvalidInput)
	}
	rootPrefix := path.Dir(tomlPath)
	if rootPrefix == "." {
		rootPrefix = ""
	}

	certs := make(map[string]string)
	for p, data := range files {
		if p == tomlPath {
			continue
		}
		rel := p
		if rootPrefix != "" && strings.HasPrefix(p, rootPrefix+"/") {
			rel = strings.TrimPrefix(p, rootPrefix+"/")
		}
		certs[rel] = string(data)
		if strings.HasPrefix(rel, "certs/") {
			certs["./"+rel] = string(data)
		}
	}
	return files[tomlPath], certs, nil
}

func sanitizeZipEntryPath(raw string) (string, error) {
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: zip path %q contains backslash", ErrInvalidInput, raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("%w: zip path %q must be relative", ErrInvalidInput, raw)
	}
	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return "", fmt.Errorf("%w: zip path traversal rejected: %q", ErrInvalidInput, raw)
	}
	return cleaned, nil
}

func cleanImportedSecret(val string) string {
	v := strings.TrimSpace(val)
	if v == "" || v == frpengine.RedactedValue {
		return ""
	}
	return v
}

// detectPoduxSuffixConvention 仅当导入文件中所有有效代理与访问者的名字都符合 podux 后缀格式时才剥离。
func detectPoduxSuffixConvention(proxies []tomlProxyConfig, visitors []tomlVisitorConfig) (allMatched bool, anyMatched bool) {
	total := 0
	all := true
	for _, p := range proxies {
		pType := strings.ToLower(strings.TrimSpace(p.Type))
		if pType == "" {
			pType = "tcp"
		}
		if !frpengine.AllStoredProxyTypes[pType] {
			continue
		}
		rawName := strings.TrimSpace(p.Name)
		if rawName == "" {
			continue
		}
		total++
		if _, ok := stripPoduxSuffix(rawName); ok {
			anyMatched = true
		} else {
			all = false
		}
	}
	for _, v := range visitors {
		vType := strings.ToLower(strings.TrimSpace(v.Type))
		if !frpengine.AllStoredVisitorTypes[vType] {
			continue
		}
		rawName := strings.TrimSpace(v.Name)
		if rawName == "" {
			continue
		}
		total++
		if _, ok := stripPoduxSuffix(rawName); ok {
			anyMatched = true
		} else {
			all = false
		}
	}
	return total > 0 && all, anyMatched
}

func resolveImportedPEM(raw string, zipCerts map[string]string, allowPrivateKey bool) (pemContent string, ignoredPath bool, invalidErr error) {
	v := strings.TrimSpace(raw)
	if v == "" || v == frpengine.RedactedValue {
		return "", false, nil
	}

	content := ""
	fromSource := false
	if strings.Contains(v, "-----BEGIN ") {
		content = v
		fromSource = true
	} else {
		// 查找 zip 中随附的相对证书文件（如 certs/cert.pem 或 certs/plugin-xxx.key）
		cleaned := path.Clean(strings.TrimPrefix(v, "./"))
		if c, ok := zipCerts[cleaned]; ok {
			content = strings.TrimSpace(c)
			fromSource = true
		} else if c, ok := zipCerts[v]; ok {
			content = strings.TrimSpace(c)
			fromSource = true
		}
	}
	if !fromSource {
		// 非 zip 附带的宿主机本地路径（如 /etc/frp/client.key）一律忽略并告警，防止任意文件读取！
		return "", true, nil
	}
	if content == "" || content == frpengine.RedactedValue {
		return "", false, nil
	}
	// 无论内联还是来自 zip 文件，公开证书/CA 字段只接受 CERTIFICATE PEM 块，严禁私钥或其他块进入公开列！
	if !allowPrivateKey {
		if err := frpengine.ValidatePublicCertificatePEM(content); err != nil {
			return "", false, err
		}
		return content, false, nil
	}
	if !strings.Contains(strings.ToUpper(content), "-----BEGIN ") {
		return "", false, errors.New("private key file does not contain PEM data")
	}
	return content, false, nil
}

func clonePlainMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return slices.Clone(in)
}

func validateImportedProxyStruct(proxyType string, p tomlProxyConfig) error {
	p.Type = proxyType
	// 仅做基础结构校验，跳过插件私钥路径等在导入时由 ohmynet 处理的字段
	c := v1.NewProxyConfigurerByType(v1.ProxyType(proxyType))
	if c == nil {
		return errors.New("unknown proxy type")
	}
	b, err := toml.Marshal(p)
	if err != nil {
		return err
	}
	var fields map[string]any
	if err := toml.Unmarshal(b, &fields); err != nil {
		return err
	}
	jb, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(jb, c); err != nil {
		return err
	}
	return nil
}
