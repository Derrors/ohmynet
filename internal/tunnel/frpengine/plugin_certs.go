// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/application/frpc/plugin_certs.go
package frpengine

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

var (
	validEntityID   = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	managedCertName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}-[a-f0-9]{32}\.(crt|key)$`)
)

func pluginCertFields(cfg v1.ProxyConfigurer) (crt, key *string) {
	if cfg == nil {
		return nil, nil
	}
	switch o := cfg.GetBaseConfig().Plugin.ClientPluginOptions.(type) {
	case *v1.HTTPS2HTTPPluginOptions:
		return &o.CrtPath, &o.KeyPath
	case *v1.HTTPS2HTTPSPluginOptions:
		return &o.CrtPath, &o.KeyPath
	case *v1.TLS2RawPluginOptions:
		return &o.CrtPath, &o.KeyPath
	}
	return nil, nil
}

func isPEM(s string) bool {
	return strings.Contains(s, "-----BEGIN")
}

// certRoot 使用 os.Root 将所有证书落盘操作严格限制在 dataDir/frpc/<serverID>/<subdir> 内，
// 拒绝任何符号链接目录分量（即使指向 dataDir 内部），防止符号链接逃逸（移植自 podux）。
func certRoot(dataDir, serverID, subdir string) (*os.Root, string, error) {
	if !validEntityID.MatchString(serverID) {
		return nil, "", fmt.Errorf("invalid server id")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, "", err
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, "", err
	}
	for _, part := range []string{"frpc", serverID, subdir} {
		err := root.Mkdir(part, 0o700)
		if err != nil && !os.IsExist(err) {
			_ = root.Close()
			return nil, "", err
		}
		info, err := root.Lstat(part)
		if err != nil {
			_ = root.Close()
			return nil, "", err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			_ = root.Close()
			return nil, "", fmt.Errorf("unsafe certificate directory: %s", part)
		}
		next, err := root.OpenRoot(part)
		_ = root.Close()
		if err != nil {
			return nil, "", err
		}
		root = next
	}
	return root, filepath.Join(dataDir, "frpc", serverID, subdir), nil
}

// atomicCertWrite 通过临时文件 + 0600 权限 + Sync + Rename 原子落盘证书与私钥，绝不跟随已有符号链接。
func atomicCertWrite(root *os.Root, name, contents string) error {
	if filepath.Base(name) != name || name == "." || name == ".." {
		return fmt.Errorf("invalid certificate filename")
	}
	tmp := fmt.Sprintf(".tmp-%x", rand.Text())
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(tmp) }()
	if _, err = io.WriteString(f, contents); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return root.Rename(tmp, name)
}

// materializeCommonCerts 将公共配置中的客户端证书/私钥/CA PEM 原子写入 0600 文件并替换为路径。
func materializeCommonCerts(dataDir, serverID string, cfg *v1.ClientCommonConfig) error {
	cfg.Log.To = SharedLogPath(dataDir)
	var root *os.Root
	var dir string
	defer func() {
		if root != nil {
			_ = root.Close()
		}
	}()
	for _, f := range []struct {
		value *string
		name  string
	}{
		{&cfg.Transport.TLS.CertFile, "cert.pem"},
		{&cfg.Transport.TLS.KeyFile, "key.pem"},
		{&cfg.Transport.TLS.TrustedCaFile, "ca.pem"},
		{&cfg.Auth.OIDC.TrustedCaFile, "oidc-ca.pem"},
	} {
		if strings.TrimSpace(*f.value) == "" {
			continue
		}
		if root == nil {
			var err error
			root, dir, err = certRoot(dataDir, serverID, "certs")
			if err != nil {
				return err
			}
		}
		if err := atomicCertWrite(root, f.name, *f.value); err != nil {
			return err
		}
		*f.value = filepath.Join(dir, f.name)
	}
	return nil
}

// ProxyItem 将显式代理 ID 与其 frp ProxyConfigurer 配对（D2/Q2：插件证书文件名使用显式代理 ID，不从 Name 截取）。
type ProxyItem struct {
	ID     string
	Name   string
	Config v1.ProxyConfigurer
}

// writePluginCerts 将代理插件（https2http / https2https / tls2raw）的证书和密钥库解密后的私钥落盘（0600），
// 文件名固定为 <proxyID>-<sha256[:16]>.crt/.key，绝不使用用户可编辑的代理名，且内容轮换时路径变化使 frp 热加载生效。
func writePluginCerts(dataDir, serverID string, items []ProxyItem) error {
	var root *os.Root
	var dir string
	defer func() {
		if root != nil {
			_ = root.Close()
		}
	}()
	for _, item := range items {
		crt, key := pluginCertFields(item.Config)
		if crt == nil || (!isPEM(*crt) && !isPEM(*key)) {
			continue
		}
		if !validEntityID.MatchString(item.ID) {
			return fmt.Errorf("invalid proxy id %q for plugin certificate", item.ID)
		}
		if root == nil {
			var err error
			root, dir, err = certRoot(dataDir, serverID, "plugin-certs")
			if err != nil {
				return err
			}
		}
		for _, f := range []struct {
			value *string
			ext   string
		}{{crt, ".crt"}, {key, ".key"}} {
			if !isPEM(*f.value) {
				continue
			}
			sum := sha256.Sum256([]byte(*f.value))
			name := fmt.Sprintf("%s-%x%s", item.ID, sum[:16], f.ext)
			if err := atomicCertWrite(root, name, *f.value); err != nil {
				return err
			}
			*f.value = filepath.Join(dir, name)
		}
	}
	return nil
}

func pluginCertFileNames(items []ProxyItem) map[string]bool {
	files := map[string]bool{}
	for _, item := range items {
		crt, key := pluginCertFields(item.Config)
		if crt == nil {
			continue
		}
		for _, path := range []string{*crt, *key} {
			base := filepath.Base(path)
			if managedCertName.MatchString(base) {
				files[base] = true
			}
		}
	}
	return files
}

// prunePluginCerts 保留当前代与上一代插件证书文件（避免异步热加载竞争），清理更早的历史文件。
func prunePluginCerts(dataDir, serverID string, current, previous map[string]bool) error {
	root, _, err := certRoot(dataDir, serverID, "plugin-certs")
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	entries, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() && managedCertName.MatchString(name) && !current[name] && !previous[name] {
			if err := root.Remove(name); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

// RemoveServerDir 通过 os.Root 安全删除 <dataDir>/frpc/<serverID> 目录（含 certs/ 与 plugin-certs/），
// 绝不跟随符号链接，确保删除服务器后磁盘上不遗留 TLS 与插件私钥文件。
func RemoveServerDir(dataDir, serverID string) error {
	if !validEntityID.MatchString(serverID) {
		return fmt.Errorf("invalid server id")
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer func() { _ = root.Close() }()

	frpcInfo, err := root.Lstat("frpc")
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !frpcInfo.IsDir() || frpcInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("unsafe frpc certificate root directory")
	}
	frpcRoot, err := root.OpenRoot("frpc")
	if err != nil {
		return err
	}
	defer func() { _ = frpcRoot.Close() }()

	srvInfo, err := frpcRoot.Lstat(serverID)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if srvInfo.Mode()&os.ModeSymlink != 0 || !srvInfo.IsDir() {
		if err := frpcRoot.Remove(serverID); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := frpcRoot.RemoveAll(serverID); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// CleanupOrphanServerDirs 扫描 <dataDir>/frpc/，清理不在 validIDs 中的孤儿服务器证书目录（通过 os.Root 防止符号链接逃逸）。
func CleanupOrphanServerDirs(dataDir string, validIDs map[string]struct{}) ([]string, error) {
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = root.Close() }()

	frpcInfo, err := root.Lstat("frpc")
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if !frpcInfo.IsDir() || frpcInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("unsafe frpc certificate root directory")
	}
	frpcRoot, err := root.OpenRoot("frpc")
	if err != nil {
		return nil, err
	}
	defer func() { _ = frpcRoot.Close() }()

	dir, err := frpcRoot.Open(".")
	if err != nil {
		return nil, err
	}
	entries, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		return nil, err
	}

	var removed []string
	for _, entry := range entries {
		name := entry.Name()
		if !validEntityID.MatchString(name) {
			continue
		}
		if _, ok := validIDs[name]; ok {
			continue
		}
		info, lErr := frpcRoot.Lstat(name)
		if lErr != nil {
			continue
		}
		var rmErr error
		if info.Mode()&os.ModeSymlink != 0 {
			rmErr = frpcRoot.Remove(name)
		} else if info.IsDir() {
			rmErr = frpcRoot.RemoveAll(name)
		} else {
			continue
		}
		if rmErr != nil && !os.IsNotExist(rmErr) {
			return removed, rmErr
		}
		removed = append(removed, name)
	}
	return removed, nil
}

// exportPluginCerts 将导出配置中的插件证书/私钥 PEM 替换为相对路径 certs/<proxyID>.{crt,key}，返回清单及内容。
type ExportedCertFile struct {
	RelPath string
	Content string
	IsKey   bool
}

func rewriteExportPluginCerts(items []ProxyItem, includeSecrets bool) ([]ExportedCertFile, error) {
	var files []ExportedCertFile
	for _, item := range items {
		crt, key := pluginCertFields(item.Config)
		if crt == nil || (!isPEM(*crt) && !isPEM(*key)) {
			continue
		}
		if !validEntityID.MatchString(item.ID) {
			return nil, fmt.Errorf("invalid proxy id %q for export", item.ID)
		}
		if isPEM(*crt) {
			rel := "certs/" + item.ID + ".crt"
			crtContent := *crt
			if !includeSecrets {
				crtContent = RedactPublicPEM(crtContent)
			}
			files = append(files, ExportedCertFile{RelPath: rel, Content: crtContent, IsKey: false})
			*crt = rel
		}
		if isPEM(*key) {
			rel := "certs/" + item.ID + ".key"
			if includeSecrets {
				files = append(files, ExportedCertFile{RelPath: rel, Content: *key, IsKey: true})
			} else {
				files = append(files, ExportedCertFile{RelPath: rel, Content: RedactedValue, IsKey: true})
			}
			*key = rel
		}
	}
	return files, nil
}
