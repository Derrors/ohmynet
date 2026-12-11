// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/application/frpc/export.go
package frpengine

import (
	"bytes"
	"fmt"
	"strings"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/pelletier/go-toml/v2"
)

const (
	exportCertFile   = "certs/cert.pem"
	exportKeyFile    = "certs/key.pem"
	exportCAFile     = "certs/ca.pem"
	exportOIDCCAFile = "certs/oidc-ca.pem"
)

// ExportInput 描述导出单个服务器 frpc.toml 所需的全部数据（零 PocketBase 依赖）。
type ExportInput struct {
	Server         ServerSpec
	Proxies        []ProxySpec
	Visitors       []VisitorSpec
	IncludeSecrets bool
}

// ExportOutput 包含渲染后的 frpc.toml 文本及引用到的相对证书文件清单。
type ExportOutput struct {
	TOML      []byte
	CertFiles []ExportedCertFile
}

// ExportToml 将服务器与已启用代理/访问者渲染为原生 frpc 可直接加载的 frpc.toml（裸 name，遵循 Q2）：
//   - 默认（IncludeSecrets=false）将所有 token、secretKey、httpPassword、私钥替换为 "<redacted>"；
//   - TLS 与插件证书替换为 certs/... 相对路径，并在顶部注释与 CertFiles 中列出。
func ExportToml(in ExportInput) (*ExportOutput, error) {
	srvSpec := in.Server
	srvSpec.ForExport = true
	common, err := BuildClientCommonConfig(srvSpec)
	if err != nil {
		return nil, err
	}

	proxyItems := make([]ProxyItem, 0, len(in.Proxies))
	proxyCfgs := make([]v1.ProxyConfigurer, 0, len(in.Proxies))
	for _, p := range in.Proxies {
		p.ForExport = true
		cfg, err := BuildProxyConfig(p)
		if err != nil {
			return nil, err
		}
		proxyItems = append(proxyItems, ProxyItem{ID: p.ID, Name: p.Name, Config: cfg})
		proxyCfgs = append(proxyCfgs, cfg)
	}

	visitorCfgs := make([]v1.VisitorConfigurer, 0, len(in.Visitors))
	for _, v := range in.Visitors {
		v.ForExport = true
		cfg, err := BuildVisitorConfig(v)
		if err != nil {
			return nil, err
		}
		visitorCfgs = append(visitorCfgs, cfg)
	}

	var certFiles []ExportedCertFile
	tlsCfg := &common.Transport.TLS
	tlsEnabled := tlsCfg.Enable == nil || *tlsCfg.Enable || common.Transport.Protocol == "wss"
	tlsInsecureExport := tlsEnabled && strings.TrimSpace(in.Server.TLSTrustedCA) == "" && in.Server.TLSInsecureSkipVerify
	if tlsEnabled {
		if tlsCfg.CertFile != "" && tlsCfg.KeyFile != "" {
			certContent := tlsCfg.CertFile
			if !in.IncludeSecrets {
				certContent = RedactPublicPEM(certContent)
			}
			certFiles = append(certFiles, ExportedCertFile{RelPath: exportCertFile, Content: certContent, IsKey: false})
			keyContent := RedactedValue
			if in.IncludeSecrets {
				keyContent = tlsCfg.KeyFile
			}
			certFiles = append(certFiles, ExportedCertFile{RelPath: exportKeyFile, Content: keyContent, IsKey: true})
			tlsCfg.CertFile, tlsCfg.KeyFile = exportCertFile, exportKeyFile
		} else {
			tlsCfg.CertFile, tlsCfg.KeyFile = "", ""
		}
		if tlsCfg.TrustedCaFile != "" {
			caContent := tlsCfg.TrustedCaFile
			if !in.IncludeSecrets {
				caContent = RedactPublicPEM(caContent)
			}
			certFiles = append(certFiles, ExportedCertFile{RelPath: exportCAFile, Content: caContent, IsKey: false})
			tlsCfg.TrustedCaFile = exportCAFile
		}
	}

	if common.Auth.OIDC.TrustedCaFile != "" {
		oidcCA := common.Auth.OIDC.TrustedCaFile
		if !in.IncludeSecrets {
			oidcCA = RedactPublicPEM(oidcCA)
		}
		certFiles = append(certFiles, ExportedCertFile{RelPath: exportOIDCCAFile, Content: oidcCA, IsKey: false})
		common.Auth.OIDC.TrustedCaFile = exportOIDCCAFile
	}

	pluginCerts, err := rewriteExportPluginCerts(proxyItems, in.IncludeSecrets)
	if err != nil {
		return nil, err
	}
	certFiles = append(certFiles, pluginCerts...)

	var out bytes.Buffer
	out.WriteString("# frpc configuration exported from ohmynet / 由 ohmynet 导出的 frpc 配置\n")
	if tlsInsecureExport {
		out.WriteString("# WARNING: TLS server certificate verification is disabled (tls_insecure_skip_verify=true) / 警告：未校验服务端证书\n")
	}
	if !in.IncludeSecrets {
		fmt.Fprintf(&out, "# Secrets were replaced with %q; fill them in before use. / 密钥已替换为 %q，使用前请填写。\n", RedactedValue, RedactedValue)
	}
	for _, f := range certFiles {
		fmt.Fprintf(&out, "# Save the TLS file as %s / 请将对应证书文件保存为 %s\n", f.RelPath, f.RelPath)
	}
	out.WriteString("\n")

	sections := []struct {
		key   string
		value any
	}{
		{"", common},
		{"proxies", proxyCfgs},
		{"visitors", visitorCfgs},
	}
	for _, sec := range sections {
		doc, err := toPlainExport(sec.value, in.IncludeSecrets)
		if err != nil {
			return nil, err
		}
		if doc == nil {
			continue
		}
		if sec.key != "" {
			doc = map[string]any{sec.key: doc}
		}
		b, err := toml.Marshal(doc)
		if err != nil {
			return nil, err
		}
		out.Write(b)
		out.WriteString("\n")
	}
	return &ExportOutput{
		TOML:      bytes.TrimRight(out.Bytes(), "\n"),
		CertFiles: certFiles,
	}, nil
}

func toPlainExport(v any, includeSecrets bool) (any, error) {
	if list, ok := v.([]v1.ProxyConfigurer); ok && len(list) == 0 {
		return nil, nil
	}
	if list, ok := v.([]v1.VisitorConfigurer); ok && len(list) == 0 {
		return nil, nil
	}
	plain, err := Plain(v, includeSecrets)
	if err != nil {
		return nil, err
	}
	return pruneExport(plain), nil
}

func pruneExport(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			p := pruneExport(val)
			if hc, ok := p.(map[string]any); ok && k == "healthCheck" && hc["type"] == nil {
				p = nil
			}
			if p == nil {
				delete(t, k)
			} else {
				t[k] = p
			}
		}
		if len(t) == 0 {
			return nil
		}
		return t
	case []any:
		out := t[:0]
		for _, val := range t {
			if p := pruneExport(val); p != nil {
				out = append(out, p)
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case string:
		if t == "" {
			return nil
		}
		return t
	case nil:
		return nil
	case float64:
		if t == 0 {
			return nil
		}
		if t == float64(int64(t)) {
			return int64(t)
		}
		return t
	default:
		return t
	}
}
