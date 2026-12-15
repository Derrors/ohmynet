package proxy_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Derrors/ohmynet/internal/proxy"
)

// 探针：local_file provider 的 path 可以指向配置目录之外（相对 ../ 、绝对路径、经由目录符号链接）。
func TestZZReviewImportLocalPathEscape(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, mode := range []string{"dotdot", "abs", "dirsymlink"} {
		h := newTestProxyHarness(t, "mixed-port: 7890\n")
		cfgDir := filepath.Dir(h.configPath)
		outside := filepath.Join(filepath.Dir(cfgDir), "outside")
		_ = os.MkdirAll(outside, 0o750)
		secretFile := filepath.Join(outside, "secret.yaml")
		_ = os.WriteFile(secretFile, []byte("proxies:\n  - {name: LEAK, type: ss, server: 203.0.113.9, port: 1, cipher: x, password: ZZOUTSIDE}\n"), 0o600)
		var p string
		switch mode {
		case "dotdot":
			p = "../outside/secret.yaml"
		case "abs":
			p = secretFile
		case "dirsymlink":
			_ = os.Symlink(outside, filepath.Join(cfgDir, "providers"))
			p = "./providers/secret.yaml"
		}
		cfg := "mixed-port: 7890\nproxy-providers:\n  F:\n    type: file\n    path: " + p + "\nproxy-groups:\n  - {name: G, type: select, use: [F]}\nrules:\n  - MATCH,G\n"
		_ = os.WriteFile(h.configPath, []byte(cfg), 0o640)
		imp, err := h.svc.ImportInstanceConfig(ctx, "a", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
		if err == nil {
			t.Errorf("[%s] import read file outside config dir (path=%q, round_trip_ok=%v)", mode, p, imp.RoundTripOK)
		} else {
			t.Logf("[%s] rejected: %v", mode, err)
		}
	}
}
