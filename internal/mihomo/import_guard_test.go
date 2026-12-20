package mihomo_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const proxyModulePrefix = "github.com/Derrors/ohmynet/internal/proxy"

type goListPkgForImportGuard struct {
	ImportPath string   `json:"ImportPath"`
	Imports    []string `json:"Imports"`
	Deps       []string `json:"Deps"`
}

// TestMihomoNeverImportsProxyGuard 使用 go list 校验 internal/mihomo/... 下的全部生产包
// 既不直接导入也不传递依赖 internal/proxy 及其任何子包，确保依赖方向始终单向（proxy -> mihomo）。
func TestMihomoNeverImportsProxyGuard(t *testing.T) {
	t.Parallel()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to locate import_guard_test.go")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))

	cmd := exec.Command("go", "list", "-mod=readonly", "-json", "./internal/mihomo/...")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "GOPROXY=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list ./internal/mihomo/... failed: %v\n%s", err, string(out))
	}

	var pkgs []goListPkgForImportGuard
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p goListPkgForImportGuard
		if dErr := dec.Decode(&p); dErr != nil {
			if dErr == io.EOF {
				break
			}
			t.Fatalf("decode go list output: %v", dErr)
		}
		pkgs = append(pkgs, p)
	}
	if len(pkgs) == 0 {
		t.Fatal("go list returned zero packages under ./internal/mihomo/...")
	}

	violations := inspectMihomoProxyImportViolations(pkgs)
	if len(violations) > 0 {
		t.Fatalf("internal/mihomo/... must not import internal/proxy (direct or transitive):\n%s", strings.Join(violations, "\n"))
	}
}

func TestMihomoNeverImportsProxyGuardNegativeCases(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		pkgs     []goListPkgForImportGuard
		wantFail bool
	}{
		{
			name: "reject_direct_import_of_proxy",
			pkgs: []goListPkgForImportGuard{{
				ImportPath: "github.com/Derrors/ohmynet/internal/mihomo/managed",
				Imports:    []string{"github.com/Derrors/ohmynet/internal/proxy"},
				Deps:       []string{"github.com/Derrors/ohmynet/internal/proxy"},
			}},
			wantFail: true,
		},
		{
			name: "reject_direct_import_of_proxy_subpkg",
			pkgs: []goListPkgForImportGuard{{
				ImportPath: "github.com/Derrors/ohmynet/internal/mihomo",
				Imports:    []string{"github.com/Derrors/ohmynet/internal/proxy/bridge"},
				Deps:       []string{"github.com/Derrors/ohmynet/internal/proxy/bridge"},
			}},
			wantFail: true,
		},
		{
			name: "reject_transitive_dep_on_proxy",
			pkgs: []goListPkgForImportGuard{{
				ImportPath: "github.com/Derrors/ohmynet/internal/mihomo/runtime",
				Imports:    []string{"github.com/Derrors/ohmynet/internal/somehelper"},
				Deps:       []string{"github.com/Derrors/ohmynet/internal/somehelper", "github.com/Derrors/ohmynet/internal/proxy"},
			}},
			wantFail: true,
		},
		{
			name: "allow_clean_mihomo_packages",
			pkgs: []goListPkgForImportGuard{{
				ImportPath: "github.com/Derrors/ohmynet/internal/mihomo/managed",
				Imports:    []string{"github.com/Derrors/ohmynet/internal/mihomo/managedspec"},
				Deps:       []string{"github.com/Derrors/ohmynet/internal/mihomo/managedspec"},
			}},
			wantFail: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vs := inspectMihomoProxyImportViolations(tc.pkgs)
			if tc.wantFail && len(vs) == 0 {
				t.Fatal("expected import violation, got none")
			}
			if !tc.wantFail && len(vs) > 0 {
				t.Fatalf("expected no violations, got: %v", vs)
			}
		})
	}
}

func isProxyImportPath(p string) bool {
	return p == proxyModulePrefix || strings.HasPrefix(p, proxyModulePrefix+"/")
}

func inspectMihomoProxyImportViolations(pkgs []goListPkgForImportGuard) []string {
	var violations []string
	for _, p := range pkgs {
		for _, imp := range p.Imports {
			if isProxyImportPath(imp) {
				violations = append(violations, fmt.Sprintf("%s directly imports %s", p.ImportPath, imp))
			}
		}
		for _, dep := range p.Deps {
			if isProxyImportPath(dep) {
				violations = append(violations, fmt.Sprintf("%s transitively depends on %s", p.ImportPath, dep))
			}
		}
	}
	return violations
}
