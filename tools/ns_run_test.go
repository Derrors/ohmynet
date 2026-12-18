//go:build linux

package tools_test

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	nsRunLegacyHelperModeEnv = "OHMYNET_NS_RUN_HELPER_MODE"
	nsRunHelperNonceEnv      = "OHMYNET_NS_RUN_HELPER_NONCE"
)

var (
	nsRunHelperModeFlag  = flag.String("ns-run-helper-mode", "", "internal ns-run.sh test helper mode")
	nsRunParentNetNSFlag = flag.String("ns-run-parent-netns", "", "parent /proc/self/ns/net link target for isolation verification")
	nsRunHelperNonceFlag = flag.String("ns-run-helper-nonce", "", "per-invocation nonce matching "+nsRunHelperNonceEnv)
)

// TestMain 将顶层测试进程与受控子助手进程彻底隔离：
//   - 子助手必须同时提供显式命令行参数（-ns-run-helper-mode / -ns-run-helper-nonce）与匹配的单次环境变量 nonce，
//     绝不因单个继承环境变量而误触发；
//   - 顶层普通测试启动时主动清除任何遗留的 helper 环境变量，避免意外继承跳过断言或在宿主网络发包。
func TestMain(m *testing.M) {
	flag.Parse()

	if *nsRunHelperModeFlag != "" {
		envNonce := os.Getenv(nsRunHelperNonceEnv)
		if *nsRunHelperNonceFlag == "" || envNonce == "" || envNonce != *nsRunHelperNonceFlag {
			fmt.Fprintln(os.Stderr, "refusing helper mode: missing or mismatched invocation nonce")
			os.Exit(19)
		}
		os.Exit(runHelperMode(*nsRunHelperModeFlag, *nsRunParentNetNSFlag))
	}

	// 顶层正常启动：清除任何可能被继承的 helper 环境变量，确保全量测试按正常流程执行。
	_ = os.Unsetenv(nsRunLegacyHelperModeEnv)
	_ = os.Unsetenv(nsRunHelperNonceEnv)
	os.Exit(m.Run())
}

// verifyIsolatedNetNS 在网络类子助手创建任何 socket 之前，核验当前进程已处于与父进程不同的网络命名空间，
// 且存在隔离脚本创建的 dummy 接口 d0；无法证明时立即失败且绝不创建 socket。
func verifyIsolatedNetNS(parentNetNS string) error {
	if parentNetNS == "" {
		return errors.New("missing parent network namespace identifier; refusing to create sockets")
	}
	curNetNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return fmt.Errorf("read current /proc/self/ns/net: %w", err)
	}
	if curNetNS == parentNetNS {
		return fmt.Errorf("helper is still in parent network namespace (%s); refusing to create sockets", curNetNS)
	}
	if _, err := net.InterfaceByName("d0"); err != nil {
		return fmt.Errorf("isolated dummy interface d0 not present in netns (%s): %w; refusing to create sockets", curNetNS, err)
	}
	return nil
}

func runHelperMode(mode, parentNetNS string) int {
	switch mode {
	case "loopback_ok":
		if os.Geteuid() == 0 {
			fmt.Fprintln(os.Stderr, "expected non-root euid inside ns-run.sh, got 0")
			return 21
		}
		if err := verifyIsolatedNetNS(parentNetNS); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 20
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen loopback failed: %v\n", err)
			return 22
		}
		defer ln.Close()

		errCh := make(chan error, 1)
		go func() {
			conn, aerr := ln.Accept()
			if aerr != nil {
				errCh <- aerr
				return
			}
			defer conn.Close()
			buf := make([]byte, 4)
			if _, rerr := io.ReadFull(conn, buf); rerr != nil {
				errCh <- rerr
				return
			}
			_, werr := conn.Write(buf)
			errCh <- werr
		}()

		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			fmt.Fprintf(os.Stderr, "dial loopback failed: %v\n", err)
			return 23
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("ping")); err != nil {
			fmt.Fprintf(os.Stderr, "write loopback failed: %v\n", err)
			return 24
		}
		resp := make([]byte, 4)
		if _, err := io.ReadFull(conn, resp); err != nil {
			fmt.Fprintf(os.Stderr, "read loopback failed: %v\n", err)
			return 25
		}
		if err := <-errCh; err != nil {
			fmt.Fprintf(os.Stderr, "server loopback failed: %v\n", err)
			return 26
		}
		if string(resp) != "ping" {
			fmt.Fprintf(os.Stderr, "unexpected loopback payload: %q\n", string(resp))
			return 27
		}
		fmt.Printf("HELPER_OK euid=%d\n", os.Geteuid())
		return 0

	case "udp_leak":
		if err := verifyIsolatedNetNS(parentNetNS); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 20
		}
		conn, err := net.Dial("udp4", "192.0.2.99:9")
		if err != nil {
			fmt.Fprintf(os.Stderr, "dial udp failed: %v\n", err)
			return 31
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("leak-probe")); err != nil {
			fmt.Fprintf(os.Stderr, "write udp failed: %v\n", err)
			return 32
		}
		// 子进程自身以 0 退出，验证 ns-run.sh 会因 d0 TX delta > 0 而硬失败。
		return 0

	case "exit_seven":
		return 7

	default:
		fmt.Fprintf(os.Stderr, "unknown helper mode: %s\n", mode)
		return 99
	}
}

func newHelperNonce(t *testing.T) string {
	t.Helper()
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatalf("generate helper nonce: %v", err)
	}
	return hex.EncodeToString(buf[:])
}

func runNSRunWithHelper(t *testing.T, mode string) (string, int) {
	t.Helper()
	scriptPath, err := filepath.Abs("ns-run.sh")
	if err != nil {
		t.Fatalf("resolve ns-run.sh path: %v", err)
	}
	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test binary: %v", err)
	}
	parentNetNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatalf("read parent /proc/self/ns/net: %v", err)
	}
	nonce := newHelperNonce(t)

	cmd := exec.Command(
		scriptPath,
		testBin,
		"-ns-run-helper-mode="+mode,
		"-ns-run-parent-netns="+parentNetNS,
		"-ns-run-helper-nonce="+nonce,
	)
	cmd.Env = append(
		filterEnv(os.Environ(), nsRunLegacyHelperModeEnv, nsRunHelperNonceEnv),
		nsRunHelperNonceEnv+"="+nonce,
	)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	if err == nil {
		return out.String(), 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return out.String(), exitErr.ExitCode()
	}
	t.Fatalf("run ns-run.sh (%s): %v\noutput:\n%s", mode, err, out.String())
	return "", -1
}

// TestNSRunTopLevelSentinel 供外部子进程定向运行，证明即使继承了旧 helper 环境变量，
// 顶层测试二进制仍会正常进入并执行断言，而不会被误触发或跳过。
func TestNSRunTopLevelSentinel(t *testing.T) {
	if got := os.Getenv(nsRunLegacyHelperModeEnv); got != "" {
		t.Fatalf("expected TestMain to clear inherited %s, got %q", nsRunLegacyHelperModeEnv, got)
	}
	if got := os.Getenv(nsRunHelperNonceEnv); got != "" {
		t.Fatalf("expected TestMain to clear inherited %s, got %q", nsRunHelperNonceEnv, got)
	}
	fmt.Println("TOPLEVEL_SENTINEL_EXECUTED")
}

func TestNSRunScript(t *testing.T) {
	t.Run("non_root_loopback_zero_leak_succeeds", func(t *testing.T) {
		out, code := runNSRunWithHelper(t, "loopback_ok")
		if code != 0 {
			t.Fatalf("expected exit 0, got %d\noutput:\n%s", code, out)
		}
		if !strings.Contains(out, "HELPER_OK euid=") {
			t.Fatalf("expected helper success marker, got:\n%s", out)
		}
		if !strings.Contains(out, "LEAK-BASELINE tx_packets=") || !strings.Contains(out, "LEAK-AFTER tx_packets=") || !strings.Contains(out, "delta=0") {
			t.Fatalf("expected LEAK-BASELINE and LEAK-AFTER delta=0 markers, got:\n%s", out)
		}
	})

	t.Run("outbound_udp_packet_fails_even_when_child_exits_zero", func(t *testing.T) {
		out, code := runNSRunWithHelper(t, "udp_leak")
		if code == 0 {
			t.Fatalf("expected non-zero exit on outbound UDP leak, got 0\noutput:\n%s", out)
		}
		if strings.Contains(out, "delta=0") || !strings.Contains(out, "LEAK-AFTER tx_packets=") {
			t.Fatalf("expected LEAK-AFTER with non-zero delta, got:\n%s", out)
		}
		if !strings.Contains(out, "network leak detected on d0") {
			t.Fatalf("expected leak error message, got:\n%s", out)
		}
	})

	t.Run("propagates_child_nonzero_exit_code", func(t *testing.T) {
		out, code := runNSRunWithHelper(t, "exit_seven")
		if code != 7 {
			t.Fatalf("expected exit code 7, got %d\noutput:\n%s", code, out)
		}
		if !strings.Contains(out, "LEAK-AFTER tx_packets=") || !strings.Contains(out, "delta=0") {
			t.Fatalf("expected LEAK-AFTER delta=0 on clean child failure, got:\n%s", out)
		}
	})

	t.Run("stale_inherited_helper_env_does_not_hijack_toplevel_tests", func(t *testing.T) {
		testBin, err := os.Executable()
		if err != nil {
			t.Fatalf("resolve test binary: %v", err)
		}
		for _, staleMode := range []string{"exit_seven", "udp_leak", "loopback_ok"} {
			t.Run(staleMode, func(t *testing.T) {
				cmd := exec.Command(testBin, "-test.v", "-test.run=^TestNSRunTopLevelSentinel$")
				cmd.Env = append(
					filterEnv(os.Environ(), nsRunLegacyHelperModeEnv, nsRunHelperNonceEnv),
					nsRunLegacyHelperModeEnv+"="+staleMode,
					nsRunHelperNonceEnv+"=stale-inherited-nonce",
				)
				out, runErr := cmd.CombinedOutput()
				if runErr != nil {
					t.Fatalf("inherited %s=%s hijacked top-level test (err=%v):\n%s", nsRunLegacyHelperModeEnv, staleMode, runErr, string(out))
				}
				if !strings.Contains(string(out), "TOPLEVEL_SENTINEL_EXECUTED") {
					t.Fatalf("expected top-level sentinel test to execute, got:\n%s", string(out))
				}
			})
		}
	})

	t.Run("helper_requires_both_flag_and_matching_nonce", func(t *testing.T) {
		testBin, err := os.Executable()
		if err != nil {
			t.Fatalf("resolve test binary: %v", err)
		}
		cmd := exec.Command(testBin, "-ns-run-helper-mode=exit_seven", "-ns-run-helper-nonce=expected-nonce")
		cmd.Env = append(
			filterEnv(os.Environ(), nsRunLegacyHelperModeEnv, nsRunHelperNonceEnv),
			nsRunHelperNonceEnv+"=wrong-nonce",
		)
		out, runErr := cmd.CombinedOutput()
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 19 {
			t.Fatalf("expected nonce mismatch to fail with exit 19 (not 7), got err=%v\noutput:\n%s", runErr, string(out))
		}
		if !strings.Contains(string(out), "missing or mismatched invocation nonce") {
			t.Fatalf("expected nonce mismatch message, got:\n%s", string(out))
		}
	})

	t.Run("network_helper_refuses_without_isolated_netns_and_creates_no_socket", func(t *testing.T) {
		testBin, err := os.Executable()
		if err != nil {
			t.Fatalf("resolve test binary: %v", err)
		}
		curNetNS, err := os.Readlink("/proc/self/ns/net")
		if err != nil {
			t.Fatalf("read /proc/self/ns/net: %v", err)
		}
		for _, tc := range []struct {
			name        string
			mode        string
			parentNetNS string
			wantMsg     string
		}{
			{
				name:        "udp_leak_same_netns",
				mode:        "udp_leak",
				parentNetNS: curNetNS,
				wantMsg:     "still in parent network namespace",
			},
			{
				name:        "udp_leak_missing_parent_netns",
				mode:        "udp_leak",
				parentNetNS: "",
				wantMsg:     "missing parent network namespace identifier",
			},
			{
				name:        "loopback_ok_same_netns",
				mode:        "loopback_ok",
				parentNetNS: curNetNS,
				wantMsg:     "still in parent network namespace",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				nonce := newHelperNonce(t)
				cmd := exec.Command(
					testBin,
					"-ns-run-helper-mode="+tc.mode,
					"-ns-run-parent-netns="+tc.parentNetNS,
					"-ns-run-helper-nonce="+nonce,
				)
				cmd.Env = append(
					filterEnv(os.Environ(), nsRunLegacyHelperModeEnv, nsRunHelperNonceEnv),
					nsRunHelperNonceEnv+"="+nonce,
				)
				out, runErr := cmd.CombinedOutput()
				var exitErr *exec.ExitError
				if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 20 {
					t.Fatalf("expected exit 20 refusing socket creation, got err=%v\noutput:\n%s", runErr, string(out))
				}
				if !strings.Contains(string(out), tc.wantMsg) || !strings.Contains(string(out), "refusing to create sockets") {
					t.Fatalf("expected isolation refusal message (%q), got:\n%s", tc.wantMsg, string(out))
				}
			})
		}
	})

	t.Run("direct_internal_entrypoint_invocation_rejected", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
		for _, args := range [][]string{
			{"--__ns_run_exec_child__", filepath.Join(t.TempDir(), "x.env"), "--", "true"},
			{"--__ns_run_inner__", "userns", "1000", "1000", "/usr/bin:/bin", "/tmp", "true"},
		} {
			cmd := exec.Command(scriptPath, args...)
			cmd.Env = filterEnv(os.Environ(), "NS_RUN_INNER_MODE")
			out, runErr := cmd.CombinedOutput()
			if runErr == nil {
				t.Fatalf("expected direct invocation of %s rejected, got exit 0:\n%s", args[0], string(out))
			}
			if !strings.Contains(string(out), "internal ns-run.sh helper entrypoint") {
				t.Fatalf("expected clear internal entrypoint boundary error, got:\n%s", string(out))
			}
		}
	})

	t.Run("default_mode_never_probes_sudo_when_unshare_fails", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
		stubDir := t.TempDir()
		sudoMarker := filepath.Join(stubDir, "sudo-called")
		writeStub := func(name, body string) {
			t.Helper()
			p := filepath.Join(stubDir, name)
			if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
				t.Fatalf("write stub %s: %v", name, err)
			}
		}
		// 模拟无特权 unshare -rn 受限失败，并放置无副作用 sudo 替身记录任何调用。
		writeStub("unshare", "exit 1")
		writeStub("sudo", fmt.Sprintf("echo called >> %q\nexit 0", sudoMarker))

		// 即使设置了 CI / GITHUB_ACTIONS，未显式设置 OHMYNET_NS_RUN_ALLOW_SUDO=1 时也绝不得探测或调用 sudo。
		baseEnv := filterEnv(os.Environ(), "OHMYNET_NS_RUN_ALLOW_SUDO", "PATH")
		baseEnv = append(baseEnv,
			"PATH="+stubDir+":"+os.Getenv("PATH"),
			"CI=true",
			"GITHUB_ACTIONS=true",
		)
		cmd := exec.Command(scriptPath, "true")
		cmd.Env = baseEnv
		out, runErr := cmd.CombinedOutput()
		if runErr == nil {
			t.Fatalf("expected non-zero exit when unshare -rn fails in default mode, got exit 0:\n%s", string(out))
		}
		if _, statErr := os.Stat(sudoMarker); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("default mode must never invoke sudo, but sudo stub was called (stat err=%v)\noutput:\n%s", statErr, string(out))
		}
		if !strings.Contains(string(out), "privileged sudo fallback is disabled by default") {
			t.Fatalf("expected explicit default-disabled message, got:\n%s", string(out))
		}
	})

	t.Run("explicit_ci_mode_isolates_privileged_env_hides_proxy_values_and_supports_nested_invocation", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
		stubDir := t.TempDir()
		tmpRoot := t.TempDir()
		sudoLog := filepath.Join(stubDir, "sudo-args.log")
		permLog := filepath.Join(stubDir, "env-perms.log")
		resultLog := filepath.Join(stubDir, "child-result.log")
		bashEnvLog := filepath.Join(stubDir, "bash-env.log")
		// 仅在测试私有临时目录下创建受控 BASH_ENV 文件，绝不引用公共 /tmp 固定路径。
		bashEnvScript := filepath.Join(stubDir, "controlled-bash-env.sh")
		if err := os.WriteFile(bashEnvScript, []byte(fmt.Sprintf("printf 'BASH_ENV_EXEC mode=%%s\\n' \"${NS_RUN_INNER_MODE:-outer}\" >> %q\n", bashEnvLog)), 0o600); err != nil {
			t.Fatalf("write controlled bash env script: %v", err)
		}

		writeStub := func(name, body string) string {
			t.Helper()
			p := filepath.Join(stubDir, name)
			if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
				t.Fatalf("write stub %s: %v", name, err)
			}
			return p
		}

		const proxySentinel = "http://proxy-user:synthetic-proxy-marker@192.0.2.55:8080"
		const noProxySentinel = "127.0.0.1,localhost"
		const nonceSentinel = "synthetic-nonce-marker-01"

		// 模拟不支持非特权 userns 的受限 CI Runner。
		writeStub("unshare", "exit 1")

		// 无特权 sudo 替身：记录完整 argv，校验 0600/0700 私有 env 文件权限，
		// 并模拟 setpriv 降权后以 env -i 执行真实的 --__ns_run_exec_child__ 逻辑（不调用真实 sudo）。
		sudoBody := fmt.Sprintf(`set -euo pipefail
printf 'CALL:%%s\n' "$*" >> %q
if [[ "$*" == *"unshare -n true"* ]]; then
  exit 0
fi
while [ "$#" -gt 0 ] && [ "$1" != "--__ns_run_inner__" ]; do
  shift
done
if [ "$#" -lt 7 ]; then
  echo "malformed inner invocation in sudo stub: $*" >&2
  exit 91
fi
shift
mode=$1
env_file=$4
delim=$5
shift 5
if [ "${mode}" != "rootns" ] || [ "${delim}" != "--" ]; then
  echo "unexpected rootns args in sudo stub: mode=${mode} delim=${delim}" >&2
  exit 92
fi
file_perm=$(stat -c '%%a' "${env_file}")
dir_perm=$(stat -c '%%a' "$(dirname -- "${env_file}")")
printf 'PERMS:dir=%%s file=%%s\n' "${dir_perm}" "${file_perm}" >> %q
exec /usr/bin/env -i -- "NS_RUN_INNER_MODE=exec_child" /bin/bash %q --__ns_run_exec_child__ "${env_file}" -- "$@"`, sudoLog, permLog, scriptPath)
		writeStub("sudo", sudoBody)

		grandChild := writeStub("grand-child.sh", fmt.Sprintf(`set -euo pipefail
[ "${HTTP_PROXY:-}" = %q ] || { echo "grandchild missing HTTP_PROXY" >&2; exit 41; }
[ "${HTTPS_PROXY:-}" = %q ] || { echo "grandchild missing HTTPS_PROXY" >&2; exit 42; }
[ "${NO_PROXY:-}" = %q ] || { echo "grandchild missing NO_PROXY" >&2; exit 43; }
[ "${OHMYNET_NS_RUN_HELPER_NONCE:-}" = %q ] || { echo "grandchild missing helper nonce" >&2; exit 44; }
[ "${OHMYNET_NS_RUN_ALLOW_SUDO:-}" = "1" ] || { echo "grandchild missing allow sudo" >&2; exit 45; }
[ -z "${BASH_ENV+x}" ] || { echo "grandchild unexpectedly saw BASH_ENV" >&2; exit 46; }
[ -z "${NS_RUN_INNER_MODE+x}" ] || { echo "grandchild unexpectedly saw NS_RUN_INNER_MODE" >&2; exit 47; }
printf 'INNER_OK\n' >> %q`, proxySentinel, proxySentinel, noProxySentinel, nonceSentinel, resultLog))

		outerChild := writeStub("outer-child.sh", fmt.Sprintf(`set -euo pipefail
[ "${HTTP_PROXY:-}" = %q ] || { echo "outer child missing HTTP_PROXY" >&2; exit 31; }
[ "${HTTPS_PROXY:-}" = %q ] || { echo "outer child missing HTTPS_PROXY" >&2; exit 32; }
[ "${NO_PROXY:-}" = %q ] || { echo "outer child missing NO_PROXY" >&2; exit 33; }
[ "${OHMYNET_NS_RUN_HELPER_NONCE:-}" = %q ] || { echo "outer child missing helper nonce" >&2; exit 34; }
[ "${OHMYNET_NS_RUN_ALLOW_SUDO:-}" = "1" ] || { echo "outer child missing allow sudo" >&2; exit 35; }
[ -z "${BASH_ENV+x}" ] || { echo "outer child unexpectedly saw BASH_ENV" >&2; exit 36; }
[ -z "${NS_RUN_INNER_MODE+x}" ] || { echo "outer child unexpectedly saw NS_RUN_INNER_MODE" >&2; exit 37; }
printf 'OUTER_OK\n' >> %q
# 在降权后的子环境中再次启动内层 ns-run.sh，验证「外层 → 降权环境 → 内层」嵌套链路。
exec %q %q`, proxySentinel, proxySentinel, noProxySentinel, nonceSentinel, resultLog, scriptPath, grandChild))

		callerPath := stubDir + ":/usr/local/bin:/usr/bin:/bin"
		baseEnv := filterEnv(os.Environ(),
			"OHMYNET_NS_RUN_ALLOW_SUDO", nsRunLegacyHelperModeEnv, nsRunHelperNonceEnv, "BASH_ENV", "PATH",
			"TMPDIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
			"http_proxy", "https_proxy", "no_proxy", "ALL_PROXY", "all_proxy",
		)
		baseEnv = append(baseEnv,
			"PATH="+callerPath,
			"TMPDIR="+tmpRoot,
			"OHMYNET_NS_RUN_ALLOW_SUDO=1",
			nsRunHelperNonceEnv+"="+nonceSentinel,
			"HTTP_PROXY="+proxySentinel,
			"HTTPS_PROXY="+proxySentinel,
			"NO_PROXY="+noProxySentinel,
			"BASH_ENV="+bashEnvScript,
		)
		cmd := exec.Command(scriptPath, outerChild)
		cmd.Env = baseEnv
		out, runErr := cmd.CombinedOutput()
		if runErr != nil {
			t.Fatalf("expected outer->dropped->inner CI flow to exit 0, got %v:\n%s", runErr, string(out))
		}

		rawResult, err := os.ReadFile(resultLog)
		if err != nil {
			t.Fatalf("read child result log: %v", err)
		}
		if !strings.Contains(string(rawResult), "OUTER_OK") || !strings.Contains(string(rawResult), "INNER_OK") {
			t.Fatalf("expected both OUTER_OK and INNER_OK from nested CI flow, got:\n%s", string(rawResult))
		}

		rawLog, err := os.ReadFile(sudoLog)
		if err != nil {
			t.Fatalf("read sudo stub log: %v", err)
		}
		logStr := string(rawLog)
		if gotCalls := strings.Count(logStr, "CALL:"); gotCalls != 4 {
			t.Fatalf("expected 4 sudo stub calls (outer probe+exec and inner probe+exec), got %d:\n%s", gotCalls, logStr)
		}
		if strings.Contains(logStr, " -E ") {
			t.Fatalf("CI privileged mode must not pass -E to sudo:\n%s", logStr)
		}
		if !strings.Contains(logStr, "/usr/bin/env -i -- PATH=/usr/sbin:/sbin:/usr/bin:/bin NS_RUN_INNER_MODE=rootns unshare -n /bin/bash") {
			t.Fatalf("CI privileged mode must run bootstrap bash with minimal env -i and trusted PATH:\n%s", logStr)
		}
		// 代理值与环境变量值绝不得出现在 sudo 命令行参数或诊断输出中。
		for _, forbidden := range []string{"synthetic-proxy-marker", "192.0.2.55", "HTTP_PROXY=", "HTTPS_PROXY=", nonceSentinel, "BASH_ENV", "controlled-bash-env"} {
			if strings.Contains(logStr, forbidden) {
				t.Fatalf("sudo argv leaked forbidden string %q:\n%s", forbidden, logStr)
			}
			if strings.Contains(string(out), forbidden) {
				t.Fatalf("diagnostic output leaked forbidden string %q:\n%s", forbidden, string(out))
			}
		}

		rawPerms, err := os.ReadFile(permLog)
		if err != nil {
			t.Fatalf("read env perms log: %v", err)
		}
		if strings.Count(string(rawPerms), "PERMS:dir=700 file=600") != 2 {
			t.Fatalf("expected both outer and inner child.env files to have 700/600 perms, got:\n%s", string(rawPerms))
		}

		if rawBashEnv, readErr := os.ReadFile(bashEnvLog); readErr == nil {
			if strings.Contains(string(rawBashEnv), "mode=rootns") {
				t.Fatalf("BASH_ENV must never execute in privileged rootns mode:\n%s", string(rawBashEnv))
			}
		}

		// 退出后私有临时目录应被完全清理，不残留 env 文件。
		entries, err := os.ReadDir(tmpRoot)
		if err != nil {
			t.Fatalf("read TMPDIR: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected TMPDIR cleaned up after exit, found %d leftover entries", len(entries))
		}
	})

	t.Run("rootns_cancellation_propagates_sigterm_reaps_workload_and_cleans_env", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
		const proxySentinel = "http://proxy-user:synthetic-cancel-marker@192.0.2.56:8080"

		for _, tc := range []struct {
			name    string
			useExec bool
			cancel  bool
		}{
			{name: "positive_control_reads_pipe_when_not_cancelled", useExec: true, cancel: false},
			{name: "exec_stub", useExec: true, cancel: true},
			{name: "non_exec_wrapper_stub", useExec: false, cancel: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stubDir := t.TempDir()
				tmpRoot := t.TempDir()
				sudoLog := filepath.Join(stubDir, "sudo-args.log")
				processedLog := filepath.Join(stubDir, "processed.log")

				writeStub := func(name, body string) string {
					t.Helper()
					p := filepath.Join(stubDir, name)
					if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
						t.Fatalf("write stub %s: %v", name, err)
					}
					return p
				}

				writeStub("unshare", "exit 1")
				invokePrefix := "exec "
				if !tc.useExec {
					invokePrefix = ""
				}
				sudoBody := fmt.Sprintf(`set -euo pipefail
printf 'CALL:%%s\n' "$*" >> %q
if [[ "$*" == *"unshare -n true"* ]]; then
  exit 0
fi
while [ "$#" -gt 0 ] && [ "$1" != "--__ns_run_inner__" ]; do
  shift
done
shift
env_file=$4
shift 5
%s/usr/bin/env -i -- "NS_RUN_INNER_MODE=exec_child" /bin/bash %q --__ns_run_exec_child__ "${env_file}" -- "$@"`, sudoLog, invokePrefix, scriptPath)
				writeStub("sudo", sudoBody)

				// 仅等待标准输入的工作进程（不触网），验证代理值到位后输出自身 PID，再阻塞读取 stdin。
				workload := writeStub("stdin-workload.sh", fmt.Sprintf(`set -euo pipefail
[ "${HTTP_PROXY:-}" = %q ] || { echo "workload missing HTTP_PROXY" >&2; exit 51; }
printf 'WORKLOAD_READY pid=%%d\n' "$$"
if IFS= read -r line; then
  printf 'PROCESSED:%%s\n' "${line}" >> %q
fi`, proxySentinel, processedLog))

				callerPath := stubDir + ":/usr/local/bin:/usr/bin:/bin"
				baseEnv := filterEnv(os.Environ(),
					"OHMYNET_NS_RUN_ALLOW_SUDO", "PATH", "TMPDIR",
					"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
					"http_proxy", "https_proxy", "no_proxy", "ALL_PROXY", "all_proxy",
				)
				baseEnv = append(baseEnv,
					"PATH="+callerPath,
					"TMPDIR="+tmpRoot,
					"OHMYNET_NS_RUN_ALLOW_SUDO=1",
					"HTTP_PROXY="+proxySentinel,
				)

				// 使用测试独立拥有的 os.Pipe 作为输入，避免 cmd.Wait() 自动关闭 StdinPipe 导致写后断言失效。
				inR, inW, err := os.Pipe()
				if err != nil {
					t.Fatalf("os.Pipe: %v", err)
				}
				t.Cleanup(func() {
					_ = inW.Close()
				})

				outR, outW, err := os.Pipe()
				if err != nil {
					_ = inR.Close()
					t.Fatalf("stdout os.Pipe: %v", err)
				}

				cmd := exec.Command(scriptPath, workload)
				cmd.Env = baseEnv
				cmd.Stdin = inR
				cmd.Stdout = outW
				var stderrBuf syncBuffer
				cmd.Stderr = &stderrBuf

				if err := cmd.Start(); err != nil {
					_ = inR.Close()
					_ = outR.Close()
					_ = outW.Close()
					t.Fatalf("start ns-run.sh: %v", err)
				}
				_ = inR.Close()
				_ = outW.Close()

				waitCh := make(chan error, 1)
				go func() {
					waitCh <- cmd.Wait()
				}()
				readyCh := make(chan string, 1)
				go func() {
					defer outR.Close()
					sc := bufio.NewScanner(outR)
					if sc.Scan() {
						readyCh <- sc.Text()
					}
					close(readyCh)
				}()
				waited := false
				stopAndWait := func() {
					if waited {
						return
					}
					waited = true
					_ = inW.Close()
					if cmd.Process != nil {
						_ = cmd.Process.Kill()
					}
					<-waitCh
				}
				t.Cleanup(stopAndWait)

				var readyLine string
				select {
				case line, ok := <-readyCh:
					if !ok {
						stopAndWait()
						t.Fatalf("workload exited before signaling ready; stderr:\n%s", stderrBuf.String())
					}
					readyLine = line
				case <-time.After(5 * time.Second):
					stopAndWait()
					t.Fatalf("timed out waiting for workload ready signal; stderr:\n%s", stderrBuf.String())
				}

				if !strings.HasPrefix(readyLine, "WORKLOAD_READY pid=") {
					stopAndWait()
					t.Fatalf("unexpected ready line: %q", readyLine)
				}
				workloadPID, err := strconv.Atoi(strings.TrimPrefix(readyLine, "WORKLOAD_READY pid="))
				if err != nil || workloadPID <= 0 {
					stopAndWait()
					t.Fatalf("parse workload pid from %q: %v", readyLine, err)
				}

				if !tc.cancel {
					// 正对照：未取消时向测试自有管道写入，工作进程应准确读取并落盘 processed.log。
					if _, wErr := io.WriteString(inW, "BEFORE_CANCEL\n"); wErr != nil {
						t.Fatalf("positive control write failed: %v", wErr)
					}
					_ = inW.Close()
					select {
					case waitErr := <-waitCh:
						waited = true
						if waitErr != nil {
							t.Fatalf("positive control expected exit 0, got %v\nstderr:\n%s", waitErr, stderrBuf.String())
						}
					case <-time.After(5 * time.Second):
						stopAndWait()
						t.Fatalf("positive control timed out waiting for exit; stderr:\n%s", stderrBuf.String())
					}
					rawProc, readErr := os.ReadFile(processedLog)
					if readErr != nil || strings.TrimSpace(string(rawProc)) != "PROCESSED:BEFORE_CANCEL" {
						t.Fatalf("positive control expected PROCESSED:BEFORE_CANCEL, got err=%v content=%q", readErr, string(rawProc))
					}
					return
				}

				// 仅向本次测试启动的外层 ns-run.sh PID 发送 SIGTERM。
				if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
					t.Fatalf("send SIGTERM to outer ns-run.sh: %v", err)
				}

				var waitErr error
				select {
				case waitErr = <-waitCh:
					waited = true
				case <-time.After(5 * time.Second):
					stopAndWait()
					t.Fatalf("timed out waiting for outer ns-run.sh to exit after SIGTERM; stderr:\n%s", stderrBuf.String())
				}
				assertExitedBySignal(t, waitErr, syscall.SIGTERM, stderrBuf.String())

				// 外层退出后立刻向仍保持打开的测试自有管道写端写入：所有读端进程必须已结束（返回 EPIPE），绝不返回成功或 os.ErrClosed。
				_, postWriteErr := io.WriteString(inW, "AFTER_CANCEL\n")
				if !errors.Is(postWriteErr, syscall.EPIPE) {
					t.Fatalf("expected EPIPE writing to open test-owned pipe after runner exit (proving all readers exited), got err=%v", postWriteErr)
				}
				if killErr := syscall.Kill(workloadPID, 0); !errors.Is(killErr, syscall.ESRCH) {
					t.Fatalf("workload pid %d must already be gone when outer ns-run.sh returns, got kill err=%v", workloadPID, killErr)
				}

				if rawProc, readErr := os.ReadFile(processedLog); readErr == nil {
					t.Fatalf("cancelled workload unexpectedly processed post-cancel stdin:\n%s", string(rawProc))
				}

				entries, err := os.ReadDir(tmpRoot)
				if err != nil {
					t.Fatalf("read TMPDIR after cancellation: %v", err)
				}
				if len(entries) != 0 {
					t.Fatalf("expected private env dir cleaned up on cancellation, found %d leftover entries", len(entries))
				}

				rawSudo, err := os.ReadFile(sudoLog)
				if err != nil {
					t.Fatalf("read sudo log: %v", err)
				}
				for _, forbidden := range []string{"synthetic-cancel-marker", "192.0.2.56", "HTTP_PROXY="} {
					if strings.Contains(string(rawSudo), forbidden) || strings.Contains(stderrBuf.String(), forbidden) {
						t.Fatalf("proxy sentinel %q leaked into argv/stderr", forbidden)
					}
				}
			})
		}
	})

	t.Run("userns_cancellation_waits_for_descendant_cleanup_barrier", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
		tmpDir := t.TempDir()
		cleanupLog := filepath.Join(tmpDir, "cleanup.log")

		descScript := filepath.Join(tmpDir, "descendant.sh")
		leaderScript := filepath.Join(tmpDir, "leader.sh")
		// 后代捕获 SIGTERM 后向 stdout 输出确认，阻塞等待测试方自有 FD 3 管道放行，完成后写入清理标记再退出。
		descBody := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
sleep_pid=""
on_term() {
  if [ -n "${sleep_pid}" ]; then
    kill "${sleep_pid}" 2>/dev/null || true
  fi
  echo "DESC_GOT_TERM"
  if IFS= read -r gate <&3; then
    printf 'CLEANUP:%%s\n' "${gate}" > %q
  fi
  exit 0
}
trap on_term TERM
printf 'DESC_PID=%%d\n' "$$"
sleep 30 &
sleep_pid=$!
wait "${sleep_pid}" || true
`, cleanupLog)
		if err := os.WriteFile(descScript, []byte(descBody), 0o755); err != nil {
			t.Fatalf("write descendant script: %v", err)
		}
		// 组长保持默认 SIGTERM 处理（收到 SIGTERM 立即退出），后代与组长处于同一作业组。
		leaderBody := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
%q &
printf 'LEADER_PID=%%d\n' "$$"
wait
`, descScript)
		if err := os.WriteFile(leaderScript, []byte(leaderBody), 0o755); err != nil {
			t.Fatalf("write leader script: %v", err)
		}

		postR, postW, err := os.Pipe()
		if err != nil {
			t.Fatalf("post pipe: %v", err)
		}
		gateR, gateW, err := os.Pipe()
		if err != nil {
			_ = postR.Close()
			_ = postW.Close()
			t.Fatalf("gate pipe: %v", err)
		}
		t.Cleanup(func() {
			_ = postW.Close()
			_ = gateW.Close()
		})

		outR, outW, err := os.Pipe()
		if err != nil {
			_ = postR.Close()
			_ = gateR.Close()
			t.Fatalf("stdout os.Pipe: %v", err)
		}

		cmd := exec.Command(scriptPath, leaderScript)
		cmd.Stdin = postR
		cmd.ExtraFiles = []*os.File{gateR} // FD 3
		cmd.Stdout = outW
		var stderrBuf syncBuffer
		cmd.Stderr = &stderrBuf

		if err := cmd.Start(); err != nil {
			_ = postR.Close()
			_ = gateR.Close()
			_ = outR.Close()
			_ = outW.Close()
			t.Fatalf("start ns-run.sh: %v", err)
		}
		_ = postR.Close()
		_ = gateR.Close()
		_ = outW.Close()

		waitCh := make(chan error, 1)
		go func() {
			waitCh <- cmd.Wait()
		}()
		waited := false
		var descPID int
		stopAndWait := func() {
			if waited {
				return
			}
			waited = true
			_ = gateW.Close()
			_ = postW.Close()
			if descPID > 0 {
				_ = syscall.Kill(descPID, syscall.SIGKILL)
			}
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-waitCh
		}
		t.Cleanup(stopAndWait)

		linesCh := make(chan string, 32)
		var stdoutAll syncBuffer
		go func() {
			defer outR.Close()
			sc := bufio.NewScanner(outR)
			for sc.Scan() {
				line := sc.Text()
				_, _ = stdoutAll.Write([]byte(line + "\n"))
				linesCh <- line
			}
			close(linesCh)
		}()

		var leaderPID int
		readyDeadline := time.After(5 * time.Second)
		for leaderPID == 0 || descPID == 0 {
			select {
			case line, ok := <-linesCh:
				if !ok {
					stopAndWait()
					t.Fatalf("runner exited before leader/descendant ready; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), stderrBuf.String())
				}
				if strings.HasPrefix(line, "LEADER_PID=") {
					leaderPID, _ = strconv.Atoi(strings.TrimPrefix(line, "LEADER_PID="))
				} else if strings.HasPrefix(line, "DESC_PID=") {
					descPID, _ = strconv.Atoi(strings.TrimPrefix(line, "DESC_PID="))
				}
			case <-readyDeadline:
				stopAndWait()
				t.Fatalf("timed out waiting for leader/descendant PIDs; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), stderrBuf.String())
			}
		}

		// 仅向外层 runner PID 发送 SIGTERM。
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("signal outer runner: %v", err)
		}

		// 等待后代确认收到 SIGTERM。
		termDeadline := time.After(5 * time.Second)
		sawDescTerm := false
		for !sawDescTerm {
			select {
			case line, ok := <-linesCh:
				if !ok {
					stopAndWait()
					t.Fatalf("runner exited before descendant finished cleanup; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), stderrBuf.String())
				}
				if line == "DESC_GOT_TERM" {
					sawDescTerm = true
				}
			case <-termDeadline:
				stopAndWait()
				t.Fatalf("timed out waiting for DESC_GOT_TERM; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), stderrBuf.String())
			}
		}

		// 确认组长已先于后代退出，但 runner 仍持续等待后代完成收尾而不会提前返回。
		leaderExitDeadline := time.Now().Add(2 * time.Second)
		for !errors.Is(syscall.Kill(leaderPID, 0), syscall.ESRCH) {
			if time.Now().After(leaderExitDeadline) {
				stopAndWait()
				t.Fatalf("expected leader pid %d to exit promptly on SIGTERM", leaderPID)
			}
			time.Sleep(10 * time.Millisecond)
		}

		select {
		case earlyErr := <-waitCh:
			waited = true
			t.Fatalf("runner returned prematurely while descendant was still running cleanup (err=%v); stdout:\n%s\nstderr:\n%s", earlyErr, stdoutAll.String(), stderrBuf.String())
		case <-time.After(150 * time.Millisecond):
		}

		// 放行后代收尾，验证 runner 等待其完全结束并打印 delta=0 后才返回 SIGTERM 状态。
		if _, wErr := io.WriteString(gateW, "RELEASED\n"); wErr != nil {
			t.Fatalf("write cleanup gate: %v", wErr)
		}
		_ = gateW.Close()

		var waitErr error
		select {
		case waitErr = <-waitCh:
			waited = true
		case <-time.After(5 * time.Second):
			stopAndWait()
			t.Fatalf("timed out waiting for runner exit after descendant finished cleanup; stderr:\n%s", stderrBuf.String())
		}
		assertExitedBySignal(t, waitErr, syscall.SIGTERM, stderrBuf.String())

		// 排干 stdout 扫描协程。
		for range linesCh {
		}
		rawCleanup, readErr := os.ReadFile(cleanupLog)
		if readErr != nil || strings.TrimSpace(string(rawCleanup)) != "CLEANUP:RELEASED" {
			t.Fatalf("expected descendant cleanup completed before runner exit, got err=%v content=%q", readErr, string(rawCleanup))
		}
		if killErr := syscall.Kill(descPID, 0); !errors.Is(killErr, syscall.ESRCH) {
			t.Fatalf("descendant pid %d must already be gone when runner returns, got kill err=%v", descPID, killErr)
		}
		if _, wErr := io.WriteString(postW, "AFTER_CANCEL\n"); !errors.Is(wErr, syscall.EPIPE) {
			t.Fatalf("expected EPIPE writing to open post-cancel pipe after runner exit, got err=%v", wErr)
		}
		if !strings.Contains(stdoutAll.String(), "LEAK-AFTER tx_packets=0 delta=0") {
			t.Fatalf("expected LEAK-AFTER tx_packets=0 delta=0 after cancellation, got:\n%s", stdoutAll.String())
		}
	})

	t.Run("userns_cancellation_escalates_unresponsive_descendant_and_leader", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}

		t.Run("positive_control_descendant_reads_pipe", func(t *testing.T) {
			tmpDir := t.TempDir()
			processedLog := filepath.Join(tmpDir, "processed.log")
			descScript := filepath.Join(tmpDir, "desc.sh")
			leaderScript := filepath.Join(tmpDir, "leader.sh")

			if err := os.WriteFile(descScript, []byte(fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
trap '' TERM
printf 'TARGET_PID=%%d\n' "$$"
if IFS= read -r line; then
  printf 'PROCESSED:%%s\n' "${line}" > %q
fi
`, processedLog)), 0o755); err != nil {
				t.Fatalf("write desc script: %v", err)
			}
			if err := os.WriteFile(leaderScript, []byte(fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
%q <&0 &
wait
`, descScript)), 0o755); err != nil {
				t.Fatalf("write leader script: %v", err)
			}

			inR, inW, err := os.Pipe()
			if err != nil {
				t.Fatalf("os.Pipe: %v", err)
			}
			t.Cleanup(func() { _ = inW.Close() })

			cmd := exec.Command(scriptPath, leaderScript)
			cmd.Stdin = inR
			var outBuf, errBuf syncBuffer
			cmd.Stdout = &outBuf
			cmd.Stderr = &errBuf
			if err := cmd.Start(); err != nil {
				_ = inR.Close()
				t.Fatalf("start positive control: %v", err)
			}
			_ = inR.Close()

			if _, wErr := io.WriteString(inW, "ALIVE_INPUT\n"); wErr != nil {
				t.Fatalf("write positive control input: %v", wErr)
			}
			_ = inW.Close()
			if err := cmd.Wait(); err != nil {
				t.Fatalf("positive control failed: %v\nstdout:\n%s\nstderr:\n%s", err, outBuf.String(), errBuf.String())
			}
			rawProc, readErr := os.ReadFile(processedLog)
			if readErr != nil || strings.TrimSpace(string(rawProc)) != "PROCESSED:ALIVE_INPUT" {
				t.Fatalf("expected PROCESSED:ALIVE_INPUT, got err=%v content=%q", readErr, string(rawProc))
			}
		})

		for _, tc := range []struct {
			name     string
			twoLevel bool
		}{
			{name: "leader_exits_unresponsive_descendant_killed_after_grace", twoLevel: true},
			{name: "unresponsive_direct_child_killed_after_grace", twoLevel: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmpDir := t.TempDir()
				processedLog := filepath.Join(tmpDir, "processed.log")
				targetScript := filepath.Join(tmpDir, "target.sh")
				if err := os.WriteFile(targetScript, []byte(fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
trap '' TERM
printf 'TARGET_PID=%%d\n' "$$"
if IFS= read -r line; then
  printf 'PROCESSED:%%s\n' "${line}" > %q
fi
`, processedLog)), 0o755); err != nil {
					t.Fatalf("write target script: %v", err)
				}

				entryScript := targetScript
				if tc.twoLevel {
					leaderScript := filepath.Join(tmpDir, "leader.sh")
					if err := os.WriteFile(leaderScript, []byte(fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
%q <&0 &
printf 'LEADER_PID=%%d\n' "$$"
wait
`, targetScript)), 0o755); err != nil {
						t.Fatalf("write leader script: %v", err)
					}
					entryScript = leaderScript
				}

				inR, inW, err := os.Pipe()
				if err != nil {
					t.Fatalf("os.Pipe: %v", err)
				}
				t.Cleanup(func() { _ = inW.Close() })

				outR, outW, err := os.Pipe()
				if err != nil {
					_ = inR.Close()
					t.Fatalf("stdout os.Pipe: %v", err)
				}

				cmd := exec.Command(scriptPath, entryScript)
				cmd.Stdin = inR
				cmd.Stdout = outW
				var stderrBuf syncBuffer
				cmd.Stderr = &stderrBuf

				if err := cmd.Start(); err != nil {
					_ = inR.Close()
					_ = outR.Close()
					_ = outW.Close()
					t.Fatalf("start ns-run.sh: %v", err)
				}
				_ = inR.Close()
				_ = outW.Close()

				waitCh := make(chan error, 1)
				go func() {
					waitCh <- cmd.Wait()
				}()
				waited := false
				var targetPID int
				stopAndWait := func() {
					if waited {
						return
					}
					waited = true
					_ = inW.Close()
					if targetPID > 0 {
						_ = syscall.Kill(targetPID, syscall.SIGKILL)
					}
					if cmd.Process != nil {
						_ = cmd.Process.Kill()
					}
					<-waitCh
				}
				t.Cleanup(stopAndWait)

				linesCh := make(chan string, 32)
				var stdoutAll syncBuffer
				go func() {
					defer outR.Close()
					sc := bufio.NewScanner(outR)
					for sc.Scan() {
						line := sc.Text()
						_, _ = stdoutAll.Write([]byte(line + "\n"))
						linesCh <- line
					}
					close(linesCh)
				}()

				var leaderPID int
				readyDeadline := time.After(5 * time.Second)
				for targetPID == 0 || (tc.twoLevel && leaderPID == 0) {
					select {
					case line, ok := <-linesCh:
						if !ok {
							stopAndWait()
							t.Fatalf("runner exited before target ready; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), stderrBuf.String())
						}
						if strings.HasPrefix(line, "TARGET_PID=") {
							targetPID, _ = strconv.Atoi(strings.TrimPrefix(line, "TARGET_PID="))
						} else if strings.HasPrefix(line, "LEADER_PID=") {
							leaderPID, _ = strconv.Atoi(strings.TrimPrefix(line, "LEADER_PID="))
						}
					case <-readyDeadline:
						stopAndWait()
						t.Fatalf("timed out waiting for target ready; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), stderrBuf.String())
					}
				}

				cancelStart := time.Now()
				if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
					t.Fatalf("signal outer runner: %v", err)
				}

				if tc.twoLevel {
					// 验证组长在 SIGTERM 后先退出，而不响应 TERM 的后代继续阻塞直至宽限期满被 SIGKILL 收回。
					leaderExitDeadline := time.Now().Add(1 * time.Second)
					for !errors.Is(syscall.Kill(leaderPID, 0), syscall.ESRCH) {
						if time.Now().After(leaderExitDeadline) {
							stopAndWait()
							t.Fatalf("expected leader pid %d to exit promptly on SIGTERM", leaderPID)
						}
						time.Sleep(10 * time.Millisecond)
					}
				}

				var waitErr error
				select {
				case waitErr = <-waitCh:
					waited = true
				case <-time.After(6 * time.Second):
					stopAndWait()
					t.Fatalf("runner hung on unresponsive workload instead of bounded escalation; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), stderrBuf.String())
				}
				elapsed := time.Since(cancelStart)
				assertExitedBySignal(t, waitErr, syscall.SIGTERM, stderrBuf.String())

				// 紧接 runner 返回后检查：不响应 TERM 的工作必须已被强杀收回，测试自有管道写端返回 EPIPE，无后续处理标记。
				if killErr := syscall.Kill(targetPID, 0); !errors.Is(killErr, syscall.ESRCH) {
					_ = syscall.Kill(targetPID, syscall.SIGKILL)
					t.Fatalf("unresponsive target pid %d still alive after runner returned (kill err=%v, elapsed=%v)", targetPID, killErr, elapsed)
				}
				if _, wErr := io.WriteString(inW, "AFTER_CANCEL\n"); !errors.Is(wErr, syscall.EPIPE) {
					t.Fatalf("expected EPIPE writing to open test-owned pipe after runner exit, got err=%v", wErr)
				}
				if rawProc, readErr := os.ReadFile(processedLog); readErr == nil {
					t.Fatalf("unresponsive workload unexpectedly processed post-cancel stdin:\n%s", string(rawProc))
				}
				if elapsed < 1500*time.Millisecond {
					t.Fatalf("expected runner to wait cooperative grace before SIGKILL escalation, exited too early in %v", elapsed)
				}
				for range linesCh {
				}
				if !strings.Contains(stdoutAll.String(), "LEAK-AFTER tx_packets=0 delta=0") {
					t.Fatalf("expected LEAK-AFTER tx_packets=0 delta=0 after escalation, got:\n%s", stdoutAll.String())
				}
			})
		}
	})

	t.Run("startup_window_pending_cancellation_never_hangs_or_leaks", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}

		// 1. userns 启动窗口：在 LEAK-BASELINE 刚打印（紧贴 run_supervised 登记 trap 与子作业组）时立即取消。
		t.Run("userns_cancel_immediately_at_leak_baseline", func(t *testing.T) {
			tmpDir := t.TempDir()
			for i := 0; i < 3; i++ {
				processedLog := filepath.Join(tmpDir, fmt.Sprintf("processed-%d.log", i))
				workload := filepath.Join(tmpDir, fmt.Sprintf("workload-%d.sh", i))
				if err := os.WriteFile(workload, []byte(fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
trap '' TERM
if IFS= read -r line; then
  printf 'PROCESSED:%%s\n' "${line}" > %q
fi
`, processedLog)), 0o755); err != nil {
					t.Fatalf("write workload: %v", err)
				}

				inR, inW, err := os.Pipe()
				if err != nil {
					t.Fatalf("os.Pipe: %v", err)
				}

				outR, outW, err := os.Pipe()
				if err != nil {
					_ = inR.Close()
					_ = inW.Close()
					t.Fatalf("stdout os.Pipe: %v", err)
				}

				cmd := exec.Command(scriptPath, workload)
				cmd.Stdin = inR
				cmd.Stdout = outW
				var stderrBuf syncBuffer
				cmd.Stderr = &stderrBuf

				if err := cmd.Start(); err != nil {
					_ = inR.Close()
					_ = inW.Close()
					_ = outR.Close()
					_ = outW.Close()
					t.Fatalf("start ns-run.sh: %v", err)
				}
				_ = inR.Close()
				_ = outW.Close()

				waitCh := make(chan error, 1)
				go func() {
					waitCh <- cmd.Wait()
				}()
				waited := false
				cleanupIter := func() {
					if !waited {
						waited = true
						_ = inW.Close()
						if cmd.Process != nil {
							_ = cmd.Process.Kill()
						}
						<-waitCh
					}
					_ = inW.Close()
				}

				baselineSeen := make(chan struct{})
				go func() {
					defer outR.Close()
					sc := bufio.NewScanner(outR)
					closed := false
					for sc.Scan() {
						if !closed && strings.HasPrefix(sc.Text(), "LEAK-BASELINE ") {
							closed = true
							close(baselineSeen)
						}
					}
					if !closed {
						close(baselineSeen)
					}
				}()

				select {
				case <-baselineSeen:
				case <-time.After(5 * time.Second):
					cleanupIter()
					t.Fatalf("iter %d: timed out waiting for LEAK-BASELINE; stderr:\n%s", i, stderrBuf.String())
				}

				_ = cmd.Process.Signal(syscall.SIGTERM)

				var waitErr error
				select {
				case waitErr = <-waitCh:
					waited = true
				case <-time.After(6 * time.Second):
					cleanupIter()
					t.Fatalf("iter %d: runner hung on startup-window SIGTERM; stderr:\n%s", i, stderrBuf.String())
				}
				assertExitedBySignal(t, waitErr, syscall.SIGTERM, stderrBuf.String())

				if _, wErr := io.WriteString(inW, "AFTER_CANCEL\n"); !errors.Is(wErr, syscall.EPIPE) {
					_ = inW.Close()
					t.Fatalf("iter %d: expected EPIPE on open test-owned pipe after startup-window cancel, got %v", i, wErr)
				}
				_ = inW.Close()
				if rawProc, readErr := os.ReadFile(processedLog); readErr == nil {
					t.Fatalf("iter %d: workload unexpectedly processed post-cancel input:\n%s", i, string(rawProc))
				}
			}
		})

		// 2. rootns 探测期取消：在 sudo 探测阶段取消外层，绝不启动工作进程且 TMPDIR 无残留。
		t.Run("rootns_cancel_during_probe_never_launches_workload_or_leaks_env", func(t *testing.T) {
			stubDir := t.TempDir()
			tmpRoot := t.TempDir()
			startedLog := filepath.Join(stubDir, "started.log")

			writeStub := func(name, body string) string {
				t.Helper()
				p := filepath.Join(stubDir, name)
				if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
					t.Fatalf("write stub %s: %v", name, err)
				}
				return p
			}
			writeStub("unshare", "exit 1")
			probeReadyFile := filepath.Join(stubDir, "probe.ready")
			writeStub("sudo", fmt.Sprintf(`set -euo pipefail
if [[ "$*" == *"unshare -n true"* ]]; then
  printf 'READY\n' > %q
  sleep 30 &
  sp=$!
  wait "$sp" || true
  exit 0
fi
exit 99`, probeReadyFile))
			workload := writeStub("never-run.sh", fmt.Sprintf("echo RAN > %q", startedLog))

			cmd := exec.Command(scriptPath, workload)
			cmd.Env = append(
				filterEnv(os.Environ(), "OHMYNET_NS_RUN_ALLOW_SUDO", "PATH", "TMPDIR"),
				"PATH="+stubDir+":/usr/local/bin:/usr/bin:/bin",
				"TMPDIR="+tmpRoot,
				"OHMYNET_NS_RUN_ALLOW_SUDO=1",
			)
			var stderrBuf syncBuffer
			cmd.Stderr = &stderrBuf
			if err := cmd.Start(); err != nil {
				t.Fatalf("start ns-run.sh: %v", err)
			}
			waitCh := make(chan error, 1)
			go func() { waitCh <- cmd.Wait() }()
			waited := false
			stopAndWait := func() {
				if waited {
					return
				}
				waited = true
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				<-waitCh
			}
			t.Cleanup(stopAndWait)

			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, err := os.Stat(probeReadyFile); err == nil {
					break
				}
				if time.Now().After(deadline) {
					stopAndWait()
					t.Fatalf("timed out waiting for sudo probe stub; stderr:\n%s", stderrBuf.String())
				}
				time.Sleep(10 * time.Millisecond)
			}

			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatalf("send SIGTERM during probe: %v", err)
			}
			select {
			case waitErr := <-waitCh:
				waited = true
				assertExitedBySignal(t, waitErr, syscall.SIGTERM, stderrBuf.String())
			case <-time.After(5 * time.Second):
				stopAndWait()
				t.Fatalf("timed out waiting for probe-phase cancellation; stderr:\n%s", stderrBuf.String())
			}
			if _, err := os.Stat(startedLog); err == nil {
				t.Fatalf("workload must not launch after probe-phase cancellation")
			}
			entries, err := os.ReadDir(tmpRoot)
			if err != nil {
				t.Fatalf("read TMPDIR: %v", err)
			}
			if len(entries) != 0 {
				t.Fatalf("expected empty TMPDIR after probe-phase cancellation, got %d entries", len(entries))
			}
		})
	})

	t.Run("preserves_inherited_fd3_and_reads_from_controlling_pty", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}

		t.Run("inherited_fd3_readable_like_direct_execution", func(t *testing.T) {
			dataPath := filepath.Join(t.TempDir(), "fd3.txt")
			if err := os.WriteFile(dataPath, []byte("FD3_INHERITED_DATA\n"), 0o600); err != nil {
				t.Fatalf("write fd3 data file: %v", err)
			}
			runWithFD3 := func(useRunner bool) string {
				f, err := os.Open(dataPath)
				if err != nil {
					t.Fatalf("open fd3 data file: %v", err)
				}
				defer f.Close()

				var cmd *exec.Cmd
				if useRunner {
					cmd = exec.Command(scriptPath, "bash", "-c", `IFS= read -r v <&3; printf 'FD3=%s\n' "$v"`)
				} else {
					cmd = exec.Command("bash", "-c", `IFS= read -r v <&3; printf 'FD3=%s\n' "$v"`)
				}
				cmd.ExtraFiles = []*os.File{f} // 映射到子进程 FD 3
				out, runErr := cmd.CombinedOutput()
				if runErr != nil {
					t.Fatalf("useRunner=%v failed: %v\noutput:\n%s", useRunner, runErr, string(out))
				}
				return string(out)
			}

			directOut := runWithFD3(false)
			if !strings.Contains(directOut, "FD3=FD3_INHERITED_DATA") {
				t.Fatalf("direct execution failed to read FD 3:\n%s", directOut)
			}
			runnerOut := runWithFD3(true)
			if !strings.Contains(runnerOut, "FD3=FD3_INHERITED_DATA") {
				t.Fatalf("ns-run.sh clobbered inherited FD 3:\n%s", runnerOut)
			}
			if !strings.Contains(runnerOut, "LEAK-AFTER tx_packets=0 delta=0") {
				t.Fatalf("expected delta=0 in FD 3 test, got:\n%s", runnerOut)
			}
		})

		t.Run("controlling_pty_stdin_reads_without_sigttin_stop", func(t *testing.T) {
			runOnPTY := func(useRunner bool) string {
				master, slave, err := openTestPTY()
				if err != nil {
					t.Fatalf("openTestPTY: %v", err)
				}
				defer master.Close()

				var cmd *exec.Cmd
				if useRunner {
					cmd = exec.Command(scriptPath, "bash", "-c", `IFS= read -r line; printf 'PTY=%s\n' "$line"`)
				} else {
					cmd = exec.Command("bash", "-c", `IFS= read -r line; printf 'PTY=%s\n' "$line"`)
				}
				cmd.Stdin = slave
				var outBuf, errBuf syncBuffer
				cmd.Stdout = &outBuf
				cmd.Stderr = &errBuf
				// 将测试自有的 PTY slave 设为进程组的控制终端，复现后台进程组读控制终端触发 SIGTTIN 的真实条件。
				cmd.SysProcAttr = &syscall.SysProcAttr{
					Setsid:  true,
					Setctty: true,
					Ctty:    0,
				}
				if err := cmd.Start(); err != nil {
					_ = slave.Close()
					t.Fatalf("start on PTY (useRunner=%v): %v", useRunner, err)
				}
				_ = slave.Close()

				waitCh := make(chan error, 1)
				go func() {
					waitCh <- cmd.Wait()
				}()
				waited := false
				stopAndWait := func() {
					if waited {
						return
					}
					waited = true
					_ = master.Close()
					if cmd.Process != nil {
						_ = cmd.Process.Kill()
					}
					<-waitCh
				}
				t.Cleanup(stopAndWait)

				if _, wErr := io.WriteString(master, "HELLO_TEST_PTY\n"); wErr != nil {
					stopAndWait()
					t.Fatalf("write to PTY master (useRunner=%v): %v", useRunner, wErr)
				}

				select {
				case waitErr := <-waitCh:
					waited = true
					if waitErr != nil {
						t.Fatalf("PTY command failed (useRunner=%v): %v\nstdout:\n%s\nstderr:\n%s", useRunner, waitErr, outBuf.String(), errBuf.String())
					}
				case <-time.After(5 * time.Second):
					stopAndWait()
					t.Fatalf("PTY command hung (possible SIGTTIN stop, useRunner=%v)\nstdout:\n%s\nstderr:\n%s", useRunner, outBuf.String(), errBuf.String())
				}
				return outBuf.String()
			}

			directOut := runOnPTY(false)
			if !strings.Contains(directOut, "PTY=HELLO_TEST_PTY") {
				t.Fatalf("direct PTY read failed:\n%s", directOut)
			}
			runnerOut := runOnPTY(true)
			if !strings.Contains(runnerOut, "PTY=HELLO_TEST_PTY") {
				t.Fatalf("ns-run.sh PTY read failed:\n%s", runnerOut)
			}
			if !strings.Contains(runnerOut, "LEAK-AFTER tx_packets=0 delta=0") {
				t.Fatalf("expected delta=0 in PTY test, got:\n%s", runnerOut)
			}
		})
	})

	t.Run("rootns_error_exit_propagates_code_and_cleans_env", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
		stubDir := t.TempDir()
		tmpRoot := t.TempDir()
		sudoLog := filepath.Join(stubDir, "sudo-args.log")
		const proxySentinel = "http://proxy-user:synthetic-error-marker@192.0.2.57:8080"

		writeStub := func(name, body string) string {
			t.Helper()
			p := filepath.Join(stubDir, name)
			if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
				t.Fatalf("write stub %s: %v", name, err)
			}
			return p
		}
		writeStub("unshare", "exit 1")
		sudoBody := fmt.Sprintf(`set -euo pipefail
printf 'CALL:%%s\n' "$*" >> %q
if [[ "$*" == *"unshare -n true"* ]]; then
  exit 0
fi
while [ "$#" -gt 0 ] && [ "$1" != "--__ns_run_inner__" ]; do
  shift
done
shift
env_file=$4
shift 5
exec /usr/bin/env -i -- "NS_RUN_INNER_MODE=exec_child" /bin/bash %q --__ns_run_exec_child__ "${env_file}" -- "$@"`, sudoLog, scriptPath)
		writeStub("sudo", sudoBody)

		failChild := writeStub("fail-child.sh", fmt.Sprintf(`set -euo pipefail
[ "${HTTP_PROXY:-}" = %q ] || exit 61
exit 19`, proxySentinel))

		cmd := exec.Command(scriptPath, failChild)
		cmd.Env = append(
			filterEnv(os.Environ(), "OHMYNET_NS_RUN_ALLOW_SUDO", "PATH", "TMPDIR", "HTTP_PROXY"),
			"PATH="+stubDir+":/usr/local/bin:/usr/bin:/bin",
			"TMPDIR="+tmpRoot,
			"OHMYNET_NS_RUN_ALLOW_SUDO=1",
			"HTTP_PROXY="+proxySentinel,
		)
		out, runErr := cmd.CombinedOutput()
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 19 {
			t.Fatalf("expected child exit code 19 propagated, got err=%v\noutput:\n%s", runErr, string(out))
		}
		entries, err := os.ReadDir(tmpRoot)
		if err != nil {
			t.Fatalf("read TMPDIR after error exit: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected private env dir cleaned up on error exit, found %d leftover entries", len(entries))
		}
		rawSudo, err := os.ReadFile(sudoLog)
		if err != nil {
			t.Fatalf("read sudo log: %v", err)
		}
		if strings.Contains(string(rawSudo), "synthetic-error-marker") || strings.Contains(string(out), "synthetic-error-marker") {
			t.Fatalf("proxy sentinel leaked into sudo argv or output")
		}
	})

	t.Run("exec_child_rejects_disallowed_env_keys", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
		badEnv := filepath.Join(t.TempDir(), "bad.env")
		if err := os.WriteFile(badEnv, []byte("BASH_ENV=/nonexistent\x00"), 0o600); err != nil {
			t.Fatalf("write bad env file: %v", err)
		}
		cmd := exec.Command(scriptPath, "--__ns_run_exec_child__", badEnv, "--", "true")
		cmd.Env = append(filterEnv(os.Environ(), "NS_RUN_INNER_MODE"), "NS_RUN_INNER_MODE=exec_child")
		out, runErr := cmd.CombinedOutput()
		if runErr == nil {
			t.Fatalf("expected disallowed key BASH_ENV rejected, got exit 0:\n%s", string(out))
		}
		if !strings.Contains(string(out), "disallowed child environment key 'BASH_ENV'") {
			t.Fatalf("expected disallowed key error message, got:\n%s", string(out))
		}
	})

	t.Run("refuses_uid_zero_in_both_userns_and_rootns_modes", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
		unusedEnv := filepath.Join(t.TempDir(), "unused.env")
		for _, tc := range []struct {
			name string
			mode string
			args []string
		}{
			{
				name: "userns_uid_zero",
				mode: "userns",
				args: []string{"--__ns_run_inner__", "userns", "0", "0", "/usr/bin:/bin", "/tmp", "true"},
			},
			{
				name: "rootns_uid_zero",
				mode: "rootns",
				args: []string{"--__ns_run_inner__", "rootns", "0", "0", unusedEnv, "--", "true"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cmd := exec.Command(scriptPath, tc.args...)
				cmd.Env = append(filterEnv(os.Environ(), "NS_RUN_INNER_MODE"), "NS_RUN_INNER_MODE="+tc.mode)
				out, runErr := cmd.CombinedOutput()
				if runErr == nil {
					t.Fatalf("expected uid 0 refused in %s mode, got exit 0:\n%s", tc.mode, string(out))
				}
				if !strings.Contains(string(out), "refusing to execute tests as uid 0") {
					t.Fatalf("expected uid 0 refusal message in %s mode, got:\n%s", tc.mode, string(out))
				}
			})
		}
	})
}

func filterEnv(env []string, dropKeys ...string) []string {
	drop := make(map[string]bool, len(dropKeys))
	for _, k := range dropKeys {
		drop[k] = true
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
		if !drop[key] {
			out = append(out, kv)
		}
	}
	return out
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func assertExitedBySignal(t *testing.T, waitErr error, want syscall.Signal, stderr string) {
	t.Helper()
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("expected ExitError for signal %v, got %v\nstderr:\n%s", want, waitErr, stderr)
	}
	ws, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok {
		t.Fatalf("unexpected WaitStatus type %T", exitErr.Sys())
	}
	if !ws.Signaled() || ws.Signal() != want {
		t.Fatalf("expected exit by signal %v, got signaled=%v sig=%v exitCode=%d\nstderr:\n%s",
			want, ws.Signaled(), ws.Signal(), ws.ExitStatus(), stderr)
	}
}

// openTestPTY 仅打开测试自有的 Linux 伪终端（/dev/ptmx + /dev/pts/N），用于验证控制终端 stdin 读取。
func openTestPTY() (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	if err = unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		_ = master.Close()
		return nil, nil, fmt.Errorf("unlock ptmx: %w", err)
	}
	ptyNum, err := unix.IoctlGetUint32(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		_ = master.Close()
		return nil, nil, fmt.Errorf("get pty number: %w", err)
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptyNum)
	slave, err = os.OpenFile(slavePath, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = master.Close()
		return nil, nil, fmt.Errorf("open %s: %w", slavePath, err)
	}
	return master, slave, nil
}
