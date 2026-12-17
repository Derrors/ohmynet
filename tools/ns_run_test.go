package tools_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const nsRunHelperEnv = "OHMYNET_NS_RUN_HELPER_MODE"

// TestNSRunHelperProcess 为 TestNSRunScript 的子进程入口，只在设置特定环境变量时执行。
func TestNSRunHelperProcess(t *testing.T) {
	mode := os.Getenv(nsRunHelperEnv)
	if mode == "" {
		return
	}

	switch mode {
	case "loopback_ok":
		if os.Geteuid() == 0 {
			fmt.Fprintln(os.Stderr, "expected non-root euid inside ns-run.sh, got 0")
			os.Exit(21)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen loopback failed: %v\n", err)
			os.Exit(22)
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
			os.Exit(23)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("ping")); err != nil {
			fmt.Fprintf(os.Stderr, "write loopback failed: %v\n", err)
			os.Exit(24)
		}
		resp := make([]byte, 4)
		if _, err := io.ReadFull(conn, resp); err != nil {
			fmt.Fprintf(os.Stderr, "read loopback failed: %v\n", err)
			os.Exit(25)
		}
		if err := <-errCh; err != nil {
			fmt.Fprintf(os.Stderr, "server loopback failed: %v\n", err)
			os.Exit(26)
		}
		if string(resp) != "ping" {
			fmt.Fprintf(os.Stderr, "unexpected loopback payload: %q\n", string(resp))
			os.Exit(27)
		}
		fmt.Printf("HELPER_OK euid=%d\n", os.Geteuid())
		os.Exit(0)

	case "udp_leak":
		conn, err := net.Dial("udp4", "192.0.2.99:9")
		if err != nil {
			fmt.Fprintf(os.Stderr, "dial udp failed: %v\n", err)
			os.Exit(31)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("leak-probe")); err != nil {
			fmt.Fprintf(os.Stderr, "write udp failed: %v\n", err)
			os.Exit(32)
		}
		// 子进程自身以 0 退出，验证 ns-run.sh 会因 d0 TX delta > 0 而硬失败。
		os.Exit(0)

	case "exit_seven":
		os.Exit(7)

	default:
		fmt.Fprintf(os.Stderr, "unknown helper mode: %s\n", mode)
		os.Exit(99)
	}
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

	cmd := exec.Command(scriptPath, testBin, "-test.run=^TestNSRunHelperProcess$")
	cmd.Env = append(os.Environ(), nsRunHelperEnv+"="+mode)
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

func TestNSRunScript(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("ns-run.sh requires Linux network namespaces")
	}
	if os.Getenv(nsRunHelperEnv) != "" {
		return
	}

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
exec /usr/bin/env -i -- /bin/bash %q --__ns_run_exec_child__ "${env_file}" -- "$@"`, sudoLog, permLog, scriptPath)
		writeStub("sudo", sudoBody)

		grandChild := writeStub("grand-child.sh", fmt.Sprintf(`set -euo pipefail
[ "${HTTP_PROXY:-}" = %q ] || { echo "grandchild missing HTTP_PROXY" >&2; exit 41; }
[ "${HTTPS_PROXY:-}" = %q ] || { echo "grandchild missing HTTPS_PROXY" >&2; exit 42; }
[ "${NO_PROXY:-}" = %q ] || { echo "grandchild missing NO_PROXY" >&2; exit 43; }
[ "${OHMYNET_NS_RUN_HELPER_MODE:-}" = "loopback_ok" ] || { echo "grandchild missing helper mode" >&2; exit 44; }
[ "${OHMYNET_NS_RUN_ALLOW_SUDO:-}" = "1" ] || { echo "grandchild missing allow sudo" >&2; exit 45; }
[ -z "${BASH_ENV+x}" ] || { echo "grandchild unexpectedly saw BASH_ENV" >&2; exit 46; }
printf 'INNER_OK\n' >> %q`, proxySentinel, proxySentinel, noProxySentinel, resultLog))

		outerChild := writeStub("outer-child.sh", fmt.Sprintf(`set -euo pipefail
[ "${HTTP_PROXY:-}" = %q ] || { echo "outer child missing HTTP_PROXY" >&2; exit 31; }
[ "${HTTPS_PROXY:-}" = %q ] || { echo "outer child missing HTTPS_PROXY" >&2; exit 32; }
[ "${NO_PROXY:-}" = %q ] || { echo "outer child missing NO_PROXY" >&2; exit 33; }
[ "${OHMYNET_NS_RUN_HELPER_MODE:-}" = "loopback_ok" ] || { echo "outer child missing helper mode" >&2; exit 34; }
[ "${OHMYNET_NS_RUN_ALLOW_SUDO:-}" = "1" ] || { echo "outer child missing allow sudo" >&2; exit 35; }
[ -z "${BASH_ENV+x}" ] || { echo "outer child unexpectedly saw BASH_ENV" >&2; exit 36; }
printf 'OUTER_OK\n' >> %q
# 在降权后的子环境中再次启动内层 ns-run.sh，验证「外层 → 降权环境 → 内层」嵌套链路。
exec %q %q`, proxySentinel, proxySentinel, noProxySentinel, resultLog, scriptPath, grandChild))

		callerPath := stubDir + ":/usr/local/bin:/usr/bin:/bin"
		baseEnv := filterEnv(os.Environ(),
			"OHMYNET_NS_RUN_ALLOW_SUDO", "OHMYNET_NS_RUN_HELPER_MODE", "BASH_ENV", "PATH",
			"TMPDIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
			"http_proxy", "https_proxy", "no_proxy", "ALL_PROXY", "all_proxy",
		)
		baseEnv = append(baseEnv,
			"PATH="+callerPath,
			"TMPDIR="+tmpRoot,
			"OHMYNET_NS_RUN_ALLOW_SUDO=1",
			"OHMYNET_NS_RUN_HELPER_MODE=loopback_ok",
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
		for _, forbidden := range []string{"synthetic-proxy-marker", "192.0.2.55", "HTTP_PROXY=", "HTTPS_PROXY=", "OHMYNET_NS_RUN_HELPER_MODE=", "BASH_ENV", "controlled-bash-env"} {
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
