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

	t.Run("explicit_ci_mode_isolates_privileged_env_and_forwards_helper_mode", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
		stubDir := t.TempDir()
		sudoLog := filepath.Join(stubDir, "sudo-args.log")
		writeStub := func(name, body string) {
			t.Helper()
			p := filepath.Join(stubDir, name)
			if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
				t.Fatalf("write stub %s: %v", name, err)
			}
		}
		writeStub("unshare", "exit 1")
		// 记录每次 sudo 替身调用的参数（不执行真实提权）。
		writeStub("sudo", fmt.Sprintf("printf 'CALL:%%s\\n' \"$*\" >> %q\nexit 0", sudoLog))

		callerPath := stubDir + ":/usr/local/bin:/usr/bin:/bin"
		baseEnv := filterEnv(os.Environ(), "OHMYNET_NS_RUN_ALLOW_SUDO", "OHMYNET_NS_RUN_HELPER_MODE", "BASH_ENV", "PATH")
		baseEnv = append(baseEnv,
			"PATH="+callerPath,
			"OHMYNET_NS_RUN_ALLOW_SUDO=1",
			"OHMYNET_NS_RUN_HELPER_MODE=loopback_ok",
			"BASH_ENV=/tmp/untrusted-bash-env.sh",
		)
		cmd := exec.Command(scriptPath, "true")
		cmd.Env = baseEnv
		out, runErr := cmd.CombinedOutput()
		if runErr != nil {
			t.Fatalf("expected stubbed explicit CI mode to exit 0, got %v:\n%s", runErr, string(out))
		}
		rawLog, err := os.ReadFile(sudoLog)
		if err != nil {
			t.Fatalf("read sudo stub log: %v", err)
		}
		logStr := string(rawLog)
		if strings.Contains(logStr, " -E ") {
			t.Fatalf("CI privileged mode must not pass -E to sudo:\n%s", logStr)
		}
		if !strings.Contains(logStr, "/usr/bin/env -i -- PATH=/usr/sbin:/sbin:/usr/bin:/bin NS_RUN_INNER_MODE=rootns unshare -n /bin/bash") {
			t.Fatalf("CI privileged mode must run bootstrap bash with minimal env -i and trusted PATH:\n%s", logStr)
		}
		if !strings.Contains(logStr, "OHMYNET_NS_RUN_HELPER_MODE=loopback_ok") {
			t.Fatalf("CI privileged mode must forward OHMYNET_NS_RUN_HELPER_MODE to post-drop child env:\n%s", logStr)
		}
		if strings.Contains(logStr, "BASH_ENV") || strings.Contains(logStr, "untrusted-bash-env") {
			t.Fatalf("CI privileged mode must not forward untrusted BASH_ENV:\n%s", logStr)
		}
	})

	t.Run("refuses_uid_zero_in_both_userns_and_rootns_modes", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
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
				args: []string{"--__ns_run_inner__", "rootns", "0", "0", "1", "PATH=/usr/bin:/bin", "--", "true"},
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
