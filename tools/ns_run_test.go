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
	"testing"
	"time"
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

	case "subreaper_zombie_check":
		return runSubreaperZombieHelper(flag.Args())

	default:
		fmt.Fprintf(os.Stderr, "unknown helper mode: %s\n", mode)
		return 99
	}
}

// runSubreaperZombieHelper 将自身设为子进程收割器（PR_SET_CHILD_SUBREAPER），
// 在 runner 退出前刻意不回收同作业组后代形成的僵尸进程，验证 runner 能识别僵尸并及时完成退出。
func runSubreaperZombieHelper(args []string) int {
	if len(args) != 2 {
		fmt.Fprintf(os.Stderr, "subreaper_zombie_check expects <scriptPath> <tmpDir>, got %v\n", args)
		return 41
	}
	scriptPath, tmpDir := args[0], args[1]
	if err := setChildSubreaper(); err != nil {
		fmt.Fprintf(os.Stderr, "setChildSubreaper: %v\n", err)
		return 42
	}

	grandchildScript := filepath.Join(tmpDir, "grandchild.sh")
	leaderScript := filepath.Join(tmpDir, "leader.sh")
	// 后代收到 SIGTERM 后稍停 50ms 正常退出，此时组长已被 runner 回收，后代被本 subreaper 接管并保持为未回收僵尸。
	if err := os.WriteFile(grandchildScript, []byte(`#!/usr/bin/env bash
set -euo pipefail
sp=""
on_term() {
  if [ -n "${sp}" ]; then
    kill "${sp}" 2>/dev/null || true
  fi
  sleep 0.05
  exit 0
}
trap on_term TERM
printf 'GRANDCHILD_PID=%d\n' "$$"
sleep 30 &
sp=$!
wait "$sp" || true
`), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "write grandchild.sh: %v\n", err)
		return 43
	}
	if err := os.WriteFile(leaderScript, []byte(fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
%q &
printf 'LEADER_PID=%%d\n' "$$"
wait
`, grandchildScript)), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "write leader.sh: %v\n", err)
		return 44
	}

	outR, outW, err := os.Pipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "stdout pipe: %v\n", err)
		return 45
	}
	stderrPath := filepath.Join(tmpDir, "subreaper-stderr.log")
	stderrFile, err := os.Create(stderrPath)
	if err != nil {
		_ = outR.Close()
		_ = outW.Close()
		fmt.Fprintf(os.Stderr, "create stderr file: %v\n", err)
		return 46
	}

	cmd := exec.Command(scriptPath, leaderScript)
	cmd.Env = filterEnv(os.Environ(), "NS_RUN_DEPTH")
	cmd.Stdout = outW
	cmd.Stderr = stderrFile
	if err := cmd.Start(); err != nil {
		_ = outR.Close()
		_ = outW.Close()
		_ = stderrFile.Close()
		fmt.Fprintf(os.Stderr, "start ns-run.sh: %v\n", err)
		return 47
	}
	_ = outW.Close()
	_ = stderrFile.Close()
	nsRunPID := cmd.Process.Pid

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

	var leaderPID, grandchildPID int
	deadline := time.After(5 * time.Second)
	for leaderPID == 0 || grandchildPID == 0 {
		select {
		case line, ok := <-linesCh:
			if !ok {
				_, _, _ = waitSpecificPID(nsRunPID)
				fmt.Fprintf(os.Stderr, "runner exited early; stdout:\n%s\n", stdoutAll.String())
				return 48
			}
			if strings.HasPrefix(line, "LEADER_PID=") {
				leaderPID, _ = strconv.Atoi(strings.TrimPrefix(line, "LEADER_PID="))
			} else if strings.HasPrefix(line, "GRANDCHILD_PID=") {
				grandchildPID, _ = strconv.Atoi(strings.TrimPrefix(line, "GRANDCHILD_PID="))
			}
		case <-deadline:
			_ = cmd.Process.Kill()
			_, _, _ = waitSpecificPID(nsRunPID)
			fmt.Fprintf(os.Stderr, "timed out waiting for PIDs\n")
			return 49
		}
	}

	if err := signalSIGTERM(cmd.Process); err != nil {
		fmt.Fprintf(os.Stderr, "signal ns-run.sh: %v\n", err)
		return 50
	}

	// 只 wait nsRunPID，绝不在 runner 退出前回收 grandchildPID。
	type waitRes struct {
		bySIGTERM bool
		desc      string
		err       error
	}
	resCh := make(chan waitRes, 1)
	go func() {
		bySig, desc, wErr := waitSpecificPID(nsRunPID)
		resCh <- waitRes{bySIGTERM: bySig, desc: desc, err: wErr}
	}()

	var res waitRes
	select {
	case res = <-resCh:
	case <-time.After(4 * time.Second):
		_ = cmd.Process.Kill()
		<-resCh
		fmt.Fprintf(os.Stderr, "runner hung waiting on grandchild pid=%d\nstdout:\n%s\n", grandchildPID, stdoutAll.String())
		return 51
	}

	// 内核 PR_SET_CHILD_SUBREAPER 应令 runner 自身在退出前完成对后代的回收，不向外部收割器泄漏僵尸。
	_, _, grandchildWaitErr := waitSpecificPID(grandchildPID)
	drainLinesBounded(linesCh, 2*time.Second)

	if res.err != nil || !res.bySIGTERM {
		fmt.Fprintf(os.Stderr, "expected ns-run.sh exit by SIGTERM, got err=%v desc=%s\n", res.err, res.desc)
		return 52
	}
	if !isNoChildError(grandchildWaitErr) {
		fmt.Fprintf(os.Stderr, "expected runner subreaper to reap grandchild pid %d before exit (ECHILD), got wait err=%v\n", grandchildPID, grandchildWaitErr)
		return 53
	}
	if isPIDActive(grandchildPID) {
		fmt.Fprintf(os.Stderr, "expected grandchild pid %d inactive after runner exit\n", grandchildPID)
		return 55
	}
	if !strings.Contains(stdoutAll.String(), "LEAK-AFTER tx_packets=0 delta=0") {
		fmt.Fprintf(os.Stderr, "expected LEAK-AFTER tx_packets=0 delta=0, got:\n%s\n", stdoutAll.String())
		return 54
	}
	fmt.Println("SUBREAPER_ZOMBIE_OK")
	return 0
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

	// 确定性「工作先完成、再观察」与两层受限 CI 非提权端到端回归：
	//   1) direct_supervisor_pre_exit：在真正负责 waitpid 的无特权监督器（实载 ns-run.sh 的 supervise_one）上暂停并确认子作业进入 Z 态，
	//      在 NAS 与受限 CI 上均精确覆盖真正收割者先完成再观察；
	//   2) two_layer_unprivileged_runner：保留真实 rootns-outer 与真实 rootns-inner / exec_child，仅以无特权传输替身替代 sudo，
	//      验证两层链路完整返回 0/7、输出最终 TX delta=0 且清理全部私有目录；
	//   3) userns_single_supervisor_pre_exit：在内核支持无特权 userns 时（显式禁用 sudo 回退确保单层），端到端验证整条 userns 路径。
	t.Run("child_exits_before_parent_waits_preserves_exit_code_and_tx_check", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
		supPath := writeExtractedSupervisorPy(t, scriptPath)

		runPreExitCheck := func(t *testing.T, exitCode int, buildCmd func(workload string) *exec.Cmd, expectTX bool) {
			t.Helper()
			tmpDir := t.TempDir()
			workload := filepath.Join(tmpDir, "short-exit.sh")
			if err := os.WriteFile(workload, []byte(fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
printf 'CHILD_PID=%%d\n' "$$"
IFS= read -r _ || true
exit %d
`, exitCode)), 0o755); err != nil {
				t.Fatalf("write short-exit script: %v", err)
			}

			inR, inW, err := os.Pipe()
			if err != nil {
				t.Fatalf("os.Pipe stdin: %v", err)
			}
			outR, outW, err := os.Pipe()
			if err != nil {
				_ = inR.Close()
				_ = inW.Close()
				t.Fatalf("os.Pipe stdout: %v", err)
			}
			stderrFile, readStderr := newTestStderrFile(t, tmpDir, "preexit-stderr.log")

			cmd := buildCmd(workload)
			cmd.Stdin = inR
			cmd.Stdout = outW
			cmd.Stderr = stderrFile
			if err := cmd.Start(); err != nil {
				_ = inR.Close()
				_ = inW.Close()
				_ = outR.Close()
				_ = outW.Close()
				_ = stderrFile.Close()
				t.Fatalf("start supervised command: %v", err)
			}
			_ = inR.Close()
			_ = outW.Close()
			_ = stderrFile.Close()

			waitCh := make(chan error, 1)
			go func() { waitCh <- cmd.Wait() }()
			waited := false
			stopAndWait := func() {
				if waited {
					return
				}
				waited = true
				_ = inW.Close()
				if cmd.Process != nil {
					_ = signalSIGCONT(cmd.Process)
					_ = cmd.Process.Kill()
				}
				waitBounded(waitCh, 2*time.Second)
			}
			t.Cleanup(stopAndWait)

			linesCh := make(chan string, 16)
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

			var childPID int
			readyDeadline := time.After(5 * time.Second)
			for childPID == 0 {
				select {
				case line, ok := <-linesCh:
					if !ok {
						stopAndWait()
						t.Fatalf("supervisor exited before CHILD_PID; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), readStderr())
					}
					if strings.HasPrefix(line, "CHILD_PID=") {
						childPID, _ = strconv.Atoi(strings.TrimPrefix(line, "CHILD_PID="))
					}
				case <-readyDeadline:
					stopAndWait()
					t.Fatalf("timed out waiting for CHILD_PID; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), readStderr())
				}
			}

			// 暂停真正负责 waitpid 的无特权监督器，放行子作业退出并等内核确认子作业进入未回收 Z 态（先完成、再观察）。
			if err := signalSIGSTOP(cmd.Process); err != nil {
				t.Fatalf("SIGSTOP supervisor: %v", err)
			}
			_ = inW.Close()
			zombieDeadline := time.Now().Add(2 * time.Second)
			for !isPIDZombie(childPID) {
				if time.Now().After(zombieDeadline) {
					stopAndWait()
					t.Fatalf("child pid %d did not reach exited zombie state while supervisor was stopped", childPID)
				}
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(250 * time.Millisecond)
			if err := signalSIGCONT(cmd.Process); err != nil {
				t.Fatalf("SIGCONT supervisor: %v", err)
			}

			var waitErr error
			select {
			case waitErr = <-waitCh:
				waited = true
			case <-time.After(3 * time.Second):
				stopAndWait()
				t.Fatalf("supervisor hung instead of reaping already-exited child (exit %d); stdout:\n%s\nstderr:\n%s",
					exitCode, stdoutAll.String(), readStderr())
			}

			gotCode := 0
			if waitErr != nil {
				var exitErr *exec.ExitError
				if errors.As(waitErr, &exitErr) {
					gotCode = exitErr.ExitCode()
				} else {
					t.Fatalf("unexpected wait error: %v\nstderr:\n%s", waitErr, readStderr())
				}
			}
			if gotCode != exitCode {
				t.Fatalf("expected exit code %d, got %d\nstdout:\n%s\nstderr:\n%s",
					exitCode, gotCode, stdoutAll.String(), readStderr())
			}
			drainLinesBounded(linesCh, 2*time.Second)
			if expectTX && !strings.Contains(stdoutAll.String(), "LEAK-AFTER tx_packets=0 delta=0") {
				t.Fatalf("expected LEAK-AFTER tx_packets=0 delta=0, got:\n%s", stdoutAll.String())
			}
		}

		// 1. 直接在真实 supervise_one 无特权监督进程处暂停（不依赖 userns 或 sudo，NAS 与受限 CI 均确定性通过）。
		t.Run("direct_supervisor_pre_exit", func(t *testing.T) {
			driver := `
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("ns_run_sup", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.install_signal_wakeup()
mod.enable_subreaper()
rc = mod.supervise_one([sys.argv[2]], os.environ.copy(), 2.0, "", "", os.getuid())
sys.exit(rc)
`
			for _, tc := range []struct {
				name     string
				exitCode int
			}{
				{name: "exit_zero", exitCode: 0},
				{name: "exit_seven", exitCode: 7},
			} {
				t.Run(tc.name, func(t *testing.T) {
					runPreExitCheck(t, tc.exitCode, func(workload string) *exec.Cmd {
						cmd := exec.Command("/usr/bin/python3", "-I", "-c", driver, supPath, workload)
						cmd.Env = filterEnv(os.Environ(), "NS_RUN_DEPTH", "NS_RUN_SESSION_DIR", "NS_RUN_ANCESTORS")
						return cmd
					}, false)
				})
			}
		})

		// 2. 两层非提权端到端路径（真实 rootns-outer -> 无特权传输替身 -> 真实 rootns-inner + exec_child -> 最终 TX 校验）。
		t.Run("two_layer_unprivileged_runner", func(t *testing.T) {
			hasUserNS := exec.Command("unshare", "-rn", "true").Run() == nil
			realUnshare, _ := exec.LookPath("unshare")

			for _, tc := range []struct {
				name     string
				exitCode int
			}{
				{name: "exit_zero", exitCode: 0},
				{name: "exit_seven", exitCode: 7},
			} {
				t.Run(tc.name, func(t *testing.T) {
					stubDir := t.TempDir()
					tmpRoot := t.TempDir()
					workload := filepath.Join(stubDir, "exit-code.sh")
					if err := os.WriteFile(workload, []byte(fmt.Sprintf("#!/usr/bin/env bash\nexit %d\n", tc.exitCode)), 0o755); err != nil {
						t.Fatalf("write workload: %v", err)
					}
					if err := os.WriteFile(filepath.Join(stubDir, "unshare"), []byte("#!/usr/bin/env bash\nexit 1\n"), 0o755); err != nil {
						t.Fatalf("write unshare stub: %v", err)
					}
					// 无特权 setpriv 替身：当处于 unshare -rn 内映射为 uid 0 时经 unshare --user 映射回调用方非 root UID/GID，再移交 -- 之后的真实 exec_child 命令。
					setprivShim := filepath.Join(stubDir, "setpriv-shim.sh")
					setprivBody := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
reuid=""; regid=""
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
  case "$1" in
    --reuid=*) reuid=${1#--reuid=} ;;
    --regid=*) regid=${1#--regid=} ;;
  esac
  shift
done
[ "${1:-}" = "--" ] && shift
if [ "$(id -u)" -eq 0 ] && [ -n "${reuid}" ] && [ -n "${regid}" ] && [ -n %q ]; then
  exec %q --user --map-user="${reuid}" --map-group="${regid}" -- "$@"
fi
exec "$@"
`, realUnshare, realUnshare)
					if err := os.WriteFile(setprivShim, []byte(setprivBody), 0o755); err != nil {
						t.Fatalf("write setpriv shim: %v", err)
					}
					// 无特权 ip 替身（仅在内核禁用 userns 时用于内层 TX 计数读数）。
					ipShim := filepath.Join(stubDir, "ip-shim.sh")
					if err := os.WriteFile(ipShim, []byte(`#!/usr/bin/env bash
printf '2: d0: <BROADCAST,NOARP,UP> mtu 1500\n    RX: bytes packets\n    0 0\n    TX: bytes packets\n    0 0\n'
`), 0o755); err != nil {
						t.Fatalf("write ip shim: %v", err)
					}

					var sudoBody string
					if hasUserNS && realUnshare != "" {
						// 在支持无特权 userns 的主机上，先经真实 unshare -rn 配置真实 d0，再映射回调用方非 root UID，
						// 使真实 rootns-inner 对 session_dir/a.<token> 的 st_uid==uid 强校验与真实 d0 TX 读数均原样运行。
						sudoBody = fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == *"unshare -n true"* ]]; then
  exit 0
fi
while [ "$#" -gt 0 ] && [ "$1" != "--__ns_run_inner__" ]; do shift; done
shift
mode=$1; uid=$2; gid=$3; env_file=$4; session_dir=$5; owner_token=$6
shift 7
exec %q -rn bash -c '
  set -euo pipefail
  ip_bin=$(PATH=/usr/sbin:/sbin:/usr/bin:/bin command -v ip)
  "${ip_bin}" link set lo up
  "${ip_bin}" link add d0 type dummy
  "${ip_bin}" link set d0 multicast off
  "${ip_bin}" link set d0 addrgenmode none
  for key in autoconf accept_ra router_solicitations accept_dad dad_transmits mldv1_unsolicited_report_interval mldv2_unsolicited_report_interval; do
    if [ -w "/proc/sys/net/ipv6/conf/d0/${key}" ]; then
      printf "0" > "/proc/sys/net/ipv6/conf/d0/${key}"
    fi
  done
  "${ip_bin}" link set d0 up
  "${ip_bin}" route add default dev d0
  "${ip_bin}" -6 route add default dev d0
  exec "$1" --user --map-user="$4" --map-group="$5" -- /usr/bin/python3 -I "$2" inner "$3" "$4" "$5" "0" "${ip_bin}" "$6" "$7" "$8" "$9" "${10}" -- "${@:11}"
' -- %q %q "${mode}" "${uid}" "${gid}" %q %q "${env_file}" "${session_dir}" "${owner_token}" "$@"
`, realUnshare, realUnshare, supPath, setprivShim, scriptPath)
					} else {
						// 受限 CI 禁用 userns 时，同样运行真实 rootns-outer 与真实 rootns-inner Python 监督器（无真实 sudo）。
						sudoBody = fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == *"unshare -n true"* ]]; then
  exit 0
fi
while [ "$#" -gt 0 ] && [ "$1" != "--__ns_run_inner__" ]; do shift; done
shift
mode=$1; uid=$2; gid=$3; env_file=$4; session_dir=$5; owner_token=$6
shift 7
exec /usr/bin/python3 -I %q inner "${mode}" "${uid}" "${gid}" "0" %q %q %q "${env_file}" "${session_dir}" "${owner_token}" -- "$@"
`, supPath, ipShim, setprivShim, scriptPath)
					}
					if err := os.WriteFile(filepath.Join(stubDir, "sudo"), []byte(sudoBody), 0o755); err != nil {
						t.Fatalf("write sudo transport stub: %v", err)
					}

					cmd := exec.Command(scriptPath, workload)
					cmd.Env = append(
						filterEnv(os.Environ(), "OHMYNET_NS_RUN_ALLOW_SUDO", "NS_RUN_DEPTH", "NS_RUN_SESSION_DIR", "NS_RUN_ANCESTORS", "PATH", "TMPDIR"),
						"PATH="+stubDir+":/usr/local/bin:/usr/bin:/bin",
						"TMPDIR="+tmpRoot,
						"OHMYNET_NS_RUN_ALLOW_SUDO=1",
					)
					out, runErr := cmd.CombinedOutput()
					gotCode := 0
					if runErr != nil {
						var exitErr *exec.ExitError
						if errors.As(runErr, &exitErr) {
							gotCode = exitErr.ExitCode()
						} else {
							t.Fatalf("unexpected error: %v\noutput:\n%s", runErr, string(out))
						}
					}
					if gotCode != tc.exitCode {
						t.Fatalf("two-layer runner expected exit %d, got %d\noutput:\n%s", tc.exitCode, gotCode, string(out))
					}
					if !strings.Contains(string(out), "LEAK-BASELINE tx_packets=0") || !strings.Contains(string(out), "LEAK-AFTER tx_packets=0 delta=0") {
						t.Fatalf("two-layer runner missing expected TX markers:\n%s", string(out))
					}
					entries, err := os.ReadDir(tmpRoot)
					if err != nil {
						t.Fatalf("read TMPDIR: %v", err)
					}
					if len(entries) != 0 {
						t.Fatalf("expected clean TMPDIR after two-layer run, got %d leftover entries", len(entries))
					}
				})
			}
		})

		// 3. 当宿主内核支持无特权 userns 时，显式关闭 sudo 回退以确保单层监督器并端到端复核 SIGSTOP -> Z -> SIGCONT。
		if exec.Command("unshare", "-rn", "true").Run() == nil {
			t.Run("userns_single_supervisor_pre_exit", func(t *testing.T) {
				for _, tc := range []struct {
					name     string
					exitCode int
				}{
					{name: "exit_zero", exitCode: 0},
					{name: "exit_seven", exitCode: 7},
				} {
					t.Run(tc.name, func(t *testing.T) {
						runPreExitCheck(t, tc.exitCode, func(workload string) *exec.Cmd {
							cmd := exec.Command(scriptPath, workload)
							cmd.Env = filterEnv(os.Environ(), "OHMYNET_NS_RUN_ALLOW_SUDO", "NS_RUN_DEPTH", "NS_RUN_SESSION_DIR", "NS_RUN_ANCESTORS")
							return cmd
						}, true)
					})
				}
			})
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
if [ "$#" -lt 9 ]; then
  echo "malformed inner invocation in sudo stub: $*" >&2
  exit 91
fi
shift
mode=$1
env_file=$4
delim=$7
shift 7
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
			"OHMYNET_NS_RUN_ALLOW_SUDO", "NS_RUN_DEPTH", nsRunLegacyHelperModeEnv, nsRunHelperNonceEnv, "BASH_ENV", "PATH",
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
		if !strings.Contains(logStr, "NS_RUN_INNER_MODE=rootns NS_RUN_DEPTH=1 unshare -n /bin/bash") {
			t.Fatalf("expected nested inner rootns invocation to pass incremented NS_RUN_DEPTH=1:\n%s", logStr)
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
shift 7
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
					"OHMYNET_NS_RUN_ALLOW_SUDO", "NS_RUN_DEPTH", "PATH", "TMPDIR",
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
				stderrFile, readStderr := newTestStderrFile(t, stubDir, "rootns-cancel-stderr.log")

				cmd := exec.Command(scriptPath, workload)
				cmd.Env = baseEnv
				cmd.Stdin = inR
				cmd.Stdout = outW
				cmd.Stderr = stderrFile

				if err := cmd.Start(); err != nil {
					_ = inR.Close()
					_ = outR.Close()
					_ = outW.Close()
					_ = stderrFile.Close()
					t.Fatalf("start ns-run.sh: %v", err)
				}
				_ = inR.Close()
				_ = outW.Close()
				_ = stderrFile.Close()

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
					waitBounded(waitCh, 2*time.Second)
				}
				t.Cleanup(stopAndWait)

				var readyLine string
				select {
				case line, ok := <-readyCh:
					if !ok {
						stopAndWait()
						t.Fatalf("workload exited before signaling ready; stderr:\n%s", readStderr())
					}
					readyLine = line
				case <-time.After(5 * time.Second):
					stopAndWait()
					t.Fatalf("timed out waiting for workload ready signal; stderr:\n%s", readStderr())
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
							t.Fatalf("positive control expected exit 0, got %v\nstderr:\n%s", waitErr, readStderr())
						}
					case <-time.After(5 * time.Second):
						stopAndWait()
						t.Fatalf("positive control timed out waiting for exit; stderr:\n%s", readStderr())
					}
					rawProc, readErr := os.ReadFile(processedLog)
					if readErr != nil || strings.TrimSpace(string(rawProc)) != "PROCESSED:BEFORE_CANCEL" {
						t.Fatalf("positive control expected PROCESSED:BEFORE_CANCEL, got err=%v content=%q", readErr, string(rawProc))
					}
					return
				}

				// 仅向本次测试启动的外层 ns-run.sh PID 发送 SIGTERM。
				if err := signalSIGTERM(cmd.Process); err != nil {
					t.Fatalf("send SIGTERM to outer ns-run.sh: %v", err)
				}

				var waitErr error
				select {
				case waitErr = <-waitCh:
					waited = true
				case <-time.After(5 * time.Second):
					stopAndWait()
					t.Fatalf("timed out waiting for outer ns-run.sh to exit after SIGTERM; stderr:\n%s", readStderr())
				}
				assertExitedBySIGTERM(t, waitErr, readStderr())

				// 外层退出后立刻向仍保持打开的测试自有管道写端写入：所有读端进程必须已结束（返回 EPIPE），绝不返回成功或 os.ErrClosed。
				_, postWriteErr := io.WriteString(inW, "AFTER_CANCEL\n")
				if !isBrokenPipe(postWriteErr) {
					t.Fatalf("expected EPIPE writing to open test-owned pipe after runner exit (proving all readers exited), got err=%v", postWriteErr)
				}
				if isPIDActive(workloadPID) {
					t.Fatalf("workload pid %d must already be inactive when outer ns-run.sh returns", workloadPID)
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
				stderrText := readStderr()
				for _, forbidden := range []string{"synthetic-cancel-marker", "192.0.2.56", "HTTP_PROXY="} {
					if strings.Contains(string(rawSudo), forbidden) || strings.Contains(stderrText, forbidden) {
						t.Fatalf("proxy sentinel %q leaked into argv/stderr", forbidden)
					}
				}
			})
		}
	})

	// 退出观测对照测试：使用真实文件描述符（*os.File）接 stdout/stderr 时，即使测试自有的另一个直接子进程仍持有输出 FD，
	// parentCmd.Wait() 也能在直接子进程退出后立刻返回；两个测试进程均由测试直接拥有并 Wait 回收，不依赖外部 PID 1 回收。
	t.Run("direct_child_exit_observable_while_descendant_holds_output_fds", func(t *testing.T) {
		tmpDir := t.TempDir()
		holderScript := filepath.Join(tmpDir, "holder.sh")
		parentScript := filepath.Join(tmpDir, "parent.sh")
		if err := os.WriteFile(holderScript, []byte(`#!/usr/bin/env bash
set -euo pipefail
echo "HOLDER_READY"
IFS= read -r _ || true
`), 0o755); err != nil {
			t.Fatalf("write holder script: %v", err)
		}
		if err := os.WriteFile(parentScript, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
			t.Fatalf("write parent script: %v", err)
		}

		holdR, holdW, err := os.Pipe()
		if err != nil {
			t.Fatalf("hold pipe: %v", err)
		}
		outR, outW, err := os.Pipe()
		if err != nil {
			_ = holdR.Close()
			_ = holdW.Close()
			t.Fatalf("stdout pipe: %v", err)
		}
		stderrFile, readStderr := newTestStderrFile(t, tmpDir, "holder-stderr.log")

		// 1. 启动由测试直接拥有与回收的 holder 进程，共享同一组 stdout/stderr 真实文件描述符。
		holderCmd := exec.Command(holderScript)
		holderCmd.Stdin = holdR
		holderCmd.Stdout = outW
		holderCmd.Stderr = stderrFile
		if err := holderCmd.Start(); err != nil {
			_ = holdR.Close()
			_ = holdW.Close()
			_ = outR.Close()
			_ = outW.Close()
			_ = stderrFile.Close()
			t.Fatalf("start holder script: %v", err)
		}
		_ = holdR.Close()

		holderWaitCh := make(chan error, 1)
		go func() { holderWaitCh <- holderCmd.Wait() }()
		holderReaped := false
		t.Cleanup(func() {
			_ = holdW.Close()
			if !holderReaped {
				select {
				case <-holderWaitCh:
				case <-time.After(2 * time.Second):
					if holderCmd.Process != nil {
						_ = holderCmd.Process.Kill()
						waitBounded(holderWaitCh, 2*time.Second)
					}
				}
			}
		})

		readyCh := make(chan bool, 1)
		go func() {
			defer outR.Close()
			sc := bufio.NewScanner(outR)
			for sc.Scan() {
				if sc.Text() == "HOLDER_READY" {
					readyCh <- true
					return
				}
			}
			readyCh <- false
		}()

		select {
		case ok := <-readyCh:
			if !ok {
				_ = outW.Close()
				_ = stderrFile.Close()
				t.Fatalf("failed to observe HOLDER_READY; stderr:\n%s", readStderr())
			}
		case <-time.After(3 * time.Second):
			_ = outW.Close()
			_ = stderrFile.Close()
			t.Fatalf("timed out waiting for HOLDER_READY; stderr:\n%s", readStderr())
		}

		// 2. 启动同样接这组真实文件描述符的直接子进程，父进程随后关闭自身写端副本。
		parentCmd := exec.Command(parentScript)
		parentCmd.Stdout = outW
		parentCmd.Stderr = stderrFile
		if err := parentCmd.Start(); err != nil {
			_ = outW.Close()
			_ = stderrFile.Close()
			t.Fatalf("start parent script: %v", err)
		}
		_ = outW.Close()
		_ = stderrFile.Close()

		parentWaitCh := make(chan error, 1)
		go func() { parentWaitCh <- parentCmd.Wait() }()

		// 直接子进程必须立刻返回，此时 holder 仍存活且持有 stdout/stderr FD。
		select {
		case waitErr := <-parentWaitCh:
			if waitErr != nil {
				t.Fatalf("expected direct parent exit 0, got %v\nstderr:\n%s", waitErr, readStderr())
			}
		case <-time.After(2 * time.Second):
			_ = parentCmd.Process.Kill()
			waitBounded(parentWaitCh, 2*time.Second)
			t.Fatalf("cmd.Wait() blocked on output EOF while direct parent already exited; stderr:\n%s", readStderr())
		}

		select {
		case earlyErr := <-holderWaitCh:
			holderReaped = true
			t.Fatalf("expected holder to still be running holding output FDs when direct parent exited, got err=%v", earlyErr)
		default:
		}

		// 放行并由本测试直接 Wait 回收 holder。
		_ = holdW.Close()
		select {
		case holdErr := <-holderWaitCh:
			holderReaped = true
			if holdErr != nil {
				t.Fatalf("expected holder exit 0 after closing control pipe, got %v", holdErr)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("holder did not exit after closing control pipe")
		}
	})

	t.Run("cancellation_waits_for_descendant_cleanup_barrier", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
		tmpDir := t.TempDir()
		cleanupLog := filepath.Join(tmpDir, "cleanup.log")
		gateFIFO := filepath.Join(tmpDir, "cleanup-gate.fifo")
		if err := createTestFIFO(gateFIFO); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		// 以 O_RDWR 打开本次测试私有 FIFO，避免读/写任意一端打开阻塞，且不依赖跨 sudo 透传 FD 3。
		gateFD, err := os.OpenFile(gateFIFO, os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open gate FIFO: %v", err)
		}
		t.Cleanup(func() { _ = gateFD.Close() })

		descScript := filepath.Join(tmpDir, "descendant.sh")
		leaderScript := filepath.Join(tmpDir, "leader.sh")
		// 后代捕获 SIGTERM 后输出确认，阻塞等待测试方自有 FIFO 放行，完成后写入清理标记再退出。
		descBody := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
sleep_pid=""
on_term() {
  if [ -n "${sleep_pid}" ]; then
    kill "${sleep_pid}" 2>/dev/null || true
  fi
  echo "DESC_GOT_TERM"
  if IFS= read -r gate < %q; then
    printf 'CLEANUP:%%s\n' "${gate}" > %q
  fi
  exit 0
}
trap on_term TERM
printf 'DESC_PID=%%d\n' "$$"
sleep 30 &
sleep_pid=$!
wait "${sleep_pid}" || true
`, gateFIFO, cleanupLog)
		if err := os.WriteFile(descScript, []byte(descBody), 0o755); err != nil {
			t.Fatalf("write descendant script: %v", err)
		}
		// 组长保持默认 SIGTERM 处理（收到 SIGTERM 立即退出），后代与组长处于同一作业组。
		leaderBody := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
%q <&0 &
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
		t.Cleanup(func() { _ = postW.Close() })

		outR, outW, err := os.Pipe()
		if err != nil {
			_ = postR.Close()
			t.Fatalf("stdout os.Pipe: %v", err)
		}
		stderrFile, readStderr := newTestStderrFile(t, tmpDir, "barrier-stderr.log")

		cmd := exec.Command(scriptPath, leaderScript)
		cmd.Env = filterEnv(os.Environ(), "NS_RUN_DEPTH")
		cmd.Stdin = postR
		cmd.Stdout = outW
		cmd.Stderr = stderrFile

		if err := cmd.Start(); err != nil {
			_ = postR.Close()
			_ = outR.Close()
			_ = outW.Close()
			_ = stderrFile.Close()
			t.Fatalf("start ns-run.sh: %v", err)
		}
		_ = postR.Close()
		_ = outW.Close()
		_ = stderrFile.Close()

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
			_, _ = io.WriteString(gateFD, "ABORT\n")
			_ = gateFD.Close()
			_ = postW.Close()
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			waitBounded(waitCh, 2*time.Second)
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
					t.Fatalf("runner exited before leader/descendant ready; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), readStderr())
				}
				if strings.HasPrefix(line, "LEADER_PID=") {
					leaderPID, _ = strconv.Atoi(strings.TrimPrefix(line, "LEADER_PID="))
				} else if strings.HasPrefix(line, "DESC_PID=") {
					descPID, _ = strconv.Atoi(strings.TrimPrefix(line, "DESC_PID="))
				}
			case <-readyDeadline:
				stopAndWait()
				t.Fatalf("timed out waiting for leader/descendant PIDs; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), readStderr())
			}
		}

		// 仅向外层 runner PID 发送 SIGTERM。
		if err := signalSIGTERM(cmd.Process); err != nil {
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
					t.Fatalf("runner exited before descendant finished cleanup; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), readStderr())
				}
				if line == "DESC_GOT_TERM" {
					sawDescTerm = true
				}
			case <-termDeadline:
				stopAndWait()
				t.Fatalf("timed out waiting for DESC_GOT_TERM; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), readStderr())
			}
		}

		// 确认组长已先于后代停止工作，但 runner 自身（独立于输出 EOF）仍持续等待后代完成收尾而不会提前返回。
		leaderExitDeadline := time.Now().Add(2 * time.Second)
		for isPIDActive(leaderPID) {
			if time.Now().After(leaderExitDeadline) {
				stopAndWait()
				t.Fatalf("expected leader pid %d to exit promptly on SIGTERM", leaderPID)
			}
			time.Sleep(10 * time.Millisecond)
		}

		select {
		case earlyErr := <-waitCh:
			waited = true
			t.Fatalf("runner returned prematurely while descendant was still running cleanup (err=%v); stdout:\n%s\nstderr:\n%s", earlyErr, stdoutAll.String(), readStderr())
		case <-time.After(150 * time.Millisecond):
		}

		// 放行后代收尾，验证 runner 等待其完全结束并打印 delta=0 后才返回 SIGTERM 状态。
		if _, wErr := io.WriteString(gateFD, "RELEASED\n"); wErr != nil {
			t.Fatalf("write cleanup gate FIFO: %v", wErr)
		}

		var waitErr error
		select {
		case waitErr = <-waitCh:
			waited = true
		case <-time.After(5 * time.Second):
			stopAndWait()
			t.Fatalf("timed out waiting for runner exit after descendant finished cleanup; stderr:\n%s", readStderr())
		}
		assertExitedBySIGTERM(t, waitErr, readStderr())

		if isPIDActive(descPID) {
			t.Fatalf("descendant pid %d must already be inactive when runner returns", descPID)
		}
		if _, wErr := io.WriteString(postW, "AFTER_CANCEL\n"); !isBrokenPipe(wErr) {
			t.Fatalf("expected EPIPE writing to open post-cancel pipe after runner exit, got err=%v", wErr)
		}
		drainLinesBounded(linesCh, 2*time.Second)
		rawCleanup, readErr := os.ReadFile(cleanupLog)
		if readErr != nil || strings.TrimSpace(string(rawCleanup)) != "CLEANUP:RELEASED" {
			t.Fatalf("expected descendant cleanup completed before runner exit, got err=%v content=%q", readErr, string(rawCleanup))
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
				stderrFile, readStderr := newTestStderrFile(t, tmpDir, "escalation-stderr.log")

				cmd := exec.Command(scriptPath, entryScript)
				cmd.Env = filterEnv(os.Environ(), "NS_RUN_DEPTH")
				cmd.Stdin = inR
				cmd.Stdout = outW
				cmd.Stderr = stderrFile

				if err := cmd.Start(); err != nil {
					_ = inR.Close()
					_ = outR.Close()
					_ = outW.Close()
					_ = stderrFile.Close()
					t.Fatalf("start ns-run.sh: %v", err)
				}
				_ = inR.Close()
				_ = outW.Close()
				_ = stderrFile.Close()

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
					if cmd.Process != nil {
						_ = cmd.Process.Kill()
					}
					waitBounded(waitCh, 2*time.Second)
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
							t.Fatalf("runner exited before target ready; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), readStderr())
						}
						if strings.HasPrefix(line, "TARGET_PID=") {
							targetPID, _ = strconv.Atoi(strings.TrimPrefix(line, "TARGET_PID="))
						} else if strings.HasPrefix(line, "LEADER_PID=") {
							leaderPID, _ = strconv.Atoi(strings.TrimPrefix(line, "LEADER_PID="))
						}
					case <-readyDeadline:
						stopAndWait()
						t.Fatalf("timed out waiting for target ready; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), readStderr())
					}
				}

				cancelStart := time.Now()
				if err := signalSIGTERM(cmd.Process); err != nil {
					t.Fatalf("signal outer runner: %v", err)
				}

				if tc.twoLevel {
					// 验证组长在 SIGTERM 后先停止工作，而不响应 TERM 的后代继续阻塞直至宽限期满被 SIGKILL 收回。
					leaderExitDeadline := time.Now().Add(1 * time.Second)
					for isPIDActive(leaderPID) {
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
					t.Fatalf("runner hung on unresponsive workload instead of bounded escalation; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), readStderr())
				}
				elapsed := time.Since(cancelStart)
				assertExitedBySIGTERM(t, waitErr, readStderr())

				// 紧接 runner 返回后检查：不响应 TERM 的工作必须已被强杀收回，测试自有管道写端返回 EPIPE，无后续处理标记。
				if isPIDActive(targetPID) {
					t.Fatalf("unresponsive target pid %d still active after runner returned (elapsed=%v)", targetPID, elapsed)
				}
				if _, wErr := io.WriteString(inW, "AFTER_CANCEL\n"); !isBrokenPipe(wErr) {
					t.Fatalf("expected EPIPE writing to open test-owned pipe after runner exit, got err=%v", wErr)
				}
				if rawProc, readErr := os.ReadFile(processedLog); readErr == nil {
					t.Fatalf("unresponsive workload unexpectedly processed post-cancel stdin:\n%s", string(rawProc))
				}
				if elapsed < 1500*time.Millisecond {
					t.Fatalf("expected runner to wait cooperative grace before SIGKILL escalation, exited too early in %v", elapsed)
				}
				drainLinesBounded(linesCh, 2*time.Second)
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

		// 1. 启动窗口：在 LEAK-BASELINE 刚打印（紧贴 run_supervised 登记 trap 与子作业组）时立即取消。
		t.Run("cancel_immediately_at_leak_baseline", func(t *testing.T) {
			tmpDir := t.TempDir()
			for i := 0; i < 8; i++ {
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
				stderrFile, readStderr := newTestStderrFile(t, tmpDir, fmt.Sprintf("baseline-stderr-%d.log", i))

				cmd := exec.Command(scriptPath, workload)
				cmd.Env = filterEnv(os.Environ(), "NS_RUN_DEPTH")
				cmd.Stdin = inR
				cmd.Stdout = outW
				cmd.Stderr = stderrFile

				if err := cmd.Start(); err != nil {
					_ = inR.Close()
					_ = inW.Close()
					_ = outR.Close()
					_ = outW.Close()
					_ = stderrFile.Close()
					t.Fatalf("start ns-run.sh: %v", err)
				}
				_ = inR.Close()
				_ = outW.Close()
				_ = stderrFile.Close()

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
						waitBounded(waitCh, 2*time.Second)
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
					t.Fatalf("iter %d: timed out waiting for LEAK-BASELINE; stderr:\n%s", i, readStderr())
				}

				_ = signalSIGTERM(cmd.Process)

				var waitErr error
				select {
				case waitErr = <-waitCh:
					waited = true
				case <-time.After(6 * time.Second):
					cleanupIter()
					t.Fatalf("iter %d: runner hung on startup-window SIGTERM; stderr:\n%s", i, readStderr())
				}
				assertExitedBySIGTERM(t, waitErr, readStderr())

				if _, wErr := io.WriteString(inW, "AFTER_CANCEL\n"); !isBrokenPipe(wErr) {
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

			stderrFile, readStderr := newTestStderrFile(t, stubDir, "probe-cancel-stderr.log")
			cmd := exec.Command(scriptPath, workload)
			cmd.Env = append(
				filterEnv(os.Environ(), "OHMYNET_NS_RUN_ALLOW_SUDO", "NS_RUN_DEPTH", "PATH", "TMPDIR"),
				"PATH="+stubDir+":/usr/local/bin:/usr/bin:/bin",
				"TMPDIR="+tmpRoot,
				"OHMYNET_NS_RUN_ALLOW_SUDO=1",
			)
			cmd.Stderr = stderrFile
			if err := cmd.Start(); err != nil {
				_ = stderrFile.Close()
				t.Fatalf("start ns-run.sh: %v", err)
			}
			_ = stderrFile.Close()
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
				waitBounded(waitCh, 2*time.Second)
			}
			t.Cleanup(stopAndWait)

			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, err := os.Stat(probeReadyFile); err == nil {
					break
				}
				if time.Now().After(deadline) {
					stopAndWait()
					t.Fatalf("timed out waiting for sudo probe stub; stderr:\n%s", readStderr())
				}
				time.Sleep(10 * time.Millisecond)
			}

			if err := signalSIGTERM(cmd.Process); err != nil {
				t.Fatalf("send SIGTERM during probe: %v", err)
			}
			select {
			case waitErr := <-waitCh:
				waited = true
				assertExitedBySIGTERM(t, waitErr, readStderr())
			case <-time.After(5 * time.Second):
				stopAndWait()
				t.Fatalf("timed out waiting for probe-phase cancellation; stderr:\n%s", readStderr())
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

		// 3. rootns 阶段交接取消与 tempfile.mkdtemp 独立性验证：
		//    不再依赖外部 mktemp 命令输出路径；在真实 run_rootns_outer 的 probe->mkdtemp 与 mkdtemp->launch 两个交接点注入 SIGTERM，
		//    验证单调 cancel_sig 绝不丢失、绝不进入二次 sudo、自有临时目录全部清理，且 PATH 中的外部 mktemp 永不被执行。
		t.Run("rootns_probe_to_launch_handoff_cancellation_never_lost", func(t *testing.T) {
			supPath := writeExtractedSupervisorPy(t, scriptPath)

			// 3a. 确定性验证真实 run_rootns_outer 在 probe 返回后（mkdtemp 前与 mkdtemp 后）的交接取消语义。
			handoffDriver := `
import importlib.util, os, signal, sys, tempfile

def load_mod(p):
    spec = importlib.util.spec_from_file_location("ns_run_sup", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

for phase in ("after_probe_before_mkdtemp", "after_mkdtemp_before_launch"):
    tmp_root = tempfile.mkdtemp(prefix="handoff-case-")
    try:
        os.environ["TMPDIR"] = tmp_root
        mod = load_mod(sys.argv[1])
        calls = []
        created_dirs = []

        def fake_supervise(cmd, env, grace, sdir, tok, uid, quiet_io=False):
            calls.append(cmd)
            if len(calls) == 1:
                if phase == "after_probe_before_mkdtemp":
                    mod.cancel_sig = signal.SIGTERM
                return 0
            raise AssertionError("second sudo launch must never be invoked after handoff cancel")

        def tracked_mkdtemp(prefix="", dir=None):
            d = tempfile.mkdtemp(prefix=prefix, dir=dir)
            created_dirs.append(d)
            if phase == "after_mkdtemp_before_launch" and len(created_dirs) == 1:
                mod.cancel_sig = signal.SIGTERM
            return d

        kind, code = mod.run_rootns_outer(
            ["/unused/ns-run.sh", str(os.getuid()), str(os.getgid()), "0", "--", "true"],
            supervise_fn=fake_supervise,
            mkdtemp_fn=tracked_mkdtemp,
            enable_subreaper_fn=lambda: None,
            sudo_bin_override="/usr/bin/sudo",
        )
        assert kind == "cancel" and code == 128 + signal.SIGTERM, f"{phase}: got {(kind, code)}"
        assert len(calls) == 1, f"{phase}: expected only probe call, got {len(calls)}"
        assert os.listdir(tmp_root) == [], f"{phase}: leftover entries {os.listdir(tmp_root)}"
    finally:
        import shutil
        shutil.rmtree(tmp_root, ignore_errors=True)
print("HANDOFF_UNIT_OK")
`
			unitCmd := exec.Command("/usr/bin/python3", "-I", "-c", handoffDriver, supPath)
			unitOut, unitErr := unitCmd.CombinedOutput()
			if unitErr != nil || !strings.Contains(string(unitOut), "HANDOFF_UNIT_OK") {
				t.Fatalf("handoff unit verification failed: err=%v\noutput:\n%s", unitErr, string(unitOut))
			}

			// 3b. 真实 CLI 验证：PATH 中放置带前导空格陷阱输出的 mktemp 替身，证明 rootns-outer 仅使用 Python tempfile.mkdtemp 且永不调用外部 mktemp。
			stubDir := t.TempDir()
			tmpRoot := t.TempDir()
			mktempCalled := filepath.Join(stubDir, "mktemp.called")
			writeStub := func(name, body string) string {
				t.Helper()
				p := filepath.Join(stubDir, name)
				if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
					t.Fatalf("write stub %s: %v", name, err)
				}
				return p
			}
			writeStub("unshare", "exit 1")
			writeStub("mktemp", fmt.Sprintf("touch %q\nprintf '   /nonexistent-should-never-be-touched\\n'\nexit 0", mktempCalled))
			writeStub("sudo", fmt.Sprintf(`set -euo pipefail
if [[ "$*" == *"unshare -n true"* ]]; then exit 0; fi
while [ "$#" -gt 0 ] && [ "$1" != "--__ns_run_inner__" ]; do shift; done
shift
env_file=$4
shift 7
exec /usr/bin/env -i -- "NS_RUN_INNER_MODE=exec_child" /bin/bash %q --__ns_run_exec_child__ "${env_file}" -- "$@"`, scriptPath))

			cmd := exec.Command(scriptPath, "true")
			cmd.Env = append(
				filterEnv(os.Environ(), "OHMYNET_NS_RUN_ALLOW_SUDO", "NS_RUN_DEPTH", "NS_RUN_SESSION_DIR", "NS_RUN_ANCESTORS", "PATH", "TMPDIR"),
				"PATH="+stubDir+":/usr/local/bin:/usr/bin:/bin",
				"TMPDIR="+tmpRoot,
				"OHMYNET_NS_RUN_ALLOW_SUDO=1",
			)
			out, runErr := cmd.CombinedOutput()
			if runErr != nil {
				t.Fatalf("rootns CLI run failed: err=%v\noutput:\n%s", runErr, string(out))
			}
			if _, statErr := os.Stat(mktempCalled); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("rootns-outer must not invoke external mktemp from PATH (statErr=%v)", statErr)
			}
			entries, err := os.ReadDir(tmpRoot)
			if err != nil {
				t.Fatalf("read TMPDIR: %v", err)
			}
			if len(entries) != 0 {
				t.Fatalf("expected clean TMPDIR after rootns run, got %d entries", len(entries))
			}
		})

		// 4. 真实嵌套 ns-run.sh 取消与正常完成正对照（真实 2 层 0->1 与真实 3 层 0->1->2，不使用跳过父协调的伪造深度）：
		//    外层通过会话目录中的可观察完成标记与内核 subreaper 归属等待内层完成 SIGKILL、LEAK-AFTER 与退出。
		t.Run("nested_ns_run_cancellation_lets_inner_finish_and_kills_inner_workload", func(t *testing.T) {
			// 正对照：真实 3 层嵌套正常退出 0 与 7 均返回准确退出码且各层均输出 LEAK-AFTER tx_packets=0 delta=0。
			for _, tc := range []struct {
				name     string
				exitCode int
			}{
				{name: "three_layer_normal_exit_zero", exitCode: 0},
				{name: "three_layer_normal_exit_seven", exitCode: 7},
			} {
				t.Run(tc.name, func(t *testing.T) {
					cmd := exec.Command(scriptPath, scriptPath, scriptPath, "bash", "-c", fmt.Sprintf("exit %d", tc.exitCode))
					cmd.Env = filterEnv(os.Environ(), "NS_RUN_DEPTH", "NS_RUN_SESSION_DIR", "NS_RUN_ANCESTORS")
					out, runErr := cmd.CombinedOutput()
					gotCode := 0
					if runErr != nil {
						var exitErr *exec.ExitError
						if errors.As(runErr, &exitErr) {
							gotCode = exitErr.ExitCode()
						} else {
							t.Fatalf("unexpected error: %v\noutput:\n%s", runErr, string(out))
						}
					}
					if gotCode != tc.exitCode {
						t.Fatalf("3-layer normal run expected exit %d, got %d\noutput:\n%s", tc.exitCode, gotCode, string(out))
					}
					if got := strings.Count(string(out), "LEAK-AFTER tx_packets=0 delta=0"); got != 3 {
						t.Fatalf("expected all 3 layers to emit LEAK-AFTER tx_packets=0 delta=0 (got %d):\n%s", got, string(out))
					}
				})
			}

			for _, tc := range []struct {
				name       string
				layers     int
				expectLeak int
			}{
				{name: "depth_0_to_1", layers: 2, expectLeak: 2},
				{name: "depth_0_to_1_to_2", layers: 3, expectLeak: 3},
			} {
				t.Run(tc.name, func(t *testing.T) {
					tmpDir := t.TempDir()
					processedLog := filepath.Join(tmpDir, "nested-processed.log")
					workload := filepath.Join(tmpDir, "nested-workload.sh")
					if err := os.WriteFile(workload, []byte(fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
trap '' TERM
printf 'TARGET_PID=%%d\n' "$$"
if IFS= read -r line; then
  printf 'PROCESSED:%%s\n' "${line}" > %q
fi
`, processedLog)), 0o755); err != nil {
						t.Fatalf("write nested workload: %v", err)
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
					stderrFile, readStderr := newTestStderrFile(t, tmpDir, "nested-stderr.log")

					args := make([]string, 0, tc.layers)
					for i := 1; i < tc.layers; i++ {
						args = append(args, scriptPath)
					}
					args = append(args, workload)
					cmd := exec.Command(scriptPath, args...)
					cmd.Env = filterEnv(os.Environ(), "NS_RUN_DEPTH", "NS_RUN_SESSION_DIR", "NS_RUN_ANCESTORS")
					cmd.Stdin = inR
					cmd.Stdout = outW
					cmd.Stderr = stderrFile

					if err := cmd.Start(); err != nil {
						_ = inR.Close()
						_ = outR.Close()
						_ = outW.Close()
						_ = stderrFile.Close()
						t.Fatalf("start nested ns-run.sh: %v", err)
					}
					_ = inR.Close()
					_ = outW.Close()
					_ = stderrFile.Close()

					waitCh := make(chan error, 1)
					go func() { waitCh <- cmd.Wait() }()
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
						waitBounded(waitCh, 2*time.Second)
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

					var targetPID int
					readyDeadline := time.After(5 * time.Second)
					for targetPID == 0 {
						select {
						case line, ok := <-linesCh:
							if !ok {
								stopAndWait()
								t.Fatalf("nested runner exited before target ready; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), readStderr())
							}
							if strings.HasPrefix(line, "TARGET_PID=") {
								targetPID, _ = strconv.Atoi(strings.TrimPrefix(line, "TARGET_PID="))
							}
						case <-readyDeadline:
							stopAndWait()
							t.Fatalf("timed out waiting for nested TARGET_PID; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), readStderr())
						}
					}

					if err := signalSIGTERM(cmd.Process); err != nil {
						t.Fatalf("signal outer nested runner: %v", err)
					}
					var waitErr error
					select {
					case waitErr = <-waitCh:
						waited = true
					case <-time.After(8 * time.Second):
						stopAndWait()
						t.Fatalf("nested runner hung after outer SIGTERM; stdout:\n%s\nstderr:\n%s", stdoutAll.String(), readStderr())
					}
					assertExitedBySIGTERM(t, waitErr, readStderr())

					if isPIDActive(targetPID) {
						t.Fatalf("inner unresponsive target pid %d still active after nested outer cancellation", targetPID)
					}
					if _, wErr := io.WriteString(inW, "AFTER_CANCEL\n"); !isBrokenPipe(wErr) {
						t.Fatalf("expected EPIPE on open test-owned pipe after nested runner exit, got %v", wErr)
					}
					if rawProc, readErr := os.ReadFile(processedLog); readErr == nil {
						t.Fatalf("inner workload unexpectedly processed post-cancel stdin:\n%s", string(rawProc))
					}
					drainLinesBounded(linesCh, 2*time.Second)
					if got := strings.Count(stdoutAll.String(), "LEAK-AFTER tx_packets=0 delta=0"); got != tc.expectLeak {
						t.Fatalf("expected all %d layers to emit LEAK-AFTER tx_packets=0 delta=0 (got %d):\n%s", tc.expectLeak, got, stdoutAll.String())
					}
				})
			}
		})

		// 4b. 超出受支持嵌套深度或非约定深度文本（含 64 位整型溢出值 2^64 与前导零）必须在创建命名空间、调用 sudo 或启动任何负载前退出码 2 拒绝。
		t.Run("refuses_unsupported_nesting_depth_before_launching_workload", func(t *testing.T) {
			supPath := writeExtractedSupervisorPy(t, scriptPath)
			for _, badDepth := range []string{"3", "18446744073709551616", "01", "-1"} {
				t.Run("cli_depth_"+badDepth, func(t *testing.T) {
					stubDir := t.TempDir()
					startedLog := filepath.Join(stubDir, "started.log")
					sudoMarker := filepath.Join(stubDir, "sudo-called")
					workload := filepath.Join(stubDir, "never-run.sh")
					if err := os.WriteFile(workload, []byte(fmt.Sprintf("#!/usr/bin/env bash\necho RAN > %q\n", startedLog)), 0o755); err != nil {
						t.Fatalf("write workload: %v", err)
					}
					if err := os.WriteFile(filepath.Join(stubDir, "sudo"), []byte(fmt.Sprintf("#!/usr/bin/env bash\ntouch %q\nexit 99\n", sudoMarker)), 0o755); err != nil {
						t.Fatalf("write sudo stub: %v", err)
					}

					cmd := exec.Command(scriptPath, workload)
					cmd.Env = append(
						filterEnv(os.Environ(), "NS_RUN_DEPTH", "OHMYNET_NS_RUN_ALLOW_SUDO", "PATH"),
						"PATH="+stubDir+":"+os.Getenv("PATH"),
						"NS_RUN_DEPTH="+badDepth,
						"OHMYNET_NS_RUN_ALLOW_SUDO=1",
					)
					out, runErr := cmd.CombinedOutput()
					var exitErr *exec.ExitError
					if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 2 {
						t.Fatalf("expected exit code 2 for NS_RUN_DEPTH=%q, got err=%v\noutput:\n%s", badDepth, runErr, string(out))
					}
					if !strings.Contains(string(out), "invalid or unsupported NS_RUN_DEPTH") {
						t.Fatalf("expected explicit depth rejection message for %q, got:\n%s", badDepth, string(out))
					}
					if _, err := os.Stat(startedLog); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("workload must not launch for NS_RUN_DEPTH=%q (stat err=%v)", badDepth, err)
					}
					if _, err := os.Stat(sudoMarker); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("sudo must not be invoked for NS_RUN_DEPTH=%q (stat err=%v)", badDepth, err)
					}
				})
			}

			// 纯解析器覆盖全部合法与非法输入。
			parserDriver := `
import importlib.util, sys
spec = importlib.util.spec_from_file_location("ns_run_sup", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
for raw, want in (("", 0), ("0", 0), ("1", 1), ("2", 2)):
    assert mod.parse_depth(raw) == want, f"parse_depth({raw!r}) != {want}"
for bad in ("3", "00", "01", "-1", " 0", "1 ", "18446744073709551616", "999999999999999999999999999999", "abc", "2\n"):
    try:
        mod.parse_depth(bad)
    except ValueError:
        continue
    raise AssertionError(f"parse_depth({bad!r}) unexpectedly succeeded")
print("DEPTH_PARSER_OK")
`
			pCmd := exec.Command("/usr/bin/python3", "-I", "-c", parserDriver, supPath)
			pOut, pErr := pCmd.CombinedOutput()
			if pErr != nil || !strings.Contains(string(pOut), "DEPTH_PARSER_OK") {
				t.Fatalf("parse_depth unit test failed: err=%v\noutput:\n%s", pErr, string(pOut))
			}
		})

		// 5. 同作业组仅剩未回收僵尸时，runner 能识别僵尸非活跃并及时完成退出，绝不无限循环发送 SIGKILL。
		t.Run("unreaped_zombie_in_job_group_does_not_block_runner_exit", func(t *testing.T) {
			exe, err := os.Executable()
			if err != nil {
				t.Fatalf("os.Executable: %v", err)
			}
			nonce := newHelperNonce(t)
			tmpDir := t.TempDir()
			cmd := exec.Command(exe,
				"-ns-run-helper-mode=subreaper_zombie_check",
				"-ns-run-helper-nonce="+nonce,
				"--", scriptPath, tmpDir,
			)
			cmd.Env = append(
				filterEnv(os.Environ(), nsRunLegacyHelperModeEnv, nsRunHelperNonceEnv, "NS_RUN_DEPTH"),
				nsRunHelperNonceEnv+"="+nonce,
			)
			out, runErr := cmd.CombinedOutput()
			if runErr != nil {
				t.Fatalf("subreaper zombie check failed: %v\noutput:\n%s", runErr, string(out))
			}
			if !strings.Contains(string(out), "SUBREAPER_ZOMBIE_OK") {
				t.Fatalf("expected SUBREAPER_ZOMBIE_OK marker, got:\n%s", string(out))
			}
		})
	})

	t.Run("preserves_inherited_fd3_and_reads_from_controlling_pty", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}

		// 契约 A：默认 userns 模式不经 sudo，保留调用方继承的额外 FD（FD 3+）。
		// 若当前宿主内核禁用无特权 userns（如受限 CI），则验证不关闭 FD 的替身下 ns-run.sh 自身不覆盖 FD 3 且真实运行保留标准流。
		t.Run("userns_preserves_inherited_fd3", func(t *testing.T) {
			dataPath := filepath.Join(t.TempDir(), "fd3.txt")
			if err := os.WriteFile(dataPath, []byte("FD3_INHERITED_DATA\n"), 0o600); err != nil {
				t.Fatalf("write fd3 data file: %v", err)
			}
			runDirect := func() string {
				f, err := os.Open(dataPath)
				if err != nil {
					t.Fatalf("open fd3 data file: %v", err)
				}
				defer f.Close()
				cmd := exec.Command("bash", "-c", `IFS= read -r v <&3; printf 'FD3=%s\n' "$v"`)
				cmd.ExtraFiles = []*os.File{f}
				out, runErr := cmd.CombinedOutput()
				if runErr != nil {
					t.Fatalf("direct FD 3 failed: %v\noutput:\n%s", runErr, string(out))
				}
				return string(out)
			}
			if directOut := runDirect(); !strings.Contains(directOut, "FD3=FD3_INHERITED_DATA") {
				t.Fatalf("direct execution failed to read FD 3:\n%s", directOut)
			}

			if exec.Command("unshare", "-rn", "true").Run() == nil {
				f, err := os.Open(dataPath)
				if err != nil {
					t.Fatalf("open fd3 data file: %v", err)
				}
				defer f.Close()
				cmd := exec.Command(scriptPath, "bash", "-c", `IFS= read -r v <&3; printf 'FD3=%s\n' "$v"`)
				// 显式关闭 sudo 回退，强制走默认无特权 userns 契约。
				cmd.Env = filterEnv(os.Environ(), "OHMYNET_NS_RUN_ALLOW_SUDO", "NS_RUN_DEPTH")
				cmd.ExtraFiles = []*os.File{f}
				out, runErr := cmd.CombinedOutput()
				if runErr != nil {
					t.Fatalf("userns FD 3 failed: %v\noutput:\n%s", runErr, string(out))
				}
				if !strings.Contains(string(out), "FD3=FD3_INHERITED_DATA") {
					t.Fatalf("userns ns-run.sh clobbered inherited FD 3:\n%s", string(out))
				}
				if !strings.Contains(string(out), "LEAK-AFTER tx_packets=0 delta=0") {
					t.Fatalf("expected delta=0 in userns FD 3 test, got:\n%s", string(out))
				}
				return
			}

			// 受限内核不支持无特权 userns 时，使用不关闭 FD 的无特权替身验证 ns-run.sh 自身（run_supervised + exec_child）不覆盖 FD 3。
			stubDir := t.TempDir()
			tmpRoot := t.TempDir()
			if err := os.WriteFile(filepath.Join(stubDir, "unshare"), []byte("#!/usr/bin/env bash\nexit 1\n"), 0o755); err != nil {
				t.Fatalf("write unshare stub: %v", err)
			}
			sudoStub := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == *"unshare -n true"* ]]; then exit 0; fi
while [ "$#" -gt 0 ] && [ "$1" != "--__ns_run_inner__" ]; do shift; done
shift
env_file=$4
shift 7
exec /usr/bin/env -i -- "NS_RUN_INNER_MODE=exec_child" /bin/bash %q --__ns_run_exec_child__ "${env_file}" -- "$@"
`, scriptPath)
			if err := os.WriteFile(filepath.Join(stubDir, "sudo"), []byte(sudoStub), 0o755); err != nil {
				t.Fatalf("write sudo stub: %v", err)
			}
			f, err := os.Open(dataPath)
			if err != nil {
				t.Fatalf("open fd3 data file: %v", err)
			}
			defer f.Close()
			cmd := exec.Command(scriptPath, "bash", "-c", `IFS= read -r v <&3; printf 'FD3=%s\n' "$v"`)
			cmd.Env = append(
				filterEnv(os.Environ(), "OHMYNET_NS_RUN_ALLOW_SUDO", "NS_RUN_DEPTH", "PATH", "TMPDIR"),
				"PATH="+stubDir+":/usr/local/bin:/usr/bin:/bin",
				"TMPDIR="+tmpRoot,
				"OHMYNET_NS_RUN_ALLOW_SUDO=1",
			)
			cmd.ExtraFiles = []*os.File{f}
			out, runErr := cmd.CombinedOutput()
			if runErr != nil || !strings.Contains(string(out), "FD3=FD3_INHERITED_DATA") {
				t.Fatalf("ns-run.sh clobbered FD 3 in non-closing stub: err=%v\noutput:\n%s", runErr, string(out))
			}
		})

		// 契约 B：受限 CI rootns 模式经 sudo 默认 --close-from 策略，仅保证标准流（FD 0/1/2），不放宽 sudo 策略透传 FD 3+。
		t.Run("rootns_sudo_default_closes_extra_fd_but_preserves_std_streams", func(t *testing.T) {
			stubDir := t.TempDir()
			tmpRoot := t.TempDir()
			dataPath := filepath.Join(stubDir, "fd3.txt")
			if err := os.WriteFile(dataPath, []byte("EXTRA_FD3_MUST_NOT_CROSS_SUDO\n"), 0o600); err != nil {
				t.Fatalf("write fd3 file: %v", err)
			}
			if err := os.WriteFile(filepath.Join(stubDir, "unshare"), []byte("#!/usr/bin/env bash\nexit 1\n"), 0o755); err != nil {
				t.Fatalf("write unshare stub: %v", err)
			}
			// 模拟 sudo(8) 默认行为（--close-from=3）：关闭所有 FD >= 3，仅保留 0/1/2 标准流。
			sudoStub := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == *"unshare -n true"* ]]; then exit 0; fi
for fd_path in /proc/$$/fd/*; do
  fd=${fd_path##*/}
  case "${fd}" in
    ''|*[!0-9]*) continue ;;
  esac
  if [ "${fd}" -ge 3 ]; then
    eval "exec ${fd}<&-" 2>/dev/null || true
  fi
done
while [ "$#" -gt 0 ] && [ "$1" != "--__ns_run_inner__" ]; do shift; done
shift
env_file=$4
shift 7
exec /usr/bin/env -i -- "NS_RUN_INNER_MODE=exec_child" /bin/bash %q --__ns_run_exec_child__ "${env_file}" -- "$@"
`, scriptPath)
			if err := os.WriteFile(filepath.Join(stubDir, "sudo"), []byte(sudoStub), 0o755); err != nil {
				t.Fatalf("write sudo stub: %v", err)
			}

			f3, err := os.Open(dataPath)
			if err != nil {
				t.Fatalf("open fd3 file: %v", err)
			}
			defer f3.Close()

			inR, inW, err := os.Pipe()
			if err != nil {
				t.Fatalf("stdin pipe: %v", err)
			}
			if _, wErr := io.WriteString(inW, "STD_STREAM_INPUT\n"); wErr != nil {
				_ = inR.Close()
				_ = inW.Close()
				t.Fatalf("write stdin: %v", wErr)
			}
			_ = inW.Close()

			stderrFile, readStderr := newTestStderrFile(t, stubDir, "rootns-fd-stderr.log")
			cmd := exec.Command(scriptPath, "bash", "-c", `
IFS= read -r line
printf 'STDIN=%s\n' "$line"
printf 'STDERR_OK\n' >&2
if [ -e /proc/$$/fd/3 ]; then
  echo "FD3_STATE=open"
else
  echo "FD3_STATE=closed"
fi
`)
			cmd.Env = append(
				filterEnv(os.Environ(), "OHMYNET_NS_RUN_ALLOW_SUDO", "NS_RUN_DEPTH", "PATH", "TMPDIR"),
				"PATH="+stubDir+":/usr/local/bin:/usr/bin:/bin",
				"TMPDIR="+tmpRoot,
				"OHMYNET_NS_RUN_ALLOW_SUDO=1",
			)
			cmd.Stdin = inR
			cmd.ExtraFiles = []*os.File{f3}
			cmd.Stderr = stderrFile

			out, runErr := cmd.Output()
			_ = inR.Close()
			_ = stderrFile.Close()
			if runErr != nil {
				t.Fatalf("rootns std-streams contract failed: %v\nstdout:\n%s\nstderr:\n%s", runErr, string(out), readStderr())
			}
			if !strings.Contains(string(out), "STDIN=STD_STREAM_INPUT") {
				t.Fatalf("rootns must preserve stdin standard stream, got:\n%s", string(out))
			}
			if !strings.Contains(readStderr(), "STDERR_OK") {
				t.Fatalf("rootns must preserve stderr standard stream, got:\n%s", readStderr())
			}
			if !strings.Contains(string(out), "FD3_STATE=closed") {
				t.Fatalf("expected sudo-default stub to close FD 3, got:\n%s", string(out))
			}
			entries, err := os.ReadDir(tmpRoot)
			if err != nil || len(entries) != 0 {
				t.Fatalf("expected clean TMPDIR after rootns std-streams test, err=%v entries=%d", err, len(entries))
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
					cmd.Env = filterEnv(os.Environ(), "NS_RUN_DEPTH")
				} else {
					cmd = exec.Command("bash", "-c", `IFS= read -r line; printf 'PTY=%s\n' "$line"`)
				}
				cmd.Stdin = slave
				tmpDir := t.TempDir()
				outFile, readOut := newTestStderrFile(t, tmpDir, "pty-stdout.log")
				errFile, readErr := newTestStderrFile(t, tmpDir, "pty-stderr.log")
				cmd.Stdout = outFile
				cmd.Stderr = errFile
				// 将测试自有的 PTY slave 设为进程组的控制终端，复现后台进程组读控制终端触发 SIGTTIN 的真实条件。
				configurePTYControllingTerminal(cmd)
				if err := cmd.Start(); err != nil {
					_ = slave.Close()
					_ = outFile.Close()
					_ = errFile.Close()
					t.Fatalf("start on PTY (useRunner=%v): %v", useRunner, err)
				}
				_ = slave.Close()
				_ = outFile.Close()
				_ = errFile.Close()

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
					waitBounded(waitCh, 2*time.Second)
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
						t.Fatalf("PTY command failed (useRunner=%v): %v\nstdout:\n%s\nstderr:\n%s", useRunner, waitErr, readOut(), readErr())
					}
				case <-time.After(5 * time.Second):
					stopAndWait()
					t.Fatalf("PTY command hung (possible SIGTTIN stop, useRunner=%v)\nstdout:\n%s\nstderr:\n%s", useRunner, readOut(), readErr())
				}
				return readOut()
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
shift 7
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

	// 隔离 Python 解释器（-I）、特权阶段数据边界与无损嵌套协调回归：
	//   1) 两个入口均传递 -I，宿主 cwd 与 PYTHONPATH 下的同名模块绝不进入导入路径；
	//   2) rootns 特权内层绝不打开 env_dir 内任何文件（含 child.env），经可信参数接收 session_dir/owner_token 并在启动前强校验，支持长路径与含换行路径，缺失/失效时绝不静默降级；
	//   3) inspect_descendant_runners 按祖先子目录直接寻址并流式枚举（不扫描无关兄弟，超限返回 unknown 而非 none），以单一活跃测试身份逐条件验证拒绝 FIFO/符号链接/超长/错权限。
	t.Run("isolated_python_and_privileged_data_boundary", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
		supPath := writeExtractedSupervisorPy(t, scriptPath)

		t.Run("python_isolated_mode_ignores_cwd_and_pythonpath", func(t *testing.T) {
			rawScript, err := os.ReadFile(scriptPath)
			if err != nil {
				t.Fatalf("read ns-run.sh: %v", err)
			}
			if got := strings.Count(string(rawScript), `exec "${python_bin}" -I -c "${SUPERVISOR_PY}"`); got != 2 {
				t.Fatalf("expected both inner and rootns-outer entrypoints to use python3 -I, found %d occurrences", got)
			}

			poisonDir := t.TempDir()
			poisonMarker := filepath.Join(poisonDir, "poison-imported")
			for _, modName := range []string{"re.py", "select.py", "tempfile.py"} {
				body := fmt.Sprintf("open(%q, 'w').write('POISON')\nraise SystemExit(99)\n", poisonMarker)
				if err := os.WriteFile(filepath.Join(poisonDir, modName), []byte(body), 0o600); err != nil {
					t.Fatalf("write shadow module %s: %v", modName, err)
				}
			}

			// 路径 A：userns 内层入口在 cwd=poisonDir + PYTHONPATH=poisonDir 下仍安全执行。
			if exec.Command("unshare", "-rn", "true").Run() == nil {
				cmd := exec.Command(scriptPath, "true")
				cmd.Dir = poisonDir
				cmd.Env = append(
					filterEnv(os.Environ(), "OHMYNET_NS_RUN_ALLOW_SUDO", "PYTHONPATH", "PYTHONSTARTUP", "NS_RUN_DEPTH"),
					"PYTHONPATH="+poisonDir,
					"PYTHONSTARTUP="+filepath.Join(poisonDir, "re.py"),
				)
				if out, runErr := cmd.CombinedOutput(); runErr != nil {
					t.Fatalf("userns with poisoned cwd/PYTHONPATH failed: %v\noutput:\n%s", runErr, string(out))
				}
			}

			// 路径 B：rootns-outer 入口在 cwd=poisonDir + PYTHONPATH=poisonDir 下同样安全执行。
			stubDir := t.TempDir()
			tmpRoot := t.TempDir()
			if err := os.WriteFile(filepath.Join(stubDir, "unshare"), []byte("#!/usr/bin/env bash\nexit 1\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			sudoStub := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == *"unshare -n true"* ]]; then exit 0; fi
while [ "$#" -gt 0 ] && [ "$1" != "--__ns_run_inner__" ]; do shift; done
shift
env_file=$4
shift 7
exec /usr/bin/env -i -- "NS_RUN_INNER_MODE=exec_child" /bin/bash %q --__ns_run_exec_child__ "${env_file}" -- "$@"`, scriptPath)
			if err := os.WriteFile(filepath.Join(stubDir, "sudo"), []byte(sudoStub), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(scriptPath, "true")
			cmd.Dir = poisonDir
			cmd.Env = append(
				filterEnv(os.Environ(), "OHMYNET_NS_RUN_ALLOW_SUDO", "PYTHONPATH", "PYTHONSTARTUP", "NS_RUN_DEPTH", "PATH", "TMPDIR"),
				"PATH="+stubDir+":/usr/local/bin:/usr/bin:/bin",
				"TMPDIR="+tmpRoot,
				"OHMYNET_NS_RUN_ALLOW_SUDO=1",
				"PYTHONPATH="+poisonDir,
				"PYTHONSTARTUP="+filepath.Join(poisonDir, "re.py"),
			)
			if out, runErr := cmd.CombinedOutput(); runErr != nil {
				t.Fatalf("rootns-outer with poisoned cwd/PYTHONPATH failed: %v\noutput:\n%s", runErr, string(out))
			}
			if _, statErr := os.Stat(poisonMarker); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("shadow python module from cwd/PYTHONPATH was imported (statErr=%v)", statErr)
			}
		})

		t.Run("rootns_privileged_stage_never_opens_env_dir_and_validates_coordination_strictly", func(t *testing.T) {
			scratchRoot := t.TempDir()
			driver := `
import builtins, importlib.util, os, shutil, sys, tempfile

def load_mod(p):
    spec = importlib.util.spec_from_file_location("ns_run_sup", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

mod = load_mod(sys.argv[1])
scratch_root = sys.argv[2]
assert sys.flags.isolated == 1

uid = os.getuid()
gid = os.getgid()
env_dir = tempfile.mkdtemp(prefix="priv-env-", dir=scratch_root)
sess_dir = tempfile.mkdtemp(prefix="priv-sess-", dir=scratch_root)
try:
    os.chmod(env_dir, 0o700)
    os.chmod(sess_dir, 0o700)
    child_env = os.path.join(env_dir, "child.env")
    sentinel = "http://proxy-user:synthetic-proxy-sentinel@192.0.2.77:8080"
    with open(child_env, "wb") as f:
        f.write(f"HTTP_PROXY={sentinel}\x00".encode())
    os.chmod(child_env, 0o600)
    tok = f"{os.getpid()}-deadbeef"
    anc_dir = mod.create_ancestor_dir(sess_dir, tok, uid)

    ip_shim = os.path.join(scratch_root, "ip-shim.sh")
    with open(ip_shim, "w") as f:
        f.write("#!/usr/bin/env bash\nprintf '2: d0:\n    TX: bytes packets\n    0 0\n'\n")
    os.chmod(ip_shim, 0o755)

    # 1. 特权 rootns 内层通过可信参数接收 session_dir 与 owner_token，绝不打开 env_dir 内任何文件（含 child.env）。
    opened_paths = []
    real_os_open = os.open
    real_builtin_open = builtins.open

    def spy_os_open(path, *args, **kwargs):
        opened_paths.append(os.fspath(path))
        return real_os_open(path, *args, **kwargs)

    def spy_builtin_open(file, *args, **kwargs):
        if isinstance(file, (str, bytes, os.PathLike)):
            opened_paths.append(os.fspath(file))
        return real_builtin_open(file, *args, **kwargs)

    captured = {}
    def fake_supervise(cmd, env, grace, sdir, owner_tok, owner_uid):
        captured["sdir"] = sdir
        captured["owner_tok"] = owner_tok
        captured["cmd"] = cmd
        return 0

    os.open = spy_os_open
    builtins.open = spy_builtin_open
    try:
        kind, code = mod.run_inner_mode(
            ["rootns", str(uid), str(gid), "0", ip_shim, "/usr/bin/setpriv", "/unused/ns-run.sh", child_env, sess_dir, tok, "--", "true"],
            supervise_fn=fake_supervise,
        )
    finally:
        os.open = real_os_open
        builtins.open = real_builtin_open

    assert (kind, code) == ("exit", 0), f"unexpected outcome {(kind, code)}"
    assert captured["sdir"] == sess_dir and captured["owner_tok"] == tok, f"bad coordination {captured}"
    for p in opened_paths:
        assert "child.env" not in str(p) and env_dir not in str(p), f"privileged stage opened env_dir path: {opened_paths}"

    # 2. 协调元数据缺失或校验失败时，rootns 内层必须在启动负载前显式退出 2，绝不静默降级运行。
    called = {"n": 0}
    def must_not_launch(*args, **kwargs):
        called["n"] += 1
        return 0

    for bad_sdir, bad_tok in [
        ("", tok),
        (sess_dir, ""),
        (sess_dir, "not-a-valid-token"),
        (os.path.join(scratch_root, "nonexistent-sess"), tok),
        (sess_dir, f"{os.getpid()}-00000000"),
    ]:
        res = mod.run_inner_mode(
            ["rootns", str(uid), str(gid), "0", ip_shim, "/usr/bin/setpriv", "/unused/ns-run.sh", child_env, bad_sdir, bad_tok, "--", "true"],
            supervise_fn=must_not_launch,
        )
        assert res == ("exit", 2), f"expected fail-fast exit 2 for ({bad_sdir!r}, {bad_tok!r}), got {res}"
    assert called["n"] == 0, f"workload launched despite missing/invalid coordination: {called}"

    # 3. 合法超长 TMPDIR（>520 字节）与含换行符的合法 TMPDIR 在真实 run_rootns_outer -> rootns-inner 路径均无损传递并清理，
    #    且任何代理哨兵绝不进入 sudo argv；不合法的继承 NS_RUN_SESSION_DIR 在启动负载前明确拒绝。
    long_tmp = scratch_root
    while len(long_tmp) < 522:
        long_tmp = os.path.join(long_tmp, "seg-" + "a" * 40)
    os.makedirs(long_tmp, mode=0o700, exist_ok=True)
    newline_tmp = os.path.join(scratch_root, "nl-dir\nline2")
    os.makedirs(newline_tmp, mode=0o700, exist_ok=True)

    for label, tmp_candidate in [("long_522B", long_tmp), ("newline_path", newline_tmp)]:
        mod_o = load_mod(sys.argv[1])
        old_tmpdir = os.environ.get("TMPDIR")
        old_proxy = os.environ.get("HTTP_PROXY")
        os.environ["TMPDIR"] = tmp_candidate
        os.environ["HTTP_PROXY"] = sentinel
        seen_handoff = {}
        def outer_supervise(cmd, env, grace, sdir, owner_tok, owner_uid, quiet_io=False):
            if quiet_io:
                return 0
            for arg in cmd:
                assert sentinel not in arg, f"{label}: proxy sentinel leaked into sudo argv"
            idx = cmd.index("--__ns_run_inner__")
            inner_mode, inner_uid, inner_gid, inner_env, inner_sdir, inner_tok, sep = cmd[idx+1:idx+8]
            assert inner_mode == "rootns" and sep == "--"
            assert inner_sdir == sdir and inner_tok == owner_tok
            assert inner_sdir.startswith(tmp_candidate)
            assert mod_o.validate_ancestor_dir(inner_sdir, inner_tok, uid)
            seen_handoff["env_dir"] = os.path.dirname(inner_env)
            seen_handoff["sess_dir"] = inner_sdir
            return 0
        try:
            outcome = mod_o.run_rootns_outer(
                ["/unused/ns-run.sh", str(uid), str(gid), "0", "--", "true"],
                supervise_fn=outer_supervise,
                enable_subreaper_fn=lambda: None,
                sudo_bin_override="/usr/bin/sudo",
            )
        finally:
            if old_tmpdir is None:
                os.environ.pop("TMPDIR", None)
            else:
                os.environ["TMPDIR"] = old_tmpdir
            if old_proxy is None:
                os.environ.pop("HTTP_PROXY", None)
            else:
                os.environ["HTTP_PROXY"] = old_proxy
        assert outcome == ("exit", 0), f"{label}: expected exit 0, got {outcome}"
        assert not os.path.exists(seen_handoff["env_dir"]), f"{label}: env_dir leaked"
        assert not os.path.exists(seen_handoff["sess_dir"]), f"{label}: sess_dir leaked"

    # depth>0 缺失父会话目录、缺失祖先链、链长与深度不一致或重复祖先令牌时，均不得建立独立会话或启动负载。
    for bad_depth, bad_sdir_env, bad_anc_env in [
        ("1", "", ""),                                               # 两项均缺失
        ("1", os.path.join(scratch_root, "missing-parent-sess"), tok),  # 无效父目录
        ("1", sess_dir, ""),                                         # 缺祖先链
        ("2", sess_dir, tok),                                        # 深度 2 仅给 1 个祖先
        ("2", sess_dir, f"{tok},{tok}"),                             # 重复祖先令牌
    ]:
        mod_bad_nest = load_mod(sys.argv[1])
        old_sdir = os.environ.get("NS_RUN_SESSION_DIR")
        old_anc = os.environ.get("NS_RUN_ANCESTORS")
        if bad_sdir_env:
            os.environ["NS_RUN_SESSION_DIR"] = bad_sdir_env
        else:
            os.environ.pop("NS_RUN_SESSION_DIR", None)
        if bad_anc_env:
            os.environ["NS_RUN_ANCESTORS"] = bad_anc_env
        else:
            os.environ.pop("NS_RUN_ANCESTORS", None)
        launch_calls = {"n": 0}
        def bad_nest_supervise(cmd, env, grace, sdir, owner_tok, owner_uid, quiet_io=False):
            if quiet_io:
                return 0
            launch_calls["n"] += 1
            return 0
        try:
            res_bad = mod_bad_nest.run_rootns_outer(
                ["/unused/ns-run.sh", str(uid), str(gid), bad_depth, "--", "true"],
                supervise_fn=bad_nest_supervise,
                enable_subreaper_fn=lambda: None,
                sudo_bin_override="/usr/bin/sudo",
            )
            res_bad_u = mod_bad_nest.run_inner_mode(
                ["userns", str(uid), str(gid), bad_depth, ip_shim, "/usr/bin/unshare", "/usr/bin", scratch_root, "", "", "--", "true"],
                supervise_fn=bad_nest_supervise,
            )
        finally:
            if old_sdir is None:
                os.environ.pop("NS_RUN_SESSION_DIR", None)
            else:
                os.environ["NS_RUN_SESSION_DIR"] = old_sdir
            if old_anc is None:
                os.environ.pop("NS_RUN_ANCESTORS", None)
            else:
                os.environ["NS_RUN_ANCESTORS"] = old_anc
        assert res_bad == ("exit", 2) and res_bad_u == ("exit", 2) and launch_calls["n"] == 0, (
            f"expected fail-fast exit 2 on bad nested env ({bad_depth}, {bad_sdir_env!r}, {bad_anc_env!r}), "
            f"got rootns={res_bad} userns={res_bad_u} launches={launch_calls}"
        )

    # 3b. 相对 TMPDIR=cache 下，子作业从真实 child.env 恢复环境并切换至不含 cache/ 的子目录后再嵌套调用，
    #     嵌套运行器必须复用顶层已验证可写的绝对父临时基目录并成功清理，且保留用户工作进程的原始 TMPDIR；
    #     失败诊断仅报告 TMPDIR 本身，绝不格式化整份环境字典或任何代理字段。
    parent_cwd = os.path.join(scratch_root, "rel-parent")
    child_cwd = os.path.join(scratch_root, "rel-child")
    os.makedirs(os.path.join(parent_cwd, "cache"), mode=0o700, exist_ok=True)
    os.makedirs(child_cwd, mode=0o700, exist_ok=True)
    assert not os.path.exists(os.path.join(child_cwd, "cache"))
    orig_cwd = os.getcwd()
    old_tmpdir = os.environ.get("TMPDIR")
    old_http_proxy = os.environ.get("HTTP_PROXY")
    os.chdir(parent_cwd)
    os.environ["TMPDIR"] = "cache"
    os.environ["HTTP_PROXY"] = sentinel
    nested_seen = {"n": 0, "outer_env_dir": "", "outer_sess_dir": "", "inner_env_dir": ""}

    def format_tmpdir_mismatch(actual_tmpdir):
        return f"caller TMPDIR should remain 'cache', got {actual_tmpdir!r}"

    sample_err = format_tmpdir_mismatch("wrong-dir")
    assert sentinel not in sample_err and "HTTP_PROXY" not in sample_err, "failure diagnostic must not expose proxy values"

    try:
        mod_rel_outer = load_mod(sys.argv[1])
        def rel_outer_supervise(cmd, env, grace, sdir, owner_tok, owner_uid, quiet_io=False):
            if quiet_io:
                return 0
            idx = cmd.index("--__ns_run_inner__")
            outer_env_file = cmd[idx + 4]
            nested_seen["outer_env_dir"] = os.path.dirname(outer_env_file)
            nested_seen["outer_sess_dir"] = sdir
            assert os.path.isabs(sdir), f"expected absolute session_dir from relative TMPDIR, got {sdir!r}"
            expected_base = os.path.join(parent_cwd, "cache")
            assert os.path.dirname(sdir) == expected_base, f"unexpected session_dir {sdir!r}"
            # 从真实写出的合成 child.env 还原工作进程环境（包含原样保留的相对 TMPDIR=cache 与绝对会话目录）。
            with open(outer_env_file, "rb") as ef:
                raw_entries = [item.decode("utf-8", errors="surrogateescape") for item in ef.read().split(b"\x00") if item]
            parsed_child_env = {}
            for entry in raw_entries:
                k, v = entry.split("=", 1)
                parsed_child_env[k] = v
            assert parsed_child_env.get("TMPDIR") == "cache", format_tmpdir_mismatch(parsed_child_env.get("TMPDIR"))
            assert parsed_child_env.get("NS_RUN_SESSION_DIR") == sdir
            assert parsed_child_env.get("NS_RUN_ANCESTORS") == owner_tok
            assert parsed_child_env.get("NS_RUN_DEPTH") == "1"

            # 模拟工作进程加载 child.env 后切换 cwd 到不存在 cache/ 的子项目目录，再发起 depth=1 嵌套调用。
            os.chdir(child_cwd)
            saved_env = {k: os.environ.get(k) for k in ("TMPDIR", "NS_RUN_SESSION_DIR", "NS_RUN_ANCESTORS")}
            os.environ["TMPDIR"] = parsed_child_env["TMPDIR"]
            os.environ["NS_RUN_SESSION_DIR"] = parsed_child_env["NS_RUN_SESSION_DIR"]
            os.environ["NS_RUN_ANCESTORS"] = parsed_child_env["NS_RUN_ANCESTORS"]
            try:
                mod_rel_inner = load_mod(sys.argv[1])
                def rel_inner_supervise(icmd, ienv, igrace, isdir, itok, iuid, quiet_io=False):
                    if quiet_io:
                        return 0
                    iidx = icmd.index("--__ns_run_inner__")
                    inner_env_file = icmd[iidx + 4]
                    nested_seen["inner_env_dir"] = os.path.dirname(inner_env_file)
                    assert isdir == sdir
                    assert os.path.dirname(nested_seen["inner_env_dir"]) == expected_base, (
                        f"nested env_dir should reuse top-level base {expected_base!r}, got {nested_seen['inner_env_dir']!r}"
                    )
                    nested_seen["n"] += 1
                    return 0
                in_out = mod_rel_inner.run_rootns_outer(
                    ["/unused/ns-run.sh", str(uid), str(gid), "1", "--", "true"],
                    supervise_fn=rel_inner_supervise,
                    enable_subreaper_fn=lambda: None,
                    sudo_bin_override="/usr/bin/sudo",
                )
                assert in_out == ("exit", 0), f"nested call after chdir without child cache/ failed: {in_out}"
                assert nested_seen["inner_env_dir"] and not os.path.exists(nested_seen["inner_env_dir"]), (
                    f"nested env_dir leaked: {nested_seen['inner_env_dir']}"
                )
                assert not os.path.exists(os.path.join(child_cwd, "cache")), "child_cwd/cache should never be created"
                return 0
            finally:
                for k, v in saved_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
        out_rel = mod_rel_outer.run_rootns_outer(
            ["/unused/ns-run.sh", str(uid), str(gid), "0", "--", "true"],
            supervise_fn=rel_outer_supervise,
            enable_subreaper_fn=lambda: None,
            sudo_bin_override="/usr/bin/sudo",
        )
        assert out_rel == ("exit", 0) and nested_seen["n"] == 1, f"relative TMPDIR nested test failed: {out_rel}, {nested_seen}"
        assert nested_seen["outer_env_dir"] and not os.path.exists(nested_seen["outer_env_dir"]), "outer env_dir leaked"
        assert nested_seen["outer_sess_dir"] and not os.path.exists(nested_seen["outer_sess_dir"]), "outer sess_dir leaked"
    finally:
        os.chdir(orig_cwd)
        if old_tmpdir is None:
            os.environ.pop("TMPDIR", None)
        else:
            os.environ["TMPDIR"] = old_tmpdir
        if old_http_proxy is None:
            os.environ.pop("HTTP_PROXY", None)
        else:
            os.environ["HTTP_PROXY"] = old_http_proxy

    # 3c. create_descendant_markers 在 write_all 遭遇合成 ENOSPC 时，必须立刻回滚本次独占创建的当前标记文件，且不误删既有文件。
    preexisting = os.path.join(anc_dir, "keep-existing.marker")
    with open(preexisting, "w") as f:
        f.write("keep\n")
    os.chmod(preexisting, 0o600)
    mod_enospc = load_mod(sys.argv[1])
    orig_write_all = mod_enospc.write_all
    def fail_enospc(fd, data):
        import errno as _e
        raise OSError(_e.ENOSPC, "synthetic no space left")
    mod_enospc.write_all = fail_enospc
    try:
        try:
            mod_enospc.create_descendant_markers(sess_dir, [tok], uid)
            raise AssertionError("expected synthetic ENOSPC from create_descendant_markers")
        except OSError as exc:
            import errno as _e
            assert exc.errno == _e.ENOSPC
    finally:
        mod_enospc.write_all = orig_write_all
    assert os.listdir(anc_dir) == ["keep-existing.marker"], f"leftover marker after write_all failure: {os.listdir(anc_dir)}"
    os.unlink(preexisting)

    # 4. 单一已知活跃测试身份（ppid）逐次仅改一个条件，直接测试生产使用的带状态 FD 读与进程检查函数；
    #    符号链接目标位于自有临时目录内且内容/权限本身均合法，确保仅由符号链接校验拒绝。
    ppid = os.getppid()
    assert mod.check_pid_active_in_proc(ppid) == "active", "expected parent test PID to be active"
    marker_tok = f"{ppid}-55555555"
    marker_inst = (ppid, marker_tok)
    marker_name = f"r.{ppid}.{marker_tok}"
    marker_path = os.path.join(anc_dir, marker_name)
    symlink_target = os.path.join(scratch_root, "valid-self-owned-target.txt")
    with open(symlink_target, "w") as f:
        f.write(tok + "\n")
    os.chmod(symlink_target, 0o600)

    afd = os.open(anc_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        # 基线正向：通过生产 create_descendant_markers 独占创建并持有专用描述符（以活跃 ppid 代表子进程 PID，避免同进程自检跳过 os.getpid()）-> 未回执态 False，ack 后转为 True 并关闭描述符。
        self_inst = (ppid, mod.MY_TOKEN)
        self_recs = mod.create_descendant_markers(sess_dir, [tok], uid, self_pid=ppid)
        try:
            assert len(self_recs) == 1 and self_recs[0]["fd"] >= 0
            assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("active", {self_inst: False})
            assert mod.acknowledge_descendant_markers(self_recs, uid) is True
            assert self_recs[0]["acked"] is True and self_recs[0]["fd"] == -1
            assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("active", {self_inst: True})
        finally:
            mod.cleanup_descendant_markers(self_recs)
        assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("none", {})

        # 4b. 两个祖先回执有限模型（自有临时文件 + 假时钟，无系统信号）：
        #   - 瞬时写失败：本地消费一次、祖先一立刻落盘且不重复写、祖先二遇 EAGAIN 在剩余窗口内重试成功后止步，重试不触发二次转发；
        #   - 永久写失败（EROFS）：祖先二进入 terminal 并关闭描述符，不再无限重试；
        #   - 替换同路径同属主 0600 文件：专用描述符因 st_nlink==0 拒写，替换文件内容与存在性完全不受影响。
        anc1_tok = f"{os.getpid()}-1111aaaa"
        anc2_tok = f"{os.getpid()}-2222bbbb"
        anc1_dir = mod.create_ancestor_dir(sess_dir, anc1_tok, uid)
        anc2_dir = mod.create_ancestor_dir(sess_dir, anc2_tok, uid)
        try:
            # 4b-1: 两个祖先，在 os.write 层验证单字节不可分割回执写入（无法发生半行短写）及祖先二瞬时 EAGAIN 重试收敛。
            import signal
            mod_ack = load_mod(sys.argv[1])
            mod_ack.sig_r = 99
            recs_retry = mod_ack.create_descendant_markers(sess_dir, [anc1_tok, anc2_tok], uid, self_pid=ppid)
            orig_os_write_ack = os.write
            try:
                inst_ack = (ppid, mod_ack.MY_TOKEN)
                fd1, fd2 = recs_retry[0]["fd"], recs_retry[1]["fd"]
                write_counts = {fd1: 0, fd2: 0}
                write_payloads = {fd1: [], fd2: []}
                def flaky_os_write(fd, data):
                    import errno as _e
                    if fd in write_counts:
                        b = bytes(data)
                        write_counts[fd] += 1
                        write_payloads[fd].append(b)
                        assert len(b) == 1 and b == mod_ack.MARKER_ACK_BYTE, f"ack must be single indivisible byte, got {b!r}"
                        if fd == fd2 and write_counts[fd] == 1:
                            raise OSError(_e.EAGAIN, "synthetic transient ack write error")
                    return orig_os_write_ack(fd, data)
                os.write = flaky_os_write

                class FakeAckBackend:
                    def __init__(self):
                        self.now = 0.0
                        self.live = {610: 610}
                        self.zombies = []
                        self.calls = []
                        self.poll_steps = 0
                        self.snapshots = []
                    def get_my_pgid(self): return 10
                    def getpgid(self, p): return self.live[p]
                    def killpg(self, pg, sig): self.calls.append(("killpg", pg, sig))
                    def kill(self, p, sig): self.calls.append(("kill", p, sig))
                    def list_direct_children(self): return list(self.live.keys())
                    def verify_children_enumeration(self): pass
                    def monotonic(self): return self.now
                    def sleep(self, sec): self.now += sec
                    def make_poller(self, fd): return object()
                    def poll(self, poller, timeout_sec):
                        self.poll_steps += 1
                        assert self.poll_steps < 20, "ack retry step budget exceeded"
                        r1 = mod_ack.inspect_descendant_runners(sess_dir, anc1_tok, uid)
                        r2 = mod_ack.inspect_descendant_runners(sess_dir, anc2_tok, uid)
                        self.snapshots.append((
                            ack_state["cancel_consumed"],
                            ack_state["cancel_ack_done"],
                            r1[0], r1[1].get(inst_ack, False),
                            r2[0], r2[1].get(inst_ack, False),
                            len(self.calls), ack_fn_calls["n"],
                        ))
                        self.now += 0.05
                        if self.poll_steps >= 3 and 610 in self.live:
                            del self.live[610]
                            self.zombies.append((610, signal.SIGTERM))
                    def waitpid_nohang(self):
                        if self.zombies:
                            return self.zombies.pop(0)
                        if not self.live:
                            raise ChildProcessError()
                        return (0, 0)

                fb_ack = FakeAckBackend()
                ack_fn_calls = {"n": 0}
                def ack_fn():
                    ack_fn_calls["n"] += 1
                    return mod_ack.acknowledge_descendant_markers(recs_retry, uid)
                ack_state = mod_ack.make_reap_state()
                mod_ack.cancel_sig = signal.SIGTERM
                mod_ack.reap_subreaper_tree(
                    610, 2.0, fb_ack, lambda: ("none", {}), lambda: False,
                    poller=object(), forced_sig=0, state=ack_state, cancel_ack_fn=ack_fn,
                )
                # 第 1 拍：本地已消费，祖先一已回执，祖先二仍为 active+False（绝不沦为 none）且待重试；
                # 第 2 拍：重试仅写祖先二单字节回执并收敛；第 3 拍不再调用 ack_fn。
                assert fb_ack.snapshots[0] == (True, False, "active", True, "active", False, 1, 1), f"tick1 snapshot={fb_ack.snapshots}"
                assert fb_ack.snapshots[1] == (True, True, "active", True, "active", True, 1, 2), f"tick2 snapshot={fb_ack.snapshots}"
                assert fb_ack.snapshots[2] == (True, True, "active", True, "active", True, 1, 2), f"tick3 snapshot={fb_ack.snapshots}"
                assert write_counts[fd1] == 1 and write_counts[fd2] == 2, f"unexpected write counts={write_counts}"
                assert write_payloads[fd1] == [b"A"] and write_payloads[fd2] == [b"A", b"A"]
                assert open(recs_retry[0]["path"]).read() == anc1_tok + "\nA"
                assert open(recs_retry[1]["path"]).read() == anc2_tok + "\nA"
                assert fb_ack.calls == [("killpg", 610, signal.SIGTERM)], f"retry must not re-signal child: {fb_ack.calls}"
                assert recs_retry[0]["fd"] == -1 and recs_retry[1]["fd"] == -1
            finally:
                os.write = orig_os_write_ack
                mod_ack.cleanup_descendant_markers(recs_retry)

            # 4b-2: 两个祖先，祖先二遇永久错误（EROFS）应停止重试，且标记文件仍保持合法的未回执活跃状态（不变成 none）。
            mod_perm = load_mod(sys.argv[1])
            recs_perm = mod_perm.create_descendant_markers(sess_dir, [anc1_tok, anc2_tok], uid, self_pid=ppid)
            try:
                inst_perm = (ppid, mod_perm.MY_TOKEN)
                pfd2 = recs_perm[1]["fd"]
                orig_write_all_perm = mod_perm.write_all
                def erofs_write_all(fd, data):
                    import errno as _e
                    if fd == pfd2:
                        raise OSError(_e.EROFS, "synthetic read-only fs")
                    return orig_write_all_perm(fd, data)
                mod_perm.write_all = erofs_write_all
                assert mod_perm.acknowledge_descendant_markers(recs_perm, uid) is True
                assert recs_perm[0]["acked"] is True and recs_perm[0]["fd"] == -1
                assert recs_perm[1]["acked"] is False and recs_perm[1]["terminal"] is True and recs_perm[1]["fd"] == -1
                assert mod_perm.inspect_descendant_runners(sess_dir, anc1_tok, uid) == ("active", {inst_perm: True})
                assert mod_perm.inspect_descendant_runners(sess_dir, anc2_tok, uid) == ("active", {inst_perm: False})
            finally:
                mod_perm.cleanup_descendant_markers(recs_perm)

            # 4b-3: 同路径被替换为同属主 0600 普通文件时，回执不得写入替换文件，清理也不得误删替换文件。
            mod_swap = load_mod(sys.argv[1])
            recs_swap = mod_swap.create_descendant_markers(sess_dir, [anc1_tok], uid, self_pid=ppid)
            swap_path = recs_swap[0]["path"]
            try:
                os.unlink(swap_path)
                with open(swap_path, "w") as f:
                    f.write("foreign-same-uid-marker\n")
                os.chmod(swap_path, 0o600)
                assert mod_swap.acknowledge_descendant_markers(recs_swap, uid) is True
                assert recs_swap[0]["acked"] is False and recs_swap[0]["terminal"] is True and recs_swap[0]["fd"] == -1
                assert open(swap_path).read() == "foreign-same-uid-marker\n", "ack must never write to replaced file"
                mod_swap.cleanup_descendant_markers(recs_swap)
                assert os.path.exists(swap_path) and open(swap_path).read() == "foreign-same-uid-marker\n", "cleanup must not unlink replaced file"
            finally:
                mod_swap.cleanup_descendant_markers(recs_swap)
                if os.path.exists(swap_path):
                    os.unlink(swap_path)

            # 4b-4: 单字节回执格式幂等校验（重复 'A' 仍判 active+True，任意非 'A' 污染后缀判 none）。
            idem_tok = f"{ppid}-4b4b4b4b"
            idem_inst = (ppid, idem_tok)
            idem_path = os.path.join(anc1_dir, f"r.{ppid}.{idem_tok}")
            try:
                for content, expected in [
                    (anc1_tok + "\n", ("active", {idem_inst: False})),
                    (anc1_tok + "\nA", ("active", {idem_inst: True})),
                    (anc1_tok + "\nAA", ("active", {idem_inst: True})),
                    (anc1_tok + "\nacack\n", ("none", {})),
                ]:
                    with open(idem_path, "w") as f:
                        f.write(content)
                    os.chmod(idem_path, 0o600)
                    assert mod.inspect_descendant_runners(sess_dir, anc1_tok, uid) == expected, f"content={content!r}"
            finally:
                if os.path.exists(idem_path):
                    os.unlink(idem_path)
        finally:
            shutil.rmtree(anc1_dir, ignore_errors=True)
            shutil.rmtree(anc2_dir, ignore_errors=True)

        # 基线正向：构造静态未回执标记，检验非法附加行/权限/大小/FIFO/符号链接单项负例。
        with open(marker_path, "w") as f:
            f.write(tok + "\n")
        os.chmod(marker_path, 0o600)
        assert mod.read_validated_regular_in_dir_checked(afd, marker_name, uid, mod.MAX_MARKER_BYTES) == ((tok + "\n").encode(), False)
        assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("active", {marker_inst: False})

        # 恢复未 ack 基线，检验非法附加行被拒绝。
        with open(marker_path, "w") as f:
            f.write(tok + "\nextra-unexpected-line\n")
        os.chmod(marker_path, 0o600)
        assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("none", {})

        # 仅改权限为 0644（其余与基线完全相同，含同一活跃 ppid）-> FD 读拒绝 (None, False)，inspect 返回 none。
        with open(marker_path, "w") as f:
            f.write(tok + "\n")
        os.chmod(marker_path, 0o644)
        assert mod.read_validated_regular_in_dir_checked(afd, marker_name, uid, mod.MAX_MARKER_BYTES) == (None, False)
        assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("none", {})

        # 仅改权限为 0640 -> FD 读拒绝 (None, False)，inspect 返回 none。
        os.chmod(marker_path, 0o640)
        assert mod.read_validated_regular_in_dir_checked(afd, marker_name, uid, mod.MAX_MARKER_BYTES) == (None, False)
        assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("none", {})

        # 仅改大小超上限（恢复 0600、同一活跃 ppid）-> FD 读拒绝 (None, False)，inspect 返回 none。
        with open(marker_path, "w") as f:
            f.write(tok + "\n" + "x" * (mod.MAX_MARKER_BYTES + 64))
        os.chmod(marker_path, 0o600)
        assert mod.read_validated_regular_in_dir_checked(afd, marker_name, uid, mod.MAX_MARKER_BYTES) == (None, False)
        assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("none", {})
        os.unlink(marker_path)

        # 仅改类型为 0600 FIFO（同一活跃 ppid）-> 非阻塞拒绝 (None, False)，inspect 返回 none。
        os.mkfifo(marker_path, 0o600)
        assert mod.read_validated_regular_in_dir_checked(afd, marker_name, uid, mod.MAX_MARKER_BYTES) == (None, False)
        assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("none", {})
        os.unlink(marker_path)

        # 仅改类型为指向自有合法 0600 目标的符号链接（同一活跃 ppid）-> 拒绝 (None, False)，inspect 返回 none。
        os.symlink(symlink_target, marker_path)
        assert mod.read_validated_regular_in_dir_checked(afd, marker_name, uid, mod.MAX_MARKER_BYTES) == (None, False)
        assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("none", {})
        os.unlink(marker_path)
    finally:
        os.close(afd)

    # 5. 小容量模型验证按祖先直接寻址、枚举超限以及对同一合规标记的目录/标记/PID 暂不可读均返回 unknown（绝不误判为 none 或加入未验证 PID）：
    sibling_tok = f"{os.getpid()}-cafebabe"
    sibling_dir = mod.create_ancestor_dir(sess_dir, sibling_tok, uid)
    for i in range(50):
        with open(os.path.join(sibling_dir, f"unrelated-{i}"), "w") as f:
            f.write("x\n")
    assert mod.inspect_descendant_runners(sess_dir, tok, uid, max_entries=3) == ("none", {})

    with open(marker_path, "w") as f:
        f.write(tok + "\n")
    os.chmod(marker_path, 0o600)
    assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("active", {marker_inst: False})

    orig_open_emfile = os.open
    orig_read_eagain = os.read
    try:
        # 5a. 打不开祖先目录 -> ("unknown", {})
        def transient_dir_open(path, *args, **kwargs):
            import errno as _e
            if str(path).startswith("a."):
                raise OSError(_e.EMFILE, "transient dir open failure")
            return orig_open_emfile(path, *args, **kwargs)
        os.open = transient_dir_open
        assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("unknown", {})

        # 5b. 打不开合规标记文件 -> ("unknown", {})，绝不误判为 none，也不加入未验证 ppid
        def transient_marker_open(path, *args, **kwargs):
            import errno as _e
            if str(path) == marker_name:
                raise OSError(_e.EMFILE, "transient marker open failure")
            return orig_open_emfile(path, *args, **kwargs)
        os.open = transient_marker_open
        assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("unknown", {})

        # 5c. 读合规标记文件报暂时错误 EAGAIN -> ("unknown", {})
        os.open = orig_open_emfile
        marker_fds = set()
        def track_marker_open(path, *args, **kwargs):
            fd = orig_open_emfile(path, *args, **kwargs)
            if str(path) == marker_name:
                marker_fds.add(fd)
            return fd
        def transient_marker_read(fd, n):
            import errno as _e
            if fd in marker_fds:
                marker_fds.discard(fd)
                raise OSError(_e.EAGAIN, "transient marker read failure")
            return orig_read_eagain(fd, n)
        os.open = track_marker_open
        os.read = transient_marker_read
        assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("unknown", {})

        # 5d. 打不开 /proc/<ppid>/stat -> ("unknown", {})，绝不误判为 none，也不加入未验证 ppid
        os.read = orig_read_eagain
        def transient_proc_open(path, *args, **kwargs):
            import errno as _e
            if str(path) == f"/proc/{ppid}/stat":
                raise OSError(_e.EMFILE, "transient proc stat open failure")
            return orig_open_emfile(path, *args, **kwargs)
        os.open = transient_proc_open
        assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("unknown", {})
    finally:
        os.open = orig_open_emfile
        os.read = orig_read_eagain

    # 恢复后同一合规标记立即回到 ("active", {marker_inst: False})
    assert mod.inspect_descendant_runners(sess_dir, tok, uid) == ("active", {marker_inst: False})
    os.unlink(marker_path)

    for i in range(4):
        p = os.path.join(anc_dir, f"note-{i}")
        with open(p, "w") as f:
            f.write("x\n")
        os.chmod(p, 0o600)
    assert mod.inspect_descendant_runners(sess_dir, tok, uid, max_entries=3) == ("unknown", {})
finally:
    shutil.rmtree(env_dir, ignore_errors=True)
    shutil.rmtree(sess_dir, ignore_errors=True)
print("PRIVILEGED_BOUNDARY_OK")
`
			cmd := exec.Command("/usr/bin/python3", "-I", "-c", driver, supPath, scratchRoot)
			// 剥离宿主环境中的代理变量，保证全用例只使用自有合成哨兵数据。
			cmd.Env = filterEnv(os.Environ(), "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy")
			out, runErr := cmd.CombinedOutput()
			if runErr != nil || !strings.Contains(string(out), "PRIVILEGED_BOUNDARY_OK") {
				t.Fatalf("privileged boundary test failed: err=%v\noutput:\n%s", runErr, string(out))
			}
		})
	})

	// 信号目标所有权回归（假进程/信号后端）：
	//   1) 活跃组长只经 killpg 收到一次协作取消信号，不再重复单发 kill；
	//   2) killpg 返回 ESRCH 时才对未回收组长回退单发一次 kill；
	//   3) 组长已回收且后代位于独立进程组时，绝不再向已回收组长的旧组号/旧 PID 发信号；
	//   4) 组长已回收但直系后代仍持有原组号时，按活跃后代所有权去重发一次 killpg；
	//   5) 两个直系后代同属新子组时，两种枚举顺序下组长与普通成员均各只收到一次信号；
	//   6) 子组组长已退出、仅剩孤立成员时，不猜旧子组号，仅对该活跃成员单发一次。
	t.Run("supervisor_signal_ownership_and_no_stale_pgid", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
		supPath := writeExtractedSupervisorPy(t, scriptPath)
		driver := `
import importlib.util, signal, sys

def load_mod(p):
    spec = importlib.util.spec_from_file_location("ns_run_sup", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

class FakeBackend:
    def __init__(self, my_pgid=10):
        self.my_pgid = my_pgid
        self.calls = []
        self.delivered = {}
        self.direct_children = []
        self.pgids = {}
        self.killpg_esrch = set()
        self.now = 0.0
        self.wait_script = []

    def get_my_pgid(self): return self.my_pgid
    def getpgid(self, pid):
        if pid not in self.pgids:
            raise ProcessLookupError(pid)
        return self.pgids[pid]
    def kill(self, pid, sig):
        self.calls.append(("kill", pid, sig))
        self.delivered[pid] = self.delivered.get(pid, 0) + 1
    def killpg(self, pgid, sig):
        self.calls.append(("killpg", pgid, sig))
        if pgid in self.killpg_esrch:
            raise ProcessLookupError(pgid)
        for pid, pg in self.pgids.items():
            if pg == pgid:
                self.delivered[pid] = self.delivered.get(pid, 0) + 1
    def list_direct_children(self):
        return list(self.direct_children)
    def verify_children_enumeration(self):
        self.list_direct_children()
    def monotonic(self): return self.now
    def sleep(self, sec): self.now += sec
    def make_poller(self, fd): return object()
    def poll(self, poller, timeout_sec):
        self.now += (0.05 if timeout_sec is None else timeout_sec)
    def spawn(self, cmd, env, quiet_io): return 500
    def waitpid_nohang(self):
        if not self.wait_script:
            raise ChildProcessError()
        item = self.wait_script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

# Case 1: 活跃组长 -> 只发一次 killpg(500, SIGTERM)，不重复 kill(500, SIGTERM)
mod = load_mod(sys.argv[1])
b = FakeBackend()
b.direct_children = [500]
b.pgids = {500: 500}
mod.signal_owned_targets(signal.SIGTERM, 500, False, b)
assert b.calls == [("killpg", 500, signal.SIGTERM)], f"case1: {b.calls}"
assert b.delivered == {500: 1}, f"case1 delivered: {b.delivered}"

# Case 2: 活跃组长但 killpg ESRCH -> 回退单发一次 kill(500, SIGTERM)
b = FakeBackend()
b.direct_children = [500]
b.pgids = {500: 500}
b.killpg_esrch.add(500)
mod.signal_owned_targets(signal.SIGTERM, 500, False, b)
assert b.calls == [("killpg", 500, signal.SIGTERM), ("kill", 500, signal.SIGTERM)], f"case2: {b.calls}"
assert b.delivered == {500: 1}, f"case2 delivered: {b.delivered}"

# Case 3: 组长 500 已回收，重挂载后代 501 位于自建组 501 -> 绝不向旧数字 500 发任何信号，只发 killpg(501)
mod = load_mod(sys.argv[1])
mod.sig_r = 99
b = FakeBackend()
b.direct_children = [501]
b.pgids = {501: 501}
step = {"n": 0}
def fake_drain():
    step["n"] += 1
    # 第 1、2 次在预检前后（spawn 前）均无取消；第 3 次在组长 500 已回收后注入 SIGTERM
    if step["n"] == 3:
        mod.cancel_sig = signal.SIGTERM
    return False
b.wait_script = [
    (500, 0), (0, 0),       # 第 1 轮：组长 500 已退出被回收，后代 501 仍存活
    (0, 0),                 # 第 2 轮：grace 到期升级 SIGKILL
    (501, signal.SIGKILL),  # 第 3 轮：后代 501 被收回
    ChildProcessError(),    # ECHILD
]
def poll_step(poller, timeout_sec):
    b.now += 2.5 if timeout_sec is not None else 0.05
b.poll = poll_step
rc = mod.supervise_one(["true"], {}, 2.0, "", "", 1000, backend=b, deeper_check=lambda: ("none", set()), wakeup_drain=fake_drain)
assert rc == 128 + signal.SIGTERM, f"case3 rc={rc}"
for kind, target, sig in b.calls:
    assert target != 500, f"case3 signaled stale reaped leader/pgid 500: {b.calls}"
assert b.calls == [("killpg", 501, signal.SIGTERM), ("killpg", 501, signal.SIGKILL)], f"case3 calls={b.calls}"

# Case 4: 组长 500 已回收，但两个存活直系后代 501、502 仍持有原组 500 -> 按当前所有权去重发一次 killpg(500)，零 kill(500)
mod = load_mod(sys.argv[1])
b = FakeBackend()
b.direct_children = [501, 502]
b.pgids = {501: 500, 502: 500}
mod.signal_owned_targets(signal.SIGTERM, 500, True, b)
assert b.calls == [("killpg", 500, signal.SIGTERM)], f"case4: {b.calls}"
assert b.delivered == {501: 1, 502: 1}, f"case4 delivered: {b.delivered}"

# Case 5: 两个直系后代 501（子组组长）与 502（普通成员）同属新子组 501 -> 正反两种枚举顺序下均只发一次 killpg(501)，成员送达次数均为 1
for order in ([501, 502], [502, 501]):
    mod = load_mod(sys.argv[1])
    b = FakeBackend()
    b.direct_children = list(order)
    b.pgids = {501: 501, 502: 501}
    mod.signal_owned_targets(signal.SIGTERM, 500, True, b)
    assert b.calls == [("killpg", 501, signal.SIGTERM)], f"case5 order={order}: {b.calls}"
    assert b.delivered == {501: 1, 502: 1}, f"case5 order={order} delivered: {b.delivered}"

# Case 6: 新子组组长 501 已退出，仅剩成员 502 仍挂在旧子组号 501 -> 不猜旧组号 501，仅对 502 单发一次 kill(502)
mod = load_mod(sys.argv[1])
b = FakeBackend()
b.direct_children = [502]
b.pgids = {502: 501}
mod.signal_owned_targets(signal.SIGTERM, 500, True, b)
assert b.calls == [("kill", 502, signal.SIGTERM)], f"case6: {b.calls}"
assert b.delivered == {502: 1}, f"case6 delivered: {b.delivered}"

# Case 7: 外层组 500 收到 TERM 退出后移交同属进程组 501 的已登记嵌套 runner 501 与未登记成员 502：
#         定向补发必须按已验证的进程实例仅发 kill(501, TERM) 一次，绝不向同组未登记 502 发送 TERM，
#         501 确认并协作退出后，未登记 502 在宽限期后被 SIGKILL 回收至 ECHILD。
mod = load_mod(sys.argv[1])
mod.sig_r = 99
TOK_501 = "501-aaaaaaaa"
class ReparentedSameGroupBackend:
    def __init__(self):
        self.calls = []
        self.delivered = {}
        self.now = 0.0
        self.live = {500: 500}
        self.zombies = []
        self.nested_active = False
        self.nested_acked = False
        self.inner_term_ticks = 0
        self.steps = 0
    def get_my_pgid(self): return 10
    def getpgid(self, pid):
        if pid not in self.live:
            raise ProcessLookupError(pid)
        return self.live[pid]
    def _record_delivery(self, pid, sig):
        self.delivered[(pid, sig)] = self.delivered.get((pid, sig), 0) + 1
    def kill(self, pid, sig):
        self.calls.append(("kill", pid, sig))
        if pid not in self.live:
            raise ProcessLookupError(pid)
        self._record_delivery(pid, sig)
        if pid == 501 and sig == signal.SIGTERM:
            self.nested_acked = True
            self.inner_term_ticks = 1
        elif pid == 502 and sig == signal.SIGKILL:
            del self.live[502]
            self.zombies.append((502, signal.SIGKILL))
    def killpg(self, pgid, sig):
        self.calls.append(("killpg", pgid, sig))
        members = [p for p, pg in list(self.live.items()) if pg == pgid]
        if not members:
            raise ProcessLookupError(pgid)
        for p in members:
            self._record_delivery(p, sig)
        if pgid == 500 and sig == signal.SIGTERM and 500 in self.live:
            del self.live[500]
            self.zombies.append((500, signal.SIGTERM))
            self.live[501] = 501
            self.live[502] = 501  # 同组未登记成员：定向补发绝不得波及它
            self.nested_active = True
        elif sig == signal.SIGKILL:
            for p in members:
                del self.live[p]
                self.zombies.append((p, signal.SIGKILL))
    def list_direct_children(self): return list(self.live.keys())
    def verify_children_enumeration(self): self.list_direct_children()
    def monotonic(self): return self.now
    def sleep(self, sec): self.now += sec
    def make_poller(self, fd): return object()
    def poll(self, poller, timeout_sec):
        self.steps += 1
        assert self.steps < 100, "step budget exceeded"
        self.now += (0.5 if timeout_sec is not None else 0.05)
        if self.inner_term_ticks == 1:
            self.inner_term_ticks = 2
        elif self.inner_term_ticks == 2 and 501 in self.live:
            del self.live[501]
            self.zombies.append((501, signal.SIGTERM))
            self.nested_active = False
    def spawn(self, cmd, env, quiet_io): return 500
    def waitpid_nohang(self):
        if self.zombies:
            return self.zombies.pop(0)
        if not self.live:
            raise ChildProcessError()
        return (0, 0)

rb = ReparentedSameGroupBackend()
d_step = {"n": 0}
def drain_case7():
    d_step["n"] += 1
    if d_step["n"] == 3:
        mod.cancel_sig = signal.SIGTERM
    return False
def deeper_case7():
    return ("active", {(501, TOK_501): rb.nested_acked}) if rb.nested_active else ("none", {})
rc7 = mod.supervise_one(["true"], {}, 1.0, "", "", 1000, backend=rb, deeper_check=deeper_case7, wakeup_drain=drain_case7)
assert rc7 == 128 + signal.SIGTERM, f"case7 rc={rc7}"
assert rb.calls.count(("kill", 501, signal.SIGTERM)) == 1, f"case7 expected 1 directed kill TERM to 501: {rb.calls}"
assert ("killpg", 501, signal.SIGTERM) not in rb.calls, f"case7 must not killpg 501 for directed notification: {rb.calls}"
assert rb.delivered.get((501, signal.SIGTERM), 0) == 1, f"case7 501 TERM count: {rb.delivered}"
assert rb.delivered.get((501, signal.SIGKILL), 0) == 0, f"case7 501 must not receive SIGKILL: {rb.delivered}"
assert rb.delivered.get((502, signal.SIGTERM), 0) == 0, f"case7 unregistered same-pgid 502 got TERM: {rb.delivered}"
assert rb.delivered.get((502, signal.SIGKILL), 0) >= 1, f"case7 502 should be SIGKILLed after grace: {rb.delivered}"

# Case 8: 区分“已登记”“已接管（直接子进程）”与“已确认收到取消（acked）”三件事：
#   8a-1) 旧组长 500 忽略 TERM；内层 501 在接管【前】（t=0.0）就已登记但尚未接管也未收到 TERM ->
#         外层绝不因未接管未确认的 501 耗光 8s 兜底，而是在 2.0s 结束旧组长 500、接管 501 后立刻在剩余期限内发 1 次 TERM，501 协作退出（零 SIGKILL）。
#   8a-2) 旧组长 500 忽略 TERM；内层 501 在接管【时】（2.0s）才出现 -> 同样收到 1 次 TERM 并协作退出（零 SIGKILL）。
#   8a-3) 真实协作嵌套对照：内层 501 仍在 500 下但已收到广播并确认 acked=True，耗时 3.0s（>2.0s 宽限）后完成收尾 ->
#         外层在 8s 兜底内等待而不提前 SIGKILL 500，500 与 501 均零 SIGKILL 退出至 ECHILD。
class LifecycleNestedBackend:
    def __init__(self, pre_registered=False, inner_cooperates=True, unknown_ticks=0, eperm_once=False, grandchild_acked_duration=0.0):
        self.pre_registered = pre_registered
        self.inner_cooperates = inner_cooperates
        self.unknown_ticks = unknown_ticks
        self.eperm_once = eperm_once
        self.grandchild_acked_duration = grandchild_acked_duration
        self.calls = []
        self.attempts = {}
        self.delivered = {}
        self.events = []
        self.now = 0.0
        self.live = {500: 500}
        self.zombies = []
        self.nested_registered = pre_registered
        self.nested_acked = False
        self.inner_term_ticks = 0
        self.steps = 0
    def get_my_pgid(self): return 10
    def getpgid(self, pid):
        if pid not in self.live:
            raise ProcessLookupError(pid)
        return self.live[pid]
    def _record(self, pid, sig):
        self.delivered[(pid, sig)] = self.delivered.get((pid, sig), 0) + 1
        self.events.append((round(self.now, 2), pid, sig))
    def kill(self, pid, sig):
        self.calls.append(("kill", pid, sig))
        self.attempts[(pid, sig)] = self.attempts.get((pid, sig), 0) + 1
        if pid not in self.live:
            raise ProcessLookupError(pid)
        if pid == 501 and sig == signal.SIGTERM and self.eperm_once:
            self.eperm_once = False
            raise PermissionError(1, "transient EPERM on first directed kill")
        self._record(pid, sig)
        if pid == 501 and sig == signal.SIGTERM:
            self.nested_acked = True
            if self.inner_cooperates:
                self.inner_term_ticks = 1
        elif sig == signal.SIGKILL:
            del self.live[pid]
            self.zombies.append((pid, signal.SIGKILL))
            if pid == 501:
                self.nested_registered = False
    def killpg(self, pgid, sig):
        self.calls.append(("killpg", pgid, sig))
        members = [p for p, pg in list(self.live.items()) if pg == pgid]
        if not members:
            raise ProcessLookupError(pgid)
        for p in members:
            self._record(p, sig)
        if pgid == 500 and sig == signal.SIGTERM and self.grandchild_acked_duration > 0:
            # 模拟真实协作嵌套：广播已送达孙进程 501，501 确认消费取消并在 500 下收尾。
            self.nested_registered = True
            self.nested_acked = True
        elif pgid == 500 and sig == signal.SIGKILL and 500 in self.live:
            del self.live[500]
            self.zombies.append((500, signal.SIGKILL))
            self.live[501] = 501
            self.nested_registered = True
        elif pgid == 501 and sig == signal.SIGKILL and 501 in self.live:
            del self.live[501]
            self.zombies.append((501, signal.SIGKILL))
            self.nested_registered = False
    def list_direct_children(self): return list(self.live.keys())
    def verify_children_enumeration(self): self.list_direct_children()
    def monotonic(self): return self.now
    def sleep(self, sec): self.now += sec
    def make_poller(self, fd): return object()
    def poll(self, poller, timeout_sec):
        self.steps += 1
        assert self.steps < 300, f"step budget exceeded at t={self.now}: {self.events}"
        self.now += (0.5 if timeout_sec is not None else 0.05)
        if self.grandchild_acked_duration > 0 and self.nested_acked and self.now >= self.grandchild_acked_duration:
            self.nested_registered = False
            if 500 in self.live:
                del self.live[500]
                self.zombies.append((500, signal.SIGTERM))
        if self.inner_cooperates and self.inner_term_ticks == 1:
            self.inner_term_ticks = 2
        elif self.inner_cooperates and self.inner_term_ticks == 2 and 501 in self.live:
            del self.live[501]
            self.zombies.append((501, signal.SIGTERM))
            self.nested_registered = False
    def spawn(self, cmd, env, quiet_io): return 500
    def waitpid_nohang(self):
        if self.zombies:
            return self.zombies.pop(0)
        if not self.live:
            raise ChildProcessError()
        return (0, 0)

for pre_reg in (True, False):
    mod = load_mod(sys.argv[1])
    mod.sig_r = 99
    pk = LifecycleNestedBackend(pre_registered=pre_reg, inner_cooperates=True)
    st = {"n": 0}
    def drain_8a():
        st["n"] += 1
        if st["n"] == 3:
            mod.cancel_sig = signal.SIGTERM
        return False
    def deeper_8a():
        return ("active", {(501, TOK_501): pk.nested_acked}) if pk.nested_registered else ("none", {})
    rc = mod.supervise_one(["true"], {}, 2.0, "", "", 1000, backend=pk, deeper_check=deeper_8a, wakeup_drain=drain_8a)
    assert rc == 128 + signal.SIGTERM, f"case8a(pre_reg={pre_reg}) rc={rc}"
    assert pk.delivered.get((500, signal.SIGTERM), 0) == 1, f"case8a(pre_reg={pre_reg}) 500 TERM: {pk.events}"
    assert pk.delivered.get((500, signal.SIGKILL), 0) == 1, f"case8a(pre_reg={pre_reg}) 500 KILL: {pk.events}"
    assert pk.delivered.get((501, signal.SIGTERM), 0) == 1, f"case8a(pre_reg={pre_reg}) 501 must get 1 TERM: {pk.events}"
    assert pk.delivered.get((501, signal.SIGKILL), 0) == 0, f"case8a(pre_reg={pre_reg}) cooperative 501 got SIGKILL: {pk.events}"
    kill500_t = [t for t, p, s in pk.events if p == 500 and s == signal.SIGKILL][0]
    term501_t = [t for t, p, s in pk.events if p == 501 and s == signal.SIGTERM][0]
    assert kill500_t == 2.0 and 2.0 < term501_t < mod.NESTED_BACKSTOP_SEC, (
        f"case8a(pre_reg={pre_reg}) timeline invalid: {pk.events}"
    )

# Case 8a-3: 已确认 acked 的孙进程在 500 下收尾 3.0s（超过 2.0s 宽限）-> 500 不被提前 SIGKILL。
mod = load_mod(sys.argv[1])
mod.sig_r = 99
pk_acked = LifecycleNestedBackend(pre_registered=True, grandchild_acked_duration=3.0)
st_acked = {"n": 0}
def drain_acked():
    st_acked["n"] += 1
    if st_acked["n"] == 3:
        mod.cancel_sig = signal.SIGTERM
    return False
def deeper_acked():
    return ("active", {(501, TOK_501): pk_acked.nested_acked}) if pk_acked.nested_registered else ("none", {})
rc_acked = mod.supervise_one(["true"], {}, 2.0, "", "", 1000, backend=pk_acked, deeper_check=deeper_acked, wakeup_drain=drain_acked)
assert rc_acked == 128 + signal.SIGTERM, f"case8a3 rc={rc_acked}"
assert pk_acked.delivered.get((500, signal.SIGKILL), 0) == 0, f"case8a3 must not SIGKILL 500 while acked inner cleans up: {pk_acked.events}"
assert pk_acked.delivered.get((501, signal.SIGKILL), 0) == 0, f"case8a3 must not SIGKILL 501: {pk_acked.events}"

# Case 8b: 旧组长 500 在 2.0s 被 SIGKILL 后先遭遇一次暂不可读 unknown（绝不误发信号也不提前 SIGKILL），
#          恢复为 active 后 501 收到 1 次 TERM；若 501 拒不退出则在全局兜底上限后强制 SIGKILL 收敛至 ECHILD。
mod = load_mod(sys.argv[1])
mod.sig_r = 99
pk_hang = LifecycleNestedBackend(pre_registered=True, inner_cooperates=False, unknown_ticks=1)
d8b = {"n": 0}
def drain_8b():
    d8b["n"] += 1
    if d8b["n"] == 3:
        mod.cancel_sig = signal.SIGTERM
    return False
def deeper_8b():
    if not pk_hang.nested_registered:
        return ("none", {})
    if 501 in pk_hang.live and pk_hang.unknown_ticks > 0:
        pk_hang.unknown_ticks -= 1
        return ("unknown", {})
    return ("active", {(501, TOK_501): pk_hang.nested_acked})
rc8b = mod.supervise_one(["true"], {}, 2.0, "", "", 1000, backend=pk_hang, deeper_check=deeper_8b, wakeup_drain=drain_8b)
assert rc8b == 128 + signal.SIGTERM, f"case8b rc={rc8b}"
assert pk_hang.delivered.get((501, signal.SIGTERM), 0) == 1, f"case8b 501 TERM count: {pk_hang.events}"
assert pk_hang.delivered.get((501, signal.SIGKILL), 0) == 1, f"case8b hanging 501 must be SIGKILLed at backstop: {pk_hang.events}"
term_t = [t for t, p, s in pk_hang.events if p == 501 and s == signal.SIGTERM][0]
kill_t = [t for t, p, s in pk_hang.events if p == 501 and s == signal.SIGKILL][0]
assert 2.0 < term_t < mod.NESTED_BACKSTOP_SEC <= kill_t, f"case8b timeline invalid: {pk_hang.events}"

# Case 8c: 第一次定向投递返回 EPERM（失败不算已送达），下一轮可投递时成功送达且总成功送达次数精确为 1，501 协作退出至 ECHILD。
mod = load_mod(sys.argv[1])
mod.sig_r = 99
pk_eperm = LifecycleNestedBackend(pre_registered=False, inner_cooperates=True, eperm_once=True)
d8c = {"n": 0}
def drain_8c():
    d8c["n"] += 1
    if d8c["n"] == 3:
        mod.cancel_sig = signal.SIGTERM
    return False
def deeper_8c():
    return ("active", {(501, TOK_501): pk_eperm.nested_acked}) if pk_eperm.nested_registered else ("none", {})
rc8c = mod.supervise_one(["true"], {}, 2.0, "", "", 1000, backend=pk_eperm, deeper_check=deeper_8c, wakeup_drain=drain_8c)
assert rc8c == 128 + signal.SIGTERM, f"case8c rc={rc8c}"
assert pk_eperm.attempts.get((501, signal.SIGTERM), 0) == 2, f"case8c expected 2 attempts (1 EPERM + 1 success): {pk_eperm.calls}"
assert pk_eperm.delivered.get((501, signal.SIGTERM), 0) == 1, f"case8c expected 1 delivered TERM: {pk_eperm.events}"
assert pk_eperm.delivered.get((501, signal.SIGKILL), 0) == 0, f"case8c cooperative 501 got SIGKILL: {pk_eperm.events}"

# Case 9: 区分取消信号「送达」「本地消费」与「回执」的三时序有限模型对照（纯假时钟 + 自有临时文件，无系统信号）：
#   9a) 孙进程 501 同在组 500 中且回执在接管观测前已可见 -> 外层仅送达 group，不补发 direct，无提前 SIGKILL；
#   9b) 真实双监督器联调（信号送达先于回执落盘）：501 同在组 500 中收到首轮组播送达，但回执尚未落盘即被外层接管 ->
#       外层按预期补发一次 direct（送达序列为 group, direct）且保持协作窗口不提前 SIGKILL；
#       内层通过真实 _on_signal + reap_subreaper_tree + acknowledge_descendant_markers 对重复送达只消费一次、
#       仅向子负载转发 1 次 TERM、仅落盘 1 次回执、仅清理 1 次，最终正常协作退出；
#   9c) 新登记 501 在首轮广播后才出现在旧组号 500 中（未收到组播，回执 False）-> 移交后外层补发 direct 送达，501 消费一次并退出。
for grandchild_present_at_broadcast in (True, False):
    mod = load_mod(sys.argv[1])
    mod.sig_r = 99
    class BroadcastVsLateJoinBackend:
        def __init__(self, present_at_broadcast):
            self.present_at_broadcast = present_at_broadcast
            self.calls = []
            self.delivered = {}
            self.now = 0.0
            self.live = {500: 500}
            self.zombies = []
            self.nested_active = present_at_broadcast
            self.nested_acked = False
            self.inner_term_ticks = 0
            self.steps = 0
        def get_my_pgid(self): return 10
        def getpgid(self, pid):
            if pid not in self.live:
                raise ProcessLookupError(pid)
            return self.live[pid]
        def _record(self, pid, sig):
            self.delivered[(pid, sig)] = self.delivered.get((pid, sig), 0) + 1
        def kill(self, pid, sig):
            self.calls.append(("kill", pid, sig))
            if pid not in self.live:
                raise ProcessLookupError(pid)
            self._record(pid, sig)
            if pid == 501 and sig == signal.SIGTERM:
                self.nested_acked = True
                self.inner_term_ticks = 1
        def killpg(self, pgid, sig):
            self.calls.append(("killpg", pgid, sig))
            members = [p for p, pg in list(self.live.items()) if pg == pgid]
            if not members:
                raise ProcessLookupError(pgid)
            for p in members:
                self._record(p, sig)
            if pgid == 500 and sig == signal.SIGTERM and 500 in self.live:
                if self.present_at_broadcast:
                    # 仅模拟“回执已先于外层下一次观测落盘”的同步时序分支（异步时序由下方 Case 9b 独立检验）。
                    self._record(501, sig)
                    self.nested_acked = True
                    self.inner_term_ticks = 1
                del self.live[500]
                self.zombies.append((500, signal.SIGTERM))
                self.live[501] = 500
                self.nested_active = True
        def list_direct_children(self): return list(self.live.keys())
        def verify_children_enumeration(self): self.list_direct_children()
        def monotonic(self): return self.now
        def sleep(self, sec): self.now += sec
        def make_poller(self, fd): return object()
        def poll(self, poller, timeout_sec):
            self.steps += 1
            assert self.steps < 100, "step budget exceeded"
            self.now += 0.5
            if self.inner_term_ticks == 1:
                self.inner_term_ticks = 2
            elif self.inner_term_ticks == 2 and 501 in self.live:
                del self.live[501]
                self.zombies.append((501, signal.SIGTERM))
                self.nested_active = False
        def spawn(self, cmd, env, quiet_io): return 500
        def waitpid_nohang(self):
            if self.zombies:
                return self.zombies.pop(0)
            if not self.live:
                raise ChildProcessError()
            return (0, 0)

    bg = BroadcastVsLateJoinBackend(grandchild_present_at_broadcast)
    d9 = {"n": 0}
    def drain_9():
        d9["n"] += 1
        if d9["n"] == 3:
            mod.cancel_sig = signal.SIGTERM
        return False
    def deeper_9():
        return ("active", {(501, TOK_501): bg.nested_acked}) if bg.nested_active else ("none", {})
    rc9 = mod.supervise_one(["true"], {}, 1.0, "", "", 1000, backend=bg, deeper_check=deeper_9, wakeup_drain=drain_9)
    assert rc9 == 128 + signal.SIGTERM, f"case9(present={grandchild_present_at_broadcast}) rc={rc9}"
    assert bg.delivered.get((501, signal.SIGKILL), 0) == 0, f"case9 unexpected SIGKILL: {bg.delivered}"
    if grandchild_present_at_broadcast:
        assert bg.calls == [("killpg", 500, signal.SIGTERM)], f"case9a sync-ack must not re-kill acked grandchild: {bg.calls}"
    else:
        assert bg.calls == [("killpg", 500, signal.SIGTERM), ("kill", 501, signal.SIGTERM)], f"case9c late-join calls={bg.calls}"

# Case 9b: 信号送达先于回执落盘（真实外层/内层双监督器 + 自有临时标记文件 + 假时钟，无系统信号）：
# 验证外层在未见到回执时可补发 direct（送达为 group, direct）且绝不提前 SIGKILL；
# 内层只消费一次、子负载仅收到 1 次 TERM、回执仅落盘 1 次、清理仅执行 1 次。
import os as _os9b
import shutil as _shutil9b
import tempfile as _tempfile9b
mod_outer = load_mod(sys.argv[1])
mod_inner = load_mod(sys.argv[1])
mod_outer.sig_r = 99
mod_inner.sig_r = 99
uid_9b = _os9b.getuid()
sess_9b = _tempfile9b.mkdtemp(prefix="ohmynet-ns-run-case9b.")
try:
    _os9b.chmod(sess_9b, 0o700)
    outer_tok_9b = f"{_os9b.getpid()}-9b9b9b9b"
    mod_outer.create_ancestor_dir(sess_9b, outer_tok_9b, uid_9b)
    inner_pid_9b = 501
    inner_recs_9b = mod_inner.create_descendant_markers(sess_9b, [outer_tok_9b], uid_9b, self_pid=inner_pid_9b)
    inner_inst_9b = (inner_pid_9b, mod_inner.MY_TOKEN)
    inner_delivery_kinds = []
    inner_child_calls = []
    inner_cleanup_calls = {"n": 0}
    inner_state_9b = {
        "leader_reaped": False,
        "leader_rc": 0,
        "cancel_forwarded": False,
        "cancel_consumed": False,
        "cancel_ack_done": False,
        "cancel_first_seen": None,
        "grace_start": None,
        "kill_sent": False,
        "broadcast_pgids": set(),
        "broadcast_pids": set(),
        "directed_delivered": set(),
    }

    class InnerAsyncBackend:
        def __init__(self):
            self.now = 0.0
            self.live = {650: 650}
            self.zombies = []
            self.polls = 0
        def get_my_pgid(self): return 20
        def getpgid(self, p): return self.live[p]
        def killpg(self, pg, sig): inner_child_calls.append(("killpg", pg, sig))
        def kill(self, p, sig): inner_child_calls.append(("kill", p, sig))
        def list_direct_children(self): return list(self.live.keys())
        def verify_children_enumeration(self): pass
        def monotonic(self): return self.now
        def sleep(self, sec): self.now += sec
        def make_poller(self, fd): return object()
        def poll(self, poller, timeout_sec):
            self.polls += 1
            self.now += 0.5
            # 第 1 拍内层已消费取消并发布回执，此时即便再收到额外重复送达也不得触发二次转发或二次回执。
            if self.polls == 1:
                mod_inner._on_signal(signal.SIGTERM, None)
                inner_delivery_kinds.append("extra_dup")
                raise StopIteration("yield_to_outer")
            # 第 2 拍子负载完成协作退出。
            if 650 in self.live:
                del self.live[650]
                self.zombies.append((650, signal.SIGTERM))
        def waitpid_nohang(self):
            if self.zombies:
                return self.zombies.pop(0)
            if not self.live:
                raise ChildProcessError()
            return (0, 0)

    inner_be = InnerAsyncBackend()
    inner_done = {"done": False}
    inner_marker_content_before_cleanup = {"text": ""}
    def step_inner():
        if inner_done["done"]:
            return
        try:
            mod_inner.reap_subreaper_tree(
                650, 2.0, inner_be, lambda: ("none", {}), lambda: False,
                poller=object(), forced_sig=0, state=inner_state_9b,
                cancel_ack_fn=lambda: mod_inner.acknowledge_descendant_markers(inner_recs_9b, uid_9b),
            )
            inner_done["done"] = True
            inner_marker_content_before_cleanup["text"] = open(inner_recs_9b[0]["path"]).read()
            inner_cleanup_calls["n"] += 1
            mod_inner.cleanup_descendant_markers(inner_recs_9b)
        except StopIteration:
            pass

    class OuterAsyncBackend:
        def __init__(self):
            self.now = 0.0
            self.live = {500: 500}
            self.zombies = []
            self.calls = []
            self.steps = 0
            self.outer_observed_acked = False
        def get_my_pgid(self): return 10
        def getpgid(self, p):
            if p not in self.live:
                raise ProcessLookupError(p)
            return self.live[p]
        def kill(self, p, sig):
            self.calls.append(("kill", p, sig))
            if p not in self.live:
                raise ProcessLookupError(p)
            if p == inner_pid_9b and sig == signal.SIGTERM:
                inner_delivery_kinds.append("direct")
                mod_inner._on_signal(signal.SIGTERM, None)
        def killpg(self, pg, sig):
            self.calls.append(("killpg", pg, sig))
            if pg == 500 and sig == signal.SIGTERM and 500 in self.live:
                # 组播先送达同组孙进程，但内层尚未运行到发布回执的时刻；父进程 500 退出并将孙进程移交外层。
                inner_delivery_kinds.append("group")
                mod_inner._on_signal(signal.SIGTERM, None)
                del self.live[500]
                self.zombies.append((500, signal.SIGTERM))
                self.live[inner_pid_9b] = 500
        def list_direct_children(self): return list(self.live.keys())
        def verify_children_enumeration(self): pass
        def monotonic(self): return self.now
        def sleep(self, sec): self.now += sec
        def make_poller(self, fd): return object()
        def poll(self, poller, timeout_sec):
            self.steps += 1
            assert self.steps < 20, "case9b step budget exceeded"
            self.now += 0.5
            # 第 1 拍结束前外层已广播组播并按未回执态补发 direct；此时推进内层运行并落盘回执。
            if self.steps == 1:
                step_inner()
            elif self.steps == 2:
                # 外层在第 2 拍开头已读到内层落盘回执并继续宽限后，再推进内层完成协作退出。
                step_inner()
                if inner_done["done"] and inner_pid_9b in self.live:
                    del self.live[inner_pid_9b]
                    self.zombies.append((inner_pid_9b, signal.SIGTERM))
        def spawn(self, cmd, env, quiet_io): return 500
        def waitpid_nohang(self):
            if self.zombies:
                return self.zombies.pop(0)
            if not self.live:
                raise ChildProcessError()
            return (0, 0)

    outer_be = OuterAsyncBackend()
    d9b = {"n": 0}
    def drain_9b():
        d9b["n"] += 1
        if d9b["n"] == 3:
            mod_outer.cancel_sig = signal.SIGTERM
        return False
    def deeper_9b():
        res = mod_outer.inspect_descendant_runners(
            sess_9b, outer_tok_9b, uid_9b,
            pid_active_fn=lambda p: "active" if (p == inner_pid_9b and not inner_done["done"]) else "inactive",
        )
        if res[1].get(inner_inst_9b) is True:
            outer_be.outer_observed_acked = True
        return res

    rc9b = mod_outer.supervise_one(["true"], {}, 1.0, sess_9b, outer_tok_9b, uid_9b, backend=outer_be, deeper_check=deeper_9b, wakeup_drain=drain_9b)
    assert rc9b == 128 + signal.SIGTERM, f"case9b rc={rc9b}"
    assert inner_delivery_kinds == ["group", "direct", "extra_dup"], f"case9b delivery sequence={inner_delivery_kinds}"
    assert outer_be.calls == [("killpg", 500, signal.SIGTERM), ("kill", inner_pid_9b, signal.SIGTERM)], f"case9b outer calls={outer_be.calls}"
    assert all(sig != signal.SIGKILL for _, _, sig in outer_be.calls), f"case9b early SIGKILL: {outer_be.calls}"
    assert outer_be.outer_observed_acked is True, "case9b expected outer to observe inner ack on subsequent tick"
    assert inner_state_9b["cancel_consumed"] is True and inner_state_9b["cancel_ack_done"] is True
    assert inner_marker_content_before_cleanup["text"] == outer_tok_9b + "\nA", (
        f"case9b marker must have exact single-byte ack, got {inner_marker_content_before_cleanup['text']!r}"
    )
    assert inner_recs_9b[0]["fd"] == -1
    assert inner_child_calls == [("killpg", 650, signal.SIGTERM)], f"case9b inner must forward cancel only once: {inner_child_calls}"
    assert inner_cleanup_calls["n"] == 1, f"case9b inner cleanup count={inner_cleanup_calls}"
finally:
    mod_inner.cleanup_descendant_markers(inner_recs_9b)
    _shutil9b.rmtree(sess_9b, ignore_errors=True)

# Case 9d: 实例身份去重按 (pid, token) 区分，而非仅靠整数 PID；且已通过首轮组播覆盖的直接子进程实例不会重复发。
mod = load_mod(sys.argv[1])
b9c = FakeBackend()
b9c.direct_children = [503]
b9c.pgids = {503: 500}
broadcast_pgids = set()
broadcast_pids = set()
fresh_direct = set()
mod.signal_owned_targets(
    signal.SIGTERM, 500, True, b9c,
    skip_pgids=broadcast_pgids, skip_pids=broadcast_pids, record_covered_pids=fresh_direct,
)
delivered_insts = {(503, "503-11111111")} if 503 in fresh_direct else set()
mod.notify_registered_nested_runners(signal.SIGTERM, {(503, "503-11111111")}, delivered_insts, b9c)
assert b9c.calls == [("killpg", 500, signal.SIGTERM)], f"case9c duplicate signal to same instance: {b9c.calls}"
# 若出现不同令牌的新登记实例 (503, "503-22222222")，不被旧实例令牌屏蔽。
mod.notify_registered_nested_runners(signal.SIGTERM, {(503, "503-22222222")}, delivered_insts, b9c)
assert b9c.calls == [("killpg", 500, signal.SIGTERM), ("kill", 503, signal.SIGTERM)], f"case9c new token should be notified: {b9c.calls}"

print("SIGNAL_OWNERSHIP_OK")
`
		cmd := exec.Command("/usr/bin/python3", "-I", "-c", driver, supPath)
		out, runErr := cmd.CombinedOutput()
		if runErr != nil || !strings.Contains(string(out), "SIGNAL_OWNERSHIP_OK") {
			t.Fatalf("signal ownership test failed: err=%v\noutput:\n%s", runErr, string(out))
		}
	})

	// 监督器信号、等待原语、统一异常回收与清理后取消裁定回归（各子用例彼此独立，不互相阻塞）。
	t.Run("supervisor_signal_poll_exception_and_cleanup_cancel_semantics", func(t *testing.T) {
		scriptPath, err := filepath.Abs("ns-run.sh")
		if err != nil {
			t.Fatalf("resolve ns-run.sh path: %v", err)
		}
		supPath := writeExtractedSupervisorPy(t, scriptPath)

		t.Run("child_preserves_default_sigpipe_disposition", func(t *testing.T) {
			// 使用自有 FIFO + ack 同步精确控制最后一个读端状态（零调度竞态、零 sleep/retry）：
			//   - 读端仍打开时写成功并走到 exit 42（正向对照）；
			//   - 读端在写前已彻底关闭并 wait 回收后：直跑因 SIGPIPE（-13）终止，经 ns-run.sh 运行返回 141 且 delta=0。
			workBase := t.TempDir()
			probeScript := filepath.Join(workBase, "sigpipe-probe.sh")
			if err := os.WriteFile(probeScript, []byte(`#!/usr/bin/env bash
set -u
mode=$1
work=$2
mkfifo "$work/pipe" "$work/ack"
if [ "$mode" = "closed" ]; then
  ( exec 4<"$work/pipe"; exec 4<&-; printf 'closed\n' >"$work/ack" ) &
  reader_pid=$!
  exec 3>"$work/pipe"
  read -r _ <"$work/ack"
  wait "$reader_pid"
  printf 'hello\n' >&3
  exit 42
else
  ( exec 4<"$work/pipe"; printf 'open\n' >"$work/ack"; read -r _ <&4; exec 4<&- ) &
  reader_pid=$!
  exec 3>"$work/pipe"
  read -r _ <"$work/ack"
  printf 'hello\n' >&3
  exec 3>&-
  wait "$reader_pid"
  exit 42
fi
`), 0o755); err != nil {
				t.Fatalf("write sigpipe probe: %v", err)
			}

			openDir := filepath.Join(workBase, "open")
			closedDirectDir := filepath.Join(workBase, "closed-direct")
			closedRunnerDir := filepath.Join(workBase, "closed-runner")
			for _, d := range []string{openDir, closedDirectDir, closedRunnerDir} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatalf("mkdir %s: %v", d, err)
				}
			}

			// 1. 正向对照：读端保持打开时写成功并正常走到 exit 42。
			openOut, openErr := exec.Command(probeScript, "open", openDir).CombinedOutput()
			var openExit *exec.ExitError
			if !errors.As(openErr, &openExit) || openExit.ExitCode() != 42 {
				t.Fatalf("open-pipe positive control expected exit 42, got err=%v\noutput:\n%s", openErr, string(openOut))
			}

			// 2. 直跑已关闭读端：确定性触发内核 SIGPIPE（-13）。
			directOut, directErr := exec.Command(probeScript, "closed", closedDirectDir).CombinedOutput()
			assertExitedBySIGPIPE(t, directErr, string(directOut))

			// 3. 经 ns-run.sh 运行已关闭读端：返回 141（128+SIGPIPE）且外发 delta=0，绝不走到 exit 42。
			runCmd := exec.Command(scriptPath, probeScript, "closed", closedRunnerDir)
			runCmd.Env = filterEnv(os.Environ(), "NS_RUN_DEPTH", "NS_RUN_SESSION_DIR", "NS_RUN_ANCESTORS")
			runOut, runErr := runCmd.CombinedOutput()
			var runExit *exec.ExitError
			if !errors.As(runErr, &runExit) || runExit.ExitCode() != 141 {
				t.Fatalf("ns-run.sh execution expected SIGPIPE exit 141 (must not reach exit 42), got err=%v\noutput:\n%s", runErr, string(runOut))
			}
			if !strings.Contains(string(runOut), "LEAK-AFTER tx_packets=0 delta=0") {
				t.Fatalf("expected LEAK-AFTER delta=0 after SIGPIPE child exit, got:\n%s", string(runOut))
			}
		})

		t.Run("poll_handles_normal_fd_and_high_fd_when_rlimit_permits", func(t *testing.T) {
			// 独立于异常回收与清理断言，绝不修改宿主 RLIMIT_NOFILE：
			//   - 任何软上限下均验证普通 FD 的生产 poll 路径；
			//   - 当当前软上限本身 >= 1100 时，额外验证 FD 1050 触发 select.select ValueError 而生产 poll 正常观测。
			driver := `
import importlib.util, os, resource, select, sys

spec = importlib.util.spec_from_file_location("ns_run_sup", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
backend = mod.PosixProcessBackend()

# 1. 普通 FD（任意 RLIMIT_NOFILE 平台必跑）
r_norm, w_norm = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
try:
    poller = backend.make_poller(r_norm)
    os.write(w_norm, b"n")
    backend.poll(poller, 0.1)
    assert os.read(r_norm, 1) == b"n"
finally:
    os.close(r_norm)
    os.close(w_norm)

# 2. 若当前进程软上限已 >= 1100（不修改任何 rlimit），对照验证高编号 FD 1050。
soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
if soft >= 1100:
    r0, w0 = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
    high_fd = 1050
    os.dup2(r0, high_fd)
    os.close(r0)
    try:
        try:
            select.select([high_fd], [], [], 0)
            raise AssertionError("expected select.select to fail on FD >= 1024")
        except ValueError:
            pass
        poller = backend.make_poller(high_fd)
        os.write(w0, b"x")
        backend.poll(poller, 0.1)
        assert os.read(high_fd, 1) == b"x"
    finally:
        os.close(high_fd)
        os.close(w0)
print("POLL_OK")
`
			cmd := exec.Command("/usr/bin/python3", "-I", "-c", driver, supPath)
			out, runErr := cmd.CombinedOutput()
			if runErr != nil || !strings.Contains(string(out), "POLL_OK") {
				t.Fatalf("poll verification failed: err=%v\noutput:\n%s", runErr, string(out))
			}
		})

		t.Run("exception_reap_unifies_echild_for_second_wave_and_checks_children_enum", func(t *testing.T) {
			// 完全不依赖 RLIMIT_NOFILE；纯假时钟与假作业树验证：
			//   1) 等待循环异常后，第一代忽略 TERM，在 SIGKILL 退出时将第二代重挂载给收割器；
			//      统一回收循环必须继续重新枚举所有权、向第二代发 SIGKILL 并一直等待到 ECHILD 才抛出原异常；
			//   2) 子进程枚举能力不可用时，启动任何负载前明确失败（绝不调用 spawn，也不把读取失败当作空列表）。
			driver := `
import builtins, errno, importlib.util, signal, sys

def load_mod(p):
    spec = importlib.util.spec_from_file_location("ns_run_sup", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

# Case A: 等待循环异常 + 第一代异步收到 SIGKILL 后退出并移交第二代后代 -> 统一回收到 ECHILD，不遗留任何任务，保留原异常。
mod = load_mod(sys.argv[1])
class SecondWaveExceptionBackend:
    def __init__(self):
        self.calls = []
        self.now = 0.0
        self.live = {600: 600}
        self.pending_kill = set()
        self.zombies = []
        self.second_wave_spawned = False
        self.saw_echild = False

    def get_my_pgid(self): return 10
    def getpgid(self, pid):
        if pid not in self.live:
            raise ProcessLookupError(pid)
        return self.live[pid]
    def _record_signal(self, pid, sig):
        if pid in self.live and sig == signal.SIGKILL:
            # 模拟内核异步退出：发 SIGKILL 当下尚未退出，在下一轮 sleep 推进后才退出并把第二代移交给收割器。
            self.pending_kill.add(pid)
    def kill(self, pid, sig):
        self.calls.append(("kill", pid, sig))
        self._record_signal(pid, sig)
    def killpg(self, pgid, sig):
        self.calls.append(("killpg", pgid, sig))
        targets = [p for p, pg in list(self.live.items()) if pg == pgid]
        if not targets:
            raise ProcessLookupError(pgid)
        for p in targets:
            self._record_signal(p, sig)
    def list_direct_children(self):
        return list(self.live.keys())
    def verify_children_enumeration(self):
        self.list_direct_children()
    def monotonic(self): return self.now
    def sleep(self, sec):
        self.now += sec
        for pid in list(self.pending_kill):
            self.pending_kill.discard(pid)
            if pid not in self.live:
                continue
            del self.live[pid]
            self.zombies.append((pid, signal.SIGKILL))
            if pid == 600 and not self.second_wave_spawned:
                self.second_wave_spawned = True
                self.live[601] = 601
    def make_poller(self, fd): return object()
    def poll(self, poller, timeout_sec):
        raise RuntimeError("injected wait failure")
    def spawn(self, cmd, env, quiet_io): return 600
    def waitpid_nohang(self):
        if self.zombies:
            return self.zombies.pop(0)
        if not self.live:
            self.saw_echild = True
            raise ChildProcessError()
        return (0, 0)

mod.sig_r = 99
fb = SecondWaveExceptionBackend()
try:
    mod.supervise_one(["true"], {}, 2.0, "", "", 1000, backend=fb, deeper_check=lambda: "none", wakeup_drain=lambda: False)
    raise AssertionError("expected injected RuntimeError")
except RuntimeError as exc:
    assert "injected wait failure" in str(exc), f"wrong exception: {exc}"

assert fb.saw_echild is True, "exception reap returned before ECHILD"
assert fb.live == {}, f"leftover live tasks after exception reap: {fb.live}"
assert ("killpg", 600, signal.SIGTERM) in fb.calls
assert ("killpg", 600, signal.SIGKILL) in fb.calls
assert ("killpg", 601, signal.SIGKILL) in fb.calls, f"second-wave task 601 not killed: {fb.calls}"
after_600_kill = fb.calls[fb.calls.index(("killpg", 600, signal.SIGKILL)) + 1:]
for kind, target, sig in after_600_kill:
    assert target != 600, f"stale leader 600 signaled after reap: {fb.calls}"

# Case B: 子进程枚举能力不可用时，启动前明确失败（绝不调用 spawn），且 PosixProcessBackend 绝不把读取失败静默当作空列表。
mod2 = load_mod(sys.argv[1])
class BrokenEnumBackend(SecondWaveExceptionBackend):
    def __init__(self):
        super().__init__()
        self.spawn_called = False
    def list_direct_children(self):
        raise OSError(errno.ENOENT, "proc children unavailable")
    def spawn(self, cmd, env, quiet_io):
        self.spawn_called = True
        return 700

bb = BrokenEnumBackend()
try:
    mod2.supervise_one(["true"], {}, 2.0, "", "", 1000, backend=bb, deeper_check=lambda: "none", wakeup_drain=lambda: False)
    raise AssertionError("expected OSError/RuntimeError when children enumeration unavailable")
except OSError:
    pass
assert bb.spawn_called is False, "workload must not be spawned when children enumeration is unavailable"

pb = mod2.PosixProcessBackend()
real_open = builtins.open
def failing_children_open(path, *args, **kwargs):
    if isinstance(path, str) and path.endswith("/children"):
        raise PermissionError(errno.EACCES, "cannot read children", path)
    return real_open(path, *args, **kwargs)
builtins.open = failing_children_open
try:
    try:
        pb.list_direct_children()
        raise AssertionError("list_direct_children silently swallowed OSError")
    except PermissionError:
        pass
    try:
        pb.verify_children_enumeration()
        raise AssertionError("verify_children_enumeration silently swallowed OSError")
    except RuntimeError as exc:
        assert "kernel child enumeration unavailable" in str(exc)
finally:
    builtins.open = real_open

# Case C: 启动前预检通过并启动工作后，等待出错进入强制收尾且第一次枚举遭遇可恢复 OSError ->
#         不替换原 RuntimeError，仍向已知未回收组长 600 发信号，枚举恢复后补齐所有权并回收到 ECHILD（含第二代 601）。
mod3 = load_mod(sys.argv[1])
mod3.sig_r = 99
class TransientRecoveryEnumBackend(SecondWaveExceptionBackend):
    def __init__(self):
        super().__init__()
        self.enum_calls = 0
        self.recovery_fail_left = 1
        self.sleep_steps = 0
    def list_direct_children(self):
        self.enum_calls += 1
        # 第 1 次为启动前预检（成功）；第 2 次位于强制收尾首轮（抛出一次可恢复 OSError），后续恢复正常。
        if self.enum_calls >= 2 and self.recovery_fail_left > 0:
            self.recovery_fail_left -= 1
            raise OSError(errno.EMFILE, "transient children enum failure")
        return super().list_direct_children()
    def sleep(self, sec):
        self.sleep_steps += 1
        assert self.sleep_steps < 200, "step budget exceeded"
        super().sleep(sec)

tb = TransientRecoveryEnumBackend()
try:
    mod3.supervise_one(["true"], {}, 2.0, "", "", 1000, backend=tb, deeper_check=lambda: ("none", set()), wakeup_drain=lambda: False)
    raise AssertionError("expected original RuntimeError")
except RuntimeError as exc:
    assert "injected wait failure" in str(exc), f"original error replaced: {exc}"
assert tb.saw_echild is True and tb.live == {}, f"recovery with transient enum error left tasks: saw_echild={tb.saw_echild} live={tb.live}"
assert tb.calls.count(("killpg", 600, signal.SIGTERM)) == 1, f"expected single TERM to unreaped leader 600: {tb.calls}"
assert ("killpg", 600, signal.SIGKILL) in tb.calls and ("killpg", 601, signal.SIGKILL) in tb.calls, f"expected KILL of both waves: {tb.calls}"

# Case D: 预检返回前收到取消信号 -> 绝不调用 spawn，直接返回 128 + SIGTERM。
mod4 = load_mod(sys.argv[1])
class CancelDuringPrecheckBackend(SecondWaveExceptionBackend):
    def __init__(self):
        super().__init__()
        self.spawn_called = False
    def verify_children_enumeration(self):
        mod4.cancel_sig = signal.SIGTERM
    def spawn(self, cmd, env, quiet_io):
        self.spawn_called = True
        return 800

cb = CancelDuringPrecheckBackend()
rc_pre = mod4.supervise_one(["true"], {}, 2.0, "", "", 1000, backend=cb, deeper_check=lambda: ("none", set()), wakeup_drain=lambda: False)
assert rc_pre == 128 + signal.SIGTERM and cb.spawn_called is False, f"cancel during precheck still spawned: rc={rc_pre}, spawn_called={cb.spawn_called}"

print("EXCEPTION_REAP_AND_ENUM_OK")
`
			cmd := exec.Command("/usr/bin/python3", "-I", "-c", driver, supPath)
			out, runErr := cmd.CombinedOutput()
			if runErr != nil || !strings.Contains(string(out), "EXCEPTION_REAP_AND_ENUM_OK") {
				t.Fatalf("exception reap / children enum test failed: err=%v\noutput:\n%s", runErr, string(out))
			}
		})

		t.Run("cleanup_cancel_outcome_decided_after_cleanup", func(t *testing.T) {
			// 完全不依赖 RLIMIT_NOFILE：清理期间新到达取消信号时，finalize_outcome 在清理完成后返回 cancel 而非先前成功；泄漏仍返回 exit 1。
			driver := `
import importlib.util, signal, sys

spec = importlib.util.spec_from_file_location("ns_run_sup", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

cleaned = []
def cancel_during_cleanup():
    cleaned.append("ran")
    mod.cancel_sig = signal.SIGTERM

assert mod.finalize_outcome(0, False, cancel_during_cleanup, wakeup_drain=lambda: False) == ("cancel", 128 + signal.SIGTERM)
assert cleaned == ["ran"]
assert mod.finalize_outcome(0, True, lambda: None, wakeup_drain=lambda: False) == ("exit", 1)
print("CLEANUP_CANCEL_OK")
`
			cmd := exec.Command("/usr/bin/python3", "-I", "-c", driver, supPath)
			out, runErr := cmd.CombinedOutput()
			if runErr != nil || !strings.Contains(string(out), "CLEANUP_CANCEL_OK") {
				t.Fatalf("cleanup cancel outcome test failed: err=%v\noutput:\n%s", runErr, string(out))
			}
		})
	})
}

// writeExtractedSupervisorPy 从真实的 tools/ns-run.sh 中提取 SUPERVISOR_PY 源码写入临时文件，
// 供测试在隔离模式（python3 -I）下直接验证生产监督器实现而不复制脚本逻辑。
func writeExtractedSupervisorPy(t *testing.T, scriptPath string) string {
	t.Helper()
	raw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read ns-run.sh: %v", err)
	}
	const startMarker = "read -r -d '' SUPERVISOR_PY <<'__NS_RUN_SUPERVISOR_PY__' || true\n"
	const endMarker = "\n__NS_RUN_SUPERVISOR_PY__\n"
	s := string(raw)
	i := strings.Index(s, startMarker)
	if i < 0 {
		t.Fatalf("missing SUPERVISOR_PY start marker in %s", scriptPath)
	}
	rest := s[i+len(startMarker):]
	j := strings.Index(rest, endMarker)
	if j < 0 {
		t.Fatalf("missing SUPERVISOR_PY end marker in %s", scriptPath)
	}
	outPath := filepath.Join(t.TempDir(), "supervisor_under_test.py")
	if err := os.WriteFile(outPath, []byte(rest[:j]+"\n"), 0o600); err != nil {
		t.Fatalf("write extracted supervisor py: %v", err)
	}
	return outPath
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

func newTestStderrFile(t *testing.T, dir, name string) (*os.File, func() string) {
	t.Helper()
	p := filepath.Join(dir, name)
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create output file %s: %v", p, err)
	}
	readFn := func() string {
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			return ""
		}
		return string(raw)
	}
	return f, readFn
}

func waitBounded(waitCh <-chan error, timeout time.Duration) {
	select {
	case <-waitCh:
	case <-time.After(timeout):
	}
}

func drainLinesBounded(linesCh <-chan string, timeout time.Duration) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case _, ok := <-linesCh:
			if !ok {
				return
			}
		case <-timer.C:
			return
		}
	}
}
