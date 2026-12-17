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
}
