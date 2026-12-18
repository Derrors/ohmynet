//go:build linux

package tools_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func signalSIGTERM(p *os.Process) error {
	return p.Signal(syscall.SIGTERM)
}

func signalSIGSTOP(p *os.Process) error {
	return p.Signal(syscall.SIGSTOP)
}

func signalSIGCONT(p *os.Process) error {
	return p.Signal(syscall.SIGCONT)
}

// readPIDState 读取 /proc/<pid>/stat 的单字节状态码；进程已不存在时返回 (0, false)。
func readPIDState(pid int) (byte, bool) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	s := string(raw)
	idx := strings.LastIndex(s, ") ")
	if idx < 0 || idx+2 >= len(s) {
		return 0, false
	}
	return s[idx+2], true
}

// isPIDActive 判断进程是否仍在执行工作（排除已回收不存在以及已停止的 Z/X 僵尸态）。
func isPIDActive(pid int) bool {
	state, ok := readPIDState(pid)
	if !ok {
		return false
	}
	return state != 'Z' && state != 'X'
}

func isPIDZombie(pid int) bool {
	state, ok := readPIDState(pid)
	return ok && state == 'Z'
}

func isNoChildError(err error) bool {
	return errors.Is(err, unix.ECHILD)
}

func isBrokenPipe(err error) bool {
	return errors.Is(err, syscall.EPIPE)
}

func createTestFIFO(path string) error {
	return unix.Mkfifo(path, 0o600)
}

func configurePTYControllingTerminal(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}
}

func setChildSubreaper() error {
	return unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
}

func waitSpecificPID(pid int) (exitedBySIGTERM bool, statusDesc string, err error) {
	var ws unix.WaitStatus
	for {
		_, err = unix.Wait4(pid, &ws, 0, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false, "", err
		}
		return ws.Signaled() && ws.Signal() == unix.SIGTERM,
			fmt.Sprintf("signaled=%v sig=%v exitCode=%d", ws.Signaled(), ws.Signal(), ws.ExitStatus()),
			nil
	}
}

func assertExitedBySIGTERM(t *testing.T, waitErr error, stderr string) {
	t.Helper()
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("expected ExitError for SIGTERM, got %v\nstderr:\n%s", waitErr, stderr)
	}
	ws, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok {
		t.Fatalf("unexpected WaitStatus type %T", exitErr.Sys())
	}
	if !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Fatalf("expected exit by SIGTERM, got signaled=%v sig=%v exitCode=%d\nstderr:\n%s",
			ws.Signaled(), ws.Signal(), ws.ExitStatus(), stderr)
	}
}

func assertExitedBySIGPIPE(t *testing.T, waitErr error, output string) {
	t.Helper()
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("expected ExitError for SIGPIPE, got %v\noutput:\n%s", waitErr, output)
	}
	ws, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok {
		t.Fatalf("unexpected WaitStatus type %T", exitErr.Sys())
	}
	if !ws.Signaled() || ws.Signal() != syscall.SIGPIPE {
		t.Fatalf("expected direct termination by SIGPIPE (-13), got signaled=%v sig=%v exitCode=%d\noutput:\n%s",
			ws.Signaled(), ws.Signal(), ws.ExitStatus(), output)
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
