//go:build linux

package tools_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func signalSIGTERM(p *os.Process) error {
	return p.Signal(syscall.SIGTERM)
}

func pidExists(pid int) error {
	return syscall.Kill(pid, 0)
}

func isPIDGone(err error) bool {
	return errors.Is(err, syscall.ESRCH)
}

func killPID(pid int) {
	_ = syscall.Kill(pid, syscall.SIGKILL)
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
