//go:build !linux

package tools_test

import (
	"errors"
	"os"
	"os/exec"
	"testing"
)

var errLinuxOnly = errors.New("ns-run.sh tests require Linux")

func signalSIGTERM(_ *os.Process) error { return errLinuxOnly }
func pidExists(_ int) error             { return errLinuxOnly }
func isPIDGone(_ error) bool            { return false }
func killPID(_ int)                     {}
func isBrokenPipe(_ error) bool         { return false }
func createTestFIFO(_ string) error     { return errLinuxOnly }
func configurePTYControllingTerminal(_ *exec.Cmd) {
}
func setChildSubreaper() error { return errLinuxOnly }
func waitSpecificPID(_ int) (bool, string, error) {
	return false, "", errLinuxOnly
}
func assertExitedBySIGTERM(t *testing.T, _ error, _ string) {
	t.Helper()
	t.Fatal(errLinuxOnly)
}
func openTestPTY() (*os.File, *os.File, error) {
	return nil, nil, errLinuxOnly
}
