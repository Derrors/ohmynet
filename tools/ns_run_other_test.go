//go:build !linux

package tools_test

import "testing"

func TestNSRunScript(t *testing.T) {
	t.Skip("tools/ns-run.sh requires Linux network namespaces")
}
