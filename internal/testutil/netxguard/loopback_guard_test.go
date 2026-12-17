package netxguard

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	os.Exit(RunWithLoopbackDialGuardForTest(m, "internal/testutil/netxguard"))
}
