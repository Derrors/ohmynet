package bridge

import (
	"os"
	"testing"

	"github.com/Derrors/ohmynet/internal/testutil/netxguard"
)

func TestMain(m *testing.M) {
	os.Exit(netxguard.RunWithLoopbackDialGuardForTest(m, "internal/proxy/bridge"))
}
