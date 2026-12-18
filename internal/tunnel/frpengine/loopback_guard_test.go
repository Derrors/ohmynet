package frpengine_test

import (
	"os"
	"testing"

	"github.com/Derrors/ohmynet/internal/testutil/netxguard"
)

func TestMain(m *testing.M) {
	os.Exit(netxguard.RunWithLoopbackDialGuardForTest(m, "internal/tunnel/frpengine"))
}
