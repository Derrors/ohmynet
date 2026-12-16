package linkprobe

import (
	"os"
	"testing"

	"github.com/Derrors/ohmynet/internal/netx"
)

func TestMain(m *testing.M) {
	os.Exit(netx.RunWithLoopbackDialGuardForTest(m, "internal/netdiag/linkprobe"))
}
