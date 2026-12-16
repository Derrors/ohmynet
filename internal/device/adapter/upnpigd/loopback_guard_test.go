package upnpigd_test

import (
	"fmt"
	"os"
	"testing"

	"github.com/Derrors/ohmynet/internal/netx"
)

func TestMain(m *testing.M) {
	stats, restore := netx.InstallLoopbackOnlyDialGuardForTest()
	code := m.Run()
	restore()
	if stats.Count() != 0 {
		fmt.Fprintf(os.Stderr, "FAIL: internal/device/adapter/upnpigd tests attempted %d non-loopback outbound dial(s): %v\n", stats.Count(), stats.BlockedAddrs())
		os.Exit(1)
	}
	os.Exit(code)
}
