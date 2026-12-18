package main

import (
	"os"
	"testing"

	"github.com/Derrors/ohmynet/internal/testutil/netxguard"
)

func TestMain(m *testing.M) {
	os.Exit(netxguard.RunWithLoopbackDialGuardForTest(m, "tools/mock-mihomo"))
}
