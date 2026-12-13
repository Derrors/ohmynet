package auth

import (
	"fmt"
	"testing"
	"time"
)

func TestLoginLimiterBoundedMemoryAndPreservesLockedAccounts(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	lim := NewLoginLimiter(LimiterConfig{
		MaxAccountFailures: 2,
		MaxIPFailures:      3,
		MaxTrackedKeys:     32,
		FailureWindow:      10 * time.Minute,
		LockoutDuration:    10 * time.Minute,
		Now:                func() time.Time { return now },
	})

	// Lock a specific victim account/IP first.
	for i := 0; i < 2; i++ {
		ok, _ := lim.Acquire("victim@example.com", "192.0.2.1")
		if !ok {
			t.Fatalf("attempt %d should be allowed", i)
		}
	}
	if ok, _ := lim.Acquire("victim@example.com", "192.0.2.99"); ok {
		t.Fatal("victim account must be locked")
	}

	// Flood with 500 distinct random accounts & IPs.
	for i := 0; i < 500; i++ {
		now = now.Add(time.Millisecond)
		lim.Acquire(fmt.Sprintf("flood%d@example.com", i), fmt.Sprintf("198.51.100.%d", i%250))
	}

	lim.mu.Lock()
	accLen := len(lim.accounts)
	ipLen := len(lim.ips)
	lim.mu.Unlock()

	if accLen > 32 || ipLen > 32 {
		t.Fatalf("limiter maps exceeded MaxTrackedKeys=32: accounts=%d ips=%d", accLen, ipLen)
	}

	// Victim account MUST still be locked (eviction prefers unlocked flood entries over active lockouts!).
	if ok, _ := lim.Acquire("victim@example.com", "203.0.113.5"); ok {
		t.Fatal("flood must not evict actively locked victim account")
	}
}
