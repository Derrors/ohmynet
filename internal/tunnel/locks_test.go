package tunnel

import (
	"sync"
	"sync/atomic"
	"testing"
)

// TestServerLocksRefCountedCleanup verifies M3b review-2 §2 #2:
// lockServer serializes per-server callers and releases map entries once no holder/waiter remains.
func TestServerLocksRefCountedCleanup(t *testing.T) {
	s := &Service{}

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := s.lockServer("srv-1")
			defer unlock()
			// Repeated unlock must be idempotent.
			defer unlock()

			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			inFlight.Add(-1)
		}()
	}
	wg.Wait()

	if maxInFlight.Load() != 1 {
		t.Fatalf("expected mutual exclusion (max inFlight=1), got %d", maxInFlight.Load())
	}
	if n := s.serverLockCount(); n != 0 {
		t.Fatalf("expected serverLocks map cleaned up to 0 entries after unlocks, got %d", n)
	}
}
