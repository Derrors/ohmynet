package planstore

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestPlanStoreTTLScopeByteCapAndActorCheck(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	st := New[string](Config[string]{
		TTL:           5 * time.Minute,
		MaxEntries:    4,
		MaxPerScope:   2,
		MaxTotalBytes: 20,
		SizeFunc:      func(v string) int64 { return int64(len(v)) },
		Now:           func() time.Time { return now },
	})

	st.Put("p1", "inst1", "admin1", "123456") // 6B
	now = now.Add(time.Second)
	st.Put("p2", "inst1", "admin1", "123456") // 6B
	now = now.Add(time.Second)
	// Per-scope cap=2 -> p1 evicted!
	st.Put("p3", "inst1", "admin1", "123456") // 6B
	if _, ok := st.Peek("p1"); ok {
		t.Fatal("expected p1 evicted by MaxPerScope=2")
	}
	if _, ok := st.Peek("p2"); !ok {
		t.Fatal("expected p2 retained")
	}

	// Byte cap=20 -> inserting 12B evicts oldest (p2) so total = 6+12 = 18 <= 20
	now = now.Add(time.Second)
	st.Put("p4", "inst2", "admin2", "123456789012")
	if _, ok := st.Peek("p2"); ok {
		t.Fatal("expected p2 evicted by MaxTotalBytes")
	}
	if st.TotalBytes() != 18 {
		t.Fatalf("expected TotalBytes=18, got %d", st.TotalBytes())
	}

	// Actor mismatch leaves entry intact
	if _, err := st.Consume("p3", "other-admin"); !errors.Is(err, ErrActorMismatch) {
		t.Fatalf("expected ErrActorMismatch, got %v", err)
	}
	if _, ok := st.Peek("p3"); !ok {
		t.Fatal("p3 must remain after ErrActorMismatch")
	}

	// ConsumeIf failing check leaves entry intact
	checkErr := errors.New("stale hash")
	if _, err := st.ConsumeIf("p3", "admin1", func(string) error { return checkErr }); !errors.Is(err, checkErr) {
		t.Fatalf("expected checkErr, got %v", err)
	}
	if _, ok := st.Peek("p3"); !ok {
		t.Fatal("p3 must remain after failed ConsumeIf")
	}

	// Single-use consume
	v, err := st.Consume("p3", "admin1")
	if err != nil || v != "123456" {
		t.Fatalf("consume p3: val=%q err=%v", v, err)
	}
	if _, err := st.Consume("p3", "admin1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second consume must return ErrNotFound, got %v", err)
	}

	// TTL expiry
	now = now.Add(6 * time.Minute)
	if _, err := st.Consume("p4", "admin2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired entry must return ErrNotFound, got %v", err)
	}
	if st.TotalBytes() != 0 {
		t.Fatalf("expected TotalBytes=0 after expiry, got %d", st.TotalBytes())
	}
}

func TestPlanStoreConcurrentSingleUseConsume(t *testing.T) {
	st := New[int](Config[int]{TTL: time.Minute})
	st.Put("only", "scope", "admin", 42)

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if v, err := st.Consume("only", "admin"); err == nil && v == 42 {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()

	if wins != 1 {
		t.Fatalf("expected exactly 1 concurrent consumer win, got %d", wins)
	}
}
