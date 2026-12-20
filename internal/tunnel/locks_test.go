package tunnel

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unicode"
	"unicode/utf8"
)

// TestServerLocksRefCountedCleanup verifies:
// lockServer serializes per-server callers and releases map entries once no holder/waiter remains.
func TestServerLocksRefCountedCleanup(t *testing.T) {
	t.Parallel()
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

func TestTruncateErrPreservesUTF8AndStripsControlChars(t *testing.T) {
	t.Parallel()
	// 1. 超过 1800 个多字节中文字符时按 rune 安全截断，输出必须是合法 UTF-8 且不超过 1800 runes。
	longCN := strings.Repeat("错", 2000)
	gotLong := truncateErr(longCN)
	if !utf8.ValidString(gotLong) {
		t.Fatalf("truncated multi-byte UTF-8 string became invalid UTF-8")
	}
	if n := utf8.RuneCountInString(gotLong); n != 1800 {
		t.Fatalf("expected 1800 runes, got %d (bytes=%d)", n, len(gotLong))
	}

	// 2. 混合 ASCII 与多字节字符恰好跨越第 1800 字节边界时也不能截断半个字符。
	boundary := strings.Repeat("a", 1799) + "中" + "尾"
	gotBoundary := truncateErr(boundary)
	if !utf8.ValidString(gotBoundary) {
		t.Fatalf("boundary UTF-8 string became invalid UTF-8")
	}

	// 3. 远端控制字符（NUL、ESC ANSI 转义、BEL、DEL、CR/LF/TAB）必须被过滤或规范为空格。
	raw := "  auth failed:\x00 \x1b[31mred\x1b[0m\r\n\tsecond\x07line\x7f  "
	gotCtrl := truncateErr(raw)
	for _, r := range gotCtrl {
		if unicode.IsControl(r) {
			t.Fatalf("truncateErr kept control rune %U in %q", r, gotCtrl)
		}
	}
	if !strings.Contains(gotCtrl, "auth failed:") || !strings.Contains(gotCtrl, "secondline") {
		t.Fatalf("unexpected sanitized error text: %q", gotCtrl)
	}
}
