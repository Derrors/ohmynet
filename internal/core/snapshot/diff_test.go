package snapshot

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func reconstructFromOps(t *testing.T, ops []diffLine) (oldLines, newLines []string) {
	t.Helper()
	lastOld, lastNew := 0, 0
	for _, dl := range ops {
		switch dl.op {
		case opEqual:
			if dl.oldN != lastOld+1 || dl.newN != lastNew+1 {
				t.Fatalf("non-monotonic equal line numbers: got (%d,%d) after (%d,%d)", dl.oldN, dl.newN, lastOld, lastNew)
			}
			lastOld, lastNew = dl.oldN, dl.newN
			oldLines = append(oldLines, dl.text)
			newLines = append(newLines, dl.text)
		case opDelete:
			if dl.oldN != lastOld+1 || dl.newN != 0 {
				t.Fatalf("bad delete line numbers: got (%d,%d) after old=%d", dl.oldN, dl.newN, lastOld)
			}
			lastOld = dl.oldN
			oldLines = append(oldLines, dl.text)
		case opInsert:
			if dl.newN != lastNew+1 || dl.oldN != 0 {
				t.Fatalf("bad insert line numbers: got (%d,%d) after new=%d", dl.oldN, dl.newN, lastNew)
			}
			lastNew = dl.newN
			newLines = append(newLines, dl.text)
		default:
			t.Fatalf("unexpected diff op: %q", dl.op)
		}
	}
	return oldLines, newLines
}

func TestComputeLinearDiffEdgeCasesAndProperty(t *testing.T) {
	cases := []struct {
		name string
		a, b []string
	}{
		{"both-empty", nil, nil},
		{"a-empty", nil, []string{"x", "y"}},
		{"b-empty", []string{"x", "y"}, nil},
		{"identical", []string{"a", "b", "c"}, []string{"a", "b", "c"}},
		{"single-replace", []string{"a"}, []string{"b"}},
		{"all-disjoint-odd", []string{"a", "b", "c"}, []string{"x", "y"}},
		{"all-disjoint-even", []string{"a", "b"}, []string{"x", "y"}},
		{"top-and-bottom-edits", []string{"1", "2", "3", "4", "5", "6"}, []string{"1b", "2", "3", "4", "5", "6b"}},
		{"repeated-lines", []string{"a", "b", "a", "b", "a"}, []string{"b", "a", "b", "c", "a"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ops := computeLinearDiff(tc.a, tc.b)
			gotA, gotB := reconstructFromOps(t, ops)
			if strings.Join(gotA, "\n") != strings.Join(tc.a, "\n") {
				t.Fatalf("old reconstruction mismatch: got %v want %v", gotA, tc.a)
			}
			if strings.Join(gotB, "\n") != strings.Join(tc.b, "\n") {
				t.Fatalf("new reconstruction mismatch: got %v want %v", gotB, tc.b)
			}
		})
	}

	// Randomized property fuzz across 1000 pairs of varying sizes & alphabets,
	// verifying exact reconstruction AND optimal minimum edit distance against reference DP.
	rng := rand.New(rand.NewSource(42))
	alphabet := []string{"A", "B", "C", "D", "E"}
	for trial := 0; trial < 1000; trial++ {
		n := rng.Intn(35)
		m := rng.Intn(35)
		a := make([]string, n)
		b := make([]string, m)
		for i := range a {
			a[i] = alphabet[rng.Intn(len(alphabet))]
		}
		for j := range b {
			b[j] = alphabet[rng.Intn(len(alphabet))]
		}
		ops := computeLinearDiff(a, b)
		gotA, gotB := reconstructFromOps(t, ops)
		if strings.Join(gotA, ",") != strings.Join(a, ",") || strings.Join(gotB, ",") != strings.Join(b, ",") {
			t.Fatalf("trial %d mismatch: a=%v b=%v", trial, a, b)
		}
		gotEdits := 0
		for _, dl := range ops {
			if dl.op != opEqual {
				gotEdits++
			}
		}
		wantEdits := refEditDistance(a, b)
		if gotEdits != wantEdits {
			t.Fatalf("trial %d non-minimal edit script: got %d edits, want %d (a=%v b=%v)", trial, gotEdits, wantEdits, a, b)
		}
	}
}

func refEditDistance(a, b []string) int {
	n, m := len(a), len(b)
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	return n + m - 2*dp[0][0]
}

func TestUnifiedDiffLargeConfigTopAndBottomEditsNoOOM(t *testing.T) {
	// 25,000-line config with changes near top (line 5) AND near bottom (line 24,995).
	// Old dense O(N*M) DP matrix would try to allocate 25,000 * 25,000 * 8 = ~5 GiB and OOM!
	const lines = 25000
	var sbA, sbB strings.Builder
	for i := 1; i <= lines; i++ {
		lineA := fmt.Sprintf("  - DOMAIN,host-%d.example.com,DIRECT\n", i)
		lineB := lineA
		if i == 5 {
			lineB = "  - DOMAIN,host-5-updated.example.com,PROXY\n"
		}
		if i == lines-5 {
			lineB = fmt.Sprintf("  - DOMAIN,host-%d-updated.example.com,PROXY\n", i)
		}
		sbA.WriteString(lineA)
		sbB.WriteString(lineB)
	}

	diff := UnifiedDiff("a/config.yaml", sbA.String(), "b/config.yaml", sbB.String())
	if !strings.Contains(diff, "-  - DOMAIN,host-5.example.com,DIRECT") ||
		!strings.Contains(diff, "+  - DOMAIN,host-5-updated.example.com,PROXY") ||
		!strings.Contains(diff, fmt.Sprintf("-  - DOMAIN,host-%d.example.com,DIRECT", lines-5)) ||
		!strings.Contains(diff, fmt.Sprintf("+  - DOMAIN,host-%d-updated.example.com,PROXY", lines-5)) {
		t.Fatalf("unexpected diff output:\n%s", diff)
	}
	if strings.Count(diff, "@@ ") != 2 {
		t.Fatalf("expected exactly 2 unified diff hunks, got %d", strings.Count(diff, "@@ "))
	}
}
