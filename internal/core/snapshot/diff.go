package snapshot

import (
	"fmt"
	"strings"
)

type diffOp byte

const (
	opEqual  diffOp = ' '
	opDelete diffOp = '-'
	opInsert diffOp = '+'
)

type diffLine struct {
	op   diffOp
	text string
	oldN int // 1-based line number in a (0 if insert)
	newN int // 1-based line number in b (0 if delete)
}

const defaultDiffContext = 3

// UnifiedDiff 生成两段文本的标准统一 diff（Unified Diff）文本；内容完全相同时返回空字符串。
func UnifiedDiff(labelA, textA, labelB, textB string) string {
	if textA == textB {
		return ""
	}

	linesA := splitLines(textA)
	linesB := splitLines(textB)

	ops := computeLCSDiff(linesA, linesB)
	hunks := buildHunks(ops, defaultDiffContext)
	if len(hunks) == 0 {
		return ""
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n", labelA)
	fmt.Fprintf(&sb, "+++ %s\n", labelB)

	for _, h := range hunks {
		fmt.Fprintf(&sb, "@@ -%s +%s @@\n",
			formatRange(h.oldStart, h.oldCount),
			formatRange(h.newStart, h.newCount),
		)
		for _, dl := range h.lines {
			sb.WriteByte(byte(dl.op))
			sb.WriteString(dl.text)
			sb.WriteByte('\n')
		}
	}

	return sb.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

// computeLCSDiff 使用基于最长公共子序列（LCS）的算法计算逐行编辑序列。
func computeLCSDiff(a, b []string) []diffLine {
	n, m := len(a), len(b)
	// 先裁剪相同的公共前缀与公共后缀，显著减小大配置文件的 DP 矩阵规模。
	prefix := 0
	for prefix < n && prefix < m && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < n-prefix && suffix < m-prefix && a[n-1-suffix] == b[m-1-suffix] {
		suffix++
	}

	midA := a[prefix : n-suffix]
	midB := b[prefix : m-suffix]
	mn, mm := len(midA), len(midB)

	dp := make([][]int, mn+1)
	for i := range dp {
		dp[i] = make([]int, mm+1)
	}
	for i := mn - 1; i >= 0; i-- {
		for j := mm - 1; j >= 0; j-- {
			if midA[i] == midB[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	result := make([]diffLine, 0, n+m)
	for i := 0; i < prefix; i++ {
		result = append(result, diffLine{op: opEqual, text: a[i], oldN: i + 1, newN: i + 1})
	}

	i, j := 0, 0
	for i < mn && j < mm {
		if midA[i] == midB[j] {
			result = append(result, diffLine{op: opEqual, text: midA[i], oldN: prefix + i + 1, newN: prefix + j + 1})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			result = append(result, diffLine{op: opDelete, text: midA[i], oldN: prefix + i + 1})
			i++
		} else {
			result = append(result, diffLine{op: opInsert, text: midB[j], newN: prefix + j + 1})
			j++
		}
	}
	for ; i < mn; i++ {
		result = append(result, diffLine{op: opDelete, text: midA[i], oldN: prefix + i + 1})
	}
	for ; j < mm; j++ {
		result = append(result, diffLine{op: opInsert, text: midB[j], newN: prefix + j + 1})
	}

	for k := 0; k < suffix; k++ {
		oldIdx := n - suffix + k
		newIdx := m - suffix + k
		result = append(result, diffLine{op: opEqual, text: a[oldIdx], oldN: oldIdx + 1, newN: newIdx + 1})
	}
	return result
}

type hunk struct {
	oldStart int
	oldCount int
	newStart int
	newCount int
	lines    []diffLine
}

func buildHunks(ops []diffLine, contextLines int) []hunk {
	type span struct{ start, end int }
	var changes []span

	for i := 0; i < len(ops); i++ {
		if ops[i].op == opEqual {
			continue
		}
		s := i - contextLines
		if s < 0 {
			s = 0
		}
		e := i + 1 + contextLines
		if e > len(ops) {
			e = len(ops)
		}
		if len(changes) > 0 && s <= changes[len(changes)-1].end {
			if e > changes[len(changes)-1].end {
				changes[len(changes)-1].end = e
			}
		} else {
			changes = append(changes, span{start: s, end: e})
		}
	}

	hunks := make([]hunk, 0, len(changes))
	for _, sp := range changes {
		slice := ops[sp.start:sp.end]
		var oldStart, oldCount, newStart, newCount int
		for _, dl := range slice {
			if dl.op != opInsert {
				if oldStart == 0 {
					oldStart = dl.oldN
				}
				oldCount++
			}
			if dl.op != opDelete {
				if newStart == 0 {
					newStart = dl.newN
				}
				newCount++
			}
		}
		if oldCount == 0 {
			oldStart = precedingOldLine(ops, sp.start)
		}
		if newCount == 0 {
			newStart = precedingNewLine(ops, sp.start)
		}
		hunks = append(hunks, hunk{
			oldStart: oldStart,
			oldCount: oldCount,
			newStart: newStart,
			newCount: newCount,
			lines:    slice,
		})
	}
	return hunks
}

func precedingOldLine(ops []diffLine, idx int) int {
	for i := idx - 1; i >= 0; i-- {
		if ops[i].oldN > 0 {
			return ops[i].oldN
		}
	}
	return 0
}

func precedingNewLine(ops []diffLine, idx int) int {
	for i := idx - 1; i >= 0; i-- {
		if ops[i].newN > 0 {
			return ops[i].newN
		}
	}
	return 0
}

func formatRange(start, count int) string {
	if count == 1 {
		return fmt.Sprintf("%d", start)
	}
	return fmt.Sprintf("%d,%d", start, count)
}
