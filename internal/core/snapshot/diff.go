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

	ops := computeLinearDiff(linesA, linesB)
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

// computeLinearDiff 使用线性空间 Myers 分治算法（O((N+M)·D) 时间、O(N+M) 空间）计算最小编辑序列，
// 避免 O(N·M) 稠密 DP 矩阵在大配置文件（如 15k–25k 行 mihomo 配置）上导致数 GiB 内存溢出。
func computeLinearDiff(a, b []string) []diffLine {
	n, m := len(a), len(b)
	if n == 0 && m == 0 {
		return nil
	}

	// 将行字符串驻留为整数 ID，加速内层蛇形扫描并减少字符串逐字节比较开销。
	intern := make(map[string]int, n+m)
	idA := make([]int, n)
	idB := make([]int, m)
	nextID := 1
	for i, line := range a {
		id, ok := intern[line]
		if !ok {
			id = nextID
			nextID++
			intern[line] = id
		}
		idA[i] = id
	}
	for i, line := range b {
		id, ok := intern[line]
		if !ok {
			id = nextID
			nextID++
			intern[line] = id
		}
		idB[i] = id
	}

	out := make([]diffLine, 0, n+m)
	// 复用一对可伸缩的 1D 缓冲，避免递归层级重复分配大数组。
	maxD := (n + m + 1) / 2
	vf := make([]int, 2*maxD+4)
	vb := make([]int, 2*maxD+4)

	myersDivide(a, b, idA, idB, 0, n, 0, m, vf, vb, &out)
	return out
}

type middleSplit struct {
	// 左侧递归区间：[aStart, leftEndA) × [bStart, leftEndB)
	leftEndA int
	leftEndB int
	// 中间已确定的相等与单步编辑（按顺序直接输出，不进入递归）
	// 情形 1（前向命中）：先单步编辑 (leftEndA, leftEndB) -> (snakeStartA, snakeStartB)，再相等蛇形 -> (rightStartA, rightStartB)
	// 情形 2（后向命中）：先相等蛇形 (leftEndA, leftEndB) -> (editStartA, editStartB)，再单步编辑 -> (rightStartA, rightStartB)
	forwardHit  bool
	midStartA   int
	midStartB   int
	midEndA     int
	midEndB     int
	rightStartA int
	rightStartB int
}

func myersDivide(
	a, b []string,
	idA, idB []int,
	aStart, aEnd, bStart, bEnd int,
	vf, vb []int,
	out *[]diffLine,
) {
	// 1. 裁剪公共前缀。
	for aStart < aEnd && bStart < bEnd && idA[aStart] == idB[bStart] {
		*out = append(*out, diffLine{op: opEqual, text: a[aStart], oldN: aStart + 1, newN: bStart + 1})
		aStart++
		bStart++
	}

	// 2. 裁剪公共后缀（暂存起止位置，递归结束后追加）。
	suffix := 0
	for aStart < aEnd-suffix && bStart < bEnd-suffix && idA[aEnd-1-suffix] == idB[bEnd-1-suffix] {
		suffix++
	}
	subAEnd := aEnd - suffix
	subBEnd := bEnd - suffix

	n := subAEnd - aStart
	m := subBEnd - bStart

	switch {
	case n == 0:
		for j := bStart; j < subBEnd; j++ {
			*out = append(*out, diffLine{op: opInsert, text: b[j], newN: j + 1})
		}
	case m == 0:
		for i := aStart; i < subAEnd; i++ {
			*out = append(*out, diffLine{op: opDelete, text: a[i], oldN: i + 1})
		}
	default:
		sp := findMiddleSplit(idA[aStart:subAEnd], idB[bStart:subBEnd], vf, vb)

		myersDivide(a, b, idA, idB, aStart, aStart+sp.leftEndA, bStart, bStart+sp.leftEndB, vf, vb, out)

		if sp.forwardHit {
			// 先输出 1 步编辑，再输出相等蛇形。
			emitSingleEdit(a, b, aStart+sp.leftEndA, bStart+sp.leftEndB, aStart+sp.midStartA, bStart+sp.midStartB, out)
			emitEqualRun(a, aStart+sp.midStartA, bStart+sp.midStartB, sp.rightStartA-sp.midStartA, out)
		} else {
			// 先输出相等蛇形，再输出 1 步编辑。
			emitEqualRun(a, aStart+sp.leftEndA, bStart+sp.leftEndB, sp.midEndA-sp.leftEndA, out)
			emitSingleEdit(a, b, aStart+sp.midEndA, bStart+sp.midEndB, aStart+sp.rightStartA, bStart+sp.rightStartB, out)
		}

		myersDivide(a, b, idA, idB, aStart+sp.rightStartA, subAEnd, bStart+sp.rightStartB, subBEnd, vf, vb, out)
	}

	for k := 0; k < suffix; k++ {
		oldIdx := subAEnd + k
		newIdx := subBEnd + k
		*out = append(*out, diffLine{op: opEqual, text: a[oldIdx], oldN: oldIdx + 1, newN: newIdx + 1})
	}
}

func emitSingleEdit(a, b []string, x0, y0, x1, y1 int, out *[]diffLine) {
	if x1 > x0 {
		*out = append(*out, diffLine{op: opDelete, text: a[x0], oldN: x0 + 1})
	} else if y1 > y0 {
		*out = append(*out, diffLine{op: opInsert, text: b[y0], newN: y0 + 1})
	}
}

func emitEqualRun(a []string, x0, y0, length int, out *[]diffLine) {
	for k := 0; k < length; k++ {
		*out = append(*out, diffLine{op: opEqual, text: a[x0+k], oldN: x0 + k + 1, newN: y0 + k + 1})
	}
}

// findMiddleSplit 在 N>0, M>0 且首尾均不相等的子串上执行 Myers 双向线性空间搜索，
// 返回使左右子问题规模均严格缩减的中点分割。
func findMiddleSplit(a, b []int, vf, vb []int) middleSplit {
	n, m := len(a), len(b)
	delta := n - m
	odd := (delta & 1) != 0
	maxD := (n + m + 1) / 2
	offset := maxD + 1

	vf[offset+1] = 0
	vb[offset+1] = 0

	for d := 0; d <= maxD; d++ {
		// 前向搜索：沿对角线 k = x - y 推进。
		for k := -d; k <= d; k += 2 {
			var px, x int
			if k == -d || (k != d && vf[offset+k-1] < vf[offset+k+1]) {
				x = vf[offset+k+1]
				px = x
			} else {
				px = vf[offset+k-1]
				x = px + 1
			}
			y := x - k
			py := y
			if x == px {
				py = y - 1
			}
			x0, y0 := x, y
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			vf[offset+k] = x

			if odd {
				c := delta - k
				if c >= -(d-1) && c <= d-1 && x+vb[offset+c] >= n {
					return middleSplit{
						leftEndA:    px,
						leftEndB:    py,
						forwardHit:  true,
						midStartA:   x0,
						midStartB:   y0,
						rightStartA: x,
						rightStartB: y,
					}
				}
			}
		}

		// 后向搜索：沿逆向对角线 c = u - v = (n-x) - (m-y) = delta - k 推进。
		for c := -d; c <= d; c += 2 {
			var pu, u int
			if c == -d || (c != d && vb[offset+c-1] < vb[offset+c+1]) {
				u = vb[offset+c+1]
				pu = u
			} else {
				pu = vb[offset+c-1]
				u = pu + 1
			}
			v := u - c
			pv := v
			if u == pu {
				pv = v - 1
			}
			u0, v0 := u, v
			for u < n && v < m && a[n-1-u] == b[m-1-v] {
				u++
				v++
			}
			vb[offset+c] = u

			if !odd {
				k := delta - c
				if k >= -d && k <= d && vf[offset+k]+u >= n {
					return middleSplit{
						leftEndA:    n - u,
						leftEndB:    m - v,
						forwardHit:  false,
						midEndA:     n - u0,
						midEndB:     m - v0,
						rightStartA: n - pu,
						rightStartB: m - pv,
					}
				}
			}
		}
	}

	// 理论上不可达（d = maxD 必然命中），兜底安全退化为整段替换。
	return middleSplit{
		leftEndA:    0,
		leftEndB:    0,
		forwardHit:  true,
		midStartA:   1,
		midStartB:   0,
		rightStartA: 1,
		rightStartB: 0,
	}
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
