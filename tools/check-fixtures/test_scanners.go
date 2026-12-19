package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

// emitGoTestFileWithLimits 解析单个 *_test.go 中的字符串字面量与注释，按有界窗口逐个前向匹配并直接流式回调至 emit：
//   - 原始反引号字面量、多行字面量或含 XML/HTML/JSON/HTTP 载荷的内联 fixture 使用与 testdata/ 相同的严格允许名单
//     （不接受 check-fixtures:ignore 整行豁免）；
//   - 其余单行字面量与注释采用单行测试向量策略，拦截非保留公网 IP、非 192.168.1.0/24 私网 IP 与真实厂商 MAC；
//   - 仅单行测试向量支持同行 `// check-fixtures:ignore` 显式豁免注释。
func emitGoTestFileWithLimits(path string, src []byte, lim scanLimits, emit func(Violation), onWindow func(int)) error {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return err
	}

	ignoredLines := make(map[int]bool)
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if strings.Contains(c.Text, "check-fixtures:ignore") {
				pos := fset.Position(c.Pos())
				ignoredLines[pos.Line] = true
			}
		}
	}

	for _, cg := range f.Comments {
		for _, c := range cg.List {
			startLine := fset.Position(c.Pos()).Line
			emitScanContentWithLimits(path, c.Text, startLine, policyTestVector, ignoredLines, lim, emit, onWindow)
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		val, uErr := strconv.Unquote(lit.Value)
		if uErr != nil || val == "" {
			return true
		}
		startLine := fset.Position(lit.Pos()).Line
		endLine := fset.Position(lit.End()).Line
		isFixture := isInlineFixtureLiteral(lit.Value, val)
		if !isFixture && ignoredLines[startLine] && startLine == endLine {
			return true
		}
		policy := policyTestVector
		var lineIgnores map[int]bool
		if isFixture {
			policy = policyStrictFixture
		} else {
			lineIgnores = ignoredLines
		}
		emitScanContentWithLimits(path, val, startLine, policy, lineIgnores, lim, emit, onWindow)
		return true
	})
	return nil
}

func isInlineFixtureLiteral(rawToken, unquoted string) bool {
	if strings.HasPrefix(rawToken, "`") {
		return true
	}
	if strings.Contains(unquoted, "\n") {
		return true
	}
	if (strings.Contains(unquoted, "<") && strings.Contains(unquoted, ">")) ||
		(strings.Contains(unquoted, "{") && strings.Contains(unquoted, "}")) ||
		strings.Contains(unquoted, "HTTP/1.") ||
		strings.Contains(unquoted, "Transfer_meaning(") {
		return true
	}
	return false
}

type tsSpan struct {
	text      string
	startLine int
	policy    scanPolicy
}

type tsTestLexer struct {
	src           string
	pos           int
	line          int
	prevSig       string
	braceStack    []bool
	ignoredLines  map[int]bool
	spans         []tsSpan
	codeBuf       strings.Builder
	codeStartLine int
}

func newTSTestLexer(src string) *tsTestLexer {
	return &tsTestLexer{
		src:           src,
		line:          1,
		codeStartLine: 1,
		ignoredLines:  make(map[int]bool),
	}
}

func (l *tsTestLexer) inObjectLiteral() bool {
	return len(l.braceStack) > 0 && l.braceStack[len(l.braceStack)-1]
}

func (l *tsTestLexer) flushCodeBuf() {
	if l.codeBuf.Len() == 0 {
		return
	}
	text := l.codeBuf.String()
	l.codeBuf.Reset()
	if strings.TrimSpace(text) != "" {
		l.spans = append(l.spans, tsSpan{text: text, startLine: l.codeStartLine, policy: policyStrictFixture})
	}
}

func isTSIdentChar(b byte) bool {
	return isASCIILetter(b) || isASCIIDigit(b) || b == '_' || b == '$'
}

func canPrecedeTSObjectBrace(tok string) bool {
	switch tok {
	case "", "(", "[", "{", ",", "=", ":", "?", "return", "yield", "await", "case", "&&", "||", "??":
		return true
	}
	return false
}

func canPrecedeTSRegex(tok string) bool {
	switch tok {
	case "", "(", "[", "{", ",", "=", ":", ";", "!", "&", "|", "?", "+", "-", "*", "%", "^", "~", "<", ">",
		"return", "case", "typeof", "void", "delete", "in", "instanceof", "of", "=>", "&&", "||", "??":
		return true
	}
	return false
}

func (l *tsTestLexer) scanLineComment() {
	l.flushCodeBuf()
	start := l.pos
	startLine := l.line
	l.pos += 2
	for l.pos < len(l.src) && l.src[l.pos] != '\n' {
		l.pos++
	}
	comment := l.src[start:l.pos]
	if strings.Contains(comment, "check-fixtures:ignore") {
		l.ignoredLines[startLine] = true
	}
	l.spans = append(l.spans, tsSpan{text: comment, startLine: startLine, policy: policyTestVector})
}

func (l *tsTestLexer) scanBlockComment() {
	l.flushCodeBuf()
	start := l.pos
	startLine := l.line
	l.pos += 2
	for l.pos < len(l.src) {
		if l.src[l.pos] == '*' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '/' {
			l.pos += 2
			break
		}
		if l.src[l.pos] == '\n' {
			l.line++
		}
		l.pos++
	}
	comment := l.src[start:l.pos]
	if strings.Contains(comment, "check-fixtures:ignore") {
		for ln := startLine; ln <= l.line; ln++ {
			l.ignoredLines[ln] = true
		}
	}
	l.spans = append(l.spans, tsSpan{text: comment, startLine: startLine, policy: policyTestVector})
}

func (l *tsTestLexer) scanQuotedString(quote byte) {
	l.flushCodeBuf()
	startLine := l.line
	l.pos++
	var sb strings.Builder
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		if ch == '\\' && l.pos+1 < len(l.src) {
			next := l.src[l.pos+1]
			switch next {
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			default:
				sb.WriteByte(next)
			}
			if next == '\n' {
				l.line++
			}
			l.pos += 2
			continue
		}
		if ch == quote {
			l.pos++
			break
		}
		if ch == '\n' {
			l.line++
		}
		sb.WriteByte(ch)
		l.pos++
	}
	val := sb.String()
	policy := policyTestVector
	if l.inObjectLiteral() || isInlineFixtureLiteral(string(quote), val) {
		policy = policyStrictFixture
	}
	l.spans = append(l.spans, tsSpan{text: val, startLine: startLine, policy: policy})
	l.prevSig = "STR"
}

func (l *tsTestLexer) scanTemplateLiteral() {
	l.flushCodeBuf()
	startLine := l.line
	l.pos++
	var sb strings.Builder
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		if ch == '\\' && l.pos+1 < len(l.src) {
			next := l.src[l.pos+1]
			if next == '\n' {
				l.line++
			}
			sb.WriteByte(next)
			l.pos += 2
			continue
		}
		if ch == '`' {
			l.pos++
			break
		}
		if ch == '\n' {
			l.line++
		}
		sb.WriteByte(ch)
		l.pos++
	}
	l.spans = append(l.spans, tsSpan{text: sb.String(), startLine: startLine, policy: policyStrictFixture})
	l.prevSig = "STR"
}

func (l *tsTestLexer) scanRegexLiteral() {
	l.flushCodeBuf()
	startLine := l.line
	start := l.pos
	l.pos++
	inClass := false
	closed := false
	for l.pos < len(l.src) && l.src[l.pos] != '\n' {
		ch := l.src[l.pos]
		if ch == '\\' && l.pos+1 < len(l.src) && l.src[l.pos+1] != '\n' {
			l.pos += 2
			continue
		}
		if ch == '[' {
			inClass = true
		} else if ch == ']' {
			inClass = false
		} else if ch == '/' && !inClass {
			l.pos++
			for l.pos < len(l.src) && isASCIILetter(l.src[l.pos]) {
				l.pos++
			}
			closed = true
			break
		}
		l.pos++
	}
	if closed {
		l.spans = append(l.spans, tsSpan{text: l.src[start:l.pos], startLine: startLine, policy: policyTestVector})
		l.prevSig = "REGEX"
		return
	}
	l.pos = start + 1
	l.prevSig = "/"
}

func (l *tsTestLexer) scanCodeToken(c byte) {
	if l.codeBuf.Len() == 0 {
		l.codeStartLine = l.line
	}
	l.codeBuf.WriteByte(c)

	n := len(l.src)
	switch {
	case c == '\n':
		l.line++
		l.pos++
	case c == ' ' || c == '\t' || c == '\r':
		l.pos++
	case c == '{':
		l.braceStack = append(l.braceStack, canPrecedeTSObjectBrace(l.prevSig))
		l.prevSig = "{"
		l.pos++
	case c == '}':
		if len(l.braceStack) > 0 {
			l.braceStack = l.braceStack[:len(l.braceStack)-1]
		}
		l.prevSig = "}"
		l.pos++
	case c == '=' && l.pos+1 < n && l.src[l.pos+1] == '>':
		l.codeBuf.WriteByte('>')
		l.prevSig = "=>"
		l.pos += 2
	case (c == '&' && l.pos+1 < n && l.src[l.pos+1] == '&') ||
		(c == '|' && l.pos+1 < n && l.src[l.pos+1] == '|') ||
		(c == '?' && l.pos+1 < n && l.src[l.pos+1] == '?'):
		l.codeBuf.WriteByte(l.src[l.pos+1])
		l.prevSig = l.src[l.pos : l.pos+2]
		l.pos += 2
	case isASCIILetter(c) || c == '_' || c == '$':
		start := l.pos
		l.pos++
		for l.pos < n && isTSIdentChar(l.src[l.pos]) {
			l.codeBuf.WriteByte(l.src[l.pos])
			l.pos++
		}
		l.prevSig = l.src[start:l.pos]
	default:
		l.prevSig = string(c)
		l.pos++
	}
}

// emitTSTestFileWithLimits 扫描前端 *.test.ts / *.test.tsx 测试文件，按有界窗口逐个前向匹配并直接流式回调至 emit：
//   - 模板字面量、多行字符串、结构化载荷字面量、对象字面量（如 mock 响应对象）内的值以及非字符串/JSX 文本
//     执行最严格的 policyStrictFixture 策略（不接受整行 check-fixtures:ignore 豁免）；
//   - 对象字面量之外的单行字符串测试向量与注释执行 policyTestVector 策略，支持同行 `check-fixtures:ignore`。
func emitTSTestFileWithLimits(path string, src []byte, lim scanLimits, emit func(Violation), onWindow func(int)) {
	l := newTSTestLexer(string(src))
	n := len(l.src)
	for l.pos < n {
		c := l.src[l.pos]
		switch {
		case c == '/' && l.pos+1 < n && l.src[l.pos+1] == '/':
			l.scanLineComment()
		case c == '/' && l.pos+1 < n && l.src[l.pos+1] == '*':
			l.scanBlockComment()
		case c == '\'' || c == '"':
			l.scanQuotedString(c)
		case c == '`':
			l.scanTemplateLiteral()
		case c == '/' && canPrecedeTSRegex(l.prevSig):
			l.scanRegexLiteral()
		default:
			l.scanCodeToken(c)
		}
	}
	l.flushCodeBuf()

	for _, sp := range l.spans {
		var lineIgnores map[int]bool
		if sp.policy == policyTestVector {
			lineIgnores = l.ignoredLines
		}
		emitScanContentWithLimits(path, sp.text, sp.startLine, sp.policy, lineIgnores, lim, emit, onWindow)
	}
}
