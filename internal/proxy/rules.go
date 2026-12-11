package proxy

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// ParsedRule 表示经 mihomo 语法校验并拆解后的单条规则。
type ParsedRule struct {
	Raw          string
	Type         string // 规范化大写规则类型（如 DOMAIN-SUFFIX、IP-CIDR、RULE-SET、MATCH）
	Payload      string // 规则匹配载荷（MATCH 为空）
	Policy       string // 引用的目标策略（组名、节点名或内置策略）
	Modifiers    []string
	RuleSetName  string // 仅当 Type == "RULE-SET" 时非空
}

// 合法的 mihomo 规则类型集合（§2、§4.2）。
var (
	// 单参数+策略的常规规则（Type,Payload,Policy[,modifiers...]）
	standardTwoArgRuleTypes = map[string]bool{
		"DOMAIN":             true,
		"DOMAIN-SUFFIX":      true,
		"DOMAIN-KEYWORD":     true,
		"DOMAIN-WILDCARD":    true,
		"DOMAIN-REGEX":       true,
		"GEOSITE":            true,
		"IP-CIDR":            true,
		"IP-CIDR6":           true,
		"IP-SUFFIX":          true,
		"IP-ASN":             true,
		"SRC-IP-CIDR":        true,
		"SRC-GEOIP":          true,
		"SRC-IP-ASN":         true,
		"SRC-PORT":           true,
		"DST-PORT":           true,
		"IN-PORT":            true,
		"IN-TYPE":            true,
		"IN-USER":            true,
		"IN-NAME":            true,
		"PROCESS-NAME":       true,
		"PROCESS-PATH":       true,
		"PROCESS-NAME-REGEX": true,
		"PROCESS-PATH-REGEX": true,
		"UID":                true,
		"NETWORK":            true,
		"DSCP":               true,
		"GEOIP":              true,
		"RULE-SET":           true,
		"SUB-RULE":           true,
	}

	// 允许的规则尾部修饰符。
	allowedRuleModifiers = map[string]bool{
		"no-resolve": true,
		"src":        true,
	}
)

// ParseAndValidateRule 按 mihomo 规则语法校验单条规则文本，返回解析出的类型、载荷与目标策略。
func ParseAndValidateRule(raw string) (*ParsedRule, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: rule text is empty", ErrCompileFailed)
	}
	if strings.ContainsAny(trimmed, "\r\n") {
		return nil, fmt.Errorf("%w: rule must be a single line", ErrCompileFailed)
	}

	parts := splitRuleCSV(trimmed)
	if len(parts) < 2 {
		return nil, fmt.Errorf("%w: invalid rule syntax %q (expected at least 2 comma-separated fields)", ErrCompileFailed, trimmed)
	}

	ruleType := strings.ToUpper(strings.TrimSpace(parts[0]))
	if ruleType == "" {
		return nil, fmt.Errorf("%w: rule missing type in %q", ErrCompileFailed, trimmed)
	}

	// 1. MATCH,<policy>
	if ruleType == "MATCH" {
		if len(parts) != 2 {
			return nil, fmt.Errorf("%w: MATCH rule must have exactly 2 fields: %q", ErrCompileFailed, trimmed)
		}
		policy := strings.TrimSpace(parts[1])
		if policy == "" {
			return nil, fmt.Errorf("%w: MATCH rule missing target policy: %q", ErrCompileFailed, trimmed)
		}
		return &ParsedRule{
			Raw:    trimmed,
			Type:   "MATCH",
			Policy: policy,
		}, nil
	}

	// 2. 逻辑组合规则：AND/OR/NOT,((...)),<policy>
	if ruleType == "AND" || ruleType == "OR" || ruleType == "NOT" {
		if len(parts) != 3 {
			return nil, fmt.Errorf("%w: logical rule %s must have 3 fields (TYPE,EXPR,POLICY): %q", ErrCompileFailed, ruleType, trimmed)
		}
		expr := strings.TrimSpace(parts[1])
		policy := strings.TrimSpace(parts[2])
		if expr == "" || !strings.HasPrefix(expr, "(") || !strings.HasSuffix(expr, ")") || !balancedParens(expr) {
			return nil, fmt.Errorf("%w: invalid logical rule expression %q", ErrCompileFailed, trimmed)
		}
		if policy == "" {
			return nil, fmt.Errorf("%w: logical rule missing target policy: %q", ErrCompileFailed, trimmed)
		}
		return &ParsedRule{
			Raw:     trimmed,
			Type:    ruleType,
			Payload: expr,
			Policy:  policy,
		}, nil
	}

	// 3. 常规规则：TYPE,PAYLOAD,POLICY[,no-resolve|src...]
	if !standardTwoArgRuleTypes[ruleType] {
		return nil, fmt.Errorf("%w: unsupported rule type %q in %q", ErrCompileFailed, ruleType, trimmed)
	}
	if len(parts) < 3 || len(parts) > 5 {
		return nil, fmt.Errorf("%w: rule %q has invalid field count (%d)", ErrCompileFailed, trimmed, len(parts))
	}
	payload := strings.TrimSpace(parts[1])
	policy := strings.TrimSpace(parts[2])
	if payload == "" {
		return nil, fmt.Errorf("%w: rule %q missing payload", ErrCompileFailed, trimmed)
	}
	if policy == "" {
		return nil, fmt.Errorf("%w: rule %q missing target policy", ErrCompileFailed, trimmed)
	}

	var modifiers []string
	for _, mod := range parts[3:] {
		m := strings.ToLower(strings.TrimSpace(mod))
		if !allowedRuleModifiers[m] {
			return nil, fmt.Errorf("%w: unknown rule modifier %q in %q", ErrCompileFailed, mod, trimmed)
		}
		modifiers = append(modifiers, m)
	}

	// 针对 IP-CIDR / IP-CIDR6 / SRC-IP-CIDR / 端口规则做基础载荷校验。
	switch ruleType {
	case "IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR":
		pfx, err := netip.ParsePrefix(payload)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid CIDR payload %q in rule %q", ErrCompileFailed, payload, trimmed)
		}
		if ruleType == "IP-CIDR6" && !pfx.Addr().Is6() {
			return nil, fmt.Errorf("%w: IP-CIDR6 requires IPv6 prefix in %q", ErrCompileFailed, trimmed)
		}
	case "SRC-PORT", "DST-PORT", "IN-PORT":
		if err := validatePortRulePayload(payload); err != nil {
			return nil, fmt.Errorf("%w: invalid port payload %q in rule %q: %v", ErrCompileFailed, payload, trimmed, err)
		}
	}

	out := &ParsedRule{
		Raw:       trimmed,
		Type:      ruleType,
		Payload:   payload,
		Policy:    policy,
		Modifiers: modifiers,
	}
	if ruleType == "RULE-SET" {
		out.RuleSetName = payload
	}
	return out, nil
}

// splitRuleCSV 按顶层逗号切分 mihomo 规则，括号内部（AND/OR/NOT 表达式）的逗号不切分。
func splitRuleCSV(s string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func balancedParens(s string) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '(' {
			depth++
		} else if s[i] == ')' {
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

func validatePortRulePayload(payload string) error {
	for _, seg := range strings.Split(payload, "/") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			return fmt.Errorf("empty port segment")
		}
		if loStr, hiStr, hasRange := strings.Cut(seg, "-"); hasRange {
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return fmt.Errorf("invalid port range %q", seg)
			}
		} else {
			p, err := strconv.Atoi(seg)
			if err != nil || p < 1 || p > 65535 {
				return fmt.Errorf("invalid port %q", seg)
			}
		}
	}
	return nil
}
