package testutil_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// TestDocumentationConsistencyGuards 离线核对容易随迭代漂移的结构性文档事实：
//   - 受管设备与端口映射 REST 路由（方法、路径、权限）与后端注册源码一致；
//   - 双语首页与指南中的 traffic import-neko 示例均包含必填参数；
//   - Compose 与部署/Agent 文档中的当前示例镜像版本一致且不使用浮动 :latest 或预发布后缀；
//   - WebSocket 子协议鉴权与隧道日志 SSE 票据传递清晰区分且不含 URL 传票据的 WS 示例；
//   - 根目录与 docs/ 下全部 Markdown 的相对链接与静态资源引用（含 srcset 多候选）均实际存在。
func TestDocumentationConsistencyGuards(t *testing.T) {
	root := findRepoRoot(t)

	t.Run("device_routes_parity", func(t *testing.T) {
		if errs := checkDeviceRouteDocParity(root); len(errs) > 0 {
			t.Fatalf("device route documentation drift:\n%s", strings.Join(errs, "\n"))
		}
	})

	t.Run("import_neko_required_flags", func(t *testing.T) {
		if errs := checkImportNekoDocFlags(root); len(errs) > 0 {
			t.Fatalf("import-neko CLI flag documentation drift:\n%s", strings.Join(errs, "\n"))
		}
	})

	t.Run("example_image_pins", func(t *testing.T) {
		if errs := checkExampleImagePins(root); len(errs) > 0 {
			t.Fatalf("example image tag pin drift:\n%s", strings.Join(errs, "\n"))
		}
	})

	t.Run("stream_auth_distinction", func(t *testing.T) {
		if errs := checkStreamAuthDocs(root); len(errs) > 0 {
			t.Fatalf("WebSocket/SSE authentication documentation drift:\n%s", strings.Join(errs, "\n"))
		}
	})

	t.Run("local_markdown_links", func(t *testing.T) {
		if errs := checkLocalMarkdownLinks(root); len(errs) > 0 {
			t.Fatalf("broken local Markdown link(s) or asset reference(s):\n%s", strings.Join(errs, "\n"))
		}
	})
}

type routeSpec struct {
	Method string
	Path   string
	Access string // "authenticated" | "admin" | "viewer" | "unknown"
}

func (r routeSpec) Key() string {
	return r.Method + " " + r.Path
}

type roleMask uint8

const (
	roleAdmin roleMask = 1 << iota
	roleViewer
	roleAll = roleAdmin | roleViewer
)

type authEval struct {
	known bool
	roles roleMask
}

func extractDeviceRoutesFromSource(repoRoot string) (deviceRoutes, mappingRoutes map[string]routeSpec, errs []string) {
	deviceRoutes = make(map[string]routeSpec)
	mappingRoutes = make(map[string]routeSpec)

	files := []struct {
		rel    string
		target map[string]routeSpec
		prefix string
	}{
		{"internal/device/http.go", deviceRoutes, "/api/devices"},
		{"internal/device/port_mapping_http.go", mappingRoutes, "/api/device/port-"},
	}

	fset := token.NewFileSet()
	for _, spec := range files {
		absPath := filepath.Join(repoRoot, filepath.FromSlash(spec.rel))
		parsed, pErr := parser.ParseFile(fset, absPath, nil, 0)
		if pErr != nil {
			errs = append(errs, fmt.Sprintf("parse %s: %v", spec.rel, pErr))
			continue
		}

		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}

			// 记录函数内局部变量对应的鉴权中间件角色集合（包含未知表达式，避免误判）。
			mwAccess := make(map[string]authEval)
			// 标记作为链式调用中间接收者的 CallExpr，仅从每个完整调用链的最外层向下剥离。
			innerCalls := make(map[*ast.CallExpr]bool)
			var allCalls []*ast.CallExpr

			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.AssignStmt:
					for i := 0; i < len(node.Lhs) && i < len(node.Rhs); i++ {
						ident, ok := node.Lhs[i].(*ast.Ident)
						if !ok {
							continue
						}
						mwAccess[ident.Name] = classifyAuthMiddlewareExpr(node.Rhs[i])
					}
				case *ast.CallExpr:
					allCalls = append(allCalls, node)
					if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
						if recvCall, ok := sel.X.(*ast.CallExpr); ok {
							innerCalls[recvCall] = true
						}
					}
				}
				return true
			})

			for _, top := range allCalls {
				if innerCalls[top] {
					continue
				}
				var bindCalls []*ast.CallExpr
				cur := top
				for cur != nil {
					sel, ok := cur.Fun.(*ast.SelectorExpr)
					if !ok {
						cur = nil
						break
					}
					if sel.Sel.Name == "Bind" || sel.Sel.Name == "BindFunc" {
						bindCalls = append(bindCalls, cur)
						if next, ok := sel.X.(*ast.CallExpr); ok {
							cur = next
							continue
						}
						cur = nil
						break
					}
					break
				}
				if cur == nil || len(cur.Args) < 1 {
					continue
				}
				routeSel, ok := cur.Fun.(*ast.SelectorExpr)
				if !ok {
					continue
				}
				method := routeSel.Sel.Name
				switch method {
				case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "Any":
				default:
					continue
				}
				pathLit, ok := cur.Args[0].(*ast.BasicLit)
				if !ok || pathLit.Kind != token.STRING {
					continue
				}
				routePath, uErr := strconv.Unquote(pathLit.Value)
				if uErr != nil || !strings.HasPrefix(routePath, "/api/device") {
					continue
				}

				access, authErr := deriveRouteAccess(bindCalls, mwAccess)
				if authErr != "" {
					errs = append(errs, fmt.Sprintf("%s: route %s %s has indeterminable auth (%s)", spec.rel, method, routePath, authErr))
				}

				r := routeSpec{Method: method, Path: routePath, Access: access}
				switch {
				case strings.HasPrefix(routePath, spec.prefix):
					spec.target[r.Key()] = r
				case strings.HasPrefix(routePath, "/api/devices"):
					deviceRoutes[r.Key()] = r
				case strings.HasPrefix(routePath, "/api/device/port-"):
					mappingRoutes[r.Key()] = r
				default:
					errs = append(errs, fmt.Sprintf("%s: unexpected device route prefix %s %s", spec.rel, method, routePath))
				}
			}
		}
	}
	return deviceRoutes, mappingRoutes, errs
}

func deriveRouteAccess(bindCalls []*ast.CallExpr, mwAccess map[string]authEval) (string, string) {
	if len(bindCalls) == 0 {
		return "unknown", "missing auth Bind middleware"
	}

	effective := roleAll
	hasKnownAuth := false
	for _, bc := range bindCalls {
		sel, _ := bc.Fun.(*ast.SelectorExpr)
		if sel != nil && sel.Sel.Name == "BindFunc" {
			return "unknown", "inline BindFunc cannot be statically verified"
		}
		if len(bc.Args) == 0 {
			return "unknown", "empty Bind call"
		}
		for _, arg := range bc.Args {
			ev := resolveAuthEval(arg, mwAccess)
			if !ev.known {
				return "unknown", "unrecognized Bind middleware argument"
			}
			effective &= ev.roles
			hasKnownAuth = true
		}
	}
	if !hasKnownAuth || effective == 0 {
		return "unknown", "empty effective role set"
	}
	switch effective {
	case roleAll:
		return "authenticated", ""
	case roleAdmin:
		return "admin", ""
	case roleViewer:
		return "viewer", ""
	default:
		return "unknown", "unsupported role mask"
	}
}

func classifyAuthMiddlewareExpr(expr ast.Expr) authEval {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return authEval{}
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return authEval{}
	}
	switch sel.Sel.Name {
	case "RequireUser":
		if len(call.Args) != 0 {
			return authEval{}
		}
		return authEval{known: true, roles: roleAll}
	case "RequireRole":
		if len(call.Args) == 0 {
			return authEval{}
		}
		var roles roleMask
		for _, arg := range call.Args {
			r, ok := parseRoleExpr(arg)
			if !ok {
				return authEval{}
			}
			roles |= r
		}
		if roles == 0 {
			return authEval{}
		}
		return authEval{known: true, roles: roles}
	default:
		return authEval{}
	}
}

func parseRoleExpr(expr ast.Expr) (roleMask, bool) {
	switch a := expr.(type) {
	case *ast.SelectorExpr:
		switch a.Sel.Name {
		case "RoleAdmin":
			return roleAdmin, true
		case "RoleViewer":
			return roleViewer, true
		default:
			return 0, false
		}
	case *ast.BasicLit:
		if a.Kind != token.STRING {
			return 0, false
		}
		v, err := strconv.Unquote(a.Value)
		if err != nil {
			return 0, false
		}
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "admin":
			return roleAdmin, true
		case "viewer":
			return roleViewer, true
		default:
			return 0, false
		}
	default:
		return 0, false
	}
}

func resolveAuthEval(expr ast.Expr, mwAccess map[string]authEval) authEval {
	if ident, ok := expr.(*ast.Ident); ok {
		return mwAccess[ident.Name]
	}
	return classifyAuthMiddlewareExpr(expr)
}

var (
	inlineCodeSpanRe = regexp.MustCompile("`([^`]+)`")
	apiPathTokenRe   = regexp.MustCompile(`/api/[^\s|]+`)
)

func parseDocDeviceRoutes(markdown string) (deviceRoutes, mappingRoutes map[string]routeSpec, errs []string) {
	deviceRoutes = make(map[string]routeSpec)
	mappingRoutes = make(map[string]routeSpec)

	section := extractMarkdownSection(markdown, "### 7.3")
	if section == "" {
		return nil, nil, []string{"docs/traffic-api.md: missing ### 7.3 device routes section"}
	}

	inPortMappingSub := false
	for _, rawLine := range strings.Split(section, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "####") {
			inPortMappingSub = strings.Contains(line, "/api/device/port-") || strings.Contains(line, "端口映射")
			continue
		}
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cols := splitMarkdownTableRow(line)
		if len(cols) < 2 {
			continue
		}
		col0 := strings.TrimSpace(cols[0])
		col1 := strings.TrimSpace(cols[1])
		if col0 == "" || col0 == "路径" || strings.HasPrefix(col0, "---") {
			continue
		}
		if !strings.Contains(col0, "/api/device") {
			continue
		}

		access := normalizeDocAccess(col1)
		if access == "" {
			errs = append(errs, fmt.Sprintf("docs/traffic-api.md: unrecognized permission column %q for row %q", col1, col0))
			continue
		}

		parsed, pErr := parseRouteColumn(col0, access)
		if pErr != nil {
			errs = append(errs, fmt.Sprintf("docs/traffic-api.md: %v", pErr))
			continue
		}
		for _, r := range parsed {
			switch {
			case strings.HasPrefix(r.Path, "/api/devices"):
				if inPortMappingSub {
					errs = append(errs, fmt.Sprintf("docs/traffic-api.md: %s should not be listed under port-mapping subsection", r.Key()))
				}
				if prev, dup := deviceRoutes[r.Key()]; dup {
					errs = append(errs, fmt.Sprintf("docs/traffic-api.md: duplicate documented route %s (prev access=%s)", r.Key(), prev.Access))
				}
				deviceRoutes[r.Key()] = r
			case strings.HasPrefix(r.Path, "/api/device/port-"):
				if !inPortMappingSub {
					errs = append(errs, fmt.Sprintf("docs/traffic-api.md: %s should be separated under the /api/device/port-* subsection", r.Key()))
				}
				if prev, dup := mappingRoutes[r.Key()]; dup {
					errs = append(errs, fmt.Sprintf("docs/traffic-api.md: duplicate documented port-mapping route %s (prev access=%s)", r.Key(), prev.Access))
				}
				mappingRoutes[r.Key()] = r
			default:
				errs = append(errs, fmt.Sprintf("docs/traffic-api.md: unexpected device route path %s", r.Key()))
			}
		}
	}
	return deviceRoutes, mappingRoutes, errs
}

func isValidDocHTTPMethod(tok string) bool {
	switch tok {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

// parseRouteColumn 完整解析路由单元格中的所有方法与路径，拒绝未知或多余方法（例如 OPTIONS / GET）。
// 支持的写法：
//   - `GET /api/devices`
//   - `PUT / PATCH /api/devices/{id}` 或 `PUT|PATCH /api/devices/{id}`
//   - `PUT /api/devices/{id}` / `PATCH /api/devices/{id}`
func parseRouteColumn(col, access string) ([]routeSpec, error) {
	cleaned := strings.TrimSpace(strings.ReplaceAll(col, "`", ""))
	pathLocs := apiPathTokenRe.FindAllStringIndex(cleaned, -1)
	if len(pathLocs) == 0 {
		return nil, fmt.Errorf("could not parse HTTP method/path from row %q", col)
	}
	if trailing := strings.TrimSpace(cleaned[pathLocs[len(pathLocs)-1][1]:]); trailing != "" {
		return nil, fmt.Errorf("unexpected trailing text %q in route row %q", trailing, col)
	}

	seen := make(map[string]struct{})
	var out []routeSpec
	prevEnd := 0
	for i, loc := range pathLocs {
		prefix := cleaned[prevEnd:loc[0]]
		path := cleaned[loc[0]:loc[1]]
		prevEnd = loc[1]

		if i > 0 {
			trimmedPrefix := strings.TrimSpace(prefix)
			if trimmedPrefix == "" {
				return nil, fmt.Errorf("missing separator/method before %s in route row %q", path, col)
			}
			// 多段写法之间仅允许单个 /、| 或 , 分隔符。
			switch trimmedPrefix[0] {
			case '/', '|', ',':
				prefix = trimmedPrefix[1:]
			default:
				return nil, fmt.Errorf("expected separator before %s in route row %q", path, col)
			}
		}

		methodsPart := strings.TrimSpace(prefix)
		if methodsPart == "" {
			return nil, fmt.Errorf("missing HTTP method before %s in route row %q", path, col)
		}
		parts := strings.FieldsFunc(methodsPart, func(r rune) bool {
			return r == '/' || r == '|' || r == ','
		})
		// 检测连续分隔符（例如 `GET // POST` 或尾随 `/`）。
		sepCount := strings.Count(methodsPart, "/") + strings.Count(methodsPart, "|") + strings.Count(methodsPart, ",")
		if len(parts) != sepCount+1 {
			return nil, fmt.Errorf("malformed HTTP method list %q in route row %q", methodsPart, col)
		}
		for _, p := range parts {
			method := strings.TrimSpace(p)
			if !isValidDocHTTPMethod(method) {
				return nil, fmt.Errorf("unsupported or invalid HTTP method %q in route row %q", method, col)
			}
			key := method + " " + path
			if _, dup := seen[key]; dup {
				return nil, fmt.Errorf("duplicate HTTP method %s in route row %q", key, col)
			}
			seen[key] = struct{}{}
			out = append(out, routeSpec{Method: method, Path: path, Access: access})
		}
	}
	return out, nil
}

// normalizeDocAccess 对权限单元格做完整值匹配（不做子串匹配，防止 unauthenticated 被误判为 authenticated）。
func normalizeDocAccess(raw string) string {
	s := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(raw, "`", "")))
	s = strings.Join(strings.Fields(s), " ")
	switch s {
	case "requireuser", "authenticated", "已登录", "已登录用户", "登录用户":
		return "authenticated"
	case "admin", "管理员", "仅管理员", "requireadmin", "requirerole(admin)", "requirerole(auth.roleadmin)":
		return "admin"
	case "viewer", "只读用户", "requirerole(viewer)", "requirerole(auth.roleviewer)":
		return "viewer"
	default:
		return ""
	}
}

func splitMarkdownTableRow(line string) []string {
	trimmed := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(line), "|"), "|")
	var cols []string
	var cur strings.Builder
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == '\\' && i+1 < len(trimmed) && trimmed[i+1] == '|' {
			cur.WriteByte('|')
			i++
			continue
		}
		if trimmed[i] == '|' {
			cols = append(cols, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(trimmed[i])
	}
	cols = append(cols, cur.String())
	return cols
}

func extractMarkdownSection(doc, headingPrefix string) string {
	lines := strings.Split(doc, "\n")
	level := 0
	for i := 0; i < len(headingPrefix) && headingPrefix[i] == '#'; i++ {
		level++
	}
	start := -1
	end := len(lines)
	inFence := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if start == -1 {
			if strings.HasPrefix(trimmed, headingPrefix) {
				start = i
			}
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			hLevel := 0
			for hLevel < len(trimmed) && trimmed[hLevel] == '#' {
				hLevel++
			}
			if hLevel > 0 && hLevel <= level && (hLevel == len(trimmed) || trimmed[hLevel] == ' ') {
				end = i
				break
			}
		}
	}
	if start == -1 {
		return ""
	}
	return strings.Join(lines[start:end], "\n")
}

func checkDeviceRouteDocParity(repoRoot string) []string {
	srcDevices, srcMappings, srcErrs := extractDeviceRoutesFromSource(repoRoot)
	var errs []string
	errs = append(errs, srcErrs...)
	if len(srcDevices) == 0 || len(srcMappings) == 0 {
		errs = append(errs, fmt.Sprintf("failed to discover routes from source (devices=%d, mappings=%d)", len(srcDevices), len(srcMappings)))
	}

	raw, err := os.ReadFile(filepath.Join(repoRoot, "docs", "traffic-api.md"))
	if err != nil {
		errs = append(errs, fmt.Sprintf("read docs/traffic-api.md: %v", err))
		sort.Strings(errs)
		return errs
	}
	docDevices, docMappings, docErrs := parseDocDeviceRoutes(string(raw))
	errs = append(errs, docErrs...)

	compareSets := func(label string, src, doc map[string]routeSpec) {
		var keys []string
		for k := range src {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s := src[k]
			d, ok := doc[k]
			if !ok {
				errs = append(errs, fmt.Sprintf("%s: registered route missing from docs/traffic-api.md: %s (%s)", label, s.Key(), s.Access))
				continue
			}
			if s.Access != d.Access {
				errs = append(errs, fmt.Sprintf("%s: permission mismatch for %s: source=%s, docs=%s", label, s.Key(), s.Access, d.Access))
			}
		}
		var docKeys []string
		for k := range doc {
			docKeys = append(docKeys, k)
		}
		sort.Strings(docKeys)
		for _, k := range docKeys {
			if _, ok := src[k]; !ok {
				errs = append(errs, fmt.Sprintf("%s: documented route not registered in source: %s", label, k))
			}
		}
	}

	compareSets("device_routes", srcDevices, docDevices)
	compareSets("port_mapping_routes", srcMappings, docMappings)
	sort.Strings(errs)
	return errs
}

func tokenizeCommand(cmd string) []string {
	cleaned := strings.ReplaceAll(cmd, "\\\n", " ")
	rawTokens := strings.Fields(cleaned)
	out := make([]string, 0, len(rawTokens))
	for _, tok := range rawTokens {
		t := strings.Trim(tok, "\"'`()[],;。，；\\")
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func hasExactCLIFlag(tokens []string, flag string) bool {
	prefix := flag + "="
	for _, tok := range tokens {
		if tok == flag || strings.HasPrefix(tok, prefix) {
			return true
		}
	}
	return false
}

func checkImportNekoDocFlags(repoRoot string) []string {
	var errs []string

	// 从源码确认 import-neko 必填参数声明仍为 --from、--backend-id、--instance。
	serverSrc, err := os.ReadFile(filepath.Join(repoRoot, "internal", "core", "server", "server.go"))
	if err != nil {
		return []string{fmt.Sprintf("read internal/core/server/server.go: %v", err)}
	}
	requiredFlags := []string{"--from", "--backend-id", "--instance"}
	for _, flagName := range []string{`"from"`, `"backend-id"`, `"instance"`} {
		if !strings.Contains(string(serverSrc), flagName) {
			errs = append(errs, fmt.Sprintf("internal/core/server/server.go: expected import-neko flag %s not found", flagName))
		}
	}

	docFiles := []string{
		"README.md",
		"README.zh-CN.md",
		"docs/design.md",
		"docs/development.md",
	}
	for _, rel := range docFiles {
		raw, rErr := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		if rErr != nil {
			errs = append(errs, fmt.Sprintf("%s: read failed: %v", rel, rErr))
			continue
		}
		lines := strings.Split(string(raw), "\n")
		foundCmd := false
		inFence := false
		for i, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
				inFence = !inFence
				continue
			}
			if !strings.Contains(line, "traffic import-neko") {
				continue
			}

			var cmdSpans []string
			if inFence {
				windowEnd := i + 1
				for windowEnd < len(lines) && windowEnd <= i+6 {
					prev := strings.TrimSpace(lines[windowEnd-1])
					if strings.HasSuffix(prev, `\`) {
						windowEnd++
						continue
					}
					break
				}
				joined := strings.Join(lines[i:windowEnd], " ")
				if idx := strings.Index(joined, "traffic import-neko"); idx >= 0 {
					cmdSpans = append(cmdSpans, joined[idx:])
				}
			} else {
				for _, m := range inlineCodeSpanRe.FindAllStringSubmatch(line, -1) {
					if idx := strings.Index(m[1], "traffic import-neko"); idx >= 0 {
						cmdSpans = append(cmdSpans, m[1][idx:])
					}
				}
			}

			for _, cmd := range cmdSpans {
				tokens := tokenizeCommand(cmd)
				hasAnyFlag := false
				for _, tok := range tokens {
					if strings.HasPrefix(tok, "--") {
						hasAnyFlag = true
						break
					}
				}
				// 仅检验带参数的命令行调用，跳过仅提及子命令名的短标记（如 `ohmynet traffic import-neko`）。
				if !hasAnyFlag {
					continue
				}
				foundCmd = true
				for _, f := range requiredFlags {
					if !hasExactCLIFlag(tokens, f) {
						errs = append(errs, fmt.Sprintf("%s:%d: import-neko command example missing required flag %s", rel, i+1, f))
					}
				}
			}
		}
		if !foundCmd {
			errs = append(errs, fmt.Sprintf("%s: no import-neko command example found", rel))
		}
	}
	sort.Strings(errs)
	return errs
}

var (
	stableSemverTagRe    = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
	yamlImageLineRe      = regexp.MustCompile(`^\s*image:\s*([^\s#]+)`)
	ghcrFullImageRefRe   = regexp.MustCompile(`ghcr\.io/derrors/ohmynet(?:-agent)?:(?:\$\{[^}\s]+\}|[^\s` + "`" + `"'(),;（）、。，]+)`)
	installVersionFlagRe = regexp.MustCompile(`install\.sh\s+--version\s+([^\s` + "`" + `"'(),;（）、。，]+)`)
	agentBannerVersionRe = regexp.MustCompile(`ohmynet-agent\s+([^\s` + "`" + `"'()]+)\s+\(frp`)
	agentDownloadVerRe   = regexp.MustCompile(`VERSION="([^"]+)"`)
)

func parseImageRepoAndTag(imageRef string) (repo, tag string, ok bool) {
	ref := strings.Trim(strings.TrimSpace(imageRef), "\"'`")
	if ref == "" {
		return "", "", false
	}
	lastSlash := strings.LastIndexByte(ref, '/')
	colonOffset := strings.IndexByte(ref[lastSlash+1:], ':')
	if colonOffset < 0 {
		return ref, "", false
	}
	colonIdx := lastSlash + 1 + colonOffset
	repo = ref[:colonIdx]
	rawTag := ref[colonIdx+1:]
	if strings.HasPrefix(rawTag, "${OHMYNET_VERSION:-") && strings.HasSuffix(rawTag, "}") {
		tag = strings.TrimSuffix(strings.TrimPrefix(rawTag, "${OHMYNET_VERSION:-"), "}")
	} else {
		tag = rawTag
	}
	return repo, tag, true
}

func isOhmynetImageRepo(repo string) bool {
	return repo == "ohmynet" ||
		repo == "ohmynet-agent" ||
		strings.HasSuffix(repo, "/ohmynet") ||
		strings.HasSuffix(repo, "/ohmynet-agent")
}

func parseComposeDefaultStableTag(composeContent string) (string, error) {
	for _, line := range strings.Split(composeContent, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := yamlImageLineRe.FindStringSubmatch(line)
		if len(m) < 2 {
			continue
		}
		repo, tag, ok := parseImageRepoAndTag(m[1])
		if !ok || !isOhmynetImageRepo(repo) {
			continue
		}
		if repo != "ghcr.io/derrors/ohmynet" || !strings.Contains(m[1], "${OHMYNET_VERSION:-") {
			return "", fmt.Errorf("deploy/docker-compose.yml: active image must use ghcr.io/derrors/ohmynet:${OHMYNET_VERSION:-vX.Y.Z} (got %s)", m[1])
		}
		if !stableSemverTagRe.MatchString(tag) {
			return "", fmt.Errorf("deploy/docker-compose.yml: default image tag %q must be a stable vX.Y.Z release tag", tag)
		}
		return tag, nil
	}
	return "", fmt.Errorf("deploy/docker-compose.yml: missing active pinned ghcr.io/derrors/ohmynet:${OHMYNET_VERSION:-vX.Y.Z} image line")
}

func checkExampleImagePins(repoRoot string) []string {
	var errs []string

	composeRaw, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "docker-compose.yml"))
	if err != nil {
		return []string{fmt.Sprintf("read deploy/docker-compose.yml: %v", err)}
	}
	expectedTag, err := parseComposeDefaultStableTag(string(composeRaw))
	if err != nil {
		return []string{err.Error()}
	}

	// 检查 deploy/docker-compose.yml、docs/deploy.md 与 docs/agent.md 中的活动 Compose image: 行
	// 以及 GHCR 示例镜像版本 pin 一致，禁止浮动 :latest 与非稳定后缀（如 -rc.1）；
	// 不拦截历史降级示例（如 update apply --version v0.1.0 --allow-downgrade）或未来升级示意。
	for _, rel := range []string{"deploy/docker-compose.yml", "docs/deploy.md", "docs/agent.md"} {
		raw, rErr := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		if rErr != nil {
			errs = append(errs, fmt.Sprintf("%s: read failed: %v", rel, rErr))
			continue
		}
		content := string(raw)

		// 1. 检验活动 YAML Compose image: 行（全文件适用于 compose YAML；Markdown 仅检验围栏代码块内）。
		isYAMLFile := strings.HasSuffix(rel, ".yml") || strings.HasSuffix(rel, ".yaml")
		inFence := false
		activeOhmynetImages := 0
		for idx, line := range strings.Split(content, "\n") {
			trimmed := strings.TrimSpace(line)
			if !isYAMLFile && (strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~")) {
				inFence = !inFence
				continue
			}
			if !isYAMLFile && !inFence {
				continue
			}
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			m := yamlImageLineRe.FindStringSubmatch(line)
			if len(m) < 2 {
				continue
			}
			rawImg := strings.Trim(m[1], "\"'")
			repo, tag, ok := parseImageRepoAndTag(rawImg)
			if !isOhmynetImageRepo(repo) {
				continue
			}
			activeOhmynetImages++
			if !strings.HasPrefix(repo, "ghcr.io/derrors/") {
				errs = append(errs, fmt.Sprintf("%s:%d: active Compose image %q must use published GHCR image pinned to %s", rel, idx+1, rawImg, expectedTag))
				continue
			}
			if !ok || tag == "latest" {
				errs = append(errs, fmt.Sprintf("%s:%d: floating :latest tag disallowed in active Compose image (%s)", rel, idx+1, rawImg))
			} else if tag != expectedTag {
				errs = append(errs, fmt.Sprintf("%s:%d: active Compose image tag %q does not match deploy/docker-compose.yml default %q (%s)", rel, idx+1, tag, expectedTag, rawImg))
			}
		}
		if activeOhmynetImages == 0 {
			errs = append(errs, fmt.Sprintf("%s: missing active Compose image: line for ohmynet", rel))
		}

		// 2. 检验文中与脚本中全部 GHCR 完整镜像引用（忽略纯 `<version>` 泛型占位，避免局部前缀匹配放过 v0.1.2-rc.1 等后缀）。
		matches := ghcrFullImageRefRe.FindAllString(content, -1)
		pinnedCount := 0
		for _, fullRef := range matches {
			_, tag, ok := parseImageRepoAndTag(fullRef)
			if ok && strings.HasPrefix(tag, "<") && strings.HasSuffix(tag, ">") {
				continue
			}
			pinnedCount++
			if !ok || tag == "latest" {
				errs = append(errs, fmt.Sprintf("%s: floating GHCR :latest tag disallowed in examples (%s)", rel, fullRef))
			} else if tag != expectedTag {
				errs = append(errs, fmt.Sprintf("%s: image tag %q does not match deploy/docker-compose.yml default %q (%s)", rel, tag, expectedTag, fullRef))
			}
		}
		if pinnedCount == 0 {
			errs = append(errs, fmt.Sprintf("%s: missing pinned ghcr.io/derrors/ohmynet* image tag", rel))
		}

		if rel == "docs/deploy.md" {
			for _, hit := range installVersionFlagRe.FindAllStringSubmatch(content, -1) {
				if hit[1] != expectedTag {
					errs = append(errs, fmt.Sprintf("%s: install.sh --version %q does not match %q", rel, hit[1], expectedTag))
				}
			}
		}
		if rel == "docs/agent.md" {
			for _, hit := range agentBannerVersionRe.FindAllStringSubmatch(content, -1) {
				if hit[1] != expectedTag {
					errs = append(errs, fmt.Sprintf("%s: agent startup banner version %q does not match %q", rel, hit[1], expectedTag))
				}
			}
			for _, hit := range agentDownloadVerRe.FindAllStringSubmatch(content, -1) {
				if hit[1] != expectedTag {
					errs = append(errs, fmt.Sprintf("%s: agent download VERSION=%q does not match %q", rel, hit[1], expectedTag))
				}
			}
		}
	}

	sort.Strings(errs)
	return errs
}

var wsQueryTicketTargetRe = regexp.MustCompile(`(?i)(?:/api/traffic/ws|/console/logs/ws)\?[^\s` + "`" + `"'<>）)]*(?:ticket|token)=`)

func checkStreamAuthDocs(repoRoot string) []string {
	var errs []string
	raw, err := os.ReadFile(filepath.Join(repoRoot, "docs", "traffic-api.md"))
	if err != nil {
		return []string{fmt.Sprintf("read docs/traffic-api.md: %v", err)}
	}
	content := string(raw)

	if !strings.Contains(content, "Sec-WebSocket-Protocol") || !strings.Contains(content, "ohmynet-ticket.") {
		errs = append(errs, "docs/traffic-api.md: must document Sec-WebSocket-Protocol: ohmynet-ticket.<ticket> for WebSocket auth")
	}
	if hit := wsQueryTicketTargetRe.FindString(content); hit != "" {
		errs = append(errs, fmt.Sprintf("docs/traffic-api.md: WebSocket handshake target must not instruct query ?ticket=/?token= (%s)", hit))
	}
	if !strings.Contains(content, "SSE") || !strings.Contains(content, "/api/tunnel/servers/{id}/logs/stream") {
		errs = append(errs, "docs/traffic-api.md: must distinguish tunnel SSE log stream ticket passing from WebSocket subprotocol auth")
	}
	return errs
}

var (
	markdownLinkRe = regexp.MustCompile(`!?\[[^\]]*\]\(([^)]+)\)`)
	htmlAttrRefRe  = regexp.MustCompile(`(?i)\b(href|src|srcset)="([^"]+)"`)
)

func parseSrcsetTargets(val string) []string {
	var out []string
	// HTML srcset 列表以逗号分隔多个候选（格式：<url> [<descriptor>]），跳过 data: URI。
	for _, entry := range strings.Split(val, ",") {
		cand := strings.TrimSpace(entry)
		if cand == "" || strings.HasPrefix(strings.ToLower(cand), "data:") {
			continue
		}
		fields := strings.Fields(cand)
		if len(fields) == 0 {
			continue
		}
		if t := cleanLinkTarget(fields[0]); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func checkLocalMarkdownLinks(repoRoot string) []string {
	var mdFiles []string
	rootEntries, err := os.ReadDir(repoRoot)
	if err != nil {
		return []string{fmt.Sprintf("read repo root: %v", err)}
	}
	for _, entry := range rootEntries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".md") {
			mdFiles = append(mdFiles, filepath.Join(repoRoot, entry.Name()))
		}
	}
	docsDir := filepath.Join(repoRoot, "docs")
	if _, statErr := os.Stat(docsDir); statErr == nil {
		_ = filepath.WalkDir(docsDir, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() {
				return nil
			}
			if strings.HasSuffix(d.Name(), ".md") {
				mdFiles = append(mdFiles, p)
			}
			return nil
		})
	}
	sort.Strings(mdFiles)

	absRoot, _ := filepath.Abs(repoRoot)
	var errs []string
	for _, mdPath := range mdFiles {
		raw, rErr := os.ReadFile(mdPath)
		if rErr != nil {
			errs = append(errs, fmt.Sprintf("%s: read failed: %v", mdPath, rErr))
			continue
		}
		relFile, _ := filepath.Rel(repoRoot, mdPath)
		relFile = filepath.ToSlash(relFile)
		baseDir := filepath.Dir(mdPath)

		inFence := false
		for idx, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
				inFence = !inFence
				continue
			}
			if inFence {
				continue
			}
			// 剥离行内反引号代码段，避免代码字面量被误判为 Markdown 链接。
			cleaned := inlineCodeSpanRe.ReplaceAllString(line, "")
			var targets []string
			for _, m := range markdownLinkRe.FindAllStringSubmatch(cleaned, -1) {
				if t := cleanLinkTarget(m[1]); t != "" {
					targets = append(targets, t)
				}
			}
			for _, m := range htmlAttrRefRe.FindAllStringSubmatch(cleaned, -1) {
				attr := strings.ToLower(m[1])
				if attr == "srcset" {
					targets = append(targets, parseSrcsetTargets(m[2])...)
				} else if t := cleanLinkTarget(m[2]); t != "" {
					targets = append(targets, t)
				}
			}
			for _, target := range targets {
				resolved := filepath.Clean(filepath.Join(baseDir, filepath.FromSlash(target)))
				absResolved, _ := filepath.Abs(resolved)
				if absResolved != absRoot && !strings.HasPrefix(absResolved, absRoot+string(filepath.Separator)) {
					errs = append(errs, fmt.Sprintf("%s:%d: local link escapes repository root: %q", relFile, idx+1, target))
					continue
				}
				if _, statErr := os.Stat(resolved); statErr != nil {
					errs = append(errs, fmt.Sprintf("%s:%d: broken local link/asset %q -> %v", relFile, idx+1, target, statErr))
				}
			}
		}
	}
	sort.Strings(errs)
	return errs
}

func cleanLinkTarget(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// 处理 <path> 与可选 title："path \"title\""
	if strings.HasPrefix(s, "<") {
		if end := strings.IndexByte(s, '>'); end > 1 {
			s = s[1:end]
		}
	} else if sp := strings.IndexAny(s, " \t"); sp > 0 {
		s = s[:sp]
	}
	if strings.HasPrefix(s, "#") ||
		strings.HasPrefix(s, "http://") ||
		strings.HasPrefix(s, "https://") ||
		strings.HasPrefix(s, "mailto:") ||
		strings.HasPrefix(s, "data:") ||
		strings.HasPrefix(s, "ws://") ||
		strings.HasPrefix(s, "wss://") {
		return ""
	}
	if q := strings.IndexByte(s, '?'); q >= 0 {
		s = s[:q]
	}
	if h := strings.IndexByte(s, '#'); h >= 0 {
		s = s[:h]
	}
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, "<>{}*") {
		return ""
	}
	return s
}

func writeFixtureFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		dst := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dst, err)
		}
		if err := os.WriteFile(dst, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", dst, err)
		}
	}
}

// TestDocumentationConsistencyGuardsCases 使用独立自足样本与动态衍生真实副本验证守卫的正反例行为，
// 不将测试锁死在正式文档的某一种排版写法或固定发布版本号上。
func TestDocumentationConsistencyGuardsCases(t *testing.T) {
	realRoot := findRepoRoot(t)

	copyRealFiles := func(dst string, relPaths ...string) {
		t.Helper()
		for _, rel := range relPaths {
			srcPath := filepath.Join(realRoot, filepath.FromSlash(rel))
			dstPath := filepath.Join(dst, filepath.FromSlash(rel))
			data, err := os.ReadFile(srcPath)
			if err != nil {
				t.Fatalf("read %s: %v", rel, err)
			}
			if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", dstPath, err)
			}
			if err := os.WriteFile(dstPath, data, 0o644); err != nil {
				t.Fatalf("write %s: %v", dstPath, err)
			}
		}
	}

	t.Run("device_routes_self_contained_positive_and_negative_cases", func(t *testing.T) {
		baseDeviceGo := `package device
func (s *Service) RegisterRoutes(se *ServeEvent) {
	userAuth := auth.RequireUser()
	adminOnly := auth.RequireRole(auth.RoleAdmin)
	se.Router.GET("/api/devices", s.handleList).Bind(userAuth)
	se.Router.PUT("/api/devices/{id}", s.handleUpdate).Bind(adminOnly)
	se.Router.PATCH("/api/devices/{id}", s.handleUpdate).Bind(adminOnly)
	se.Router.GET("/api/devices/discovery/status", s.handleStatus).Bind(adminOnly)
}
`
		basePortGo := `package device
func (s *Service) registerPortMappingRoutes(se *ServeEvent) {
	adminOnly := auth.RequireRole(auth.RoleAdmin)
	se.Router.GET("/api/device/port-mappings", s.handleList).Bind(adminOnly)
	se.Router.POST("/api/device/port-mappings/scan-orphans", s.handleScan).Bind(adminOnly)
}
`
		baseDoc := `# API
### 7.3 设备清单
#### 受管设备与自动发现路由
| 路径 | 权限 | 说明 |
|---|---|---|
| ` + "`GET /api/devices`" + ` | ` + "`RequireUser`" + ` | list |
| ` + "`PUT / PATCH /api/devices/{id}`" + ` | admin | update |
| ` + "`GET /api/devices/discovery/status`" + ` | admin | status |

#### UPnP 端口映射管理路由（/api/device/port-*）
| 路径 | 权限 | 说明 |
|---|---|---|
| ` + "`GET /api/device/port-mappings`" + ` | admin | list |
| ` + "`POST /api/device/port-mappings/scan-orphans`" + ` | admin | scan |
`
		newFixture := func(devGo, portGo, doc string) string {
			tmp := t.TempDir()
			writeFixtureFiles(t, tmp, map[string]string{
				"internal/device/http.go":              devGo,
				"internal/device/port_mapping_http.go": portGo,
				"docs/traffic-api.md":                  doc,
			})
			return tmp
		}

		// 正例 1：组合 PUT / PATCH 写法与精确权限通过。
		if errs := checkDeviceRouteDocParity(newFixture(baseDeviceGo, basePortGo, baseDoc)); len(errs) > 0 {
			t.Fatalf("valid self-contained fixture failed: %v", errs)
		}

		// 正例 2：拆开写成 `PUT /api/devices/{id}` / `PATCH /api/devices/{id}` 也通过。
		splitDoc := strings.Replace(baseDoc, "`PUT / PATCH /api/devices/{id}`", "`PUT /api/devices/{id}` / `PATCH /api/devices/{id}`", 1)
		if errs := checkDeviceRouteDocParity(newFixture(baseDeviceGo, basePortGo, splitDoc)); len(errs) > 0 {
			t.Fatalf("split PUT/PATCH syntax failed: %v", errs)
		}

		// 反例 1：文档权限改成 unauthenticated（包含 authenticated 子串），必须拒绝。
		unauthDoc := strings.Replace(baseDoc, "| `RequireUser` |", "| `unauthenticated` |", 1)
		if errs := checkDeviceRouteDocParity(newFixture(baseDeviceGo, basePortGo, unauthDoc)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "unrecognized permission") {
			t.Fatalf("expected unrecognized permission violation for unauthenticated, got: %v", errs)
		}

		// 反例 2：源码把 adminOnly 改成 RoleViewer，守卫必须识别为 viewer 并报权限不匹配。
		viewerGo := strings.Replace(baseDeviceGo, "auth.RequireRole(auth.RoleAdmin)", "auth.RequireRole(auth.RoleViewer)", 1)
		if errs := checkDeviceRouteDocParity(newFixture(viewerGo, basePortGo, baseDoc)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "source=viewer, docs=admin") {
			t.Fatalf("expected source=viewer mismatch, got: %v", errs)
		}

		// 反例 3：源码对普通路由叠加 Bind(userAuth, adminOnly) 或链式 Bind(userAuth).Bind(adminOnly)，必须推导为 admin。
		stackedMultiArg := strings.Replace(baseDeviceGo, `.Bind(userAuth)`, `.Bind(userAuth, adminOnly)`, 1)
		if errs := checkDeviceRouteDocParity(newFixture(stackedMultiArg, basePortGo, baseDoc)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "source=admin, docs=authenticated") {
			t.Fatalf("expected stacked multi-arg Bind(userAuth, adminOnly) to derive admin, got: %v", errs)
		}
		stackedChain := strings.Replace(baseDeviceGo, `.Bind(userAuth)`, `.Bind(userAuth).Bind(adminOnly)`, 1)
		if errs := checkDeviceRouteDocParity(newFixture(stackedChain, basePortGo, baseDoc)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "source=admin, docs=authenticated") {
			t.Fatalf("expected chained Bind(userAuth).Bind(adminOnly) to derive admin, got: %v", errs)
		}

		// 反例 4：源码新增未绑定或未知鉴权中间件的路由，绝不能从对账中消失。
		unauthRouteGo := strings.Replace(baseDeviceGo, "}\n", "\tse.Router.GET(\"/api/devices/leak\", s.handleLeak).Bind(customUnknownMW)\n}\n", 1)
		if errs := checkDeviceRouteDocParity(newFixture(unauthRouteGo, basePortGo, baseDoc)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "/api/devices/leak") {
			t.Fatalf("expected unrecognized-auth route /api/devices/leak violation, got: %v", errs)
		}
		noBindRouteGo := strings.Replace(baseDeviceGo, "}\n", "\tse.Router.GET(\"/api/devices/open\", s.handleOpen)\n}\n", 1)
		if errs := checkDeviceRouteDocParity(newFixture(noBindRouteGo, basePortGo, baseDoc)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "/api/devices/open") {
			t.Fatalf("expected unbound route /api/devices/open violation, got: %v", errs)
		}

		// 反例 5：文档方法单元格包含未知方法 OPTIONS / GET，必须报错而不是截断为 GET 放行。
		badMethodDoc := strings.Replace(baseDoc, "`GET /api/devices`", "`OPTIONS / GET /api/devices`", 1)
		if errs := checkDeviceRouteDocParity(newFixture(baseDeviceGo, basePortGo, badMethodDoc)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "OPTIONS") {
			t.Fatalf("expected unsupported OPTIONS method violation, got: %v", errs)
		}

		// 反例 6：文档漏掉 PATCH 或漏掉端口映射路由。
		droppedPatch := strings.Replace(baseDoc, "`PUT / PATCH /api/devices/{id}`", "`PUT /api/devices/{id}`", 1)
		if errs := checkDeviceRouteDocParity(newFixture(baseDeviceGo, basePortGo, droppedPatch)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "PATCH /api/devices/{id}") {
			t.Fatalf("expected missing PATCH violation, got: %v", errs)
		}
		droppedPort := strings.Replace(baseDoc, "`POST /api/device/port-mappings/scan-orphans`", "`POST /api/device/port-mappings/other`", 1)
		if errs := checkDeviceRouteDocParity(newFixture(baseDeviceGo, basePortGo, droppedPort)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "scan-orphans") {
			t.Fatalf("expected missing port-mapping route violation, got: %v", errs)
		}

		// 真实文档的合法合写变体：将真实 docs/traffic-api.md 改为 `PUT / PATCH /api/devices/{id}` 后必须仍通过。
		realCopy := t.TempDir()
		copyRealFiles(realCopy, "internal/device/http.go", "internal/device/port_mapping_http.go", "docs/traffic-api.md")
		realDocPath := filepath.Join(realCopy, "docs", "traffic-api.md")
		realDocBytes, err := os.ReadFile(realDocPath)
		if err != nil {
			t.Fatal(err)
		}
		reCombined := regexp.MustCompile("`PUT /api/devices/\\{id\\}`\\s*/\\s*`PATCH /api/devices/\\{id\\}`|`PUT\\s*/\\s*PATCH /api/devices/\\{id\\}`")
		mutatedReal := reCombined.ReplaceAllString(string(realDocBytes), "`PUT / PATCH /api/devices/{id}`")
		if err := os.WriteFile(realDocPath, []byte(mutatedReal), 0o644); err != nil {
			t.Fatal(err)
		}
		if errs := checkDeviceRouteDocParity(realCopy); len(errs) > 0 {
			t.Fatalf("real docs combined PUT/PATCH variant failed: %v", errs)
		}
	})

	t.Run("import_neko_exact_flag_tokens", func(t *testing.T) {
		baseServer := `package server
var _ = []string{"from", "backend-id", "instance"}
`
		validDoc := "```bash\nohmynet --dir ./data traffic import-neko --from ./stats.db --backend-id 1 --instance inst_01\n```\n"
		newFixture := func(zhDoc string) string {
			tmp := t.TempDir()
			writeFixtureFiles(t, tmp, map[string]string{
				"internal/core/server/server.go": baseServer,
				"README.md":                      validDoc,
				"README.zh-CN.md":                zhDoc,
				"docs/design.md":                 validDoc,
				"docs/development.md":            validDoc,
			})
			return tmp
		}

		// 正例：空格形式与 = 形式均通过。
		if errs := checkImportNekoDocFlags(newFixture(validDoc)); len(errs) > 0 {
			t.Fatalf("valid import-neko flags failed: %v", errs)
		}
		eqDoc := "```bash\nohmynet traffic import-neko --from=./stats.db --backend-id=1 --instance=inst_01\n```\n"
		if errs := checkImportNekoDocFlags(newFixture(eqDoc)); len(errs) > 0 {
			t.Fatalf("equals-style import-neko flags failed: %v", errs)
		}

		// 反例 1：漏写 --backend-id。
		missingFlag := "```bash\nohmynet traffic import-neko --from ./stats.db --instance inst_01\n```\n"
		if errs := checkImportNekoDocFlags(newFixture(missingFlag)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "--backend-id") {
			t.Fatalf("expected missing --backend-id violation, got: %v", errs)
		}

		// 反例 2：拼错为共享前缀的 --backend-identifier，不得因子串匹配放行。
		prefixTrap := "```bash\nohmynet traffic import-neko --from ./stats.db --backend-identifier 1 --instance inst_01\n```\n"
		if errs := checkImportNekoDocFlags(newFixture(prefixTrap)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "--backend-id") {
			t.Fatalf("expected --backend-identifier prefix trap to fail missing --backend-id, got: %v", errs)
		}
	})

	t.Run("image_pins_active_compose_exact_tags_and_next_release_upgrade", func(t *testing.T) {
		baseCompose := "services:\n  ohmynet:\n    image: ghcr.io/derrors/ohmynet:${OHMYNET_VERSION:-v1.2.3}\n"
		baseDeploy := "更换 `ghcr.io/derrors/ohmynet:<version>` 镜像标签，安装 `sh install.sh --version v1.2.3`。\n" +
			"```yaml\nservices:\n  ohmynet:\n    image: ghcr.io/derrors/ohmynet:${OHMYNET_VERSION:-v1.2.3}\n```\n" +
			"历史降级示例：`ohmynet update apply --version v0.1.0 --allow-downgrade`。\n" +
			"未来升级示意：`OHMYNET_VERSION=v2.0.0 docker compose pull`。\n"
		baseAgent := "拉取 `ghcr.io/derrors/ohmynet-agent:v1.2.3`。\n" +
			"```yaml\nservices:\n  ohmynet-agent:\n    image: ghcr.io/derrors/ohmynet-agent:${OHMYNET_VERSION:-v1.2.3}\n```\n" +
			"```text\nohmynet-agent v1.2.3 (frp 0.72.0) listening\n```\n" +
			"```bash\nVERSION=\"v1.2.3\"\n```\n"

		newFixture := func(compose, deployDoc, agentDoc string) string {
			tmp := t.TempDir()
			writeFixtureFiles(t, tmp, map[string]string{
				"deploy/docker-compose.yml": compose,
				"docs/deploy.md":            deployDoc,
				"docs/agent.md":             agentDoc,
			})
			return tmp
		}

		// 正例 1：自足样本通过，历史降级与未来升级示意无误报。
		if errs := checkExampleImagePins(newFixture(baseCompose, baseDeploy, baseAgent)); len(errs) > 0 {
			t.Fatalf("valid pinned fixture failed: %v", errs)
		}

		// 反例 1：保留上方正确 GHCR 散文，仅把活动 Compose image: 行退回 ohmynet-agent:latest，必须拦住。
		regressedComposeLine := strings.Replace(baseAgent,
			"image: ghcr.io/derrors/ohmynet-agent:${OHMYNET_VERSION:-v1.2.3}",
			"image: ohmynet-agent:latest",
			1,
		)
		if errs := checkExampleImagePins(newFixture(baseCompose, baseDeploy, regressedComposeLine)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "ohmynet-agent:latest") {
			t.Fatalf("expected active Compose image ohmynet-agent:latest violation, got: %v", errs)
		}

		// 反例 2：把活动 fallback 换成同前缀的预发布 tag v1.2.3-rc.1，必须拦住。
		rcAgent := strings.Replace(baseAgent, "${OHMYNET_VERSION:-v1.2.3}", "${OHMYNET_VERSION:-v1.2.3-rc.1}", 1)
		if errs := checkExampleImagePins(newFixture(baseCompose, baseDeploy, rcAgent)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "v1.2.3-rc.1") {
			t.Fatalf("expected prerelease suffix v1.2.3-rc.1 violation in agent doc, got: %v", errs)
		}
		rcCompose := strings.Replace(baseCompose, "${OHMYNET_VERSION:-v1.2.3}", "${OHMYNET_VERSION:-v1.2.3-rc.1}", 1)
		if errs := checkExampleImagePins(newFixture(rcCompose, baseDeploy, baseAgent)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "v1.2.3-rc.1") {
			t.Fatalf("expected prerelease suffix v1.2.3-rc.1 violation in compose, got: %v", errs)
		}

		// 反例 3：旧标签与浮动 GHCR :latest 均必须拦住。
		staleAgent := strings.Replace(baseAgent, "${OHMYNET_VERSION:-v1.2.3}", "${OHMYNET_VERSION:-v0.1.0}", 1)
		if errs := checkExampleImagePins(newFixture(baseCompose, baseDeploy, staleAgent)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "v0.1.0") {
			t.Fatalf("expected stale tag v0.1.0 violation, got: %v", errs)
		}
		floatingGHCR := strings.Replace(baseAgent, "ghcr.io/derrors/ohmynet-agent:${OHMYNET_VERSION:-v1.2.3}", "ghcr.io/derrors/ohmynet-agent:latest", 1)
		if errs := checkExampleImagePins(newFixture(baseCompose, baseDeploy, floatingGHCR)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), ":latest") {
			t.Fatalf("expected floating GHCR :latest violation, got: %v", errs)
		}

		// 真实文档统一升级到下一稳定版本的正例：动态读取当前默认版本并统一替换为合成新版本 v9.8.7，必须通过。
		realCopy := t.TempDir()
		copyRealFiles(realCopy, "deploy/docker-compose.yml", "docs/deploy.md", "docs/agent.md")
		realComposeBytes, err := os.ReadFile(filepath.Join(realCopy, "deploy", "docker-compose.yml"))
		if err != nil {
			t.Fatal(err)
		}
		curTag, err := parseComposeDefaultStableTag(string(realComposeBytes))
		if err != nil {
			t.Fatalf("parse current compose tag: %v", err)
		}
		const nextSyntheticTag = "v9.8.7"
		for _, rel := range []string{"deploy/docker-compose.yml", "docs/deploy.md", "docs/agent.md"} {
			p := filepath.Join(realCopy, filepath.FromSlash(rel))
			b, rErr := os.ReadFile(p)
			if rErr != nil {
				t.Fatal(rErr)
			}
			updated := strings.ReplaceAll(string(b), curTag, nextSyntheticTag)
			if err := os.WriteFile(p, []byte(updated), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if errs := checkExampleImagePins(realCopy); len(errs) > 0 {
			t.Fatalf("uniform next-release bump (%s -> %s) should pass, got: %v", curTag, nextSyntheticTag, errs)
		}
	})

	t.Run("stream_auth_catches_ws_http_target_and_url_query_tickets", func(t *testing.T) {
		validDoc := "```text\nGET /api/traffic/ws HTTP/1.1\nSec-WebSocket-Protocol: ohmynet-ticket.<ticket>\n```\n" +
			"若请求 URL 中携带 `?ticket=` 或 `?token=`，先擦除再返回 401。\n" +
			"隧道日志 SSE `/api/tunnel/servers/{id}/logs/stream?ticket=<ticket>` 保留一次性票据。\n"

		newFixture := func(doc string) string {
			tmp := t.TempDir()
			writeFixtureFiles(t, tmp, map[string]string{
				"docs/traffic-api.md": doc,
			})
			return tmp
		}

		// 正例：合法 WS 子协议握手 + 合法 SSE ?ticket= + 禁用形式正文说明，必须通过。
		if errs := checkStreamAuthDocs(newFixture(validDoc)); len(errs) > 0 {
			t.Fatalf("valid stream auth fixture failed: %v", errs)
		}

		// 反例 1：在 HTTP 握手请求行中加 URL 票据。
		httpTargetTicket := strings.Replace(validDoc, "GET /api/traffic/ws HTTP/1.1", "GET /api/traffic/ws?ticket=<ticket> HTTP/1.1", 1)
		if errs := checkStreamAuthDocs(newFixture(httpTargetTicket)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "?ticket=") {
			t.Fatalf("expected HTTP WS handshake query ticket violation, got: %v", errs)
		}

		// 反例 2：控制台日志 WS 请求行携带 ?token=。
		consoleTargetToken := validDoc + "\nGET /api/proxy/instances/{id}/console/logs/ws?token=<jwt> HTTP/1.1\n"
		if errs := checkStreamAuthDocs(newFixture(consoleTargetToken)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "?token=") {
			t.Fatalf("expected console WS query token violation, got: %v", errs)
		}

		// 反例 3：ws:// URL 形式携带 ?ticket=。
		wsURLTicket := validDoc + "\nws://<host>/api/traffic/ws?ticket=<ticket>\n"
		if errs := checkStreamAuthDocs(newFixture(wsURLTicket)); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "?ticket=") {
			t.Fatalf("expected ws:// query ticket violation, got: %v", errs)
		}
	})

	t.Run("local_links_catches_missing_doc_asset_and_second_srcset_candidate", func(t *testing.T) {
		tmp := t.TempDir()
		writeFixtureFiles(t, tmp, map[string]string{
			"docs/exists.md":        "# ok\n",
			"docs/images/first.svg": "<svg/>\n",
			"README.md": "[ok](docs/exists.md)\n" +
				"[broken](docs/missing.md)\n" +
				"<img src=\"docs/images/ghost.svg\">\n" +
				"<source srcset=\"docs/images/first.svg 1x, docs/images/second-missing.svg 2x\">\n",
		})
		errs := checkLocalMarkdownLinks(tmp)
		joined := strings.Join(errs, "\n")
		if len(errs) != 3 ||
			!strings.Contains(joined, "docs/missing.md") ||
			!strings.Contains(joined, "docs/images/ghost.svg") ||
			!strings.Contains(joined, "docs/images/second-missing.svg") {
			t.Fatalf("expected 3 broken local link errors (including 2nd srcset candidate), got: %v", errs)
		}
	})
}
