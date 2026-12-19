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
//   - Compose 与部署/Agent 文档中的当前示例镜像版本一致且不使用浮动 :latest；
//   - WebSocket 子协议鉴权与隧道日志 SSE 票据传递清晰区分且不含 URL 传票据的 WS 示例；
//   - 根目录与 docs/ 下全部 Markdown 的相对链接与静态资源引用均实际存在。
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
	Access string // "authenticated" | "admin"
}

func (r routeSpec) Key() string {
	return r.Method + " " + r.Path
}

func extractDeviceRoutesFromSource(repoRoot string) (deviceRoutes, mappingRoutes map[string]routeSpec, err error) {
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
			return nil, nil, fmt.Errorf("parse %s: %w", spec.rel, pErr)
		}

		// 记录函数内局部变量对应的鉴权中间件级别（如 userAuth / adminOnly）。
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			mwAccess := make(map[string]string)
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.AssignStmt:
					for i := 0; i < len(node.Lhs) && i < len(node.Rhs); i++ {
						ident, ok := node.Lhs[i].(*ast.Ident)
						if !ok {
							continue
						}
						if acc := classifyAuthMiddlewareExpr(node.Rhs[i]); acc != "" {
							mwAccess[ident.Name] = acc
						}
					}
				case *ast.CallExpr:
					bindSel, ok := node.Fun.(*ast.SelectorExpr)
					if !ok || bindSel.Sel.Name != "Bind" {
						return true
					}
					routeCall, ok := bindSel.X.(*ast.CallExpr)
					if !ok || len(routeCall.Args) < 1 {
						return true
					}
					routeSel, ok := routeCall.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					method := routeSel.Sel.Name
					switch method {
					case "GET", "POST", "PUT", "PATCH", "DELETE":
					default:
						return true
					}
					pathLit, ok := routeCall.Args[0].(*ast.BasicLit)
					if !ok || pathLit.Kind != token.STRING {
						return true
					}
					routePath, uErr := strconv.Unquote(pathLit.Value)
					if uErr != nil || !strings.HasPrefix(routePath, spec.prefix) {
						return true
					}
					access := ""
					for _, arg := range node.Args {
						if a := resolveAuthAccess(arg, mwAccess); a != "" {
							access = a
							break
						}
					}
					if access == "" {
						access = "unknown"
					}
					r := routeSpec{Method: method, Path: routePath, Access: access}
					spec.target[r.Key()] = r
				}
				return true
			})
		}
	}
	return deviceRoutes, mappingRoutes, nil
}

func classifyAuthMiddlewareExpr(expr ast.Expr) string {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return ""
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	switch sel.Sel.Name {
	case "RequireUser":
		return "authenticated"
	case "RequireRole":
		if len(call.Args) > 0 {
			switch a := call.Args[0].(type) {
			case *ast.SelectorExpr:
				if a.Sel.Name == "RoleAdmin" {
					return "admin"
				}
			case *ast.BasicLit:
				if v, err := strconv.Unquote(a.Value); err == nil && strings.EqualFold(v, "admin") {
					return "admin"
				}
			}
		}
		return "admin"
	default:
		return ""
	}
}

func resolveAuthAccess(expr ast.Expr, mwAccess map[string]string) string {
	if ident, ok := expr.(*ast.Ident); ok {
		return mwAccess[ident.Name]
	}
	return classifyAuthMiddlewareExpr(expr)
}

var (
	inlineCodeSpanRe      = regexp.MustCompile("`([^`]+)`")
	explicitMethodPathRe  = regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE)\s+(/api/[^\s` + "`" + `|]+)`)
	combinedMethodPathRe  = regexp.MustCompile(`\b((?:GET|POST|PUT|PATCH|DELETE)(?:\s*[/|]\s*(?:GET|POST|PUT|PATCH|DELETE))+)\s+(/api/[^\s` + "`" + `|]+)`)
	singleHTTPMethodToken = regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE)\b`)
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

		parsed := parseRouteColumn(col0, access)
		if len(parsed) == 0 {
			errs = append(errs, fmt.Sprintf("docs/traffic-api.md: could not parse HTTP method/path from row %q", col0))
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
			}
		}
	}
	return deviceRoutes, mappingRoutes, errs
}

func parseRouteColumn(col, access string) []routeSpec {
	seen := make(map[string]struct{})
	var out []routeSpec
	add := func(method, path string) {
		key := method + " " + path
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, routeSpec{Method: method, Path: path, Access: access})
	}

	// 支持同一路径合写多个方法，如 `PUT / PATCH /api/devices/{id}`、`PUT|PATCH /api/devices/{id}`、
	// 或 `PUT /api/devices/{id}` / `PATCH /api/devices/{id}`。
	cleaned := strings.ReplaceAll(col, "`", "")
	for _, m := range combinedMethodPathRe.FindAllStringSubmatch(cleaned, -1) {
		methods := singleHTTPMethodToken.FindAllString(m[1], -1)
		path := m[2]
		for _, method := range methods {
			add(method, path)
		}
	}
	for _, m := range explicitMethodPathRe.FindAllStringSubmatch(cleaned, -1) {
		add(m[1], m[2])
	}
	return out
}

func normalizeDocAccess(raw string) string {
	s := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(raw, "`", "")))
	switch {
	case strings.Contains(s, "requireuser"), strings.Contains(s, "authenticated"), strings.Contains(s, "已登录"):
		return "authenticated"
	case strings.Contains(s, "admin"), strings.Contains(s, "管理员"):
		return "admin"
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
	srcDevices, srcMappings, err := extractDeviceRoutesFromSource(repoRoot)
	if err != nil {
		return []string{err.Error()}
	}
	if len(srcDevices) == 0 || len(srcMappings) == 0 {
		return []string{fmt.Sprintf("failed to discover routes from source (devices=%d, mappings=%d)", len(srcDevices), len(srcMappings))}
	}

	raw, err := os.ReadFile(filepath.Join(repoRoot, "docs", "traffic-api.md"))
	if err != nil {
		return []string{fmt.Sprintf("read docs/traffic-api.md: %v", err)}
	}
	docDevices, docMappings, errs := parseDocDeviceRoutes(string(raw))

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
				// 仅检验带参数的命令行调用，跳过仅提及子命令名的短标记（如 `ohmynet traffic import-neko`）。
				if !strings.Contains(cmd, "--") {
					continue
				}
				foundCmd = true
				for _, f := range requiredFlags {
					if !strings.Contains(cmd, f) {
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
	composeDefaultImageRe = regexp.MustCompile(`ghcr\.io/derrors/ohmynet:\$\{OHMYNET_VERSION:-(v[0-9]+\.[0-9]+\.[0-9]+)\}`)
	ghcrPinnedImageRe     = regexp.MustCompile(`ghcr\.io/derrors/ohmynet(?:-agent)?:(?:\$\{OHMYNET_VERSION:-)?(v[0-9]+\.[0-9]+\.[0-9]+|latest)\}?`)
	installVersionFlagRe  = regexp.MustCompile(`install\.sh\s+--version\s+(v[0-9]+\.[0-9]+\.[0-9]+)`)
	agentBannerVersionRe  = regexp.MustCompile(`ohmynet-agent\s+(v[0-9]+\.[0-9]+\.[0-9]+)\s+\(frp`)
	agentDownloadVerRe    = regexp.MustCompile(`VERSION="(v[0-9]+\.[0-9]+\.[0-9]+)"`)
)

func checkExampleImagePins(repoRoot string) []string {
	var errs []string

	composeRaw, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "docker-compose.yml"))
	if err != nil {
		return []string{fmt.Sprintf("read deploy/docker-compose.yml: %v", err)}
	}
	m := composeDefaultImageRe.FindStringSubmatch(string(composeRaw))
	if len(m) < 2 {
		return []string{"deploy/docker-compose.yml: missing pinned default ghcr.io/derrors/ohmynet:${OHMYNET_VERSION:-vX.Y.Z} tag"}
	}
	expectedTag := m[1]

	// 检查 deploy/docker-compose.yml、docs/deploy.md 与 docs/agent.md 中的当前示例版本 pin 一致，
	// 且禁止在示例中使用浮动 ghcr.io/derrors/ohmynet(-agent)?:latest；
	// 不拦截历史降级示例（如 update apply --version v0.1.0 --allow-downgrade）或 CHANGELOG 历史记录。
	for _, rel := range []string{"deploy/docker-compose.yml", "docs/deploy.md", "docs/agent.md"} {
		raw, rErr := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		if rErr != nil {
			errs = append(errs, fmt.Sprintf("%s: read failed: %v", rel, rErr))
			continue
		}
		content := string(raw)
		matches := ghcrPinnedImageRe.FindAllStringSubmatch(content, -1)
		if len(matches) == 0 {
			errs = append(errs, fmt.Sprintf("%s: missing pinned ghcr.io/derrors/ohmynet* image tag", rel))
		}
		for _, hit := range matches {
			tag := hit[1]
			if tag == "latest" {
				errs = append(errs, fmt.Sprintf("%s: floating GHCR :latest tag disallowed in examples (%s)", rel, hit[0]))
			} else if tag != expectedTag {
				errs = append(errs, fmt.Sprintf("%s: image tag %s does not match deploy/docker-compose.yml default %s (%s)", rel, tag, expectedTag, hit[0]))
			}
		}

		if rel == "docs/deploy.md" {
			for _, hit := range installVersionFlagRe.FindAllStringSubmatch(content, -1) {
				if hit[1] != expectedTag {
					errs = append(errs, fmt.Sprintf("%s: install.sh --version %s does not match %s", rel, hit[1], expectedTag))
				}
			}
		}
		if rel == "docs/agent.md" {
			for _, hit := range agentBannerVersionRe.FindAllStringSubmatch(content, -1) {
				if hit[1] != expectedTag {
					errs = append(errs, fmt.Sprintf("%s: agent startup banner version %s does not match %s", rel, hit[1], expectedTag))
				}
			}
			for _, hit := range agentDownloadVerRe.FindAllStringSubmatch(content, -1) {
				if hit[1] != expectedTag {
					errs = append(errs, fmt.Sprintf("%s: agent download VERSION=%s does not match %s", rel, hit[1], expectedTag))
				}
			}
		}
	}

	sort.Strings(errs)
	return errs
}

var wsQueryTicketURLExampleRe = regexp.MustCompile(`wss?://[^\s` + "`" + `]+(?:/api/traffic/ws|/console/logs/ws)\?[^\s` + "`" + `]*(?:ticket|token)=`)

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
	if hit := wsQueryTicketURLExampleRe.FindString(content); hit != "" {
		errs = append(errs, fmt.Sprintf("docs/traffic-api.md: WebSocket URL must not instruct query ?ticket=/?token= (%s)", hit))
	}
	if !strings.Contains(content, "SSE") || !strings.Contains(content, "/api/tunnel/servers/{id}/logs/stream") {
		errs = append(errs, "docs/traffic-api.md: must distinguish tunnel SSE log stream ticket passing from WebSocket subprotocol auth")
	}
	return errs
}

var (
	markdownLinkRe = regexp.MustCompile(`!?\[[^\]]*\]\(([^)]+)\)`)
	htmlAttrRefRe  = regexp.MustCompile(`(?i)\b(?:href|src|srcset)="([^"]+)"`)
)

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
				targets = append(targets, m[1])
			}
			for _, m := range htmlAttrRefRe.FindAllStringSubmatch(cleaned, -1) {
				targets = append(targets, m[1])
			}
			for _, rawTarget := range targets {
				target := cleanLinkTarget(rawTarget)
				if target == "" {
					continue
				}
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

// TestDocumentationConsistencyGuardsCases 在隔离临时副本中验证守卫的反例拦截能力与正例不误报。
func TestDocumentationConsistencyGuardsCases(t *testing.T) {
	realRoot := findRepoRoot(t)

	copyFiles := func(dst string, relPaths ...string) {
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

	t.Run("device_routes_catches_missing_method_and_role_drift_without_false_positive_on_combined_put_patch", func(t *testing.T) {
		tmp := t.TempDir()
		copyFiles(tmp,
			"internal/device/http.go",
			"internal/device/port_mapping_http.go",
			"docs/traffic-api.md",
		)
		docPath := filepath.Join(tmp, "docs", "traffic-api.md")
		orig, err := os.ReadFile(docPath)
		if err != nil {
			t.Fatal(err)
		}

		// 正例：同一路径用 `PUT / PATCH /api/devices/{id}` 合写，不得误报。
		combined := strings.Replace(string(orig),
			"`PUT /api/devices/{id}` / `PATCH /api/devices/{id}`",
			"`PUT / PATCH /api/devices/{id}`",
			1,
		)
		if err := os.WriteFile(docPath, []byte(combined), 0o644); err != nil {
			t.Fatal(err)
		}
		if errs := checkDeviceRouteDocParity(tmp); len(errs) > 0 {
			t.Fatalf("combined PUT/PATCH syntax caused false positive: %v", errs)
		}

		// 反例 1：删掉 PATCH 方法，必须拦住。
		droppedMethod := strings.Replace(string(orig),
			"`PUT /api/devices/{id}` / `PATCH /api/devices/{id}`",
			"`PUT /api/devices/{id}`",
			1,
		)
		if err := os.WriteFile(docPath, []byte(droppedMethod), 0o644); err != nil {
			t.Fatal(err)
		}
		if errs := checkDeviceRouteDocParity(tmp); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "PATCH /api/devices/{id}") {
			t.Fatalf("expected missing PATCH /api/devices/{id} violation, got: %v", errs)
		}

		// 反例 2：将管理员专用接口改为 RequireUser，必须拦住。
		wrongRole := strings.Replace(string(orig),
			"| `GET /api/devices/discovery/status` | admin |",
			"| `GET /api/devices/discovery/status` | `RequireUser` |",
			1,
		)
		if err := os.WriteFile(docPath, []byte(wrongRole), 0o644); err != nil {
			t.Fatal(err)
		}
		if errs := checkDeviceRouteDocParity(tmp); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "permission mismatch") {
			t.Fatalf("expected permission mismatch violation, got: %v", errs)
		}

		// 反例 3：删掉一条端口映射路由，必须拦住。
		droppedPort := strings.Replace(string(orig),
			"| `POST /api/device/port-mappings/scan-orphans` | admin |",
			"| `POST /api/device/other` | admin |",
			1,
		)
		if err := os.WriteFile(docPath, []byte(droppedPort), 0o644); err != nil {
			t.Fatal(err)
		}
		if errs := checkDeviceRouteDocParity(tmp); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "scan-orphans") {
			t.Fatalf("expected missing port-mapping route violation, got: %v", errs)
		}
	})

	t.Run("import_neko_catches_missing_required_flag", func(t *testing.T) {
		tmp := t.TempDir()
		copyFiles(tmp,
			"internal/core/server/server.go",
			"README.md",
			"README.zh-CN.md",
			"docs/design.md",
			"docs/development.md",
		)
		zhPath := filepath.Join(tmp, "README.zh-CN.md")
		orig, err := os.ReadFile(zhPath)
		if err != nil {
			t.Fatal(err)
		}
		broken := strings.Replace(string(orig), "--backend-id <id> ", "", 1)
		if err := os.WriteFile(zhPath, []byte(broken), 0o644); err != nil {
			t.Fatal(err)
		}
		errs := checkImportNekoDocFlags(tmp)
		if len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "--backend-id") {
			t.Fatalf("expected missing --backend-id violation, got: %v", errs)
		}
	})

	t.Run("image_pins_catches_mismatch_and_latest_but_allows_historical_downgrade_narrative", func(t *testing.T) {
		tmp := t.TempDir()
		copyFiles(tmp,
			"deploy/docker-compose.yml",
			"docs/deploy.md",
			"docs/agent.md",
		)
		// 基线本身在 docs/deploy.md 中含历史降级示例 v0.1.0 与升级示例 v0.2.0，应零误报通过。
		if errs := checkExampleImagePins(tmp); len(errs) > 0 {
			t.Fatalf("historical downgrade/upgrade examples should not trigger false positive: %v", errs)
		}

		agentPath := filepath.Join(tmp, "docs", "agent.md")
		orig, err := os.ReadFile(agentPath)
		if err != nil {
			t.Fatal(err)
		}

		// 反例 1：镜像 pin 退回旧标签 v0.1.0。
		stalePin := strings.Replace(string(orig),
			"ghcr.io/derrors/ohmynet-agent:${OHMYNET_VERSION:-v0.1.2}",
			"ghcr.io/derrors/ohmynet-agent:${OHMYNET_VERSION:-v0.1.0}",
			1,
		)
		if err := os.WriteFile(agentPath, []byte(stalePin), 0o644); err != nil {
			t.Fatal(err)
		}
		if errs := checkExampleImagePins(tmp); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "v0.1.0") {
			t.Fatalf("expected stale image pin violation, got: %v", errs)
		}

		// 反例 2：使用浮动 :latest。
		floating := strings.Replace(string(orig),
			"ghcr.io/derrors/ohmynet-agent:${OHMYNET_VERSION:-v0.1.2}",
			"ghcr.io/derrors/ohmynet-agent:latest",
			1,
		)
		if err := os.WriteFile(agentPath, []byte(floating), 0o644); err != nil {
			t.Fatal(err)
		}
		if errs := checkExampleImagePins(tmp); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), ":latest") {
			t.Fatalf("expected floating :latest violation, got: %v", errs)
		}
	})

	t.Run("stream_auth_catches_ws_query_ticket_example", func(t *testing.T) {
		tmp := t.TempDir()
		copyFiles(tmp, "docs/traffic-api.md")
		docPath := filepath.Join(tmp, "docs", "traffic-api.md")
		orig, err := os.ReadFile(docPath)
		if err != nil {
			t.Fatal(err)
		}
		bad := string(orig) + "\nws://<host>/api/traffic/ws?ticket=<ticket>\n"
		if err := os.WriteFile(docPath, []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		errs := checkStreamAuthDocs(tmp)
		if len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "?ticket=") {
			t.Fatalf("expected WS query ticket violation, got: %v", errs)
		}
	})

	t.Run("local_links_catches_missing_doc_and_asset", func(t *testing.T) {
		tmp := t.TempDir()
		if err := os.MkdirAll(filepath.Join(tmp, "docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		md := "[ok](docs/exists.md)\n[broken](docs/missing.md)\n<img src=\"docs/images/ghost.svg\">\n"
		if err := os.WriteFile(filepath.Join(tmp, "README.md"), []byte(md), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tmp, "docs", "exists.md"), []byte("# ok\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		errs := checkLocalMarkdownLinks(tmp)
		joined := strings.Join(errs, "\n")
		if len(errs) != 2 || !strings.Contains(joined, "docs/missing.md") || !strings.Contains(joined, "docs/images/ghost.svg") {
			t.Fatalf("expected 2 broken local link errors, got: %v", errs)
		}
	})
}
