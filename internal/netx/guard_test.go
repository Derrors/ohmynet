package netx_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// baseForbiddenSelectors 禁止所有业务模块生产代码及严格业务包测试绕过 netx 直接发起网络出站或系统 DNS 解析。
var baseForbiddenSelectors = map[string]map[string]bool{
	"net/http": {
		"DefaultClient": true,
		"Get":           true,
		"Post":          true,
		"PostForm":      true,
		"Head":          true,
	},
	"net": {
		"Dial":            true,
		"DialTimeout":     true,
		"DialIP":          true,
		"DialTCP":         true,
		"DialUDP":         true,
		"DialUnix":        true,
		"DefaultResolver": true,
		"LookupHost":      true,
		"LookupIP":        true,
		"LookupAddr":      true,
		"LookupCNAME":     true,
		"LookupNS":        true,
		"LookupTXT":       true,
		"LookupSRV":       true,
		"LookupMX":        true,
	},
}

// prodExtraForbiddenSelectors 仅在生产代码（!*_test.go，internal/netx 之外）中额外禁止的直连入口（M3）。
var prodExtraForbiddenSelectors = map[string]map[string]bool{
	"net/http": {
		"DefaultTransport": true,
	},
	"net": {
		"ListenUDP":          true,
		"ListenPacket":       true,
		"ListenMulticastUDP": true,
	},
	"crypto/tls": {
		"Dial":           true,
		"DialWithDialer": true,
	},
	"syscall": {
		"Socket": true,
	},
	"golang.org/x/sys/unix": {
		"Socket": true,
	},
	"golang.org/x/net/icmp": {
		"ListenPacket": true,
	},
	"golang.org/x/net/proxy": {
		"SOCKS5":               true,
		"FromURL":              true,
		"FromEnvironment":      true,
		"FromEnvironmentUsing": true,
		"Direct":               true,
	},
}

// prodForbiddenTypes 在生产代码（!*_test.go，internal/netx 之外）中禁止直接构造的网络客户端/拨号器/解析器类型（M3）。
// 仅禁止字面量构造（T{} / &T{}）、new(T) 以及非指针值声明（var x T），允许作为指针类型注解（*http.Client）接收 netx 实例。
var prodForbiddenTypes = map[string]map[string]bool{
	"net/http": {
		"Client":    true,
		"Transport": true,
	},
	"net": {
		"Dialer":       true,
		"Resolver":     true,
		"ListenConfig": true,
	},
	"crypto/tls": {
		"Dialer": true,
	},
}

// TestOutboundNetworkASTGuard 使用 go/ast 静态校验：
//   - internal/netdiag、internal/ddns、internal/mihomo、internal/traffic、internal/geoip
//     以及所有非测试生产代码（cmd/、internal/ 中除 internal/netx 外）严禁绕过 netx 直接发起网络出站或系统 DNS 解析；
//   - 所有非测试生产代码严禁点导入、严禁直接构造 http.Client/http.Transport/net.Dialer/net.Resolver/net.ListenConfig/tls.Dialer、
//     严禁使用 http.DefaultTransport/net.ListenUDP/net.ListenPacket/tls.Dial*；
//   - 所有非测试生产代码中 github.com/coder/websocket.Dial 不得作为方法值逃逸，且每次调用必须在流敏感分析下
//     传入显式非 nil 且非自建字面量的 HTTPClient；
//   - 全仓库 UPnP 写动作字符串守卫（M6b §3 #6 / D2）：
//     AddPortMapping 与 DeletePortMapping 仅允许出现在 internal/device/adapter/upnpigd/（含 igdmock）下；
//     其余 5 个禁止动作与 WANIPv6FirewallControl 全仓库（包括 upnpigd 本身）严禁出现。
func TestOutboundNetworkASTGuard(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate guard_test.go")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	thisAbs, _ := filepath.Abs(thisFile)

	checkedDirs := []string{
		filepath.Join(repoRoot, "cmd"),
		filepath.Join(repoRoot, "internal"),
	}
	netxDir := filepath.Join(repoRoot, "internal", "netx")
	// VPS 端独立二进制 ohmynet-agent（cmd/ohmynet-agent 与 internal/agentd）运行在远端 VPS 上而非家庭网关宿主机，
	// 不使用也不依赖 netx；ohmynet 控制面连接 agent 的客户端位于 internal/agent（纳入下方 strictPkgs 强制走 netx）。
	vpsAgentDirs := map[string]bool{
		filepath.Join(repoRoot, "cmd", "ohmynet-agent"): true,
		filepath.Join(repoRoot, "internal", "agentd"):   true,
	}
	strictPkgs := []string{
		filepath.Join(repoRoot, "internal", "netdiag"),
		filepath.Join(repoRoot, "internal", "netdiag", "linkprobe"),
		filepath.Join(repoRoot, "internal", "ddns"),
		filepath.Join(repoRoot, "internal", "mihomo"),
		filepath.Join(repoRoot, "internal", "traffic"),
		filepath.Join(repoRoot, "internal", "geoip"),
		filepath.Join(repoRoot, "internal", "acme"),
		filepath.Join(repoRoot, "internal", "ingress"),
		filepath.Join(repoRoot, "internal", "tunnel"),
		filepath.Join(repoRoot, "internal", "agent"),
		filepath.Join(repoRoot, "internal", "proxy"),
		filepath.Join(repoRoot, "internal", "device"),
	}

	fset := token.NewFileSet()
	for _, dir := range checkedDirs {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path == netxDir || vpsAgentDirs[path] {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") {
				return nil
			}
			isTest := strings.HasSuffix(path, "_test.go")
			inStrictPkg := false
			for _, p := range strictPkgs {
				if strings.HasPrefix(path, p) {
					inStrictPkg = true
					break
				}
			}
			// 非严格包的测试允许使用本地 HTTP/WS 客户端做端到端测试；
			// 全部生产代码（!isTest）受全量 M3 规则保护，严格业务包测试受基础直连禁止清单保护。
			if isTest && !inStrictPkg {
				return nil
			}
			fileAST, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				t.Errorf("parse %s: %v", path, parseErr)
				return nil
			}

			rel, _ := filepath.Rel(repoRoot, path)
			for _, v := range inspectFileForOutboundViolations(fset, fileAST, !isTest) {
				t.Errorf("%s: %s", rel, v)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}

	// 全仓库 UPnP 写动作字符串扫描（M6b §3 #6 / D2，排除本测试文件本身与 .git/.local/node_modules/bin/dist）。
	skipDirs := map[string]bool{
		".git":         true,
		".local":       true,
		"node_modules": true,
		"bin":          true,
		"dist":         true,
	}

	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		abs, _ := filepath.Abs(path)
		if abs == thisAbs {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".go" && ext != ".ts" && ext != ".tsx" && ext != ".js" {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		rel, _ := filepath.Rel(repoRoot, path)
		for _, v := range checkUPnPStringPolicy(rel, string(raw)) {
			t.Error(v)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo root for UPnP write check: %v", err)
	}
}

// checkUPnPStringPolicy 校验 M6b §3 #6 / D2 的 UPnP 字符串守卫策略：
//   - AddPortMapping / DeletePortMapping 仅允许出现在 internal/device/adapter/upnpigd/（含 igdmock）下；
//   - AddAnyPortMapping / DeletePortMappingRange / SetConnectionType / ForceTermination / RequestConnection / WANIPv6FirewallControl
//     全仓库严禁出现，包括 internal/device/adapter/upnpigd/ 本身。
func checkUPnPStringPolicy(relPath, content string) []string {
	scopedUPnPWrites := []string{
		"AddPortMapping",
		"DeletePortMapping",
	}
	alwaysForbiddenUPnPStrings := []string{
		"AddAnyPortMapping",
		"DeletePortMappingRange",
		"SetConnectionType",
		"ForceTermination",
		"RequestConnection",
		"WANIPv6FirewallControl",
	}

	relSlash := filepath.ToSlash(relPath)
	inUPnPIGD := strings.HasPrefix(relSlash, "internal/device/adapter/upnpigd/") ||
		strings.HasPrefix(relSlash, "internal/testutil/igdmock/")

	var violations []string
	if !inUPnPIGD {
		for _, s := range scopedUPnPWrites {
			if strings.Contains(content, s) {
				violations = append(violations, fmt.Sprintf("UPnP write action string %q is only allowed under internal/device/adapter/upnpigd/, found in %s", s, relSlash))
			}
		}
	}
	for _, s := range alwaysForbiddenUPnPStrings {
		if strings.Contains(content, s) {
			violations = append(violations, fmt.Sprintf("forbidden UPnP action/service string %q found in %s (forbidden repo-wide including upnpigd)", s, relSlash))
		}
	}
	return violations
}

func inspectFileForOutboundViolations(fset *token.FileSet, fileAST *ast.File, strictProd bool) []string {
	var violations []string

	aliasToPkg := make(map[string]string)
	wsAliases := make(map[string]bool)
	httpAliases := make(map[string]bool)

	for _, imp := range fileAST.Imports {
		pkgPath := strings.Trim(imp.Path.Value, `"`)
		if strictProd && imp.Name != nil && imp.Name.Name == "." {
			pos := fset.Position(imp.Pos())
			violations = append(violations, fmt.Sprintf("line %d: dot import of %q is forbidden in production code", pos.Line, pkgPath))
			continue
		}
		alias := filepath.Base(pkgPath)
		if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "_" {
			alias = imp.Name.Name
		}
		if _, ok := baseForbiddenSelectors[pkgPath]; ok {
			aliasToPkg[alias] = pkgPath
		}
		if strictProd {
			if _, ok := prodExtraForbiddenSelectors[pkgPath]; ok {
				aliasToPkg[alias] = pkgPath
			}
			if _, ok := prodForbiddenTypes[pkgPath]; ok {
				aliasToPkg[alias] = pkgPath
			}
		}
		if pkgPath == "github.com/coder/websocket" {
			wsAliases[alias] = true
		}
		if pkgPath == "net/http" {
			httpAliases[alias] = true
		}
	}

	isForbiddenType := func(expr ast.Expr) (string, string, bool) {
		sel, ok := expr.(*ast.SelectorExpr)
		if !ok {
			return "", "", false
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok {
			return "", "", false
		}
		pkgPath, watched := aliasToPkg[ident.Name]
		if !watched {
			return "", "", false
		}
		if prodForbiddenTypes[pkgPath][sel.Sel.Name] {
			return pkgPath, sel.Sel.Name, true
		}
		return "", "", false
	}

	// 1. 全文件扫描禁止选择器、禁止类型构造（字面量/new/值声明/值内嵌），覆盖 FuncDecl、GenDecl、FuncLit 等全部节点。
	if len(aliasToPkg) > 0 {
		ast.Inspect(fileAST, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				ident, ok := node.X.(*ast.Ident)
				if !ok {
					return true
				}
				pkgPath, watched := aliasToPkg[ident.Name]
				if !watched {
					return true
				}
				if baseForbiddenSelectors[pkgPath][node.Sel.Name] || (strictProd && prodExtraForbiddenSelectors[pkgPath][node.Sel.Name]) {
					pos := fset.Position(node.Pos())
					violations = append(violations, fmt.Sprintf("line %d: forbidden direct network/DNS call %s.%s (must go through internal/netx)", pos.Line, pkgPath, node.Sel.Name))
				}
			case *ast.CompositeLit:
				if strictProd {
					if pkgPath, typeName, bad := isForbiddenType(node.Type); bad {
						pos := fset.Position(node.Pos())
						violations = append(violations, fmt.Sprintf("line %d: forbidden composite literal %s.%s{} outside internal/netx", pos.Line, pkgPath, typeName))
					}
				}
			case *ast.CallExpr:
				if strictProd {
					if id, ok := node.Fun.(*ast.Ident); ok && id.Name == "new" && len(node.Args) == 1 {
						if pkgPath, typeName, bad := isForbiddenType(node.Args[0]); bad {
							pos := fset.Position(node.Pos())
							violations = append(violations, fmt.Sprintf("line %d: forbidden new(%s.%s) outside internal/netx", pos.Line, pkgPath, typeName))
						}
					}
				}
			case *ast.ValueSpec:
				if strictProd && node.Type != nil {
					if pkgPath, typeName, bad := isForbiddenType(node.Type); bad {
						pos := fset.Position(node.Pos())
						violations = append(violations, fmt.Sprintf("line %d: forbidden value declaration of %s.%s outside internal/netx (use pointer from netx)", pos.Line, pkgPath, typeName))
					}
				}
			case *ast.Field:
				if strictProd && node.Type != nil {
					if pkgPath, typeName, bad := isForbiddenType(node.Type); bad {
						pos := fset.Position(node.Pos())
						violations = append(violations, fmt.Sprintf("line %d: forbidden value field/param of %s.%s outside internal/netx (use pointer from netx)", pos.Line, pkgPath, typeName))
					}
				}
			case *ast.TypeSpec:
				if strictProd && node.Type != nil {
					if pkgPath, typeName, bad := isForbiddenType(node.Type); bad {
						pos := fset.Position(node.Pos())
						violations = append(violations, fmt.Sprintf("line %d: forbidden type alias/definition of %s.%s outside internal/netx", pos.Line, pkgPath, typeName))
					}
				}
			}
			return true
		})
	}

	// 2. 生产代码全文件扫描 websocket.Dial（禁止方法值逃逸 + 流敏感 DialOptions.HTTPClient 校验）。
	if strictProd && len(wsAliases) > 0 {
		violations = append(violations, inspectWebsocketDials(fset, fileAST, wsAliases, httpAliases)...)
	}

	return violations
}

// inspectWebsocketDials 在整个文件范围内（包含 GenDecl、FuncDecl、FuncLit 与全部子块）检查：
//  1. github.com/coder/websocket.Dial 绝不能出现在非直接调用位置（防止方法值逃逸如 d := websocket.Dial）；
//  2. 每次直接调用都必须传入有效的 DialOptions，且流敏感追踪保证其 HTTPClient 非 nil 且不是自建 http.Client 字面量。
func inspectWebsocketDials(fset *token.FileSet, fileAST *ast.File, wsAliases, httpAliases map[string]bool) []string {
	var violations []string

	// Pass 1：找出所有直接作为 CallExpr.Fun 的 websocket.Dial 选择器，其余出现位置一律报逃逸错误。
	directCallFuns := make(map[*ast.SelectorExpr]bool)
	ast.Inspect(fileAST, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && isWSDialSelector(sel, wsAliases) {
				directCallFuns[sel] = true
			}
		}
		return true
	})
	ast.Inspect(fileAST, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && isWSDialSelector(sel, wsAliases) && !directCallFuns[sel] {
			pos := fset.Position(sel.Pos())
			violations = append(violations, fmt.Sprintf("line %d: websocket.Dial used outside direct call (function value escape is forbidden)", pos.Line))
		}
		return true
	})

	// Pass 2：按语句执行顺序递归检查所有声明、函数体与闭包，执行流敏感的变量追踪（含未初始化 nil 客户端与闭包/别名失效，R2 S3）。
	type flowState struct {
		validOpts  map[string]bool // 确定携带有效非 nil netx HTTPClient 的 DialOptions 变量
		nilClients map[string]bool // 已知为 nil（或未初始化）的 *http.Client 变量
	}
	newFlowState := func() *flowState {
		return &flowState{
			validOpts:  make(map[string]bool),
			nilClients: make(map[string]bool),
		}
	}
	cloneFlowState := func(s *flowState) *flowState {
		return &flowState{
			validOpts:  maps.Clone(s.validOpts),
			nilClients: maps.Clone(s.nilClients),
		}
	}

	var checkExpr func(expr ast.Expr, st *flowState)
	var checkStmt func(stmt ast.Stmt, st *flowState)
	var checkStmtList func(stmts []ast.Stmt, st *flowState)

	checkExpr = func(expr ast.Expr, st *flowState) {
		if expr == nil {
			return
		}
		switch e := expr.(type) {
		case *ast.FuncLit:
			// 闭包独立检查自身语句；若闭包体中对外层变量重新赋值或把任意 .HTTPClient 设为无效值，
			// 则立即撤销外层对应变量的有效状态，防止闭包篡改绕过（R2 S3）。
			if e.Body != nil {
				ast.Inspect(e.Body, func(n ast.Node) bool {
					assign, ok := n.(*ast.AssignStmt)
					if !ok {
						return true
					}
					for i, lhs := range assign.Lhs {
						var rhs ast.Expr
						if i < len(assign.Rhs) {
							rhs = assign.Rhs[i]
						}
						switch t := lhs.(type) {
						case *ast.Ident:
							if assign.Tok == token.ASSIGN {
								delete(st.validOpts, t.Name)
							}
						case *ast.SelectorExpr:
							if t.Sel.Name == "HTTPClient" && (rhs == nil || !isValidHTTPClientExpr(rhs, httpAliases, st.nilClients)) {
								clear(st.validOpts)
							}
						}
					}
					return true
				})
				checkStmtList(e.Body.List, newFlowState())
			}
		case *ast.CallExpr:
			checkExpr(e.Fun, st)
			for _, arg := range e.Args {
				checkExpr(arg, st)
			}
			if sel, ok := e.Fun.(*ast.SelectorExpr); ok && isWSDialSelector(sel, wsAliases) {
				pos := fset.Position(e.Pos())
				if len(e.Args) < 3 {
					violations = append(violations, fmt.Sprintf("line %d: websocket.Dial missing DialOptions with netx HTTPClient", pos.Line))
					return
				}
				optArg := e.Args[2]
				if isNilIdent(optArg) {
					violations = append(violations, fmt.Sprintf("line %d: websocket.Dial called with nil DialOptions (must pass netx HTTPClient)", pos.Line))
					return
				}
				if exprHasValidHTTPClient(optArg, httpAliases, st.nilClients) {
					return
				}
				if id := unwrapIdentOrAddr(optArg); id != "" && st.validOpts[id] {
					return
				}
				violations = append(violations, fmt.Sprintf("line %d: websocket.Dial DialOptions does not have a verified non-nil netx HTTPClient", pos.Line))
			}
		case *ast.CompositeLit:
			for _, elt := range e.Elts {
				checkExpr(elt, st)
			}
		case *ast.KeyValueExpr:
			checkExpr(e.Key, st)
			checkExpr(e.Value, st)
		case *ast.UnaryExpr:
			checkExpr(e.X, st)
		case *ast.BinaryExpr:
			checkExpr(e.X, st)
			checkExpr(e.Y, st)
		case *ast.ParenExpr:
			checkExpr(e.X, st)
		case *ast.SelectorExpr:
			checkExpr(e.X, st)
		case *ast.IndexExpr:
			checkExpr(e.X, st)
			checkExpr(e.Index, st)
		case *ast.IndexListExpr:
			checkExpr(e.X, st)
			for _, idx := range e.Indices {
				checkExpr(idx, st)
			}
		case *ast.SliceExpr:
			checkExpr(e.X, st)
			checkExpr(e.Low, st)
			checkExpr(e.High, st)
			checkExpr(e.Max, st)
		case *ast.TypeAssertExpr:
			checkExpr(e.X, st)
		case *ast.StarExpr:
			checkExpr(e.X, st)
		}
	}

	// checkBranch 在分支内使用外层状态拷贝检查；分支内任何使外层变量失效或变为 nil 的操作都会回写外层，
	// 而在单分支内新建/赋值的有效变量绝不提升到外层。
	checkBranch := func(stmts []ast.Stmt, outer *flowState) {
		branch := cloneFlowState(outer)
		checkStmtList(stmts, branch)
		for k := range outer.validOpts {
			if !branch.validOpts[k] {
				delete(outer.validOpts, k)
			}
		}
		for k := range branch.nilClients {
			outer.nilClients[k] = true
		}
	}

	checkStmt = func(stmt ast.Stmt, st *flowState) {
		if stmt == nil {
			return
		}
		switch s := stmt.(type) {
		case *ast.AssignStmt:
			for _, rhs := range s.Rhs {
				checkExpr(rhs, st)
			}
			for _, lhs := range s.Lhs {
				checkExpr(lhs, st)
			}
			for i, lhs := range s.Lhs {
				var rhs ast.Expr
				if i < len(s.Rhs) {
					rhs = s.Rhs[i]
				}
				switch target := lhs.(type) {
				case *ast.Ident:
					if rhs == nil || !isValidHTTPClientExpr(rhs, httpAliases, st.nilClients) {
						st.nilClients[target.Name] = true
					} else {
						delete(st.nilClients, target.Name)
					}
					if rhs != nil && exprHasValidHTTPClient(rhs, httpAliases, st.nilClients) {
						st.validOpts[target.Name] = true
					} else if rhs != nil && st.validOpts[unwrapIdentOrAddr(rhs)] {
						st.validOpts[target.Name] = true
					} else {
						// 重新赋值为 nil、空结构或未知来源时，立即撤销先前有效状态。
						delete(st.validOpts, target.Name)
					}
				case *ast.SelectorExpr:
					if target.Sel.Name == "HTTPClient" {
						if rhs != nil && isValidHTTPClientExpr(rhs, httpAliases, st.nilClients) {
							if id, ok := target.X.(*ast.Ident); ok {
								st.validOpts[id.Name] = true
							}
						} else {
							// 任何 .HTTPClient = nil/无效值（含通过别名写入）均保守撤销全部追踪的 opts，防止别名绕过（R2 S3）。
							clear(st.validOpts)
						}
					}
				}
			}
		case *ast.DeclStmt:
			if gd, ok := s.Decl.(*ast.GenDecl); ok {
				for _, spec := range gd.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for _, val := range vs.Values {
						checkExpr(val, st)
					}
					for i, name := range vs.Names {
						if i >= len(vs.Values) || !isValidHTTPClientExpr(vs.Values[i], httpAliases, st.nilClients) {
							st.nilClients[name.Name] = true
						} else {
							delete(st.nilClients, name.Name)
						}
						if i < len(vs.Values) && exprHasValidHTTPClient(vs.Values[i], httpAliases, st.nilClients) {
							st.validOpts[name.Name] = true
						} else if i < len(vs.Values) && st.validOpts[unwrapIdentOrAddr(vs.Values[i])] {
							st.validOpts[name.Name] = true
						} else {
							delete(st.validOpts, name.Name)
						}
					}
				}
			}
		case *ast.ExprStmt:
			checkExpr(s.X, st)
		case *ast.ReturnStmt:
			for _, res := range s.Results {
				checkExpr(res, st)
			}
		case *ast.DeferStmt:
			checkExpr(s.Call, st)
		case *ast.GoStmt:
			checkExpr(s.Call, st)
		case *ast.SendStmt:
			checkExpr(s.Chan, st)
			checkExpr(s.Value, st)
		case *ast.BlockStmt:
			checkStmtList(s.List, st)
		case *ast.LabeledStmt:
			checkStmt(s.Stmt, st)
		case *ast.IfStmt:
			if s.Init != nil {
				checkStmt(s.Init, st)
			}
			checkExpr(s.Cond, st)
			if s.Body != nil {
				checkBranch(s.Body.List, st)
			}
			if s.Else != nil {
				switch eb := s.Else.(type) {
				case *ast.BlockStmt:
					checkBranch(eb.List, st)
				default:
					checkBranch([]ast.Stmt{eb}, st)
				}
			}
		case *ast.ForStmt:
			if s.Init != nil {
				checkStmt(s.Init, st)
			}
			checkExpr(s.Cond, st)
			if s.Body != nil {
				checkBranch(s.Body.List, st)
			}
			if s.Post != nil {
				checkBranch([]ast.Stmt{s.Post}, st)
			}
		case *ast.RangeStmt:
			checkExpr(s.X, st)
			if s.Body != nil {
				checkBranch(s.Body.List, st)
			}
		case *ast.SwitchStmt:
			if s.Init != nil {
				checkStmt(s.Init, st)
			}
			checkExpr(s.Tag, st)
			if s.Body != nil {
				for _, clause := range s.Body.List {
					if cc, ok := clause.(*ast.CaseClause); ok {
						for _, e := range cc.List {
							checkExpr(e, st)
						}
						checkBranch(cc.Body, st)
					}
				}
			}
		case *ast.TypeSwitchStmt:
			if s.Init != nil {
				checkStmt(s.Init, st)
			}
			checkStmt(s.Assign, st)
			if s.Body != nil {
				for _, clause := range s.Body.List {
					if cc, ok := clause.(*ast.CaseClause); ok {
						checkBranch(cc.Body, st)
					}
				}
			}
		case *ast.SelectStmt:
			if s.Body != nil {
				for _, clause := range s.Body.List {
					if cc, ok := clause.(*ast.CommClause); ok {
						if cc.Comm != nil {
							checkStmt(cc.Comm, st)
						}
						checkBranch(cc.Body, st)
					}
				}
			}
		}
	}

	checkStmtList = func(stmts []ast.Stmt, st *flowState) {
		for _, stmt := range stmts {
			checkStmt(stmt, st)
		}
	}

	for _, decl := range fileAST.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				checkStmtList(d.Body.List, newFlowState())
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, val := range vs.Values {
						checkExpr(val, newFlowState())
					}
				}
			}
		}
	}

	return violations
}

func isWSDialSelector(sel *ast.SelectorExpr, wsAliases map[string]bool) bool {
	id, ok := sel.X.(*ast.Ident)
	return ok && wsAliases[id.Name] && sel.Sel.Name == "Dial"
}

func isNilIdent(expr ast.Expr) bool {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			break
		}
		expr = p.X
	}
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "nil"
}

func unwrapIdentOrAddr(expr ast.Expr) string {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			break
		}
		expr = p.X
	}
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			if id, ok := e.X.(*ast.Ident); ok {
				return id.Name
			}
		}
	}
	return ""
}

// isValidHTTPClientExpr 确保传入 DialOptions.HTTPClient 的表达式既不是 nil / (*http.Client)(nil) / 未初始化变量，
// 也不是绕过 netx 的 http.DefaultClient、&http.Client{} 或 new(http.Client)。
func isValidHTTPClientExpr(expr ast.Expr, httpAliases map[string]bool, nilClients map[string]bool) bool {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			break
		}
		expr = p.X
	}
	if expr == nil || isNilIdent(expr) {
		return false
	}
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = u.X
	}
	switch e := expr.(type) {
	case *ast.Ident:
		if nilClients[e.Name] {
			return false
		}
	case *ast.SelectorExpr:
		if id, ok := e.X.(*ast.Ident); ok && httpAliases[id.Name] && e.Sel.Name == "DefaultClient" {
			return false
		}
	case *ast.CompositeLit:
		if sel, ok := e.Type.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && httpAliases[id.Name] && sel.Sel.Name == "Client" {
				return false
			}
		}
	case *ast.CallExpr:
		// 拦截显式类型转换的 nil，如 (*http.Client)(nil)（R2 S3）。
		if len(e.Args) == 1 && isNilIdent(e.Args[0]) {
			return false
		}
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "new" && len(e.Args) == 1 {
			if sel, ok := e.Args[0].(*ast.SelectorExpr); ok {
				if pkgID, ok := sel.X.(*ast.Ident); ok && httpAliases[pkgID.Name] && sel.Sel.Name == "Client" {
					return false
				}
			}
		}
	}
	return true
}

func exprHasValidHTTPClient(expr ast.Expr, httpAliases map[string]bool, nilClients map[string]bool) bool {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			break
		}
		expr = p.X
	}
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = u.X
	}
	lit, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "HTTPClient" && isValidHTTPClientExpr(kv.Value, httpAliases, nilClients) {
			return true
		}
	}
	return false
}

// TestOutboundASTGuardCatchesAllBypasses 验证 M3 提出的全部绕过写法和新增禁止项均被准确拦截，且合法用法零误报。
func TestOutboundASTGuardCatchesAllBypasses(t *testing.T) {
	badCases := []struct {
		name string
		src  string
	}{
		{
			name: "package-level GenDecl func literal calling websocket.Dial with nil",
			src: `package sample
import ("context"; "github.com/coder/websocket")
var f = func(ctx context.Context) { _, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", nil) }
`,
		},
		{
			name: "websocket.Dial method/function value escape",
			src: `package sample
import ("context"; "github.com/coder/websocket")
func f(ctx context.Context) { d := websocket.Dial; _, _, _ = d(ctx, "ws://127.0.0.1:9090/connections", nil) }
`,
		},
		{
			name: "opts assigned valid client then overwritten to nil",
			src: `package sample
import ("context"; "net/http"; "github.com/coder/websocket")
func f(ctx context.Context, c *http.Client) {
	opts := &websocket.DialOptions{HTTPClient: c}
	opts = nil
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", opts)
}
`,
		},
		{
			name: "opts.HTTPClient overwritten to nil",
			src: `package sample
import ("context"; "net/http"; "github.com/coder/websocket")
func f(ctx context.Context, c *http.Client) {
	opts := &websocket.DialOptions{HTTPClient: c}
	opts.HTTPClient = nil
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", opts)
}
`,
		},
		{
			name: "opts invalidated inside conditional branch",
			src: `package sample
import ("context"; "net/http"; "github.com/coder/websocket")
func f(ctx context.Context, c *http.Client, cond bool) {
	opts := &websocket.DialOptions{HTTPClient: c}
	if cond { opts = nil }
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", opts)
}
`,
		},
		{
			name: "websocket.Dial with raw &http.Client{}",
			src: `package sample
import ("context"; "net/http"; "github.com/coder/websocket")
func f(ctx context.Context) {
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", &websocket.DialOptions{HTTPClient: &http.Client{}})
}
`,
		},
		{
			name: "new(http.Client)",
			src: `package sample
import "net/http"
func f() *http.Client { return new(http.Client) }
`,
		},
		{
			name: "value declaration var c http.Client",
			src: `package sample
import "net/http"
func f() { var c http.Client; _ = c }
`,
		},
		{
			name: "http.DefaultTransport",
			src: `package sample
import "net/http"
var tr = http.DefaultTransport
`,
		},
		{
			name: "http.Transport composite literal",
			src: `package sample
import "net/http"
var tr = &http.Transport{}
`,
		},
		{
			name: "net.Dialer literal",
			src: `package sample
import "net"
var d = &net.Dialer{}
`,
		},
		{
			name: "net.Resolver literal",
			src: `package sample
import "net"
var r = &net.Resolver{}
`,
		},
		{
			name: "net.ListenUDP",
			src: `package sample
import "net"
func f() { _, _ = net.ListenUDP("udp4", nil) }
`,
		},
		{
			name: "net.ListenPacket",
			src: `package sample
import "net"
func f() { _, _ = net.ListenPacket("udp4", ":0") }
`,
		},
		{
			name: "tls.Dial",
			src: `package sample
import "crypto/tls"
func f() { _, _ = tls.Dial("tcp", "example.com:443", nil) }
`,
		},
		{
			name: "dot import of net/http",
			src: `package sample
import . "net/http"
var _ = StatusOK
`,
		},
		{
			name: "net.ListenMulticastUDP",
			src: `package sample
import "net"
func f() { _, _ = net.ListenMulticastUDP("udp4", nil, nil) }
`,
		},
		{
			name: "type alias of http.Client",
			src: `package sample
import "net/http"
type C = http.Client
var _ *C
`,
		},
		{
			name: "typed nil (*http.Client)(nil) in DialOptions",
			src: `package sample
import ("context"; "net/http"; "github.com/coder/websocket")
func f(ctx context.Context) {
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", &websocket.DialOptions{HTTPClient: (*http.Client)(nil)})
}
`,
		},
		{
			name: "uninitialized var c *http.Client passed as HTTPClient",
			src: `package sample
import ("context"; "net/http"; "github.com/coder/websocket")
func f(ctx context.Context) {
	var c *http.Client
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", &websocket.DialOptions{HTTPClient: c})
}
`,
		},
		{
			name: "syscall.Socket outside netx (M6a A4)",
			src: `package sample
import "syscall"
func f() { _, _ = syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP) }
`,
		},
		{
			name: "unix.Socket outside netx (M6a A4)",
			src: `package sample
import "golang.org/x/sys/unix"
func f() { _, _ = unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP) }
`,
		},
		{
			name: "icmp.ListenPacket outside netx (M6a A4)",
			src: `package sample
import "golang.org/x/net/icmp"
func f() { _, _ = icmp.ListenPacket("udp4", "192.168.1.2") }
`,
		},
		{
			name: "x/net/proxy.SOCKS5 outside netx (M6a D5)",
			src: `package sample
import "golang.org/x/net/proxy"
func f() { _, _ = proxy.SOCKS5("tcp", "127.0.0.1:7890", nil, proxy.Direct) }
`,
		},
		{
			name: "x/net/proxy.FromEnvironment outside netx (M6a D5)",
			src: `package sample
import "golang.org/x/net/proxy"
func f() { _ = proxy.FromEnvironment() }
`,
		},
		{
			name: "closure clears opts.HTTPClient to nil",
			src: `package sample
import ("context"; "net/http"; "github.com/coder/websocket")
func f(ctx context.Context, c *http.Client) {
	opts := &websocket.DialOptions{HTTPClient: c}
	func() { opts.HTTPClient = nil }()
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", opts)
}
`,
		},
		{
			name: "alias clears opts.HTTPClient to nil",
			src: `package sample
import ("context"; "net/http"; "github.com/coder/websocket")
func f(ctx context.Context, c *http.Client) {
	opts := &websocket.DialOptions{HTTPClient: c}
	alias := opts
	alias.HTTPClient = nil
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", opts)
}
`,
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "sample.go", tc.src, 0)
			if err != nil {
				t.Fatalf("parse failed: %v", err)
			}
			violations := inspectFileForOutboundViolations(fset, f, true)
			if len(violations) == 0 {
				t.Fatalf("expected violation for %s, got none", tc.name)
			}
		})
	}

	goodSrc := `package sample
import (
	"context"
	"net/http"
	"github.com/coder/websocket"
)
type wrapper struct {
	client *http.Client
}
func goodLiteral(ctx context.Context, c *http.Client) {
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", &websocket.DialOptions{HTTPClient: c})
}
func goodVar(ctx context.Context, c *http.Client) {
	opts := &websocket.DialOptions{HTTPClient: c}
	_, _, _ = websocket.Dial(ctx, "ws://127.0.0.1:9090/connections", opts)
}
`
	fset := token.NewFileSet()
	goodFile, err := parser.ParseFile(fset, "good.go", goodSrc, 0)
	if err != nil {
		t.Fatal(err)
	}
	if violations := inspectFileForOutboundViolations(fset, goodFile, true); len(violations) != 0 {
		t.Fatalf("expected 0 violations on valid code, got: %v", violations)
	}
}

// TestUPnPStringPolicyGuard 验证 M6b §3 #6 收窄后的 UPnP 写字符串守卫对合法与非法位置均准确判定。
func TestUPnPStringPolicyGuard(t *testing.T) {
	if v := checkUPnPStringPolicy("internal/device/adapter/upnpigd/client.go", "AddPortMapping DeletePortMapping"); len(v) != 0 {
		t.Fatalf("expected AddPortMapping/DeletePortMapping allowed inside upnpigd, got: %v", v)
	}
	if v := checkUPnPStringPolicy("internal/testutil/igdmock/igdmock.go", "AddPortMapping DeletePortMapping"); len(v) != 0 {
		t.Fatalf("expected AddPortMapping/DeletePortMapping allowed inside igdmock, got: %v", v)
	}
	for _, rel := range []string{
		"internal/device/port_mapping.go",
		"internal/exposure/plan.go",
		"internal/netdiag/upnp.go",
		"web/src/pages/reachability/exposures-page.tsx",
	} {
		for _, act := range []string{"AddPortMapping", "DeletePortMapping"} {
			if v := checkUPnPStringPolicy(rel, act); len(v) == 0 {
				t.Fatalf("expected %s in %s to be rejected", act, rel)
			}
		}
	}
	for _, rel := range []string{
		"internal/device/adapter/upnpigd/client.go",
		"internal/testutil/igdmock/igdmock.go",
		"internal/device/port_mapping.go",
	} {
		for _, forbidden := range []string{
			"AddAnyPortMapping",
			"DeletePortMappingRange",
			"SetConnectionType",
			"ForceTermination",
			"RequestConnection",
			"WANIPv6FirewallControl",
		} {
			if v := checkUPnPStringPolicy(rel, forbidden); len(v) == 0 {
				t.Fatalf("expected %s in %s to be rejected repo-wide", forbidden, rel)
			}
		}
	}
}

// TestLegoConfigHTTPClientASTGuard 验证 M3a §3.2 守卫要求：
// 全仓库所有生产代码中每次构造 lego.Config（lego.NewConfig(...) 或 lego.Config{...}）
// 均必须显式将 HTTPClient 设置为非 nil 且非默认直连的客户端（来自 netx）。
func TestLegoConfigHTTPClientASTGuard(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate guard_test.go")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	fset := token.NewFileSet()

	for _, dir := range []string{filepath.Join(repoRoot, "cmd"), filepath.Join(repoRoot, "internal")} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fileAST, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				t.Errorf("parse %s: %v", path, parseErr)
				return nil
			}
			for _, v := range inspectLegoConfigHTTPClient(fset, fileAST) {
				t.Errorf("%s: %s", path, v)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}

	// 自测守卫本身可拦截遗漏 HTTPClient 或赋值为 nil/DefaultClient 的写法
	badCases := []string{
		`package p
import "github.com/go-acme/lego/v4/lego"
func f(u any) { cfg := lego.NewConfig(nil); _, _ = lego.NewClient(cfg) }`,
		`package p
import "github.com/go-acme/lego/v4/lego"
func f() { cfg := &lego.Config{}; _, _ = lego.NewClient(cfg) }`,
		`package p
import ("net/http"; "github.com/go-acme/lego/v4/lego")
func f() { cfg := lego.NewConfig(nil); cfg.HTTPClient = http.DefaultClient; _, _ = lego.NewClient(cfg) }`,
		`package p
import "github.com/go-acme/lego/v4/lego"
func f() { var cfg = lego.NewConfig(nil); _, _ = lego.NewClient(cfg) }`,
		`package p
import "github.com/go-acme/lego/v4/lego"
func f() { var cfg = &lego.Config{}; _, _ = lego.NewClient(cfg) }`,
	}
	for i, src := range badCases {
		fs2 := token.NewFileSet()
		af, err := parser.ParseFile(fs2, "bad.go", src, 0)
		if err != nil {
			t.Fatalf("parse bad case %d: %v", i, err)
		}
		if vs := inspectLegoConfigHTTPClient(fs2, af); len(vs) == 0 {
			t.Fatalf("expected lego HTTPClient guard violation for bad case %d, got none", i)
		}
	}
	goodSrc := `package p
import ("net/http"; "github.com/go-acme/lego/v4/lego")
func f(hc *http.Client) { cfg := lego.NewConfig(nil); cfg.HTTPClient = hc; _, _ = lego.NewClient(cfg) }`
	fs3 := token.NewFileSet()
	af3, err := parser.ParseFile(fs3, "good.go", goodSrc, 0)
	if err != nil {
		t.Fatal(err)
	}
	if vs := inspectLegoConfigHTTPClient(fs3, af3); len(vs) != 0 {
		t.Fatalf("expected 0 violations on valid lego.Config usage, got: %v", vs)
	}
}

func inspectLegoConfigHTTPClient(fset *token.FileSet, fileAST *ast.File) []string {
	legoAliases := make(map[string]bool)
	httpAliases := make(map[string]bool)
	for _, imp := range fileAST.Imports {
		impPath := strings.Trim(imp.Path.Value, `"`)
		name := ""
		if imp.Name != nil {
			name = imp.Name.Name
		}
		switch impPath {
		case "github.com/go-acme/lego/v4/lego":
			if name == "" {
				name = "lego"
			}
			legoAliases[name] = true
		case "net/http":
			if name == "" {
				name = "http"
			}
			httpAliases[name] = true
		}
	}
	if len(legoAliases) == 0 {
		return nil
	}

	var violations []string
	for _, decl := range fileAST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		// 追踪本函数内构造的 lego.Config 变量名 -> 是否已赋值合法 HTTPClient
		cfgVars := make(map[string]bool)
		varPos := make(map[string]token.Pos)
		nilClients := make(map[string]bool)

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch stmt := n.(type) {
			case *ast.ValueSpec:
				// 形如 var cfg = lego.NewConfig(...) 或 var cfg = &lego.Config{...}
				for i, rhs := range stmt.Values {
					if i >= len(stmt.Names) {
						break
					}
					name := stmt.Names[i].Name
					if isLegoNewConfigCall(rhs, legoAliases) {
						if name != "_" {
							cfgVars[name] = false
							varPos[name] = stmt.Pos()
						} else {
							violations = append(violations, fmt.Sprintf("line %d: lego.NewConfig result must be bound and assigned netx HTTPClient", fset.Position(stmt.Pos()).Line))
						}
					} else if lit, isLit := unwrapLegoConfigLit(rhs, legoAliases); isLit {
						hasClient := exprHasValidHTTPClient(lit, httpAliases, nilClients)
						if name != "_" {
							cfgVars[name] = hasClient
							varPos[name] = stmt.Pos()
						} else if !hasClient {
							violations = append(violations, fmt.Sprintf("line %d: lego.Config literal missing valid netx HTTPClient", fset.Position(stmt.Pos()).Line))
						}
					}
				}
			case *ast.AssignStmt:
				for i, rhs := range stmt.Rhs {
					if i >= len(stmt.Lhs) {
						break
					}
					// 形如 cfg := lego.NewConfig(...) 或 cfg := &lego.Config{...}
					if isLegoNewConfigCall(rhs, legoAliases) {
						if id, ok := stmt.Lhs[i].(*ast.Ident); ok {
							cfgVars[id.Name] = false
							varPos[id.Name] = stmt.Pos()
						} else {
							violations = append(violations, fmt.Sprintf("line %d: lego.NewConfig result must be bound and assigned netx HTTPClient", fset.Position(stmt.Pos()).Line))
						}
					} else if lit, isLit := unwrapLegoConfigLit(rhs, legoAliases); isLit {
						hasClient := exprHasValidHTTPClient(lit, httpAliases, nilClients)
						if id, ok := stmt.Lhs[i].(*ast.Ident); ok {
							cfgVars[id.Name] = hasClient
							varPos[id.Name] = stmt.Pos()
						} else if !hasClient {
							violations = append(violations, fmt.Sprintf("line %d: lego.Config literal missing valid netx HTTPClient", fset.Position(stmt.Pos()).Line))
						}
					}
					// 形如 cfg.HTTPClient = hc
					if sel, ok := stmt.Lhs[i].(*ast.SelectorExpr); ok && sel.Sel.Name == "HTTPClient" {
						if id, ok := sel.X.(*ast.Ident); ok {
							if _, tracked := cfgVars[id.Name]; tracked {
								cfgVars[id.Name] = isValidHTTPClientExpr(rhs, httpAliases, nilClients)
							}
						}
					}
				}
			case *ast.CallExpr:
				// 检查直接内联 lego.NewClient(lego.NewConfig(...)) 或 lego.NewClient(&lego.Config{})
				if sel, ok := stmt.Fun.(*ast.SelectorExpr); ok {
					if pkgID, ok := sel.X.(*ast.Ident); ok && legoAliases[pkgID.Name] && sel.Sel.Name == "NewClient" && len(stmt.Args) == 1 {
						arg := stmt.Args[0]
						if isLegoNewConfigCall(arg, legoAliases) {
							violations = append(violations, fmt.Sprintf("line %d: lego.NewConfig passed directly to NewClient without setting HTTPClient", fset.Position(stmt.Pos()).Line))
						} else if lit, isLit := unwrapLegoConfigLit(arg, legoAliases); isLit && !exprHasValidHTTPClient(lit, httpAliases, nilClients) {
							violations = append(violations, fmt.Sprintf("line %d: lego.Config passed to NewClient missing valid netx HTTPClient", fset.Position(stmt.Pos()).Line))
						}
					}
				}
			}
			return true
		})

		for name, hasClient := range cfgVars {
			if !hasClient {
				violations = append(violations, fmt.Sprintf("line %d: lego.Config variable %q does not set a valid netx HTTPClient", fset.Position(varPos[name]).Line, name))
			}
		}
	}
	return violations
}

func isLegoNewConfigCall(expr ast.Expr, legoAliases map[string]bool) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && legoAliases[id.Name] && sel.Sel.Name == "NewConfig"
}

func unwrapLegoConfigLit(expr ast.Expr, legoAliases map[string]bool) (*ast.CompositeLit, bool) {
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = u.X
	}
	lit, ok := expr.(*ast.CompositeLit)
	if !ok {
		return nil, false
	}
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	id, ok := sel.X.(*ast.Ident)
	return lit, ok && legoAliases[id.Name] && sel.Sel.Name == "Config"
}

// TestMihomoWriteClientIsolationGuard 验证 M3a §2.5 / C4 守卫要求：
// internal/traffic/... 以及 internal/mihomo 内的只读模块（client.go、gateway.go、hub.go、http.go、service.go）
// 不得引用 mihomo 写客户端（internal/mihomo/managed 或 ConfigClient）。
func TestMihomoWriteClientIsolationGuard(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate guard_test.go")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	fset := token.NewFileSet()

	checkFile := func(path string) {
		fileAST, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			return
		}
		for _, imp := range fileAST.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(impPath, "internal/mihomo/managed") {
				t.Errorf("%s: forbidden import of mihomo write client package %q", path, impPath)
			}
		}
		ast.Inspect(fileAST, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == "ConfigClient" {
				t.Errorf("%s:%d: forbidden reference to ConfigClient in read-only module", path, fset.Position(id.Pos()).Line)
			}
			return true
		})
	}

	// 1. internal/traffic 全目录（含所有子包生产代码）
	trafficDir := filepath.Join(repoRoot, "internal", "traffic")
	if err := filepath.WalkDir(trafficDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		checkFile(path)
		return nil
	}); err != nil {
		t.Fatalf("walk traffic dir: %v", err)
	}

	// 2. internal/mihomo 根包所有只读文件
	mihomoDir := filepath.Join(repoRoot, "internal", "mihomo")
	entries, err := os.ReadDir(mihomoDir)
	if err != nil {
		t.Fatalf("read mihomo dir: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		checkFile(filepath.Join(mihomoDir, entry.Name()))
	}

	// 3. internal/proxy 目录：核心包不得导入 internal/mihomo/managed 或引用 ConfigClient；
	//    桥接子包 internal/proxy/bridge 负责适配 managed.Service，允许导入 managed，但仍禁止直接引用 ConfigClient。
	proxyDir := filepath.Join(repoRoot, "internal", "proxy")
	proxyBridgeDir := filepath.Join(proxyDir, "bridge")
	if err := filepath.WalkDir(proxyDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if filepath.Dir(path) == proxyBridgeDir {
			fileAST, pErr := parser.ParseFile(fset, path, nil, 0)
			if pErr != nil {
				t.Errorf("parse %s: %v", path, pErr)
				return nil
			}
			ast.Inspect(fileAST, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Name == "ConfigClient" {
					t.Errorf("%s:%d: forbidden reference to ConfigClient in proxy/bridge", path, fset.Position(id.Pos()).Line)
				}
				return true
			})
			return nil
		}
		checkFile(path)
		return nil
	}); err != nil {
		t.Fatalf("walk proxy dir: %v", err)
	}
}

// TestNetxICMPNeverUsesRawSocket 验证 M6a D6/A4：internal/netx 全目录生产代码严禁使用 SOCK_RAW 或原始 ICMP 套接字。
func TestNetxICMPNeverUsesRawSocket(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate guard_test.go")
	}
	netxDir := filepath.Dir(thisFile)
	entries, err := os.ReadDir(netxDir)
	if err != nil {
		t.Fatalf("read netx dir: %v", err)
	}
	forbidden := []string{"SOCK_RAW", "ip4:icmp", "ip6:ipv6-icmp"}
	fset := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		fullPath := filepath.Join(netxDir, entry.Name())
		fileAST, parseErr := parser.ParseFile(fset, fullPath, nil, 0)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", fullPath, parseErr)
		}
		ast.Inspect(fileAST, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.Ident:
				if node.Name == "SOCK_RAW" {
					t.Errorf("%s:%d: forbidden SOCK_RAW reference in netx", entry.Name(), fset.Position(node.Pos()).Line)
				}
			case *ast.BasicLit:
				for _, f := range forbidden {
					if strings.Contains(node.Value, f) {
						t.Errorf("%s:%d: forbidden raw ICMP literal %q in netx", entry.Name(), fset.Position(node.Pos()).Line, f)
					}
				}
			}
			return true
		})
	}
}

// TestSystemHTTPClientCallerIsolationGuard 验证 M8 R1 M3 守卫要求：
// netx.NewSystemHTTPClient 不绑定物理网卡且启用 ProxyFromEnvironment，全仓库生产代码中仅允许
// internal/core/update 调用，其余任何包（含 cmd/ 与其他 internal/ 模块）引用均视为越权绕过。
func TestSystemHTTPClientCallerIsolationGuard(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate guard_test.go")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	fset := token.NewFileSet()

	allowedPrefix := filepath.ToSlash(filepath.Join(repoRoot, "internal", "core", "update")) + "/"
	netxPrefix := filepath.ToSlash(filepath.Join(repoRoot, "internal", "netx")) + "/"

	for _, dir := range []string{filepath.Join(repoRoot, "cmd"), filepath.Join(repoRoot, "internal")} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			slashPath := filepath.ToSlash(path)
			if strings.HasPrefix(slashPath, allowedPrefix) || strings.HasPrefix(slashPath, netxPrefix) {
				return nil
			}
			fileAST, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				t.Errorf("parse %s: %v", path, parseErr)
				return nil
			}
			for _, v := range inspectForbiddenSystemHTTPClient(fset, fileAST) {
				t.Errorf("%s: %s", path, v)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}

	// 负向自测：验证守卫能拦截非法直接调用与方法值逃逸。
	badSources := []string{
		`package ddns
import "github.com/Derrors/ohmynet/internal/netx"
func f(m *netx.Manager) { _ = m.NewSystemHTTPClient(netx.HTTPClientOptions{}) }`,
		`package ddns
import "github.com/Derrors/ohmynet/internal/netx"
func f(m *netx.Manager) { fn := m.NewSystemHTTPClient; _ = fn }`,
	}
	for i, src := range badSources {
		fs2 := token.NewFileSet()
		af, err := parser.ParseFile(fs2, "bad.go", src, 0)
		if err != nil {
			t.Fatalf("parse bad case %d: %v", i, err)
		}
		if vs := inspectForbiddenSystemHTTPClient(fs2, af); len(vs) == 0 {
			t.Fatalf("expected NewSystemHTTPClient guard violation for bad case %d, got none", i)
		}
	}
}

func inspectForbiddenSystemHTTPClient(fset *token.FileSet, fileAST *ast.File) []string {
	var violations []string
	ast.Inspect(fileAST, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == "NewSystemHTTPClient" {
			pos := fset.Position(id.Pos())
			violations = append(violations, fmt.Sprintf("line %d: forbidden reference to netx.NewSystemHTTPClient outside internal/core/update", pos.Line))
		}
		return true
	})
	return violations
}

// TestParamsTableOwnershipASTGuard 验证 M9 架构边界：
// PocketBase 内部 _params 表的直接 SQL 访问仅允许出现在 internal/core/settings/ 中，
// 其他业务与核心包（cmd/ 与 internal/ 生产代码）必须经由 internal/core/settings 读写配置。
func TestParamsTableOwnershipASTGuard(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate guard_test.go")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	fset := token.NewFileSet()
	allowedPrefix := filepath.ToSlash(filepath.Join(repoRoot, "internal", "core", "settings")) + "/"

	for _, dir := range []string{filepath.Join(repoRoot, "cmd"), filepath.Join(repoRoot, "internal")} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			if strings.HasPrefix(filepath.ToSlash(path), allowedPrefix) {
				return nil
			}
			fileAST, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				t.Errorf("parse %s: %v", path, parseErr)
				return nil
			}
			for _, v := range inspectForbiddenParamsTableLiterals(fset, fileAST) {
				t.Errorf("%s: %s", path, v)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}

	// 负向与正向自测
	badCases := []string{
		`package p
func f() { _ = "SELECT value FROM _params WHERE id = 'x'" }`,
		`package p
func f() { _ = "INSERT INTO {{_params}} (id, value) VALUES ('a', 'b')" }`,
		`package p
const tbl = "_params"`,
	}
	for i, src := range badCases {
		fs2 := token.NewFileSet()
		af, err := parser.ParseFile(fs2, "bad.go", src, 0)
		if err != nil {
			t.Fatalf("parse bad case %d: %v", i, err)
		}
		if vs := inspectForbiddenParamsTableLiterals(fs2, af); len(vs) == 0 {
			t.Fatalf("expected _params ownership guard violation for bad case %d, got none", i)
		}
	}
	goodSrc := `package p
const a = "error_params"
const b = "oidc_additional_params"`
	fs3 := token.NewFileSet()
	af3, err := parser.ParseFile(fs3, "good.go", goodSrc, 0)
	if err != nil {
		t.Fatal(err)
	}
	if vs := inspectForbiddenParamsTableLiterals(fs3, af3); len(vs) != 0 {
		t.Fatalf("expected 0 violations on JSON field names, got: %v", vs)
	}
}

func inspectForbiddenParamsTableLiterals(fset *token.FileSet, fileAST *ast.File) []string {
	var violations []string
	ast.Inspect(fileAST, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		raw := strings.Trim(lit.Value, "`\"")
		if containsStandaloneParamsTable(raw) {
			pos := fset.Position(lit.Pos())
			violations = append(violations, fmt.Sprintf("line %d: forbidden direct _params table reference outside internal/core/settings", pos.Line))
		}
		return true
	})
	return violations
}

func containsStandaloneParamsTable(s string) bool {
	lower := strings.ToLower(s)
	const needle = "_params"
	offset := 0
	for {
		idx := strings.Index(lower[offset:], needle)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		end := pos + len(needle)
		prevOK := pos == 0 || !isIdentChar(lower[pos-1])
		nextOK := end == len(lower) || !isIdentChar(lower[end])
		if prevOK && nextOK {
			return true
		}
		offset = pos + 1
	}
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
}

// TestModuleBoundaryImportASTGuard 验证 M9 模块边界守卫：
//   - internal/agent、internal/agentd、internal/tunnel、internal/exposure 生产代码不得导入 internal/mihomo/managed（应使用中立包 internal/mihomo/managedspec）；
//   - internal/agent、internal/agentd 生产代码不得导入 internal/tunnel/frpengine（证书校验应使用 internal/core/tlsutil）；
//   - internal/ddns/... 与 internal/device/... 生产代码不得导入 internal/netdiag（只读 UPnP 应使用中立包 internal/upnp）。
func TestModuleBoundaryImportASTGuard(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate guard_test.go")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	fset := token.NewFileSet()

	type importRule struct {
		dirs            []string
		forbiddenImport string
		reason          string
	}
	rules := []importRule{
		{
			dirs: []string{
				filepath.Join(repoRoot, "internal", "agent"),
				filepath.Join(repoRoot, "internal", "agentd"),
				filepath.Join(repoRoot, "internal", "tunnel"),
				filepath.Join(repoRoot, "internal", "exposure"),
			},
			forbiddenImport: "github.com/Derrors/ohmynet/internal/mihomo/managed",
			reason:          "use neutral package internal/mihomo/managedspec instead of internal/mihomo/managed",
		},
		{
			dirs: []string{
				filepath.Join(repoRoot, "internal", "agent"),
				filepath.Join(repoRoot, "internal", "agentd"),
			},
			forbiddenImport: "github.com/Derrors/ohmynet/internal/tunnel/frpengine",
			reason:          "use internal/core/tlsutil instead of importing internal/tunnel/frpengine",
		},
		{
			dirs: []string{
				filepath.Join(repoRoot, "internal", "ddns"),
				filepath.Join(repoRoot, "internal", "device"),
			},
			forbiddenImport: "github.com/Derrors/ohmynet/internal/netdiag",
			reason:          "use neutral package internal/upnp instead of importing internal/netdiag",
		},
		{
			dirs: []string{
				filepath.Join(repoRoot, "internal", "core", "update"),
			},
			forbiddenImport: "github.com/Derrors/ohmynet/internal/traffic",
			reason:          "core/update must use neutral internal/core/datalock and must not import internal/traffic/...",
		},
	}

	for _, rule := range rules {
		for _, dir := range rule.dirs {
			err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
					return nil
				}
				fileAST, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
				if parseErr != nil {
					t.Errorf("parse %s: %v", path, parseErr)
					return nil
				}
				for _, v := range inspectForbiddenImport(fset, fileAST, rule.forbiddenImport, rule.reason) {
					t.Errorf("%s: %s", path, v)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("walk %s: %v", dir, err)
			}
		}
	}

	// 负向自测：验证精确匹配及子包匹配均会拦截，但不会误杀 managedspec。
	badSrc := `package agent
import "github.com/Derrors/ohmynet/internal/mihomo/managed"
var _ = managed.ModuleName`
	fsBad := token.NewFileSet()
	afBad, err := parser.ParseFile(fsBad, "bad.go", badSrc, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	if vs := inspectForbiddenImport(fsBad, afBad, "github.com/Derrors/ohmynet/internal/mihomo/managed", "use managedspec"); len(vs) == 0 {
		t.Fatal("expected forbidden import violation for internal/mihomo/managed, got none")
	}

	goodSrc := `package agent
import "github.com/Derrors/ohmynet/internal/mihomo/managedspec"
var _ = managedspec.KindRuleDirect`
	fsGood := token.NewFileSet()
	afGood, err := parser.ParseFile(fsGood, "good.go", goodSrc, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	if vs := inspectForbiddenImport(fsGood, afGood, "github.com/Derrors/ohmynet/internal/mihomo/managed", "use managedspec"); len(vs) != 0 {
		t.Fatalf("expected 0 violations for managedspec, got: %v", vs)
	}
}

func inspectForbiddenImport(fset *token.FileSet, fileAST *ast.File, forbiddenPkg, reason string) []string {
	var violations []string
	prefix := forbiddenPkg + "/"
	for _, imp := range fileAST.Imports {
		impPath := strings.Trim(imp.Path.Value, `"`)
		if impPath == forbiddenPkg || strings.HasPrefix(impPath, prefix) {
			pos := fset.Position(imp.Pos())
			violations = append(violations, fmt.Sprintf("line %d: forbidden import %q (%s)", pos.Line, impPath, reason))
		}
	}
	return violations
}
