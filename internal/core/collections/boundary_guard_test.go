package collections_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const collectionsImportPath = "github.com/Derrors/ohmynet/internal/core/collections"

// collectionOwnerSpec 定义每个集合常量对应的属主模块（与 docs/design.md §9 严格对应）。
// owner 为顶层业务模块名（internal/<owner>/...）；若属主在 internal/core/<subpkg> 下，
// 则 coreSubpkg 指向唯一允许读写的 core 子包，且组合根 internal/core/server 允许引用该集合常量（用于钩子注册）。
type collectionOwnerSpec struct {
	name       string
	owner      string
	coreSubpkg string
}

var collectionOwnershipTable = map[string]collectionOwnerSpec{
	// core
	"CollectionUsers":     {name: "users", owner: "core", coreSubpkg: "auth"},
	"CollectionSecrets":   {name: "secrets", owner: "core", coreSubpkg: "secret"},
	"CollectionAuditLogs": {name: "audit_logs", owner: "core", coreSubpkg: "audit"},
	"CollectionSnapshots": {name: "snapshots", owner: "core", coreSubpkg: "snapshot"},

	// acme
	"CollectionACMEAccounts":   {name: "acme_accounts", owner: "acme"},
	"CollectionCertificates":   {name: "certificates", owner: "acme"},
	"CollectionACMEPendingTXT": {name: "acme_pending_txt", owner: "acme"},

	// ddns
	"CollectionDNSProviders": {name: "dns_providers", owner: "ddns"},
	"CollectionDNSRecords":   {name: "dns_records", owner: "ddns"},
	"CollectionIPSources":    {name: "ip_sources", owner: "ddns"},

	// ingress
	"CollectionIngressRoutes": {name: "ingress_routes", owner: "ingress"},

	// tunnel
	"CollectionFRPServers":  {name: "frp_servers", owner: "tunnel"},
	"CollectionFRPProxies":  {name: "frp_proxies", owner: "tunnel"},
	"CollectionFRPVisitors": {name: "frp_visitors", owner: "tunnel"},

	// agent
	"CollectionAgents":           {name: "agents", owner: "agent"},
	"CollectionAgentFRPSConfigs": {name: "agent_frps_configs", owner: "agent"},

	// exposure
	"CollectionServices":     {name: "services", owner: "exposure"},
	"CollectionExposures":    {name: "exposures", owner: "exposure"},
	"CollectionExposureJobs": {name: "exposure_jobs", owner: "exposure"},

	// mihomo（含 managed）
	"CollectionMihomoInstances":      {name: "mihomo_instances", owner: "mihomo"},
	"CollectionMihomoManagedEntries": {name: "mihomo_managed_entries", owner: "mihomo"},

	// proxy
	"CollectionProxySources":             {name: "proxy_sources", owner: "proxy"},
	"CollectionProxySnapshots":           {name: "proxy_snapshots", owner: "proxy"},
	"CollectionProxyNodesManual":         {name: "proxy_nodes_manual", owner: "proxy"},
	"CollectionProxyGroups":              {name: "proxy_groups", owner: "proxy"},
	"CollectionProxyRuleProviders":       {name: "proxy_rule_providers", owner: "proxy"},
	"CollectionProxyRules":               {name: "proxy_rules", owner: "proxy"},
	"CollectionProxyImports":             {name: "proxy_imports", owner: "proxy"},
	"CollectionProxyDeviceSubscriptions": {name: "proxy_device_subscriptions", owner: "proxy"},
	"CollectionProxyInstanceSettings":    {name: "proxy_instance_settings", owner: "proxy"},

	// device
	"CollectionDevices":            {name: "devices", owner: "device"},
	"CollectionDeviceObservations": {name: "device_observations", owner: "device"},
	"CollectionDeviceIgnoredMACs":  {name: "device_ignored_macs", owner: "device"},
	"CollectionPortMappings":       {name: "port_mappings", owner: "device"},

	// netdiag
	"CollectionNetdiagReports":   {name: "netdiag_reports", owner: "netdiag"},
	"CollectionLinkProbeTargets": {name: "link_probe_targets", owner: "netdiag"},
	"CollectionLinkProbeSamples": {name: "link_probe_samples", owner: "netdiag"},
	"CollectionLinkProbeHourly":  {name: "link_probe_hourly", owner: "netdiag"},

	// mcp
	"CollectionMCPTokens": {name: "mcp_tokens", owner: "mcp"},
}

// pbCollectionQueryMethods 列出组合根 internal/core/server 也不得直接调用的 PocketBase 查询/写入方法
// （组合根只允许在 OnRecord* 钩子注册中引用 core 所属集合常量，不得直接查询任何集合）。
var pbCollectionQueryMethods = map[string]bool{
	"FindRecordById":                 true,
	"FindRecordsByIds":               true,
	"FindCollectionByNameOrId":       true,
	"FindCachedCollectionByNameOrId": true,
	"RecordQuery":                    true,
	"FindAllRecords":                 true,
	"FindFirstRecordByData":          true,
	"FindFirstRecordByFilter":        true,
	"FindRecordsByFilter":            true,
	"CountRecords":                   true,
	"FindAuthRecordByEmail":          true,
	"FindAuthRecordByToken":          true,
	"TruncateCollection":             true,
}

// pbCollectionStringArgMethods 列出第一个参数接收集合名（collectionNameOrId / modelName）的 PocketBase 方法，
// 禁止在非测试代码中直接传入字符串字面量，防止绕过集合属主守卫。
var pbCollectionStringArgMethods = map[string]bool{
	"FindRecordById":                 true,
	"FindRecordsByIds":               true,
	"FindCollectionByNameOrId":       true,
	"FindCachedCollectionByNameOrId": true,
	"RecordQuery":                    true,
	"FindAllRecords":                 true,
	"FindFirstRecordByData":          true,
	"FindFirstRecordByFilter":        true,
	"FindRecordsByFilter":            true,
	"CountRecords":                   true,
	"FindAuthRecordByEmail":          true,
	"FindAuthRecordByToken":          true,
	"TruncateCollection":             true,
	"OnRecordCreate":                 true,
	"OnRecordCreateExecute":          true,
	"OnRecordAfterCreateSuccess":     true,
	"OnRecordAfterCreateError":       true,
	"OnRecordUpdate":                 true,
	"OnRecordUpdateExecute":          true,
	"OnRecordAfterUpdateSuccess":     true,
	"OnRecordAfterUpdateError":       true,
	"OnRecordDelete":                 true,
	"OnRecordDeleteExecute":          true,
	"OnRecordAfterDeleteSuccess":     true,
	"OnRecordAfterDeleteError":       true,
	"OnRecordValidate":               true,
}

// TestModuleCollectionOwnershipTableComplete 验证 internal/core/collections 中定义的每一个集合常量
// 都已登记在 collectionOwnershipTable 且集合名一致，防止新增集合脱离模块边界守卫。
func TestModuleCollectionOwnershipTableComplete(t *testing.T) {
	root := findRepoRootFromCollections(t)
	colDir := filepath.Join(root, "internal", "core", "collections")
	entries, err := os.ReadDir(colDir)
	if err != nil {
		t.Fatalf("read %s: %v", colDir, err)
	}
	fset := token.NewFileSet()
	defined := make(map[string]string)
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
			continue
		}
		f, pErr := parser.ParseFile(fset, filepath.Join(colDir, ent.Name()), nil, 0)
		if pErr != nil {
			t.Fatalf("parse %s: %v", ent.Name(), pErr)
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, ident := range vs.Names {
					if !strings.HasPrefix(ident.Name, "Collection") {
						continue
					}
					if i >= len(vs.Values) {
						t.Fatalf("constant %s missing explicit string literal value", ident.Name)
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						t.Fatalf("constant %s must be a string literal", ident.Name)
					}
					val, uErr := strconv.Unquote(lit.Value)
					if uErr != nil {
						t.Fatalf("unquote %s: %v", ident.Name, uErr)
					}
					defined[ident.Name] = val
				}
			}
		}
	}

	var errs []string
	for constName, val := range defined {
		spec, ok := collectionOwnershipTable[constName]
		if !ok {
			errs = append(errs, fmt.Sprintf("collection constant %s (%q) is missing from collectionOwnershipTable", constName, val))
			continue
		}
		if spec.name != val {
			errs = append(errs, fmt.Sprintf("collection constant %s has value %q, ownership table expects %q", constName, val, spec.name))
		}
	}
	for constName := range collectionOwnershipTable {
		if _, ok := defined[constName]; !ok {
			errs = append(errs, fmt.Sprintf("stale entry %s in collectionOwnershipTable (not defined in internal/core/collections)", constName))
		}
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		t.Fatalf("collection ownership table out of sync:\n%s", strings.Join(errs, "\n"))
	}
}

// TestModuleCollectionBoundaryASTGuard 强制执行 design §9 模块边界：
//  1. 非测试代码中，每个业务模块只能引用本模块所属集合的常量；
//  2. 组合根 internal/core/server 仅允许引用 core 所属集合常量（用于钩子注册）；
//  3. 禁止在非测试代码中将字符串字面量作为集合名传给 PocketBase 查询或记录钩子方法。
func TestModuleCollectionBoundaryASTGuard(t *testing.T) {
	root := findRepoRootFromCollections(t)
	fset := token.NewFileSet()
	var violations []string

	for _, topDir := range []string{"cmd", "internal", "tools"} {
		base := filepath.Join(root, topDir)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		walkErr := filepath.WalkDir(base, func(path string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "vendor" || name == "node_modules" || name == "dist" || name == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			rel, relErr := filepath.Rel(root, path)
			if relErr != nil {
				return relErr
			}
			rel = filepath.ToSlash(rel)
			relDir := filepath.ToSlash(filepath.Dir(rel))
			if relDir == "internal/core/collections" {
				return nil
			}
			f, pErr := parser.ParseFile(fset, path, nil, 0)
			if pErr != nil {
				return pErr
			}
			violations = append(violations, inspectModuleCollectionBoundary(fset, rel, relDir, f)...)
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk %s: %v", topDir, walkErr)
		}
	}

	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("module collection boundary violations (%d):\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

func TestModuleCollectionBoundaryASTGuardNegativeCases(t *testing.T) {
	cases := []struct {
		name           string
		relPath        string
		src            string
		wantViolations bool
	}{
		{
			name:    "reject_cross_module_collection_const_ref",
			relPath: "internal/acme/service.go",
			src: `package acme
import "github.com/Derrors/ohmynet/internal/core/collections"
func f() string { return collections.CollectionDNSProviders }
`,
			wantViolations: true,
		},
		{
			name:    "reject_aliased_cross_module_collection_const_ref",
			relPath: "internal/proxy/service.go",
			src: `package proxy
import cols "github.com/Derrors/ohmynet/internal/core/collections"
func f() string { return cols.CollectionMihomoInstances }
`,
			wantViolations: true,
		},
		{
			name:    "reject_dot_import_cross_module_collection_const_ref",
			relPath: "internal/ingress/tls.go",
			src: `package ingress
import . "github.com/Derrors/ohmynet/internal/core/collections"
func f() string { return CollectionCertificates }
`,
			wantViolations: true,
		},
		{
			name:    "reject_server_wiring_referencing_business_collection",
			relPath: "internal/core/server/wiring.go",
			src: `package server
import "github.com/Derrors/ohmynet/internal/core/collections"
func f() string { return collections.CollectionDevices }
`,
			wantViolations: true,
		},
		{
			name:    "reject_string_literal_in_pb_query",
			relPath: "internal/traffic/ws.go",
			src: `package traffic
type appIface interface { FindRecordById(string, string) }
func f(app appIface) { app.FindRecordById("users", "u1") }
`,
			wantViolations: true,
		},
		{
			name:    "reject_string_literal_in_record_query",
			relPath: "internal/tunnel/http.go",
			src: `package tunnel
type appIface interface { RecordQuery(any) }
func f(app appIface) { app.RecordQuery("users") }
`,
			wantViolations: true,
		},
		{
			name:    "allow_owner_module_collection_const",
			relPath: "internal/mihomo/managed/service.go",
			src: `package managed
import "github.com/Derrors/ohmynet/internal/core/collections"
func f() string { return collections.CollectionMihomoInstances }
`,
			wantViolations: false,
		},
		{
			name:    "reject_server_wiring_querying_core_collection",
			relPath: "internal/core/server/wiring.go",
			src: `package server
import "github.com/Derrors/ohmynet/internal/core/collections"
type appIface interface { FindRecordById(string, string) }
func f(app appIface) { app.FindRecordById(collections.CollectionUsers, "u1") }
`,
			wantViolations: true,
		},
		{
			name:    "allow_core_server_referencing_core_collection_for_hooks",
			relPath: "internal/core/server/hooks.go",
			src: `package server
import "github.com/Derrors/ohmynet/internal/core/collections"
type appIface interface { OnRecordAfterDeleteSuccess(...string) }
func f(app appIface) { app.OnRecordAfterDeleteSuccess(collections.CollectionSecrets) }
`,
			wantViolations: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, tc.relPath, tc.src, 0)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			relDir := filepath.ToSlash(filepath.Dir(tc.relPath))
			vs := inspectModuleCollectionBoundary(fset, tc.relPath, relDir, f)
			if got := len(vs) > 0; got != tc.wantViolations {
				t.Fatalf("got violations=%v (wantViolations=%v)", vs, tc.wantViolations)
			}
		})
	}
}

func collectionsAliasesForFile(f *ast.File) (aliases map[string]bool, isDotImport bool) {
	aliases = make(map[string]bool)
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) != collectionsImportPath {
			continue
		}
		if imp.Name != nil {
			if imp.Name.Name == "_" {
				continue
			}
			if imp.Name.Name == "." {
				isDotImport = true
				continue
			}
			aliases[imp.Name.Name] = true
		} else {
			aliases["collections"] = true
		}
	}
	return aliases, isDotImport
}

func isCollectionAllowedForDir(constName, relDir string) (allowed bool, ownerDesc string) {
	spec, ok := collectionOwnershipTable[constName]
	if !ok {
		return false, "unregistered"
	}
	parts := strings.Split(relDir, "/")
	if len(parts) < 2 || parts[0] != "internal" {
		return false, formatOwnerDesc(spec)
	}
	topMod := parts[1]
	if spec.owner == "core" {
		if topMod != "core" || len(parts) < 3 {
			return false, formatOwnerDesc(spec)
		}
		sub := parts[2]
		if sub == spec.coreSubpkg || sub == "server" {
			return true, formatOwnerDesc(spec)
		}
		return false, formatOwnerDesc(spec)
	}
	if topMod == spec.owner {
		return true, formatOwnerDesc(spec)
	}
	return false, formatOwnerDesc(spec)
}

func formatOwnerDesc(spec collectionOwnerSpec) string {
	if spec.owner == "core" && spec.coreSubpkg != "" {
		return "internal/core/" + spec.coreSubpkg + " (or internal/core/server)"
	}
	return "internal/" + spec.owner
}

func inspectModuleCollectionBoundary(fset *token.FileSet, relPath, relDir string, f *ast.File) []string {
	var violations []string
	colAliases, isDotImport := collectionsAliasesForFile(f)

	ast.Inspect(f, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			if node.Sel != nil {
				if pkgIdent, ok := node.X.(*ast.Ident); ok && colAliases[pkgIdent.Name] {
					if strings.HasPrefix(node.Sel.Name, "Collection") {
						if allowed, ownerDesc := isCollectionAllowedForDir(node.Sel.Name, relDir); !allowed {
							pos := fset.Position(node.Pos())
							violations = append(violations, fmt.Sprintf("%s:%d: cross-module reference to collections.%s (owned by %s)", relPath, pos.Line, node.Sel.Name, ownerDesc))
						}
						return false
					}
				}
			}
		case *ast.Ident:
			if isDotImport && strings.HasPrefix(node.Name, "Collection") {
				if allowed, ownerDesc := isCollectionAllowedForDir(node.Name, relDir); !allowed {
					pos := fset.Position(node.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: cross-module reference to %s (owned by %s)", relPath, pos.Line, node.Name, ownerDesc))
				}
			}
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel == nil {
				return true
			}
			if relDir == "internal/core/server" && pbCollectionQueryMethods[sel.Sel.Name] && len(node.Args) > 0 {
				if argSel, ok := node.Args[0].(*ast.SelectorExpr); ok && argSel.Sel != nil {
					if pkgIdent, ok := argSel.X.(*ast.Ident); ok && colAliases[pkgIdent.Name] && strings.HasPrefix(argSel.Sel.Name, "Collection") {
						pos := fset.Position(node.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: composition root internal/core/server must not query collection collections.%s via %s (use owner module interface)", relPath, pos.Line, argSel.Sel.Name, sel.Sel.Name))
					}
				}
			}
			if !pbCollectionStringArgMethods[sel.Sel.Name] {
				return true
			}
			if len(node.Args) == 0 {
				return true
			}
			lit, ok := node.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			val, uErr := strconv.Unquote(lit.Value)
			if uErr != nil {
				return true
			}
			pos := fset.Position(lit.Pos())
			violations = append(violations, fmt.Sprintf("%s:%d: string literal %q passed as collection name to %s (must use collections.Collection* owned by this module)", relPath, pos.Line, val, sel.Sel.Name))
		}
		return true
	})
	return violations
}
