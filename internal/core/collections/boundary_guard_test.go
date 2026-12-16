package collections_test

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	collectionsImportPath = "github.com/Derrors/ohmynet/internal/core/collections"
	pbCoreImportPath      = "ganigeorgiev.com/pocketbase/pocketbase/core"
)

// collectionOwnerSpec 定义每个集合常量对应的属主模块（与 docs/design.md §9 严格对应）。
// owner 为顶层业务模块名（internal/<owner>/...）；若属主在 internal/core/<subpkg> 下，
// 则 coreSubpkg 指向唯一允许读写的 core 子包；组合根 internal/core/server 仅允许在 OnRecord* 钩子注册中引用 core 集合常量。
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

var collectionConstByName = func() map[string]string {
	m := make(map[string]string, len(collectionOwnershipTable))
	for constName, spec := range collectionOwnershipTable {
		m[spec.name] = constName
	}
	return m
}()

// pbCollectionStringArgMethods 列出接收集合名（collectionNameOrId / modelName）的 PocketBase 方法。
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

// dbxTableArgMethods 列出 dbx 查询构造器中第一个参数为表名字符串的方法。
var dbxTableArgMethods = map[string]bool{
	"From":   true,
	"Delete": true,
	"Update": true,
	"Insert": true,
}

// migrationCollectionConstructors 列出迁移脚本中创建新集合的构造函数，必须传入 collections.Collection* 常量。
var migrationCollectionConstructors = map[string]bool{
	"NewBaseCollection": true,
	"NewAuthCollection": true,
	"NewViewCollection": true,
}

var (
	guardImporterOnce sync.Once
	guardImporterInst types.Importer
	guardImporterErr  error
)

// boundaryGuardImporter 为 go/types 提供轻量高效的包导入解析：
//   - internal/core/collections：直接从源码类型检查，保留全部真实 Collection* 常量值；
//   - pocketbase/core：提供最小类型存根，确保 *core.Collection 与 string 准确区分；
//   - 标准库：走 importer.Default()；
//   - 其余第三方/同仓包：返回空存根包，配合 Error 回调静默跳过无关符号，专注精确求值常量与表达式类型。
type boundaryGuardImporter struct {
	std       types.Importer
	builtinPk map[string]*types.Package
	mu        sync.Mutex
	stubs     map[string]*types.Package
}

func getBoundaryGuardImporter(repoRoot string) (types.Importer, error) {
	guardImporterOnce.Do(func() {
		colPkg, err := buildCollectionsTypesPkg(repoRoot)
		if err != nil {
			guardImporterErr = err
			return
		}
		pbCorePkg, err := buildPBCoreStubPkg()
		if err != nil {
			guardImporterErr = err
			return
		}
		guardImporterInst = &boundaryGuardImporter{
			std: importer.Default(),
			builtinPk: map[string]*types.Package{
				collectionsImportPath: colPkg,
				pbCoreImportPath:      pbCorePkg,
			},
			stubs: make(map[string]*types.Package),
		}
	})
	return guardImporterInst, guardImporterErr
}

func (imp *boundaryGuardImporter) Import(path string) (*types.Package, error) {
	if pkg, ok := imp.builtinPk[path]; ok {
		return pkg, nil
	}
	if !strings.Contains(path, ".") {
		if pkg, err := imp.std.Import(path); err == nil {
			return pkg, nil
		}
	}
	imp.mu.Lock()
	defer imp.mu.Unlock()
	if pkg, ok := imp.stubs[path]; ok {
		return pkg, nil
	}
	name := path
	if idx := strings.LastIndex(name, "/"); idx >= 0 {
		name = name[idx+1:]
	}
	name = strings.ReplaceAll(name, "-", "_")
	pkg := types.NewPackage(path, name)
	pkg.MarkComplete()
	imp.stubs[path] = pkg
	return pkg, nil
}

func buildCollectionsTypesPkg(repoRoot string) (*types.Package, error) {
	colDir := filepath.Join(repoRoot, "internal", "core", "collections")
	entries, err := os.ReadDir(colDir)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
			continue
		}
		f, pErr := parser.ParseFile(fset, filepath.Join(colDir, ent.Name()), nil, 0)
		if pErr != nil {
			return nil, pErr
		}
		files = append(files, f)
	}
	conf := types.Config{}
	return conf.Check(collectionsImportPath, fset, files, nil)
}

func buildPBCoreStubPkg() (*types.Package, error) {
	const stubSrc = `package core
type Collection struct {
	Id   string
	Name string
}
type Record struct {
	Id string
}
func (*Record) Collection() *Collection { return nil }
type App interface {
	FindCollectionByNameOrId(string) (*Collection, error)
	FindCachedCollectionByNameOrId(string) (*Collection, error)
	FindRecordById(any, string, ...any) (*Record, error)
	Delete(any) error
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "pbcore_stub.go", stubSrc, 0)
	if err != nil {
		return nil, err
	}
	conf := types.Config{}
	return conf.Check(pbCoreImportPath, fset, []*ast.File{f}, nil)
}

func typecheckPackageFiles(repoRoot, pkgPath string, fset *token.FileSet, files []*ast.File) (*types.Info, error) {
	imp, err := getBoundaryGuardImporter(repoRoot)
	if err != nil {
		return nil, err
	}
	info := &types.Info{
		Types: make(map[ast.Expr]types.TypeAndValue),
		Defs:  make(map[*ast.Ident]types.Object),
		Uses:  make(map[*ast.Ident]types.Object),
	}
	conf := types.Config{
		Importer:                 imp,
		DisableUnusedImportCheck: true,
		Error:                    func(error) {},
	}
	_, _ = conf.Check(pkgPath, fset, files, info)
	return info, nil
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

type parsedPkgFile struct {
	relPath string
	file    *ast.File
}

// TestModuleCollectionBoundaryASTGuard 强制执行 design §9 模块边界：
//  1. 借助 go/types 对集合名参数求常量值（涵盖局部/包级常量、拼接与括号），非属主模块中无法求值的参数一律报错；
//  2. 原生 SQL（NewQuery、From/Delete/Update/Insert）不得出现非本模块集合名，且不得写死表名字面量；
//  3. Collection().Name 与集合名比较必须使用本模块所属 collections 常量；
//  4. 组合根 internal/core/server 仅允许在 OnRecord* 钩子注册中直接传入 core 集合常量，其子包无任何豁免；
//  5. migrations/ 中 NewBaseCollection / NewAuthCollection / NewViewCollection 必须使用已登记的 collections 常量。
func TestModuleCollectionBoundaryASTGuard(t *testing.T) {
	root := findRepoRootFromCollections(t)
	fset := token.NewFileSet()
	pkgFiles := make(map[string][]parsedPkgFile)

	for _, topDir := range []string{"cmd", "internal", "migrations", "tools"} {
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
			pkgFiles[relDir] = append(pkgFiles[relDir], parsedPkgFile{relPath: rel, file: f})
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk %s: %v", topDir, walkErr)
		}
	}

	var dirs []string
	for d := range pkgFiles {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	var violations []string
	for _, relDir := range dirs {
		entries := pkgFiles[relDir]
		astFiles := make([]*ast.File, len(entries))
		for i, e := range entries {
			astFiles[i] = e.file
		}
		info, err := typecheckPackageFiles(root, "github.com/Derrors/ohmynet/"+relDir, fset, astFiles)
		if err != nil {
			t.Fatalf("typecheck %s: %v", relDir, err)
		}
		for _, e := range entries {
			violations = append(violations, inspectModuleCollectionBoundary(fset, e.relPath, relDir, e.file, info)...)
		}
	}

	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("module collection boundary violations (%d):\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

func TestModuleCollectionBoundaryASTGuardNegativeCases(t *testing.T) {
	root := findRepoRootFromCollections(t)
	cases := []struct {
		name              string
		relPath           string
		src               string
		wantViolations    bool
		wantMinViolations int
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
		{
			name:    "reject_local_const_collection_name",
			relPath: "internal/traffic/ws.go",
			src: `package traffic
type appIface interface { FindRecordById(string, string) }
func f(app appIface) {
	const tbl = "users"
	app.FindRecordById(tbl, "u1")
}
`,
			wantViolations: true,
		},
		{
			name:    "reject_pkg_const_concat_and_parens_collection_name",
			relPath: "internal/traffic/ws.go",
			src: `package traffic
const pfx = "us"
type appIface interface { FindRecordById(string, string) }
func f(app appIface) {
	app.FindRecordById((pfx + "ers"), "u1")
}
`,
			wantViolations: true,
		},
		{
			name:    "reject_non_constant_var_or_call_in_non_owner",
			relPath: "internal/traffic/ws.go",
			src: `package traffic
type appIface interface { FindRecordById(string, string) }
func getTable() string { return "users" }
func f(app appIface, name string) {
	app.FindRecordById(name, "u1")
	app.FindRecordById(getTable(), "u1")
}
`,
			wantViolations: true,
		},
		{
			name:    "reject_cross_module_raw_sql_newquery",
			relPath: "internal/traffic/ws.go",
			src: `package traffic
type dbIface interface { NewQuery(string) }
func f(db dbIface) {
	db.NewQuery("DELETE FROM users WHERE id = 1")
}
`,
			wantViolations: true,
		},
		{
			name:    "reject_cross_module_sprintf_raw_sql_newquery",
			relPath: "internal/acme/service.go",
			src: `package acme
import "fmt"
type dbIface interface { NewQuery(string) }
func f(db dbIface) {
	q := fmt.Sprintf("DELETE FROM {{%s}} WHERE id = 1", "dns_records")
	db.NewQuery(q)
}
`,
			wantViolations: true,
		},
		{
			name:    "reject_hardcoded_table_in_owner_raw_sql",
			relPath: "internal/device/merge.go",
			src: `package device
type dbIface interface { NewQuery(string) }
func f(db dbIface) {
	db.NewQuery("DELETE FROM {{device_observations}} WHERE id = 1")
}
`,
			wantViolations: true,
		},
		{
			name:    "allow_constant_concat_in_owner_raw_sql",
			relPath: "internal/device/merge.go",
			src: `package device
import "github.com/Derrors/ohmynet/internal/core/collections"
type dbIface interface { NewQuery(string) }
func f(db dbIface) {
	db.NewQuery("DELETE FROM {{" + collections.CollectionDeviceObservations + "}} WHERE id = 1")
}
`,
			wantViolations: false,
		},
		{
			name:    "reject_cross_module_dbx_from_delete_update_insert",
			relPath: "internal/traffic/ws.go",
			src: `package traffic
type qIface interface { From(string) }
type dbIface interface {
	Select(...string) qIface
	Delete(string, any)
	Update(string, any, any)
	Insert(string, any)
}
func f(db dbIface) {
	db.Select("id").From("devices AS d")
	db.Delete("secrets", nil)
	db.Update("frp_servers", nil, nil)
	db.Insert("audit_logs", nil)
}
`,
			wantViolations:    true,
			wantMinViolations: 4,
		},
		{
			name:    "reject_core_server_hook_on_business_collection",
			relPath: "internal/core/server/hooks.go",
			src: `package server
import "github.com/Derrors/ohmynet/internal/core/collections"
type appIface interface { OnRecordAfterDeleteSuccess(...string) }
func f(app appIface) { app.OnRecordAfterDeleteSuccess(collections.CollectionDevices) }
`,
			wantViolations: true,
		},
		{
			name:    "reject_collection_name_comparison_outside_owner",
			relPath: "internal/traffic/ws.go",
			src: `package traffic
type col struct { Name string }
type rec interface { Collection() *col }
func f(r rec) bool {
	return r.Collection().Name == "users"
}
`,
			wantViolations: true,
		},
		{
			name:    "reject_collection_name_comparison_with_const_alias",
			relPath: "internal/acme/service.go",
			src: `package acme
const target = "users"
type col struct { Name string }
type rec interface { Collection() *col }
func f(r rec) bool {
	return r.Collection().Name != target
}
`,
			wantViolations: true,
		},
		{
			name:    "reject_core_server_non_hook_reference_to_core_collection",
			relPath: "internal/core/server/helper.go",
			src: `package server
import "github.com/Derrors/ohmynet/internal/core/collections"
func f() string { return collections.CollectionUsers }
`,
			wantViolations: true,
		},
		{
			name:    "reject_core_server_subpackage_hook_exemption",
			relPath: "internal/core/server/subpkg/hooks.go",
			src: `package subpkg
import "github.com/Derrors/ohmynet/internal/core/collections"
type appIface interface { OnRecordAfterDeleteSuccess(...string) }
func f(app appIface) { app.OnRecordAfterDeleteSuccess(collections.CollectionUsers) }
`,
			wantViolations: true,
		},
		{
			name:    "reject_migration_literal_new_base_collection",
			relPath: "migrations/1700000099_sneaky.go",
			src: `package migrations
type corePkg struct{}
func (corePkg) NewBaseCollection(string) any { return nil }
func f(core corePkg) { _ = core.NewBaseCollection("unregistered_table") }
`,
			wantViolations: true,
		},
		{
			name:    "allow_migration_registered_collections_constant",
			relPath: "migrations/1700000099_ok.go",
			src: `package migrations
import "github.com/Derrors/ohmynet/internal/core/collections"
type corePkg struct{}
func (corePkg) NewBaseCollection(string) any { return nil }
func f(core corePkg) { _ = core.NewBaseCollection(collections.CollectionDevices) }
`,
			wantViolations: false,
		},
		{
			name:    "allow_dot_import_calling_rec_collection_method",
			relPath: "internal/core/auth/helpers.go",
			src: `package auth
import . "github.com/Derrors/ohmynet/internal/core/collections"
type col struct { Name string }
type rec interface { Collection() *col }
func f(r rec) bool { return r.Collection().Name == CollectionUsers }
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
			info, err := typecheckPackageFiles(root, "github.com/Derrors/ohmynet/"+relDir, fset, []*ast.File{f})
			if err != nil {
				t.Fatalf("typecheck: %v", err)
			}
			vs := inspectModuleCollectionBoundary(fset, tc.relPath, relDir, f, info)
			if got := len(vs) > 0; got != tc.wantViolations {
				t.Fatalf("got violations=%v (wantViolations=%v)", vs, tc.wantViolations)
			}
			if tc.wantMinViolations > 0 && len(vs) < tc.wantMinViolations {
				t.Fatalf("got %d violations %v, want at least %d", len(vs), vs, tc.wantMinViolations)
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

func isMigrationDir(relDir string) bool {
	return relDir == "migrations" || strings.HasPrefix(relDir, "migrations/")
}

// isCollectionOwnerForDir 严格判定 relDir 是否为 constName 的属主模块目录（或其子包）。
// 注意：组合根 internal/core/server 不是任何集合的属主，仅在 OnRecord* 钩子注册实参处享有单独豁免。
func isCollectionOwnerForDir(constName, relDir string) (allowed bool, ownerDesc string) {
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
		if parts[2] == spec.coreSubpkg {
			return true, formatOwnerDesc(spec)
		}
		return false, formatOwnerDesc(spec)
	}
	if topMod == spec.owner {
		return true, formatOwnerDesc(spec)
	}
	return false, formatOwnerDesc(spec)
}

func dirOwnsAnyCollection(relDir string) bool {
	for constName := range collectionOwnershipTable {
		if ok, _ := isCollectionOwnerForDir(constName, relDir); ok {
			return true
		}
	}
	return false
}

func isCoreCollectionAllowedInServerHook(constName, relDir, methodName string) bool {
	if relDir != "internal/core/server" {
		return false
	}
	if !strings.HasPrefix(methodName, "OnRecord") {
		return false
	}
	spec, ok := collectionOwnershipTable[constName]
	return ok && spec.owner == "core"
}

func formatOwnerDesc(spec collectionOwnerSpec) string {
	if spec.owner == "core" && spec.coreSubpkg != "" {
		return "internal/core/" + spec.coreSubpkg + " (or internal/core/server OnRecord* hooks)"
	}
	return "internal/" + spec.owner
}

func unwrapParens(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

func evalConstString(expr ast.Expr, info *types.Info) (string, bool) {
	if expr == nil || info == nil {
		return "", false
	}
	if tv, ok := info.Types[expr]; ok && tv.Value != nil && tv.Value.Kind() == constant.String {
		return constant.StringVal(tv.Value), true
	}
	return "", false
}

func isCollectionsConstExpr(expr ast.Expr, info *types.Info, colAliases map[string]bool, isDotImport bool) (string, bool) {
	expr = unwrapParens(expr)
	switch e := expr.(type) {
	case *ast.SelectorExpr:
		if e.Sel == nil || !strings.HasPrefix(e.Sel.Name, "Collection") {
			return "", false
		}
		if info != nil {
			if c, ok := info.Uses[e.Sel].(*types.Const); ok && c.Pkg() != nil && c.Pkg().Path() == collectionsImportPath {
				return c.Name(), true
			}
		}
		if pkgIdent, ok := e.X.(*ast.Ident); ok && colAliases[pkgIdent.Name] {
			return e.Sel.Name, true
		}
	case *ast.Ident:
		if !strings.HasPrefix(e.Name, "Collection") {
			return "", false
		}
		if info != nil {
			if c, ok := info.Uses[e].(*types.Const); ok && c.Pkg() != nil && c.Pkg().Path() == collectionsImportPath {
				return c.Name(), true
			}
			return "", false
		}
		if isDotImport {
			if _, ok := collectionOwnershipTable[e.Name]; ok {
				return e.Name, true
			}
		}
	}
	return "", false
}

func exprContainsCollectionsConst(expr ast.Expr, info *types.Info, colAliases map[string]bool, isDotImport bool) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		e, ok := n.(ast.Expr)
		if !ok {
			return true
		}
		if _, ok := isCollectionsConstExpr(e, info, colAliases, isDotImport); ok {
			found = true
			return false
		}
		return true
	})
	return found
}

func isCoreCollectionType(expr ast.Expr, info *types.Info) bool {
	if expr == nil || info == nil {
		return false
	}
	tv, ok := info.Types[expr]
	if !ok || tv.Type == nil {
		return false
	}
	t := tv.Type
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := t.(*types.Named)
	if !ok || named.Obj() == nil {
		return false
	}
	if named.Obj().Name() != "Collection" {
		return false
	}
	pkg := named.Obj().Pkg()
	return pkg != nil && pkg.Path() == pbCoreImportPath
}

func isStringLikeExpr(expr ast.Expr, info *types.Info) bool {
	if expr == nil || info == nil {
		return false
	}
	tv, ok := info.Types[expr]
	if !ok || tv.Type == nil {
		return false
	}
	basic, ok := tv.Type.Underlying().(*types.Basic)
	if !ok {
		return false
	}
	return basic.Info()&types.IsString != 0
}

func isCollectionDotNameExpr(expr ast.Expr) bool {
	sel, ok := unwrapParens(expr).(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != "Name" {
		return false
	}
	call, ok := unwrapParens(sel.X).(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	callSel, ok := unwrapParens(call.Fun).(*ast.SelectorExpr)
	return ok && callSel.Sel != nil && callSel.Sel.Name == "Collection"
}

func isCollectionNameFieldExpr(expr ast.Expr, info *types.Info) bool {
	sel, ok := unwrapParens(expr).(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != "Name" {
		return false
	}
	return isCoreCollectionType(sel.X, info)
}

func collectLocalVarAssigns(f *ast.File, info *types.Info) map[*types.Var]ast.Expr {
	assigns := make(map[*types.Var]ast.Expr)
	if info == nil {
		return assigns
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.AssignStmt:
			if len(stmt.Lhs) == len(stmt.Rhs) {
				for i, lhs := range stmt.Lhs {
					ident, ok := lhs.(*ast.Ident)
					if !ok {
						continue
					}
					if v, ok := info.Defs[ident].(*types.Var); ok {
						assigns[v] = stmt.Rhs[i]
					} else if v, ok := info.Uses[ident].(*types.Var); ok {
						assigns[v] = stmt.Rhs[i]
					}
				}
			}
		case *ast.ValueSpec:
			if len(stmt.Names) == len(stmt.Values) {
				for i, ident := range stmt.Names {
					if v, ok := info.Defs[ident].(*types.Var); ok {
						assigns[v] = stmt.Values[i]
					}
				}
			}
		}
		return true
	})
	return assigns
}

func evalSQLExpr(
	expr ast.Expr,
	info *types.Info,
	localAssigns map[*types.Var]ast.Expr,
	colAliases map[string]bool,
	isDotImport bool,
	depth int,
) (sqlStr string, ok bool, usesColConst bool) {
	if expr == nil || depth > 4 {
		return "", false, false
	}
	expr = unwrapParens(expr)
	if val, isConst := evalConstString(expr, info); isConst {
		return val, true, exprContainsCollectionsConst(expr, info, colAliases, isDotImport)
	}
	if ident, isIdent := expr.(*ast.Ident); isIdent && info != nil {
		if v, isVar := info.Uses[ident].(*types.Var); isVar {
			if rhs, hasRHS := localAssigns[v]; hasRHS {
				return evalSQLExpr(rhs, info, localAssigns, colAliases, isDotImport, depth+1)
			}
		}
	}
	if call, isCall := expr.(*ast.CallExpr); isCall {
		if sel, isSel := call.Fun.(*ast.SelectorExpr); isSel && sel.Sel != nil && sel.Sel.Name == "Sprintf" && len(call.Args) >= 1 {
			fmtStr, fmtOK := evalConstString(call.Args[0], info)
			if !fmtOK {
				return "", false, false
			}
			args := make([]any, 0, len(call.Args)-1)
			usesConst := false
			for _, a := range call.Args[1:] {
				if exprContainsCollectionsConst(a, info, colAliases, isDotImport) {
					usesConst = true
				}
				if s, sOK := evalConstString(a, info); sOK {
					args = append(args, s)
				} else if s, sOK, subConst := evalSQLExpr(a, info, localAssigns, colAliases, isDotImport, depth+1); sOK {
					args = append(args, s)
					if subConst {
						usesConst = true
					}
				} else {
					args = append(args, "<dynamic>")
				}
			}
			return fmt.Sprintf(fmtStr, args...), true, usesConst
		}
	}
	return "", false, false
}

// extractSQLTableNames 从 SQL 文本的 FROM/JOIN/INTO/UPDATE/TABLE 子句提取候选表名。
func extractSQLTableNames(sqlStr string) []string {
	cleaned := stripSQLCommentsAndStrings(sqlStr)
	fields := tokenizeSQL(cleaned)
	var tables []string
	seen := make(map[string]struct{})
	for i := 0; i < len(fields); i++ {
		kw := strings.ToUpper(fields[i])
		switch kw {
		case "FROM", "JOIN", "INTO", "UPDATE", "TABLE":
			j := i + 1
			// 跳过可选 SQL 修饰词，如 INSERT OR REPLACE INTO / DELETE FROM ONLY / CREATE TABLE IF NOT EXISTS。
			for j < len(fields) {
				u := strings.ToUpper(fields[j])
				if u == "ONLY" || u == "IF" || u == "NOT" || u == "EXISTS" || u == "OR" || u == "IGNORE" || u == "REPLACE" {
					j++
					continue
				}
				break
			}
			if j >= len(fields) {
				continue
			}
			tok := cleanSQLIdent(fields[j])
			if tok == "" || strings.HasPrefix(tok, "(") {
				continue
			}
			// 支持 schema.table 形式，取最后一段表名。
			if dot := strings.LastIndex(tok, "."); dot >= 0 {
				tok = cleanSQLIdent(tok[dot+1:])
			}
			if tok == "" {
				continue
			}
			if _, dup := seen[tok]; !dup {
				seen[tok] = struct{}{}
				tables = append(tables, tok)
			}
		}
	}
	return tables
}

func stripSQLCommentsAndStrings(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if i+1 < len(s) && s[i] == '-' && s[i+1] == '-' {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
			continue
		}
		if i+1 < len(s) && s[i] == '/' && s[i+1] == '*' {
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			if i+1 < len(s) {
				i += 2
			}
			b.WriteByte(' ')
			continue
		}
		if s[i] == '\'' {
			i++
			for i < len(s) {
				if s[i] == '\'' {
					if i+1 < len(s) && s[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func tokenizeSQL(s string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch ch {
		case ' ', '\t', '\r', '\n', ',', ';', '(', ')':
			flush()
		default:
			cur.WriteByte(ch)
		}
	}
	flush()
	return out
}

func cleanSQLIdent(tok string) string {
	tok = strings.TrimSpace(tok)
	for {
		prev := tok
		tok = strings.TrimPrefix(tok, "{{")
		tok = strings.TrimSuffix(tok, "}}")
		tok = strings.TrimPrefix(tok, "[[")
		tok = strings.TrimSuffix(tok, "]]")
		tok = strings.Trim(tok, "`\"[]")
		if tok == prev {
			break
		}
	}
	return strings.TrimSpace(tok)
}

func inspectModuleCollectionBoundary(fset *token.FileSet, relPath, relDir string, f *ast.File, info *types.Info) []string {
	var violations []string
	colAliases, isDotImport := collectionsAliasesForFile(f)
	inMigrations := isMigrationDir(relDir)
	localAssigns := collectLocalVarAssigns(f, info)

	// 预先收集 internal/core/server（严格精确匹配目录，不含子包）在 OnRecord* 钩子注册中合法引用的 core 集合常量节点。
	allowedServerHookNodes := make(map[ast.Node]bool)
	if relDir == "internal/core/server" {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel == nil || !strings.HasPrefix(sel.Sel.Name, "OnRecord") {
				return true
			}
			for _, arg := range call.Args {
				unwrapped := unwrapParens(arg)
				if constName, isCol := isCollectionsConstExpr(unwrapped, info, colAliases, isDotImport); isCol {
					if isCoreCollectionAllowedInServerHook(constName, relDir, sel.Sel.Name) {
						allowedServerHookNodes[unwrapped] = true
						if argSel, ok := unwrapped.(*ast.SelectorExpr); ok {
							allowedServerHookNodes[argSel.Sel] = true
						}
					}
				}
			}
			return true
		})
	}

	// 记录所有属于 SelectorExpr.Sel 的标识符，避免点导入时将 rec.Collection() 误判为独立常量标识符。
	selectorFieldIdents := make(map[*ast.Ident]bool)
	ast.Inspect(f, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel != nil {
			selectorFieldIdents[sel.Sel] = true
		}
		return true
	})

	checkCollectionArg := func(arg ast.Expr, methodName string, allowServerHook bool) {
		if isCoreCollectionType(arg, info) {
			return
		}
		if val, isConst := evalConstString(arg, info); isConst {
			if constName, isColConst := isCollectionsConstExpr(arg, info, colAliases, isDotImport); isColConst {
				if allowServerHook && isCoreCollectionAllowedInServerHook(constName, relDir, methodName) {
					return
				}
				if allowed, ownerDesc := isCollectionOwnerForDir(constName, relDir); !allowed {
					pos := fset.Position(arg.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: cross-module collection collections.%s passed to %s (owned by %s)", relPath, pos.Line, constName, methodName, ownerDesc))
				}
				return
			}
			pos := fset.Position(arg.Pos())
			violations = append(violations, fmt.Sprintf("%s:%d: constant string %q passed as collection name to %s (must use collections.Collection* owned by this module)", relPath, pos.Line, val, methodName))
			return
		}
		if isStringLikeExpr(arg, info) {
			if !dirOwnsAnyCollection(relDir) {
				pos := fset.Position(arg.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: non-constant collection name passed to %s in non-owner module %s", relPath, pos.Line, methodName, relDir))
				return
			}
			if _, isCall := unwrapParens(arg).(*ast.CallExpr); isCall {
				pos := fset.Position(arg.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: dynamic function result passed as collection name to %s", relPath, pos.Line, methodName))
			}
		}
	}

	ast.Inspect(f, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			if inMigrations || node.Sel == nil {
				return true
			}
			if constName, ok := isCollectionsConstExpr(node, info, colAliases, false); ok {
				if allowedServerHookNodes[node] {
					return false
				}
				if allowed, ownerDesc := isCollectionOwnerForDir(constName, relDir); !allowed {
					pos := fset.Position(node.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: cross-module reference to collections.%s (owned by %s)", relPath, pos.Line, constName, ownerDesc))
				}
				return false
			}
		case *ast.Ident:
			if inMigrations || !isDotImport || selectorFieldIdents[node] {
				return true
			}
			if constName, ok := isCollectionsConstExpr(node, info, colAliases, true); ok {
				if allowedServerHookNodes[node] {
					return false
				}
				if allowed, ownerDesc := isCollectionOwnerForDir(constName, relDir); !allowed {
					pos := fset.Position(node.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: cross-module reference to %s (owned by %s)", relPath, pos.Line, constName, ownerDesc))
				}
			}
		case *ast.BinaryExpr:
			if inMigrations || (node.Op != token.EQL && node.Op != token.NEQ) {
				return true
			}
			var other ast.Expr
			switch {
			case isCollectionDotNameExpr(node.X):
				other = node.Y
			case isCollectionDotNameExpr(node.Y):
				other = node.X
			default:
				return true
			}
			if val, isConst := evalConstString(other, info); isConst {
				if constName, isColConst := isCollectionsConstExpr(other, info, colAliases, isDotImport); isColConst {
					if allowed, ownerDesc := isCollectionOwnerForDir(constName, relDir); !allowed {
						pos := fset.Position(other.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: cross-module Collection().Name comparison against collections.%s (owned by %s)", relPath, pos.Line, constName, ownerDesc))
					}
				} else if constName, known := collectionConstByName[val]; known {
					pos := fset.Position(other.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: Collection().Name compared with string %q (must use collections.%s owned by this module)", relPath, pos.Line, val, constName))
				}
			} else if isStringLikeExpr(other, info) && !dirOwnsAnyCollection(relDir) {
				pos := fset.Position(other.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: Collection().Name compared with non-constant string in non-owner module %s", relPath, pos.Line, relDir))
			}
		case *ast.CallExpr:
			// 1. migrations/ 中新建集合必须使用已登记的 collections.Collection* 常量。
			if inMigrations {
				var ctorName string
				switch fn := unwrapParens(node.Fun).(type) {
				case *ast.SelectorExpr:
					if fn.Sel != nil {
						ctorName = fn.Sel.Name
					}
				case *ast.Ident:
					ctorName = fn.Name
				}
				if migrationCollectionConstructors[ctorName] && len(node.Args) > 0 {
					constName, isCol := isCollectionsConstExpr(node.Args[0], info, colAliases, isDotImport)
					if !isCol {
						pos := fset.Position(node.Args[0].Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: migration %s must use a collections.Collection* constant", relPath, pos.Line, ctorName))
					} else if _, registered := collectionOwnershipTable[constName]; !registered {
						pos := fset.Position(node.Args[0].Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: migration %s references unregistered collection constant %s", relPath, pos.Line, ctorName, constName))
					}
				}
				return true
			}

			sel, ok := unwrapParens(node.Fun).(*ast.SelectorExpr)
			if !ok || sel.Sel == nil || len(node.Args) == 0 {
				return true
			}
			methodName := sel.Sel.Name

			// 2. PocketBase 集合名方法（含 OnRecord* 变参）。
			if pbCollectionStringArgMethods[methodName] {
				if strings.HasPrefix(methodName, "OnRecord") {
					for _, arg := range node.Args {
						checkCollectionArg(arg, methodName, true)
					}
				} else {
					checkCollectionArg(node.Args[0], methodName, false)
				}
				return true
			}

			// 3. 原生 SQL：NewQuery(sqlStr) 表名扫描。
			if methodName == "NewQuery" {
				sqlStr, ok, usesColConst := evalSQLExpr(node.Args[0], info, localAssigns, colAliases, isDotImport, 0)
				if ok {
					for _, tbl := range extractSQLTableNames(sqlStr) {
						constName, known := collectionConstByName[tbl]
						if !known {
							continue
						}
						if allowed, ownerDesc := isCollectionOwnerForDir(constName, relDir); !allowed {
							pos := fset.Position(node.Args[0].Pos())
							violations = append(violations, fmt.Sprintf("%s:%d: cross-module raw SQL references collection table %q (owned by %s)", relPath, pos.Line, tbl, ownerDesc))
						} else if !usesColConst {
							pos := fset.Position(node.Args[0].Pos())
							violations = append(violations, fmt.Sprintf("%s:%d: raw SQL hardcodes collection table %q (must build with collections.%s)", relPath, pos.Line, tbl, constName))
						}
					}
				} else if isStringLikeExpr(node.Args[0], info) && !dirOwnsAnyCollection(relDir) {
					pos := fset.Position(node.Args[0].Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: non-constant raw SQL passed to NewQuery in non-owner module %s", relPath, pos.Line, relDir))
				}
				return true
			}

			// 4. dbx 表名构造器：From / Delete / Update / Insert（仅检查字符串表名实参，排除 app.Delete(rec) / svc.Update(ctx, ...)）。
			if dbxTableArgMethods[methodName] && isStringLikeExpr(node.Args[0], info) {
				arg := node.Args[0]
				if val, isConst := evalConstString(arg, info); isConst {
					tblName := val
					if toks := tokenizeSQL(stripSQLCommentsAndStrings(val)); len(toks) > 0 {
						tblName = cleanSQLIdent(toks[0])
					}
					if constName, known := collectionConstByName[tblName]; known {
						if !exprContainsCollectionsConst(arg, info, colAliases, isDotImport) {
							pos := fset.Position(arg.Pos())
							violations = append(violations, fmt.Sprintf("%s:%d: SQL builder %s hardcodes collection table %q (must use collections.%s)", relPath, pos.Line, methodName, tblName, constName))
						} else if allowed, ownerDesc := isCollectionOwnerForDir(constName, relDir); !allowed {
							pos := fset.Position(arg.Pos())
							violations = append(violations, fmt.Sprintf("%s:%d: cross-module SQL builder %s references collections.%s (owned by %s)", relPath, pos.Line, methodName, constName, ownerDesc))
						}
					}
				} else if !isCollectionNameFieldExpr(arg, info) {
					if !dirOwnsAnyCollection(relDir) {
						pos := fset.Position(arg.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: non-constant table name passed to %s in non-owner module %s", relPath, pos.Line, methodName, relDir))
					} else if _, isCall := unwrapParens(arg).(*ast.CallExpr); isCall {
						pos := fset.Position(arg.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: dynamic function result passed as table name to %s", relPath, pos.Line, methodName))
					}
				}
			}
		}
		return true
	})
	return violations
}
