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
	pbDBXImportPath       = "ganigeorgiev.com/pocketbase/dbx"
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

// pbRecordHookMethods 列出 PocketBase core.App 上按集合名绑定记录钩子的全部 OnRecord* / OnRecords* 方法。
var pbRecordHookMethods = map[string]bool{
	"OnRecordEnrich":                      true,
	"OnRecordValidate":                    true,
	"OnRecordCreate":                      true,
	"OnRecordCreateExecute":               true,
	"OnRecordAfterCreateSuccess":          true,
	"OnRecordAfterCreateError":            true,
	"OnRecordUpdate":                      true,
	"OnRecordUpdateExecute":               true,
	"OnRecordAfterUpdateSuccess":          true,
	"OnRecordAfterUpdateError":            true,
	"OnRecordDelete":                      true,
	"OnRecordDeleteExecute":               true,
	"OnRecordAfterDeleteSuccess":          true,
	"OnRecordAfterDeleteError":            true,
	"OnRecordAuthRequest":                 true,
	"OnRecordAuthWithPasswordRequest":     true,
	"OnRecordAuthWithOAuth2Request":       true,
	"OnRecordAuthRefreshRequest":          true,
	"OnRecordRequestPasswordResetRequest": true,
	"OnRecordConfirmPasswordResetRequest": true,
	"OnRecordRequestVerificationRequest":  true,
	"OnRecordConfirmVerificationRequest":  true,
	"OnRecordRequestEmailChangeRequest":   true,
	"OnRecordConfirmEmailChangeRequest":   true,
	"OnRecordRequestOTPRequest":           true,
	"OnRecordAuthWithOTPRequest":          true,
	"OnRecordsListRequest":                true,
	"OnRecordViewRequest":                 true,
	"OnRecordCreateRequest":               true,
	"OnRecordUpdateRequest":               true,
	"OnRecordDeleteRequest":               true,
}

// pbCollectionStringArgMethods 列出接收集合名/表名（首个参数，或 OnRecord*/OnRecords* 变参）的 PocketBase 方法。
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
	"FindRecordByViewFile":           true,
	"TruncateCollection":             true,
	"HasTable":                       true,
	"AuxHasTable":                    true,
	"DeleteTable":                    true,
	"TableColumns":                   true,
	"TableInfo":                      true,
	"TableIndexes":                   true,
}

// dbxTableArgMethods 列出 dbx 查询构造器中接收表名参数的方法（需经 go/types 确认接收者属于 dbx）。
var dbxTableArgMethods = map[string]bool{
	"From":      true,
	"Delete":    true,
	"Update":    true,
	"Insert":    true,
	"Upsert":    true,
	"InnerJoin": true,
	"LeftJoin":  true,
	"RightJoin": true,
	"Join":      true,
}

// migrationCollectionConstructors 列出迁移脚本中创建新集合的构造函数及集合名所在参数索引。
var migrationCollectionConstructors = map[string]int{
	"NewBaseCollection": 0,
	"NewAuthCollection": 0,
	"NewViewCollection": 0,
	"NewCollection":     1,
}

var (
	guardImporterOnce sync.Once
	guardImporterInst types.Importer
	guardImporterErr  error
)

// boundaryGuardImporter 为 go/types 提供轻量高效的包导入解析：
//   - internal/core/collections：直接从源码类型检查，保留全部真实 Collection* 常量值；
//   - pocketbase/dbx 与 pocketbase/core：提供最小类型存根，确保 core.App、*core.Collection 与 dbx 接收者精确识别；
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
		std := importer.Default()
		colPkg, err := buildCollectionsTypesPkg(repoRoot)
		if err != nil {
			guardImporterErr = err
			return
		}
		dbxPkg, err := buildDBXStubPkg(std)
		if err != nil {
			guardImporterErr = err
			return
		}
		pbCorePkg, err := buildPBCoreStubPkg(std, dbxPkg)
		if err != nil {
			guardImporterErr = err
			return
		}
		guardImporterInst = &boundaryGuardImporter{
			std: std,
			builtinPk: map[string]*types.Package{
				collectionsImportPath: colPkg,
				pbDBXImportPath:       dbxPkg,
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

type stubPkgImporter struct {
	std   types.Importer
	extra map[string]*types.Package
}

func (m stubPkgImporter) Import(path string) (*types.Package, error) {
	if p, ok := m.extra[path]; ok {
		return p, nil
	}
	if !strings.Contains(path, ".") && m.std != nil {
		return m.std.Import(path)
	}
	return nil, fmt.Errorf("unexpected stub import %s", path)
}

func buildDBXStubPkg(std types.Importer) (*types.Package, error) {
	const stubSrc = `package dbx
import "context"
type Expression interface{}
type Params map[string]any
type HashExp map[string]any
type Rows struct{}
type Query struct{}
func (*Query) Bind(Params) *Query { return nil }
func (*Query) WithContext(context.Context) *Query { return nil }
func (*Query) Context() context.Context { return nil }
func (*Query) Prepare() *Query { return nil }
func (*Query) WithAllHook(any) *Query { return nil }
func (*Query) WithOneHook(any) *Query { return nil }
func (*Query) WithExecHook(any) *Query { return nil }
func (*Query) Execute() (any, error) { return nil, nil }
func (*Query) All(any) error { return nil }
func (*Query) One(any) error { return nil }
func (*Query) Row(...any) error { return nil }
func (*Query) Column(any) error { return nil }
func (*Query) Rows() (*Rows, error) { return nil, nil }
func (*Query) Close() error { return nil }
func (*Query) SQL() string { return "" }
func (*Query) Params() Params { return nil }
type SelectQuery struct{}
func (*SelectQuery) Select(...string) *SelectQuery { return nil }
func (*SelectQuery) AndSelect(...string) *SelectQuery { return nil }
func (*SelectQuery) SelectOption(string) *SelectQuery { return nil }
func (*SelectQuery) From(...string) *SelectQuery { return nil }
func (*SelectQuery) Join(string, string, Expression) *SelectQuery { return nil }
func (*SelectQuery) InnerJoin(string, Expression) *SelectQuery { return nil }
func (*SelectQuery) LeftJoin(string, Expression) *SelectQuery { return nil }
func (*SelectQuery) RightJoin(string, Expression) *SelectQuery { return nil }
func (*SelectQuery) Where(Expression) *SelectQuery { return nil }
func (*SelectQuery) AndWhere(Expression) *SelectQuery { return nil }
func (*SelectQuery) OrWhere(Expression) *SelectQuery { return nil }
func (*SelectQuery) OrderBy(...string) *SelectQuery { return nil }
func (*SelectQuery) AndOrderBy(...string) *SelectQuery { return nil }
func (*SelectQuery) GroupBy(...string) *SelectQuery { return nil }
func (*SelectQuery) AndGroupBy(...string) *SelectQuery { return nil }
func (*SelectQuery) Having(Expression) *SelectQuery { return nil }
func (*SelectQuery) AndHaving(Expression) *SelectQuery { return nil }
func (*SelectQuery) OrHaving(Expression) *SelectQuery { return nil }
func (*SelectQuery) Limit(int64) *SelectQuery { return nil }
func (*SelectQuery) Offset(int64) *SelectQuery { return nil }
func (*SelectQuery) Distinct(bool) *SelectQuery { return nil }
func (*SelectQuery) Bind(Params) *SelectQuery { return nil }
func (*SelectQuery) AndBind(Params) *SelectQuery { return nil }
func (*SelectQuery) WithContext(context.Context) *SelectQuery { return nil }
func (*SelectQuery) Context() context.Context { return nil }
func (*SelectQuery) WithBuildHook(any) *SelectQuery { return nil }
func (*SelectQuery) PreFragment(string) *SelectQuery { return nil }
func (*SelectQuery) PostFragment(string) *SelectQuery { return nil }
func (*SelectQuery) Union(*Query) *SelectQuery { return nil }
func (*SelectQuery) UnionAll(*Query) *SelectQuery { return nil }
func (*SelectQuery) Build() *Query { return nil }
func (*SelectQuery) All(any) error { return nil }
func (*SelectQuery) One(any) error { return nil }
func (*SelectQuery) Row(...any) error { return nil }
func (*SelectQuery) Column(any) error { return nil }
func (*SelectQuery) Rows() (*Rows, error) { return nil, nil }
func (*SelectQuery) Model(any, any) error { return nil }
type Builder interface {
	Unwrap() Builder
	NewQuery(string) *Query
	Select(...string) *SelectQuery
	Insert(string, Params) *Query
	Upsert(string, Params, ...string) *Query
	Update(string, Params, Expression) *Query
	Delete(string, Expression) *Query
	CreateTable(string, map[string]string, ...string) *Query
	RenameTable(string, string) *Query
	DropTable(string) *Query
	TruncateTable(string) *Query
	Quote(string) string
	QuoteSimpleTableName(string) string
	QuoteSimpleColumnName(string) string
}
type DB struct{}
func (*DB) Unwrap() Builder { return nil }
func (*DB) WithContext(context.Context) *DB { return nil }
func (*DB) NewQuery(string) *Query { return nil }
func (*DB) Select(...string) *SelectQuery { return nil }
func (*DB) Insert(string, Params) *Query { return nil }
func (*DB) Upsert(string, Params, ...string) *Query { return nil }
func (*DB) Update(string, Params, Expression) *Query { return nil }
func (*DB) Delete(string, Expression) *Query { return nil }
func (*DB) CreateTable(string, map[string]string, ...string) *Query { return nil }
func (*DB) RenameTable(string, string) *Query { return nil }
func (*DB) DropTable(string) *Query { return nil }
func (*DB) TruncateTable(string) *Query { return nil }
func (*DB) Quote(string) string { return "" }
func (*DB) QuoteSimpleTableName(string) string { return "" }
func (*DB) QuoteSimpleColumnName(string) string { return "" }
func (*DB) Begin() (*Tx, error) { return nil, nil }
func (*DB) Transactional(func(*Tx) error) error { return nil }
func (*DB) TransactionalContext(context.Context, any, func(*Tx) error) error { return nil }
type Tx struct{}
func (*Tx) Unwrap() Builder { return nil }
func (*Tx) WithContext(context.Context) *Tx { return nil }
func (*Tx) NewQuery(string) *Query { return nil }
func (*Tx) Select(...string) *SelectQuery { return nil }
func (*Tx) Insert(string, Params) *Query { return nil }
func (*Tx) Upsert(string, Params, ...string) *Query { return nil }
func (*Tx) Update(string, Params, Expression) *Query { return nil }
func (*Tx) Delete(string, Expression) *Query { return nil }
func (*Tx) CreateTable(string, map[string]string, ...string) *Query { return nil }
func (*Tx) RenameTable(string, string) *Query { return nil }
func (*Tx) DropTable(string) *Query { return nil }
func (*Tx) TruncateTable(string) *Query { return nil }
func (*Tx) Quote(string) string { return "" }
func (*Tx) QuoteSimpleTableName(string) string { return "" }
func (*Tx) QuoteSimpleColumnName(string) string { return "" }
func (*Tx) Commit() error { return nil }
func (*Tx) Rollback() error { return nil }
func NewExp(string, ...Params) Expression { return nil }
func In(string, ...any) Expression { return nil }
func NotIn(string, ...any) Expression { return nil }
func And(...Expression) Expression { return nil }
func Or(...Expression) Expression { return nil }
func Not(Expression) Expression { return nil }
func Exists(Expression) Expression { return nil }
func NotExists(Expression) Expression { return nil }
func Between(string, any, any) Expression { return nil }
func NotBetween(string, any, any) Expression { return nil }
func Like(string, ...string) Expression { return nil }
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "pbdbx_stub.go", stubSrc, 0)
	if err != nil {
		return nil, err
	}
	conf := types.Config{
		Importer: stubPkgImporter{std: std},
	}
	return conf.Check(pbDBXImportPath, fset, []*ast.File{f}, nil)
}

func buildPBCoreStubPkg(std types.Importer, dbxPkg *types.Package) (*types.Package, error) {
	const stubSrc = `package core
import (
	"context"
	"ganigeorgiev.com/pocketbase/dbx"
)
type Collection struct {
	Id   string
	Name string
}
type Record struct {
	Id string
}
func (*Record) Collection() *Collection { return nil }
type TableInfoRow struct{}
type TaggedHook struct{}
func (*TaggedHook) BindFunc(any) string { return "" }
func NewBaseCollection(string, ...string) *Collection { return nil }
func NewAuthCollection(string, ...string) *Collection { return nil }
func NewViewCollection(string, ...string) *Collection { return nil }
func NewCollection(string, string, ...string) *Collection { return nil }
type App interface {
	WithContext(context.Context) App
	UnsafeWithoutHooks() App
	DB() dbx.Builder
	ConcurrentDB() dbx.Builder
	NonconcurrentDB() dbx.Builder
	AuxDB() dbx.Builder
	AuxConcurrentDB() dbx.Builder
	AuxNonconcurrentDB() dbx.Builder
	RecordQuery(any) *dbx.SelectQuery
	ModelQuery(any) *dbx.SelectQuery
	AuxModelQuery(any) *dbx.SelectQuery
	CollectionQuery() *dbx.SelectQuery
	LogQuery() *dbx.SelectQuery
	FindAllCollections(...string) ([]*Collection, error)
	FindCollectionByNameOrId(string) (*Collection, error)
	FindCachedCollectionByNameOrId(string) (*Collection, error)
	FindRecordById(any, string, ...any) (*Record, error)
	FindRecordsByIds(any, []string, ...any) ([]*Record, error)
	FindAllRecords(any, ...dbx.Expression) ([]*Record, error)
	FindFirstRecordByData(any, string, any) (*Record, error)
	FindFirstRecordByFilter(any, string, ...dbx.Params) (*Record, error)
	FindRecordsByFilter(any, string, string, int, int, ...dbx.Params) ([]*Record, error)
	CountRecords(any, ...dbx.Expression) (int64, error)
	FindAuthRecordByEmail(any, string) (*Record, error)
	FindAuthRecordByToken(string, ...string) (*Record, error)
	FindRecordByViewFile(any, string, string) (*Record, error)
	TruncateCollection(*Collection) error
	HasTable(string) bool
	AuxHasTable(string) bool
	DeleteTable(string) error
	DeleteView(string) error
	TableColumns(string) ([]string, error)
	TableInfo(string) ([]*TableInfoRow, error)
	TableIndexes(string) (map[string]string, error)
	RunInTransaction(func(App) error) error
	AuxRunInTransaction(func(App) error) error
	Delete(any) error
	Save(any) error
	SaveNoValidate(any) error
	OnRecordEnrich(...string) *TaggedHook
	OnRecordValidate(...string) *TaggedHook
	OnRecordCreate(...string) *TaggedHook
	OnRecordCreateExecute(...string) *TaggedHook
	OnRecordAfterCreateSuccess(...string) *TaggedHook
	OnRecordAfterCreateError(...string) *TaggedHook
	OnRecordUpdate(...string) *TaggedHook
	OnRecordUpdateExecute(...string) *TaggedHook
	OnRecordAfterUpdateSuccess(...string) *TaggedHook
	OnRecordAfterUpdateError(...string) *TaggedHook
	OnRecordDelete(...string) *TaggedHook
	OnRecordDeleteExecute(...string) *TaggedHook
	OnRecordAfterDeleteSuccess(...string) *TaggedHook
	OnRecordAfterDeleteError(...string) *TaggedHook
	OnRecordAuthRequest(...string) *TaggedHook
	OnRecordAuthWithPasswordRequest(...string) *TaggedHook
	OnRecordAuthWithOAuth2Request(...string) *TaggedHook
	OnRecordAuthRefreshRequest(...string) *TaggedHook
	OnRecordRequestPasswordResetRequest(...string) *TaggedHook
	OnRecordConfirmPasswordResetRequest(...string) *TaggedHook
	OnRecordRequestVerificationRequest(...string) *TaggedHook
	OnRecordConfirmVerificationRequest(...string) *TaggedHook
	OnRecordRequestEmailChangeRequest(...string) *TaggedHook
	OnRecordConfirmEmailChangeRequest(...string) *TaggedHook
	OnRecordRequestOTPRequest(...string) *TaggedHook
	OnRecordAuthWithOTPRequest(...string) *TaggedHook
	OnRecordsListRequest(...string) *TaggedHook
	OnRecordViewRequest(...string) *TaggedHook
	OnRecordCreateRequest(...string) *TaggedHook
	OnRecordUpdateRequest(...string) *TaggedHook
	OnRecordDeleteRequest(...string) *TaggedHook
}
type BaseApp struct {
	App
}
type RequestEvent struct {
	App  App
	Auth *Record
}
func (*RequestEvent) Next() error { return nil }
type RecordEvent struct {
	App     App
	Record  *Record
	Context context.Context
}
func (*RecordEvent) Next() error { return nil }
type RecordErrorEvent struct {
	RecordEvent
	Error error
}
type RecordEnrichEvent struct {
	App    App
	Record *Record
}
func (*RecordEnrichEvent) Next() error { return nil }
type RecordRequestEvent struct {
	RequestEvent
	Record *Record
}
type RecordsListRequestEvent struct {
	RequestEvent
	Collection *Collection
	Records    []*Record
}
type RecordAuthRequestEvent struct {
	RequestEvent
	Record *Record
	Token  string
}
type RecordAuthWithPasswordRequestEvent struct {
	RequestEvent
	Collection *Collection
	Record     *Record
}
type RecordAuthWithOAuth2RequestEvent struct {
	RequestEvent
	Collection *Collection
	Record     *Record
}
type RecordAuthRefreshRequestEvent struct {
	RequestEvent
	Record *Record
}
type ServeEvent struct {
	App App
}
func (*ServeEvent) Next() error { return nil }
type BootstrapEvent struct {
	App App
}
func (*BootstrapEvent) Next() error { return nil }
type TerminateEvent struct {
	App       App
	IsRestart bool
}
func (*TerminateEvent) Next() error { return nil }
type CollectionEvent struct {
	App        App
	Collection *Collection
	Context    context.Context
}
func (*CollectionEvent) Next() error { return nil }
type CollectionErrorEvent struct {
	CollectionEvent
	Error error
}
type CollectionRequestEvent struct {
	RequestEvent
	Collection *Collection
}
type CollectionsListRequestEvent struct {
	RequestEvent
	Collections []*Collection
}
type ModelEvent struct {
	App     App
	Model   any
	Context context.Context
}
func (*ModelEvent) Next() error { return nil }
type ModelErrorEvent struct {
	ModelEvent
	Error error
}
type BackupEvent struct {
	App     App
	Name    string
	Context context.Context
}
func (*BackupEvent) Next() error { return nil }
type BatchRequestEvent struct {
	RequestEvent
}
type SettingsReloadEvent struct {
	App App
}
func (*SettingsReloadEvent) Next() error { return nil }
type SettingsListRequestEvent struct {
	RequestEvent
}
type SettingsUpdateRequestEvent struct {
	RequestEvent
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "pbcore_stub.go", stubSrc, 0)
	if err != nil {
		return nil, err
	}
	conf := types.Config{
		Importer: stubPkgImporter{
			std:   std,
			extra: map[string]*types.Package{pbDBXImportPath: dbxPkg},
		},
	}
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

// TestModuleCollectionBoundaryASTGuard 强制执行 docs/design.md §9 模块边界：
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
import (
	"github.com/Derrors/ohmynet/internal/core/collections"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)
func f(app core.App) { app.OnRecordAfterDeleteSuccess(collections.CollectionSecrets) }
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
import "ganigeorgiev.com/pocketbase/dbx"
func f(db dbx.Builder) {
	_ = db.Select("id").From("devices AS d")
	_ = db.Delete("secrets", nil)
	_ = db.Update("frp_servers", nil, nil)
	_ = db.Insert("audit_logs", nil)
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
import (
	"fmt"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)
func f(app core.App) {
	_ = core.NewBaseCollection(collections.CollectionDevices)
	_ = core.NewCollection("base", collections.CollectionDevices)
	_ = &core.Collection{Name: collections.CollectionDevices}
	_ = app.DB().NewQuery(fmt.Sprintf("UPDATE %s SET x = 1", collections.CollectionDevices))
}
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
		{
			name:    "allow_non_dbx_delete_in_non_owner_module",
			relPath: "internal/traffic/ws.go",
			src: `package traffic
import "sync"
type planStore struct{}
func (*planStore) Delete(string) {}
func f(m *sync.Map, ps *planStore) {
	m.Delete("users")
	ps.Delete("secrets")
}
`,
			wantViolations: false,
		},
		{
			name:    "reject_owner_module_string_var_collection_arg",
			relPath: "internal/proxy/helper.go",
			src: `package proxy
import "ganigeorgiev.com/pocketbase/pocketbase/core"
func f(app core.App, colName string) {
	_, _ = app.FindRecordById(colName, "id1")
}
`,
			wantViolations: true,
		},
		{
			name:    "reject_any_var_collection_arg",
			relPath: "internal/proxy/helper.go",
			src: `package proxy
import "ganigeorgiev.com/pocketbase/pocketbase/core"
func f(app core.App) {
	var target any = "users"
	_, _ = app.FindRecordById(target, "id1")
}
`,
			wantViolations: true,
		},
		{
			name:    "reject_uppercase_raw_sql_table",
			relPath: "internal/traffic/query.go",
			src: `package traffic
type q interface { NewQuery(string) }
func f(db q) { db.NewQuery("SELECT * FROM USERS") }
`,
			wantViolations: true,
		},
		{
			name:    "reject_dbx_joins_and_multi_arg_from",
			relPath: "internal/device/query.go",
			src: `package device
import (
	"github.com/Derrors/ohmynet/internal/core/collections"
	"ganigeorgiev.com/pocketbase/dbx"
)
func f(db dbx.Builder) {
	_ = db.Select("*").From(collections.CollectionDevices, "users")
	_ = db.Select("*").From(collections.CollectionDevices).LeftJoin("secrets", nil)
	_ = db.Select("*").From(collections.CollectionDevices).InnerJoin("users", nil)
	_ = db.Select("*").From(collections.CollectionDevices).RightJoin("audit_logs", nil)
	_ = db.Select("*").From(collections.CollectionDevices).Join("LEFT JOIN", "snapshots", nil)
}
`,
			wantViolations:    true,
			wantMinViolations: 5,
		},
		{
			name:    "reject_raw_sql_comma_join_update_or_modifiers_and_mixed_hardcoded_table",
			relPath: "internal/device/query.go",
			src: `package device
import (
	"fmt"
	"github.com/Derrors/ohmynet/internal/core/collections"
)
type q interface { NewQuery(string) }
func f(db q) {
	db.NewQuery(fmt.Sprintf("SELECT * FROM %s, users", collections.CollectionDevices))
	db.NewQuery(fmt.Sprintf("SELECT * FROM %s JOIN device_observations ON 1=1", collections.CollectionDevices))
	db.NewQuery("UPDATE OR ABORT devices SET x = 1")
	db.NewQuery("UPDATE OR FAIL devices SET x = 1")
	db.NewQuery("UPDATE OR ROLLBACK devices SET x = 1")
}
`,
			wantViolations:    true,
			wantMinViolations: 5,
		},
		{
			name:    "reject_collection_name_switch_equalfold_and_local_var",
			relPath: "internal/traffic/check.go",
			src: `package traffic
import (
	"strings"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)
func f(r *core.Record) bool {
	switch r.Collection().Name {
	case "users":
		return true
	}
	if strings.EqualFold(r.Collection().Name, "secrets") {
		return true
	}
	col := r.Collection()
	return col.Name == "devices"
}
`,
			wantViolations:    true,
			wantMinViolations: 3,
		},
		{
			name:    "reject_core_server_custom_non_app_onrecord_receiver",
			relPath: "internal/core/server/hooks.go",
			src: `package server
import "github.com/Derrors/ohmynet/internal/core/collections"
type fakeHook struct{}
func (fakeHook) OnRecordAfterDeleteSuccess(string) {}
func f() { fakeHook{}.OnRecordAfterDeleteSuccess(collections.CollectionSecrets) }
`,
			wantViolations: true,
		},
		{
			name:    "reject_pb_table_and_onrecords_methods",
			relPath: "internal/traffic/table.go",
			src: `package traffic
import "ganigeorgiev.com/pocketbase/pocketbase/core"
func f(app core.App) {
	_ = app.HasTable("users")
	_ = app.DeleteTable("secrets")
	_, _ = app.TableColumns("devices")
	_, _ = app.TableInfo("agents")
	_, _ = app.TableIndexes("snapshots")
	_ = app.OnRecordsListRequest("users")
}
`,
			wantViolations:    true,
			wantMinViolations: 6,
		},
		{
			name:    "reject_migration_newcollection_struct_literal_and_hardcoded_query",
			relPath: "migrations/1700000099_bad_variants.go",
			src: `package migrations
import "ganigeorgiev.com/pocketbase/pocketbase/core"
func f(app core.App) {
	_ = core.NewCollection("base", "unregistered_tbl")
	_ = &core.Collection{Name: "unregistered_tbl2"}
	_ = app.DB().NewQuery("UPDATE devices SET x = 1")
}
`,
			wantViolations:    true,
			wantMinViolations: 3,
		},
		{
			name:    "allow_owner_range_over_literal_owned_const_slice",
			relPath: "internal/proxy/cleanup.go",
			src: `package proxy
import (
	"github.com/Derrors/ohmynet/internal/core/collections"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)
func f(app core.App) {
	for _, colName := range []string{
		collections.CollectionProxyGroups,
		collections.CollectionProxyRules,
	} {
		_, _ = app.FindCollectionByNameOrId(colName)
	}
}
`,
			wantViolations: false,
		},
		{
			name:    "reject_owner_range_over_slice_with_hardcoded_string",
			relPath: "internal/proxy/cleanup.go",
			src: `package proxy
import (
	"github.com/Derrors/ohmynet/internal/core/collections"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)
func f(app core.App) {
	for _, colName := range []string{
		collections.CollectionProxyGroups,
		"users",
	} {
		_, _ = app.FindCollectionByNameOrId(colName)
	}
}
`,
			wantViolations: true,
		},
		{
			name:    "allow_owner_request_event_and_base_app_chained_queries",
			relPath: "internal/device/http.go",
			src: `package device
import (
	"context"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)
func handle(e *core.RequestEvent, recEvt *core.RecordEvent, base *core.BaseApp, ctx context.Context) {
	col, _ := e.App.FindCollectionByNameOrId(collections.CollectionDevices)
	_, _ = e.App.FindAllRecords(col)
	col2, _ := recEvt.App.WithContext(ctx).FindCollectionByNameOrId(collections.CollectionDevices)
	_, _ = recEvt.App.UnsafeWithoutHooks().FindAllRecords(col2)
	col3, _ := base.FindCollectionByNameOrId(collections.CollectionDevices)
	_, _ = base.FindAllRecords(col3)
}
`,
			wantViolations: false,
		},
		{
			name:    "reject_dbx_bind_chain_inner_join_and_event_app_db_cross_module",
			relPath: "internal/device/query.go",
			src: `package device
import (
	"context"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)
func bad(e *core.RequestEvent, recEvt *core.RecordEvent, base *core.BaseApp, ctx context.Context) {
	_ = e.App.DB().Select("*").AndSelect("id").From(collections.CollectionDevices).Bind(dbx.Params{"a": 1}).AndBind(dbx.Params{"b": 2}).WithContext(ctx).Having(nil).InnerJoin("secrets", nil)
	_ = e.App.DB().Delete("secrets", nil)
	_ = recEvt.App.WithContext(ctx).DB().Update("users", nil, nil)
	_ = base.UnsafeWithoutHooks().DB().Insert("audit_logs", nil)
}
`,
			wantViolations:    true,
			wantMinViolations: 4,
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

func isCoreCollectionAllowedInServerHook(constName, relDir, methodName string) bool {
	if relDir != "internal/core/server" {
		return false
	}
	if !pbRecordHookMethods[methodName] {
		return false
	}
	spec, ok := collectionOwnershipTable[constName]
	return ok && spec.owner == "core"
}

func isCoreAppReceiver(expr ast.Expr, info *types.Info) bool {
	if expr == nil || info == nil {
		return false
	}
	tv, ok := info.Types[expr]
	if !ok || tv.Type == nil {
		return false
	}
	return typeIsOrEmbeds(tv.Type, pbCoreImportPath, func(name string) bool {
		return name == "App" || name == "BaseApp"
	})
}

func isDBXReceiver(expr ast.Expr, info *types.Info) bool {
	if expr == nil || info == nil {
		return false
	}
	tv, ok := info.Types[expr]
	if !ok || tv.Type == nil {
		return false
	}
	return typeIsOrEmbeds(tv.Type, pbDBXImportPath, func(name string) bool {
		switch name {
		case "Builder", "DB", "Tx", "SelectQuery", "Query":
			return true
		default:
			return false
		}
	})
}

func typeIsOrEmbeds(t types.Type, wantPkg string, wantName func(string) bool) bool {
	return typeIsOrEmbedsDepth(t, wantPkg, wantName, 0)
}

func typeIsOrEmbedsDepth(t types.Type, wantPkg string, wantName func(string) bool, depth int) bool {
	if t == nil || depth > 4 {
		return false
	}
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	if named, ok := t.(*types.Named); ok && named.Obj() != nil {
		if pkg := named.Obj().Pkg(); pkg != nil && pkg.Path() == wantPkg && wantName(named.Obj().Name()) {
			return true
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Struct:
		for i := 0; i < u.NumFields(); i++ {
			f := u.Field(i)
			if f.Embedded() && typeIsOrEmbedsDepth(f.Type(), wantPkg, wantName, depth+1) {
				return true
			}
		}
	case *types.Interface:
		for i := 0; i < u.NumEmbeddeds(); i++ {
			if typeIsOrEmbedsDepth(u.EmbeddedType(i), wantPkg, wantName, depth+1) {
				return true
			}
		}
	}
	return false
}

func isStringsEqualFoldCall(call *ast.CallExpr, info *types.Info) bool {
	if call == nil || len(call.Args) != 2 {
		return false
	}
	sel, ok := unwrapParens(call.Fun).(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != "EqualFold" {
		return false
	}
	if info != nil {
		if ident, ok := unwrapParens(sel.X).(*ast.Ident); ok {
			if pkgName, ok := info.Uses[ident].(*types.PkgName); ok && pkgName.Imported() != nil {
				return pkgName.Imported().Path() == "strings"
			}
		}
	}
	ident, ok := unwrapParens(sel.X).(*ast.Ident)
	return ok && ident.Name == "strings"
}

func isAnyCollectionNameExpr(expr ast.Expr, info *types.Info) bool {
	return isCollectionDotNameExpr(expr) || isCollectionNameFieldExpr(expr, info)
}

// collectConstSliceRangeVars 仅记录 `for _, v := range []string{collections.Collection...}` 形式的循环变量，
// 仅当切片字面量中每个元素都严格是 collections.Collection* 常量时才登记其常量列表。
func collectConstSliceRangeVars(f *ast.File, info *types.Info, colAliases map[string]bool, isDotImport bool) map[*types.Var][]string {
	out := make(map[*types.Var][]string)
	if info == nil {
		return out
	}
	ast.Inspect(f, func(n ast.Node) bool {
		rs, ok := n.(*ast.RangeStmt)
		if !ok || rs.Value == nil {
			return true
		}
		valIdent, ok := unwrapParens(rs.Value).(*ast.Ident)
		if !ok || valIdent.Name == "_" {
			return true
		}
		lit, ok := unwrapParens(rs.X).(*ast.CompositeLit)
		if !ok || len(lit.Elts) == 0 {
			return true
		}
		constNames := make([]string, 0, len(lit.Elts))
		for _, elt := range lit.Elts {
			cName, isCol := isCollectionsConstExpr(elt, info, colAliases, isDotImport)
			if !isCol {
				return true
			}
			constNames = append(constNames, cName)
		}
		if v, ok := info.Defs[valIdent].(*types.Var); ok {
			out[v] = constNames
		} else if v, ok := info.Uses[valIdent].(*types.Var); ok {
			out[v] = constNames
		}
		return true
	})
	return out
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

// evalSQLExprWithPlaceholders 同时求出真实 SQL 文本与「将所有 collections.Collection* 常量替换为哨兵占位符」后的 SQL 文本：
//   - realSQL 用于按表名核对跨模块属主；
//   - placeholderSQL 中若仍出现任何已知集合表名，说明该表名是硬编码字面量，不会被同一 SQL 中的其他常量豁免。
func evalSQLExprWithPlaceholders(
	expr ast.Expr,
	info *types.Info,
	localAssigns map[*types.Var]ast.Expr,
	colAliases map[string]bool,
	isDotImport bool,
	depth int,
) (realSQL string, placeholderSQL string, ok bool) {
	if expr == nil || depth > 5 {
		return "", "", false
	}
	expr = unwrapParens(expr)
	if constName, isCol := isCollectionsConstExpr(expr, info, colAliases, isDotImport); isCol {
		if spec, known := collectionOwnershipTable[constName]; known {
			return spec.name, "__col_const_" + strings.ToLower(constName) + "__", true
		}
	}
	if bin, isBin := expr.(*ast.BinaryExpr); isBin && bin.Op == token.ADD {
		rX, pX, okX := evalSQLExprWithPlaceholders(bin.X, info, localAssigns, colAliases, isDotImport, depth+1)
		rY, pY, okY := evalSQLExprWithPlaceholders(bin.Y, info, localAssigns, colAliases, isDotImport, depth+1)
		if okX && okY {
			return rX + rY, pX + pY, true
		}
	}
	if val, isConst := evalConstString(expr, info); isConst {
		return val, val, true
	}
	if ident, isIdent := expr.(*ast.Ident); isIdent && info != nil {
		if v, isVar := info.Uses[ident].(*types.Var); isVar {
			if rhs, hasRHS := localAssigns[v]; hasRHS {
				return evalSQLExprWithPlaceholders(rhs, info, localAssigns, colAliases, isDotImport, depth+1)
			}
		}
	}
	if call, isCall := expr.(*ast.CallExpr); isCall {
		if sel, isSel := call.Fun.(*ast.SelectorExpr); isSel && sel.Sel != nil && sel.Sel.Name == "Sprintf" && len(call.Args) >= 1 {
			fmtStr, fmtOK := evalConstString(call.Args[0], info)
			if !fmtOK {
				return "", "", false
			}
			realArgs := make([]any, 0, len(call.Args)-1)
			phArgs := make([]any, 0, len(call.Args)-1)
			for _, a := range call.Args[1:] {
				if rA, pA, okA := evalSQLExprWithPlaceholders(a, info, localAssigns, colAliases, isDotImport, depth+1); okA {
					realArgs = append(realArgs, rA)
					phArgs = append(phArgs, pA)
				} else {
					realArgs = append(realArgs, "<dynamic>")
					phArgs = append(phArgs, "<dynamic>")
				}
			}
			return fmt.Sprintf(fmtStr, realArgs...), fmt.Sprintf(fmtStr, phArgs...), true
		}
	}
	return "", "", false
}

var sqlClauseStopWords = map[string]bool{
	"WHERE":     true,
	"JOIN":      true,
	"INNER":     true,
	"LEFT":      true,
	"RIGHT":     true,
	"CROSS":     true,
	"FULL":      true,
	"NATURAL":   true,
	"ON":        true,
	"USING":     true,
	"GROUP":     true,
	"ORDER":     true,
	"HAVING":    true,
	"LIMIT":     true,
	"OFFSET":    true,
	"UNION":     true,
	"EXCEPT":    true,
	"INTERSECT": true,
	"SET":       true,
	"VALUES":    true,
	"RETURNING": true,
	"WINDOW":    true,
}

func isSQLDelimiterOrClause(tok string) bool {
	if tok == "," || tok == ";" || tok == "(" || tok == ")" {
		return true
	}
	return sqlClauseStopWords[strings.ToUpper(tok)]
}

func normalizeSQLTableToken(raw string) string {
	tok := cleanSQLIdent(raw)
	if tok == "" || tok == "," || tok == ";" || tok == "(" || tok == ")" {
		return ""
	}
	if dot := strings.LastIndex(tok, "."); dot >= 0 {
		tok = cleanSQLIdent(tok[dot+1:])
	}
	return tok
}

// extractSQLTableNames 从 SQL 文本的 FROM（含逗号连接多表）、JOIN、INTO、UPDATE（含 OR ABORT/FAIL/ROLLBACK/IGNORE/REPLACE）
// 与 TABLE 子句提取候选表名（统一小写）。
func extractSQLTableNames(sqlStr string) []string {
	cleaned := stripSQLCommentsAndStrings(sqlStr)
	fields := tokenizeSQL(cleaned)
	var tables []string
	seen := make(map[string]struct{})
	addTable := func(raw string) {
		tok := normalizeSQLTableToken(raw)
		if tok == "" {
			return
		}
		if _, dup := seen[tok]; !dup {
			seen[tok] = struct{}{}
			tables = append(tables, tok)
		}
	}

	for i := 0; i < len(fields); i++ {
		kw := strings.ToUpper(fields[i])
		switch kw {
		case "FROM":
			j := i + 1
			for j < len(fields) {
				for j < len(fields) && strings.EqualFold(fields[j], "ONLY") {
					j++
				}
				if j >= len(fields) {
					break
				}
				if fields[j] == "(" {
					// 跳过平衡括号内的子查询以继续检查逗号后的外层表名；子查询内部由外层主循环单独扫描。
					depth := 1
					j++
					for j < len(fields) && depth > 0 {
						switch fields[j] {
						case "(":
							depth++
						case ")":
							depth--
						}
						j++
					}
				} else if isSQLDelimiterOrClause(fields[j]) {
					break
				} else {
					addTable(fields[j])
					j++
				}
				// 跳过可选表别名（AS alias 或裸 alias）。
				if j < len(fields) && strings.EqualFold(fields[j], "AS") {
					j += 2
				} else if j < len(fields) && !isSQLDelimiterOrClause(fields[j]) {
					j++
				}
				if j < len(fields) && fields[j] == "," {
					j++
					continue
				}
				break
			}
		case "JOIN", "INTO", "UPDATE", "TABLE":
			j := i + 1
			// 跳过可选 SQL 修饰词，如 UPDATE OR ABORT/FAIL/ROLLBACK/IGNORE/REPLACE / CREATE TABLE IF NOT EXISTS。
			for j < len(fields) {
				u := strings.ToUpper(fields[j])
				if u == "ONLY" || u == "IF" || u == "NOT" || u == "EXISTS" || u == "OR" ||
					u == "IGNORE" || u == "REPLACE" || u == "ABORT" || u == "FAIL" || u == "ROLLBACK" {
					j++
					continue
				}
				break
			}
			if j >= len(fields) || fields[j] == "(" {
				continue
			}
			addTable(fields[j])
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
		case ' ', '\t', '\r', '\n':
			flush()
		case ',', ';', '(', ')':
			flush()
			out = append(out, string(ch))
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
	return strings.ToLower(strings.TrimSpace(tok))
}

func inspectModuleCollectionBoundary(fset *token.FileSet, relPath, relDir string, f *ast.File, info *types.Info) []string {
	var violations []string
	colAliases, isDotImport := collectionsAliasesForFile(f)
	inMigrations := isMigrationDir(relDir)
	localAssigns := collectLocalVarAssigns(f, info)
	constSliceRangeVars := collectConstSliceRangeVars(f, info, colAliases, isDotImport)

	// 预先收集 internal/core/server（严格精确匹配目录，不含子包）在 core.App.OnRecord* / OnRecords* 钩子注册中合法引用的 core 集合常量节点。
	allowedServerHookNodes := make(map[ast.Node]bool)
	if relDir == "internal/core/server" {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := unwrapParens(call.Fun).(*ast.SelectorExpr)
			if !ok || sel.Sel == nil || !pbRecordHookMethods[sel.Sel.Name] {
				return true
			}
			if !isCoreAppReceiver(sel.X, info) {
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

	lookupConstSliceVar := func(arg ast.Expr) ([]string, bool) {
		ident, ok := unwrapParens(arg).(*ast.Ident)
		if !ok || info == nil {
			return nil, false
		}
		v, ok := info.Uses[ident].(*types.Var)
		if !ok {
			return nil, false
		}
		names, ok := constSliceRangeVars[v]
		return names, ok
	}

	checkConstNameAllowed := func(arg ast.Expr, constName, methodName string, allowServerHook bool) {
		if inMigrations {
			if _, registered := collectionOwnershipTable[constName]; !registered {
				pos := fset.Position(arg.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: migration %s references unregistered collection constant %s", relPath, pos.Line, methodName, constName))
			}
			return
		}
		if allowServerHook && isCoreCollectionAllowedInServerHook(constName, relDir, methodName) {
			return
		}
		if allowed, ownerDesc := isCollectionOwnerForDir(constName, relDir); !allowed {
			pos := fset.Position(arg.Pos())
			violations = append(violations, fmt.Sprintf("%s:%d: cross-module collection collections.%s passed to %s (owned by %s)", relPath, pos.Line, constName, methodName, ownerDesc))
		}
	}

	checkCollectionArg := func(arg ast.Expr, methodName string, allowServerHook bool) {
		if isCoreCollectionType(arg, info) {
			return
		}
		if constNames, ok := lookupConstSliceVar(arg); ok {
			for _, cn := range constNames {
				checkConstNameAllowed(arg, cn, methodName, allowServerHook)
			}
			return
		}
		if val, isConst := evalConstString(arg, info); isConst {
			if constName, isColConst := isCollectionsConstExpr(arg, info, colAliases, isDotImport); isColConst {
				checkConstNameAllowed(arg, constName, methodName, allowServerHook)
				return
			}
			pos := fset.Position(arg.Pos())
			violations = append(violations, fmt.Sprintf("%s:%d: constant string %q passed as collection name to %s (must use collections.Collection* constant)", relPath, pos.Line, val, methodName))
			return
		}
		pos := fset.Position(arg.Pos())
		violations = append(violations, fmt.Sprintf("%s:%d: non-constant collection identifier passed to %s (must be *core.Collection or owned collections.Collection* constant)", relPath, pos.Line, methodName))
	}

	checkCollectionNameComparison := func(other ast.Expr) {
		if other == nil {
			return
		}
		if val, isConst := evalConstString(other, info); isConst {
			if constName, isColConst := isCollectionsConstExpr(other, info, colAliases, isDotImport); isColConst {
				if allowed, ownerDesc := isCollectionOwnerForDir(constName, relDir); !allowed {
					pos := fset.Position(other.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: cross-module Collection().Name comparison against collections.%s (owned by %s)", relPath, pos.Line, constName, ownerDesc))
				}
				return
			}
			if constName, known := collectionConstByName[strings.ToLower(strings.TrimSpace(val))]; known {
				pos := fset.Position(other.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: Collection().Name compared with string %q (must use collections.%s owned by this module)", relPath, pos.Line, val, constName))
			}
			return
		}
		pos := fset.Position(other.Pos())
		violations = append(violations, fmt.Sprintf("%s:%d: Collection().Name compared with non-constant expression in %s", relPath, pos.Line, relDir))
	}

	checkDBXTableArg := func(arg ast.Expr, methodName string) {
		if isCollectionNameFieldExpr(arg, info) {
			return
		}
		if constNames, ok := lookupConstSliceVar(arg); ok {
			for _, cn := range constNames {
				checkConstNameAllowed(arg, cn, methodName, false)
			}
			return
		}
		if realVal, phVal, ok := evalSQLExprWithPlaceholders(arg, info, localAssigns, colAliases, isDotImport, 0); ok {
			realToks := tokenizeSQL(stripSQLCommentsAndStrings(realVal))
			phToks := tokenizeSQL(stripSQLCommentsAndStrings(phVal))
			realTbl := ""
			if len(realToks) > 0 {
				realTbl = normalizeSQLTableToken(realToks[0])
			}
			phTbl := ""
			if len(phToks) > 0 {
				phTbl = normalizeSQLTableToken(phToks[0])
			}
			if constName, known := collectionConstByName[realTbl]; known {
				if phTbl == realTbl {
					pos := fset.Position(arg.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: SQL builder %s hardcodes collection table %q (must use collections.%s)", relPath, pos.Line, methodName, realTbl, constName))
				} else if !inMigrations {
					if allowed, ownerDesc := isCollectionOwnerForDir(constName, relDir); !allowed {
						pos := fset.Position(arg.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: cross-module SQL builder %s references collections.%s (owned by %s)", relPath, pos.Line, methodName, constName, ownerDesc))
					}
				}
			}
			return
		}
		pos := fset.Position(arg.Pos())
		violations = append(violations, fmt.Sprintf("%s:%d: non-constant table name passed to dbx %s", relPath, pos.Line, methodName))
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
		case *ast.CompositeLit:
			if !inMigrations {
				return true
			}
			if isCoreCollectionType(node, info) {
				for _, elt := range node.Elts {
					kv, ok := elt.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					keyIdent, ok := kv.Key.(*ast.Ident)
					if !ok || keyIdent.Name != "Name" {
						continue
					}
					constName, isCol := isCollectionsConstExpr(kv.Value, info, colAliases, isDotImport)
					if !isCol {
						pos := fset.Position(kv.Value.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: migration core.Collection{Name: ...} must use a collections.Collection* constant", relPath, pos.Line))
					} else if _, registered := collectionOwnershipTable[constName]; !registered {
						pos := fset.Position(kv.Value.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: migration core.Collection{Name: ...} references unregistered collection constant %s", relPath, pos.Line, constName))
					}
				}
			}
		case *ast.BinaryExpr:
			if inMigrations || (node.Op != token.EQL && node.Op != token.NEQ) {
				return true
			}
			switch {
			case isAnyCollectionNameExpr(node.X, info):
				checkCollectionNameComparison(node.Y)
			case isAnyCollectionNameExpr(node.Y, info):
				checkCollectionNameComparison(node.X)
			}
		case *ast.SwitchStmt:
			if inMigrations || node.Tag == nil || !isAnyCollectionNameExpr(node.Tag, info) {
				return true
			}
			if node.Body != nil {
				for _, stmt := range node.Body.List {
					cc, ok := stmt.(*ast.CaseClause)
					if !ok {
						continue
					}
					for _, caseExpr := range cc.List {
						checkCollectionNameComparison(caseExpr)
					}
				}
			}
		case *ast.CallExpr:
			// 0. strings.EqualFold(rec.Collection().Name, ...) / strings.EqualFold(col.Name, ...)
			if !inMigrations && isStringsEqualFoldCall(node, info) {
				switch {
				case isAnyCollectionNameExpr(node.Args[0], info):
					checkCollectionNameComparison(node.Args[1])
				case isAnyCollectionNameExpr(node.Args[1], info):
					checkCollectionNameComparison(node.Args[0])
				}
				return true
			}

			// 1. migrations/ 中新建集合构造函数：NewBaseCollection / NewAuthCollection / NewViewCollection / NewCollection。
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
				if nameArgIdx, isCtor := migrationCollectionConstructors[ctorName]; isCtor && len(node.Args) > nameArgIdx {
					nameArg := node.Args[nameArgIdx]
					constName, isCol := isCollectionsConstExpr(nameArg, info, colAliases, isDotImport)
					if !isCol {
						pos := fset.Position(nameArg.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: migration %s must use a collections.Collection* constant", relPath, pos.Line, ctorName))
					} else if _, registered := collectionOwnershipTable[constName]; !registered {
						pos := fset.Position(nameArg.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: migration %s references unregistered collection constant %s", relPath, pos.Line, ctorName, constName))
					}
					return true
				}
			}

			sel, ok := unwrapParens(node.Fun).(*ast.SelectorExpr)
			if !ok || sel.Sel == nil || len(node.Args) == 0 {
				return true
			}
			methodName := sel.Sel.Name

			// 2. PocketBase OnRecord* / OnRecords* 变参钩子与集合名/表名方法。
			if pbRecordHookMethods[methodName] {
				allowHook := isCoreAppReceiver(sel.X, info)
				for _, arg := range node.Args {
					checkCollectionArg(arg, methodName, allowHook)
				}
				return true
			}
			if pbCollectionStringArgMethods[methodName] {
				checkCollectionArg(node.Args[0], methodName, false)
				return true
			}

			// 3. 原生 SQL：NewQuery(sqlStr) 逐表名核对属主与常量引用（覆盖 migrations/ 与全部业务包）。
			if methodName == "NewQuery" {
				realSQL, phSQL, evalOK := evalSQLExprWithPlaceholders(node.Args[0], info, localAssigns, colAliases, isDotImport, 0)
				if evalOK {
					phTables := make(map[string]bool)
					for _, t := range extractSQLTableNames(phSQL) {
						phTables[t] = true
					}
					for _, tbl := range extractSQLTableNames(realSQL) {
						constName, known := collectionConstByName[tbl]
						if !known {
							continue
						}
						if !inMigrations {
							if allowed, ownerDesc := isCollectionOwnerForDir(constName, relDir); !allowed {
								pos := fset.Position(node.Args[0].Pos())
								violations = append(violations, fmt.Sprintf("%s:%d: cross-module raw SQL references collection table %q (owned by %s)", relPath, pos.Line, tbl, ownerDesc))
								continue
							}
						}
						if phTables[tbl] {
							pos := fset.Position(node.Args[0].Pos())
							violations = append(violations, fmt.Sprintf("%s:%d: raw SQL hardcodes collection table %q (must build with collections.%s)", relPath, pos.Line, tbl, constName))
						}
					}
				} else if isDBXReceiver(sel.X, info) {
					pos := fset.Position(node.Args[0].Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: non-constant raw SQL passed to NewQuery in %s", relPath, pos.Line, relDir))
				}
				return true
			}

			// 4. dbx 表名构造器（仅当 go/types 确认接收者属于 dbx 时触发，避免 sync.Map.Delete / planStore.Delete 假阳性）。
			if dbxTableArgMethods[methodName] && isDBXReceiver(sel.X, info) {
				switch methodName {
				case "From":
					for _, arg := range node.Args {
						checkDBXTableArg(arg, methodName)
					}
				case "Join":
					if len(node.Args) >= 2 {
						checkDBXTableArg(node.Args[1], methodName)
					}
				default:
					checkDBXTableArg(node.Args[0], methodName)
				}
			}
		}
		return true
	})
	return violations
}
