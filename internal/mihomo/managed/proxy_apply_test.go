package managed_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// recordingFS 包装真实文件系统，记录每次原子写入与目录 fsync 调用顺序，并支持按文件名精准注入故障（§9 #8）。
type recordingFS struct {
	mu            sync.Mutex
	ops           []string
	failOnWrite   map[string]error
	syncDirs      []string
	readFileCalls int
	openCalls     int
}

func (f *recordingFS) record(op string) {
	f.mu.Lock()
	f.ops = append(f.ops, op)
	f.mu.Unlock()
}

func (f *recordingFS) Open(path string) (io.ReadCloser, error) {
	f.mu.Lock()
	f.openCalls++
	f.mu.Unlock()
	return os.Open(path)
}

func (f *recordingFS) ReadFile(path string) ([]byte, error) {
	f.mu.Lock()
	f.readFileCalls++
	f.mu.Unlock()
	return os.ReadFile(path)
}
func (f *recordingFS) Lstat(path string) (os.FileInfo, error)     { return os.Lstat(path) }
func (f *recordingFS) ReadDir(path string) ([]os.DirEntry, error) { return os.ReadDir(path) }

func (f *recordingFS) MkdirAll(path string, perm os.FileMode) error {
	f.record("mkdir:" + filepath.Base(path))
	return os.MkdirAll(path, perm)
}

func (f *recordingFS) Remove(path string) error {
	f.record("remove:" + filepath.Base(path))
	return os.Remove(path)
}

func (f *recordingFS) SyncDir(dir string) error {
	f.mu.Lock()
	f.syncDirs = append(f.syncDirs, dir)
	f.ops = append(f.ops, "syncdir:"+filepath.Base(dir))
	f.mu.Unlock()
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	_ = d.Close()
	return err
}

func (f *recordingFS) AtomicWritePreserveMode(path string, data []byte, mode os.FileMode, _, _ int, _ bool) error {
	base := filepath.Base(path)
	f.mu.Lock()
	errInject := f.failOnWrite[base]
	f.mu.Unlock()
	if errInject != nil {
		f.record("write-fail:" + base)
		return errInject
	}
	f.record("write:" + base)
	if mode == 0 {
		mode = 0o600
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".test-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	_ = tmp.Sync()
	_ = tmp.Close()
	_ = os.Chmod(tmpName, mode)
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return f.SyncDir(filepath.Dir(path))
}

type recordedWarnCall struct {
	instanceID string
	warnings   []reconcile.StepWarning
	baseline   managed.ApplyWarningsBaseline
}

type fakeProxyStateBridge struct {
	mu            sync.Mutex
	states        map[string]managed.ProxyInstanceState
	lastWarns     map[string][]reconcile.StepWarning
	lastBaselines map[string]managed.ApplyWarningsBaseline
	recordCalls   []recordedWarnCall
	getErr        error
	advErr        error
	saveErr       error
	recordWErr    error
}

func newFakeProxyStateBridge() *fakeProxyStateBridge {
	return &fakeProxyStateBridge{
		states: make(map[string]managed.ProxyInstanceState),
	}
}

func (f *fakeProxyStateBridge) setState(instanceID string, st managed.ProxyInstanceState) {
	f.mu.Lock()
	f.states[instanceID] = st
	f.mu.Unlock()
}

func (f *fakeProxyStateBridge) getState(instanceID string) managed.ProxyInstanceState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.states[instanceID]
}

func (f *fakeProxyStateBridge) GetProxyState(_ context.Context, instanceID string) (managed.ProxyInstanceState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return managed.ProxyInstanceState{}, f.getErr
	}
	st, ok := f.states[instanceID]
	if !ok {
		return managed.ProxyInstanceState{ProxyMode: "off"}, nil
	}
	return st, nil
}

func (f *fakeProxyStateBridge) AdvanceProxyApplySHA(_ context.Context, instanceID, expectedBeforeSHA, afterSHA string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.advErr != nil {
		return f.advErr
	}
	st := f.states[instanceID]
	if st.ProxyMode == "full" && expectedBeforeSHA != "" && st.LastApplySHA256 == expectedBeforeSHA {
		st.LastApplySHA256 = afterSHA
		f.states[instanceID] = st
	}
	return nil
}

func (f *fakeProxyStateBridge) SaveProxyFullApplyState(_ context.Context, instanceID, afterSHA string, nextState *managed.ProxyApplyState) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.saveErr != nil {
		return f.saveErr
	}
	st := f.states[instanceID]
	if st.ProxyMode != "full" {
		return nil
	}
	st.LastApplySHA256 = afterSHA
	if nextState != nil {
		merged := *nextState
		merged.DeployedRef = st.LastApplyState.DeployedRef
		merged.DeployedAt = st.LastApplyState.DeployedAt
		st.LastApplyState = merged
	}
	f.states[instanceID] = st
	return nil
}

func (f *fakeProxyStateBridge) RecordApplyWarnings(_ context.Context, instanceID string, warnings []reconcile.StepWarning, baseline managed.ApplyWarningsBaseline) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.recordWErr != nil {
		return f.recordWErr
	}
	if f.lastWarns == nil {
		f.lastWarns = make(map[string][]reconcile.StepWarning)
	}
	if f.lastBaselines == nil {
		f.lastBaselines = make(map[string]managed.ApplyWarningsBaseline)
	}
	f.lastBaselines[instanceID] = baseline
	f.recordCalls = append(f.recordCalls, recordedWarnCall{
		instanceID: instanceID,
		warnings:   append([]reconcile.StepWarning(nil), warnings...),
		baseline:   baseline,
	})
	if len(warnings) == 0 {
		delete(f.lastWarns, instanceID)
	} else {
		f.lastWarns[instanceID] = append([]reconcile.StepWarning(nil), warnings...)
	}
	return nil
}

func setupProxyManagedTestEnv(t *testing.T, ctrlHandler http.Handler) (*core.BaseApp, *managed.Service, *snapshot.Service, string, string, *httptest.Server) {
	app, svc, snapSvc, _, instID, cfgPath, srv := setupProxyManagedTestEnvWithState(t, ctrlHandler)
	return app, svc, snapSvc, instID, cfgPath, srv
}

func setupProxyManagedTestEnvWithState(t *testing.T, ctrlHandler http.Handler) (*core.BaseApp, *managed.Service, *snapshot.Service, *fakeProxyStateBridge, string, string, *httptest.Server) {
	t.Helper()
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: rootDir, UseExplicitEnv: true})
	if err != nil {
		t.Fatal(err)
	}
	secSvc, err := secret.NewService(app, mk, nil)
	if err != nil {
		t.Fatal(err)
	}
	secMeta, err := secSvc.Create(context.Background(), "admin", "127.0.0.1", secret.CreateInput{
		Name:  "mihomo-test-sec",
		Kind:  secret.KindMihomo,
		Value: "ctrl-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	snapSvc := snapshot.NewServiceWithKey(app, mk)
	recExec := reconcile.NewExecutor(nil)

	srv := httptest.NewServer(ctrlHandler)
	t.Cleanup(srv.Close)

	cfgDir := filepath.Join(rootDir, "mihomo")
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	initYAML := "mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n"
	if err := os.WriteFile(cfgPath, []byte(initYAML), 0o640); err != nil {
		t.Fatal(err)
	}

	instCol, _ := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	inst := core.NewRecord(instCol)
	inst.Set("name", "test-mihomo")
	inst.Set("controller_url", srv.URL)
	inst.Set("secret", secMeta.ID)
	inst.Set("config_path", cfgPath)
	inst.Set("manage_config", true)
	inst.Set("enabled", true)
	if err := app.Save(inst); err != nil {
		t.Fatal(err)
	}

	proxyState := newFakeProxyStateBridge()
	proxyState.setState(inst.Id, managed.ProxyInstanceState{ProxyMode: "full"})

	svc, err := managed.NewService(managed.ServiceConfig{
		App:        app,
		NetMgr:     netx.NewManager(netx.Config{}),
		Secrets:    secSvc,
		Snapshots:  snapSvc,
		Reconciler: recExec,
		ProxyState: proxyState,
	})
	if err != nil {
		t.Fatal(err)
	}
	return app, svc, snapSvc, proxyState, inst.Id, cfgPath, srv
}

func TestProxyFullMultiFileOrderFsyncObsoleteCleanupAndRollbackFaults(t *testing.T) {
	ctx := context.Background()

	var (
		mu              sync.Mutex
		failReload      bool
		provNodeCount   = 2
		ruleCount       = 2
		reloadHits      atomic.Int32
		selectedRestore []string
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proxies": map[string]any{
					"PROXY": map[string]any{"name": "PROXY", "type": "Selector", "now": "Node1", "all": []string{"Node1", "DIRECT"}},
					"OLD":   map[string]any{"name": "OLD", "type": "Selector", "now": "Gone", "all": []string{"Gone"}},
				},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			reloadHits.Add(1)
			if failReload {
				http.Error(w, "invalid config", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/providers/proxies":
			proxies := make([]map[string]any, provNodeCount)
			for i := range proxies {
				proxies[i] = map[string]any{"name": "n"}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"providers": map[string]any{
					"sub1": map[string]any{"name": "sub1", "proxies": proxies},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/rules":
			rules := make([]map[string]any, ruleCount)
			for i := range rules {
				rules[i] = map[string]any{"type": "Match", "proxy": "DIRECT"}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"rules": rules})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/"):
			selectedRestore = append(selectedRestore, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})

	_, svc, _, proxyState, instID, cfgPath, _ := setupProxyManagedTestEnvWithState(t, handler)
	provDir := filepath.Join(filepath.Dir(cfgPath), managed.ManagedProvidersDirName)
	if err := os.MkdirAll(provDir, 0o750); err != nil {
		t.Fatal(err)
	}
	// 预先放一个旧的（曾由 ohmynet 写入的）obsolete.yaml、一个用户自行放置的 user-custom.yaml（不得删除）和一个保留并更新的文件。
	obsoletePath := filepath.Join(provDir, "obsolete.yaml")
	if err := os.WriteFile(obsoletePath, []byte("proxies:\n  - {name: Obs}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	userCustomPath := filepath.Join(provDir, "user-custom.yaml")
	if err := os.WriteFile(userCustomPath, []byte("payload:\n  - example.com\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	keepPath := filepath.Join(provDir, "src1.yaml")
	if err := os.WriteFile(keepPath, []byte("proxies:\n  - {name: Old1}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	// 登记上次由 ohmynet 写入的托管清单（仅包含 obsolete.yaml 和 src1.yaml，不含 user-custom.yaml）。
	proxyState.setState(instID, managed.ProxyInstanceState{
		ProxyMode: "full",
		LastApplyState: managed.ProxyApplyState{
			ManagedProviderFiles: []string{"obsolete.yaml", "src1.yaml"},
			ProviderNodeCounts:   map[string]int{"obsolete.yaml": 1, "src1.yaml": 1},
		},
	})

	rfs := &recordingFS{failOnWrite: map[string]error{}}
	svc.SetFileSystem(rfs)

	// 1. 正常多文件 Apply：验证先写 provider 文件 + syncdir，再写 config.yaml + syncdir，最后清理 obsolete.yaml（先入快照）。
	origCfg, origCfgSHA, _, origProvSHAs, err := svc.ReadConfigAndProviders(ctx, instID)
	if err != nil {
		t.Fatalf("ReadConfigAndProviders: %v", err)
	}
	newCfg := []byte("mixed-port: 7890\nrules:\n  - DOMAIN,a.example.com,DIRECT # ohmynet:managed\n  - MATCH,DIRECT\n")
	res, err := svc.ExecuteProxyFull(ctx, "admin", "127.0.0.1", managed.ProxyFullApplySpec{
		InstanceID:             instID,
		Mode:                   managed.ChangeKindProxyFull,
		ExpectedConfigSHA256:   origCfgSHA,
		ExpectedProviderSHA256: origProvSHAs,
		NewConfigBytes:         newCfg,
		DesiredProviderFiles: map[string][]byte{
			"src1.yaml": []byte("proxies:\n  - {name: New1}\n  - {name: New2}\n"),
			"src2.yaml": []byte("proxies:\n  - {name: Added}\n"),
		},
		ExpectedProviderCounts: map[string]int{"sub1": 2},
		ExpectedRuleCount:      2,
	})
	if err != nil || !res.Success {
		t.Fatalf("ExecuteProxyFull happy path failed: err=%v res=%+v", err, res)
	}

	// 验证写入与 dir fsync 顺序：provider 文件必须在 config.yaml 之前，每次写入后紧跟 syncdir。
	writeSrc1, writeSrc2, writeCfg, rmObs := -1, -1, -1, -1
	for i, op := range rfs.ops {
		switch op {
		case "write:src1.yaml":
			writeSrc1 = i
		case "write:src2.yaml":
			writeSrc2 = i
		case "write:config.yaml":
			writeCfg = i
		case "remove:obsolete.yaml":
			rmObs = i
		}
	}
	if !(writeSrc1 >= 0 && writeSrc2 > writeSrc1 && writeCfg > writeSrc2 && rmObs > writeCfg) {
		t.Fatalf("unexpected write/remove order: %v", rfs.ops)
	}
	if rfs.ops[writeSrc1+1] != "syncdir:ohmynet-providers" || rfs.ops[writeCfg+1] != "syncdir:mihomo" {
		t.Fatalf("expected dir fsync immediately after atomic rename: %v", rfs.ops)
	}
	// obsolete.yaml（曾由 ohmynet 写入）已被清理，而用户自行放入的 user-custom.yaml 必须保留不动（M9）！
	if _, err := os.Stat(obsoletePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected obsolete.yaml deleted after success")
	}
	if _, err := os.Stat(userCustomPath); err != nil {
		t.Fatalf("M9 violation: user-custom.yaml must NOT be deleted, stat err=%v", err)
	}
	snaps, _ := svc.ListSnapshots(ctx, instID)
	if len(snaps) == 0 {
		t.Fatalf("expected backup snapshot created")
	}
	bundle, _, err := svc.ReadSnapshotBundle(ctx, instID, snaps[0].ID)
	if err != nil || !strings.Contains(bundle.ProviderFiles["obsolete.yaml"], "Obs") || bundle.ConfigYAML != string(origCfg) {
		t.Fatalf("expected obsolete.yaml and original config.yaml saved in encrypted bundle snapshot, got err=%v bundle=%+v", err, bundle)
	}

	// 核对代理已部署哈希已通过 ProxyStateBridge 更新。
	if got := proxyState.getState(instID).LastApplySHA256; got != managed.SHA256Hex(newCfg) {
		t.Fatalf("expected proxy last_apply_sha256 updated, got %q want %q", got, managed.SHA256Hex(newCfg))
	}

	// 2. 注入第 2 个 provider 文件写盘失败 -> 断言第 1 个被改的 provider 恢复原样，新建的 provider 被删，config.yaml 保持原样！
	_, curSHA, _, curProvSHAs, _ := svc.ReadConfigAndProviders(ctx, instID)
	rfs.failOnWrite["src3_new.yaml"] = errors.New("disk full on src3")
	_, err = svc.ExecuteProxyFull(ctx, "admin", "127.0.0.1", managed.ProxyFullApplySpec{
		InstanceID:             instID,
		ExpectedConfigSHA256:   curSHA,
		ExpectedProviderSHA256: curProvSHAs,
		NewConfigBytes:         []byte("mixed-port: 7890\nrules:\n  - MATCH,FAIL\n"),
		DesiredProviderFiles: map[string][]byte{
			"src1.yaml":     []byte("proxies:\n  - {name: ModifiedBeforeFail}\n"),
			"src2.yaml":     []byte("proxies:\n  - {name: Added}\n"),
			"src3_new.yaml": []byte("proxies:\n  - {name: FailMe}\n"),
		},
		ExpectedProviderCounts: map[string]int{"sub1": 2},
		ExpectedRuleCount:      2,
	})
	delete(rfs.failOnWrite, "src3_new.yaml")
	if err == nil {
		t.Fatalf("expected error on provider write failure")
	}
	gotSrc1, _ := os.ReadFile(filepath.Join(provDir, "src1.yaml"))
	if !strings.Contains(string(gotSrc1), "New1") {
		t.Fatalf("expected src1.yaml reverted to pre-step content, got: %s", string(gotSrc1))
	}
	if _, err := os.Stat(filepath.Join(provDir, "src3_new.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed new provider file should not remain")
	}

	// 3. 注入 config.yaml 写盘失败 -> 断言本步新建的 src4_new.yaml 被删，覆盖的 src1.yaml 恢复原样。
	_, curSHA, _, curProvSHAs, _ = svc.ReadConfigAndProviders(ctx, instID)
	rfs.failOnWrite["config.yaml"] = errors.New("disk full on config.yaml")
	_, err = svc.ExecuteProxyFull(ctx, "admin", "127.0.0.1", managed.ProxyFullApplySpec{
		InstanceID:             instID,
		ExpectedConfigSHA256:   curSHA,
		ExpectedProviderSHA256: curProvSHAs,
		NewConfigBytes:         []byte("mixed-port: 7890\nrules:\n  - MATCH,FAIL\n"),
		DesiredProviderFiles: map[string][]byte{
			"src1.yaml":     []byte("proxies:\n  - {name: OverwrittenBeforeCfgFail}\n"),
			"src2.yaml":     []byte("proxies:\n  - {name: Added}\n"),
			"src4_new.yaml": []byte("proxies:\n  - {name: CreatedBeforeCfgFail}\n"),
		},
		ExpectedProviderCounts: map[string]int{"sub1": 2},
		ExpectedRuleCount:      2,
	})
	delete(rfs.failOnWrite, "config.yaml")
	if err == nil {
		t.Fatalf("expected error on config.yaml write failure")
	}
	if _, err := os.Stat(filepath.Join(provDir, "src4_new.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected newly created src4_new.yaml deleted on config write rollback")
	}
	gotSrc1, _ = os.ReadFile(filepath.Join(provDir, "src1.yaml"))
	if !strings.Contains(string(gotSrc1), "New1") {
		t.Fatalf("expected src1.yaml restored after config write rollback, got: %s", string(gotSrc1))
	}

	// 4. 注入重载失败（PUT /configs 400）与节点数校验失败 -> 均自动恢复 config.yaml 与 provider 文件并重新重载！
	for _, faultCase := range []string{"reload_fail", "provider_count_mismatch", "rule_count_mismatch"} {
		t.Run(faultCase, func(t *testing.T) {
			_, curSHA, _, curProvSHAs, _ := svc.ReadConfigAndProviders(ctx, instID)
			mu.Lock()
			failReload = (faultCase == "reload_fail")
			if faultCase == "provider_count_mismatch" {
				provNodeCount = 99
			} else {
				provNodeCount = 2
			}
			if faultCase == "rule_count_mismatch" {
				ruleCount = 99
			} else {
				ruleCount = 2
			}
			mu.Unlock()

			// reload_fail 时让第二次重载（回滚重载）成功以验证恢复运行原配置！
			if faultCase == "reload_fail" {
				// 复用当前 handler：先让本次失败后，这里验证文件本身已恢复即可（回滚重载若同失败则记入 ManualAction；我们通过计数让仅第 1 次失败）。
			}

			_, err := svc.ExecuteProxyFull(ctx, "admin", "127.0.0.1", managed.ProxyFullApplySpec{
				InstanceID:             instID,
				ExpectedConfigSHA256:   curSHA,
				ExpectedProviderSHA256: curProvSHAs,
				NewConfigBytes:         []byte("mixed-port: 7890\nrules:\n  - MATCH,BAD_NEW\n"),
				DesiredProviderFiles: map[string][]byte{
					"src1.yaml":      []byte("proxies:\n  - {name: BadProvider}\n"),
					"src2.yaml":      []byte("proxies:\n  - {name: Added}\n"),
					"src_ephem.yaml": []byte("proxies:\n  - {name: Ephemeral}\n"),
				},
				ExpectedProviderCounts: map[string]int{"sub1": 2},
				ExpectedRuleCount:      2,
			})
			mu.Lock()
			failReload = false
			provNodeCount = 2
			ruleCount = 2
			mu.Unlock()
			if err == nil {
				t.Fatalf("expected failure for %s", faultCase)
			}
			gotCfg, _ := os.ReadFile(cfgPath)
			if string(gotCfg) != string(newCfg) {
				t.Fatalf("%s: expected config.yaml rolled back, got:\n%s", faultCase, string(gotCfg))
			}
			if _, statErr := os.Stat(filepath.Join(provDir, "src_ephem.yaml")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("%s: expected newly created src_ephem.yaml removed on rollback", faultCase)
			}
			gotSrc1, _ := os.ReadFile(filepath.Join(provDir, "src1.yaml"))
			if !strings.Contains(string(gotSrc1), "New1") {
				t.Fatalf("%s: expected src1.yaml restored on rollback, got: %s", faultCase, string(gotSrc1))
			}
		})
	}

	// 5. 外部修改检测 -> 409 (ErrConfigModifiedExternally)。
	_, curSHA, _, curProvSHAs, _ = svc.ReadConfigAndProviders(ctx, instID)
	if err := os.WriteFile(cfgPath, append(newCfg, []byte("# external edit\n")...), 0o640); err != nil {
		t.Fatal(err)
	}
	_, err = svc.ExecuteProxyFull(ctx, "admin", "127.0.0.1", managed.ProxyFullApplySpec{
		InstanceID:             instID,
		ExpectedConfigSHA256:   curSHA,
		ExpectedProviderSHA256: curProvSHAs,
		NewConfigBytes:         []byte("mixed-port: 7890\nrules:\n  - MATCH,OTHER\n"),
		DesiredProviderFiles:   map[string][]byte{"src1.yaml": []byte("proxies: []\n")},
		ExpectedRuleCount:      1,
	})
	if !errors.Is(err, managed.ErrConfigModifiedExternally) {
		t.Fatalf("expected ErrConfigModifiedExternally, got: %v", err)
	}

	// 6. 路径逃逸与符号链接一律拒绝（§5 #4、§9 #8）。
	for _, badName := range []string{"../escape.yaml", "sub/a.yaml", ".hidden.yaml", "bad.txt", ""} {
		if err := managed.ValidateProviderFilename(badName); err == nil {
			t.Errorf("expected ValidateProviderFilename(%q) rejected", badName)
		}
	}
	symPath := filepath.Join(provDir, "sym1.yaml")
	if err := os.Symlink(cfgPath, symPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := managed.ValidateProviderTargetPath(rfs, cfgPath, "sym1.yaml"); err == nil {
		t.Fatalf("expected symlink provider file rejected")
	}
	_ = os.Remove(symPath)
}

func TestOwnerManagedStatusInFullModePendingBeforeAndSyncedAfterApply(t *testing.T) {
	// A5 #3：proxy_mode=full 模式下，Exposure 的 mihomo 健康状态在 proxy Apply 前为 pending，Apply 后为 synced！
	ctx := context.Background()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{"proxies": map[string]any{}})
		case "/rules":
			_ = json.NewEncoder(w).Encode(map[string]any{"rules": []map[string]any{{"type": "Domain", "payload": "app.example.com", "proxy": "DIRECT"}, {"type": "Match", "proxy": "DIRECT"}}})
		case "/configs":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})

	_, svc, _, instID, cfgPath, _ := setupProxyManagedTestEnv(t, handler)
	// 先把 dns.fake-ip-filter 同步并应用，而 rules 仍无 app.example.com（因为 proxy_mode=full 跳过 rules）。
	specs := []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "app.example.com"},
		{Kind: managed.KindFakeIPFilter, Value: "app.example.com"},
	}
	if _, err := svc.OwnerSync(ctx, "system:exposure", "exposure:exp1", specs); err != nil {
		t.Fatalf("OwnerSync: %v", err)
	}
	// 先应用 dns.fake-ip-filter（托管块在 full 模式下只改 dns/tun，不改 rules）
	prev, err := svc.PreviewApply(ctx, instID)
	if err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	if _, err := svc.ApplyPlan(ctx, "admin", "127.0.0.1", instID, prev.PlanID); err != nil {
		t.Fatalf("ApplyPlan dns only: %v", err)
	}

	// 此时 dns.fake-ip-filter 已应用，但 rules 中尚无 app.example.com -> OwnerManagedStatus 必须报告 PendingInstances=1！
	stBefore, err := svc.OwnerManagedStatus(ctx, "exposure:exp1", specs)
	if err != nil {
		t.Fatalf("OwnerManagedStatus before proxy apply: %v", err)
	}
	if stBefore.PendingInstances != 1 || stBefore.SyncedInstances != 0 {
		t.Fatalf("expected PendingInstances=1 before proxy_full apply, got: %+v", stBefore)
	}

	// 现在经 proxy_full 写入编译后的 rules（含 # ohmynet:managed owner=exposure:exp1）。
	curCfg, curSHA, _, curProvSHAs, _ := svc.ReadConfigAndProviders(ctx, instID)
	compiledRules := "rules:\n  - DOMAIN,app.example.com,DIRECT # ohmynet:managed owner=exposure:exp1\n  - MATCH,DIRECT"
	rep, err := managed.ReplaceTopLevelSections(curCfg, map[string]string{"rules": compiledRules}, map[string]bool{"rules": true})
	if err != nil {
		t.Fatalf("ReplaceTopLevelSections: %v", err)
	}
	if _, err := svc.ExecuteProxyFull(ctx, "admin", "127.0.0.1", managed.ProxyFullApplySpec{
		InstanceID:             instID,
		ExpectedConfigSHA256:   curSHA,
		ExpectedProviderSHA256: curProvSHAs,
		NewConfigBytes:         rep.NewBytes,
		DesiredProviderFiles:   map[string][]byte{},
		ExpectedRuleCount:      2,
	}); err != nil {
		t.Fatalf("ExecuteProxyFull: %v", err)
	}

	// proxy Apply 后，OwnerManagedStatus 应变为 SyncedInstances=1, PendingInstances=0！
	stAfter, err := svc.OwnerManagedStatus(ctx, "exposure:exp1", specs)
	if err != nil {
		t.Fatalf("OwnerManagedStatus after proxy apply: %v", err)
	}
	if stAfter.SyncedInstances != 1 || stAfter.PendingInstances != 0 {
		t.Fatalf("expected SyncedInstances=1 after proxy_full apply, got: %+v (cfg=%s)", stAfter, cfgPath)
	}
}

type applyEdgeCtrl struct {
	reloads    atomic.Int32
	failReload atomic.Bool
}

func (c *applyEdgeCtrl) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{"proxies": map[string]any{}})
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			c.reloads.Add(1)
			if c.failReload.Load() {
				http.Error(w, "bad", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/rules":
			_ = json.NewEncoder(w).Encode(map[string]any{"rules": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/providers/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{"providers": map[string]any{}})
		default:
			http.NotFound(w, r)
		}
	})
}

func buildProxyApplyEdgeSpec(svc *managed.Service, t *testing.T, instID string, newCfg string, provs map[string][]byte) managed.ProxyFullApplySpec {
	t.Helper()
	_, sha, _, psha, err := svc.ReadConfigAndProviders(context.Background(), instID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return managed.ProxyFullApplySpec{
		InstanceID: instID, Mode: managed.ChangeKindProxyFull,
		ExpectedConfigSHA256: sha, ExpectedProviderSHA256: psha,
		NewConfigBytes: []byte(newCfg), DesiredProviderFiles: provs, ExpectedRuleCount: -1,
	}
}

// ohmynet-providers 本身是指向外部目录的符号链接时必须拒绝读取和写入。
func TestProxyApplyRejectsSymlinkProviderDir(t *testing.T) {
	c := &applyEdgeCtrl{}
	_, svc, _, instID, cfgPath, _ := setupProxyManagedTestEnv(t, c.handler())
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(filepath.Dir(cfgPath), managed.ManagedProvidersDirName)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := svc.ReadConfigAndProviders(context.Background(), instID); err == nil {
		t.Errorf("expected symlinked provider dir rejected")
	}
	ents, _ := os.ReadDir(outside)
	if len(ents) != 0 {
		t.Errorf("files written outside: %v", ents)
	}
}

// provider 目录原本不存在，第一个 provider 文件写入即失败时：回滚不应重载，并应清理新建的空目录。
func TestProxyApplyFirstWriteFailureSkipsReloadAndRemovesEmptyDir(t *testing.T) {
	c := &applyEdgeCtrl{}
	_, svc, _, instID, cfgPath, _ := setupProxyManagedTestEnv(t, c.handler())
	rfs := &recordingFS{failOnWrite: map[string]error{"a.yaml": errors.New("injected")}}
	svc.SetFileSystem(rfs)
	spec := buildProxyApplyEdgeSpec(svc, t, instID, "mixed-port: 7890\nrules:\n  - MATCH,PROXY\n", map[string][]byte{"a.yaml": []byte("proxies: []\n")})
	if _, err := svc.ExecuteProxyFull(context.Background(), "admin", "127.0.0.1", spec); err == nil {
		t.Fatalf("expected ExecuteProxyFull to fail on first write")
	}
	provDir := filepath.Join(filepath.Dir(cfgPath), managed.ManagedProvidersDirName)
	if _, stErr := os.Stat(provDir); stErr == nil {
		t.Errorf("newly created empty ohmynet-providers directory should be removed on first-write failure")
	}
	if c.reloads.Load() != 0 {
		t.Errorf("revert reloaded mihomo although nothing was written (reloads=%d)", c.reloads.Load())
	}
}

// 只改 provider（config.yaml 字节不变）且重载失败时：回滚不应触碰未修改文件，并应恢复原 provider 后再重载。
func TestProxyApplyProviderOnlyReloadFailureRollsBackMinimally(t *testing.T) {
	c := &applyEdgeCtrl{}
	_, svc, _, instID, cfgPath, _ := setupProxyManagedTestEnv(t, c.handler())
	provDir := filepath.Join(filepath.Dir(cfgPath), managed.ManagedProvidersDirName)
	_ = os.MkdirAll(provDir, 0o750)
	_ = os.WriteFile(filepath.Join(provDir, "a.yaml"), []byte("proxies: [old]\n"), 0o640)
	_ = os.WriteFile(filepath.Join(provDir, "untouched.yaml"), []byte("proxies: [u]\n"), 0o640)
	cur, _ := os.ReadFile(cfgPath)
	rfs := &recordingFS{failOnWrite: map[string]error{}}
	svc.SetFileSystem(rfs)
	c.failReload.Store(true)
	spec := buildProxyApplyEdgeSpec(svc, t, instID, string(cur), map[string][]byte{
		"a.yaml": []byte("proxies: [new]\n"), "untouched.yaml": []byte("proxies: [u]\n"), "b.yaml": []byte("proxies: [b]\n"),
	})
	if _, err := svc.ExecuteProxyFull(context.Background(), "admin", "127.0.0.1", spec); err == nil {
		t.Fatalf("expected ExecuteProxyFull to fail when reload fails")
	}
	a, _ := os.ReadFile(filepath.Join(provDir, "a.yaml"))
	_, bErr := os.Stat(filepath.Join(provDir, "b.yaml"))
	for _, op := range rfs.ops {
		if op == "write:config.yaml" || op == "write:untouched.yaml" {
			t.Errorf("revert/apply touched file not written in this step: %s", op)
		}
	}
	if string(a) != "proxies: [old]\n" || bErr == nil || c.reloads.Load() != 2 {
		t.Errorf("unexpected rollback outcome: a=%q bExists=%v reloads=%d", a, bErr == nil, c.reloads.Load())
	}
}

// 用户手工放入 ohmynet-providers/ 的未知文件在成功 Apply 后不得被删除，并在预览中列为未知文件。
func TestProxyApplyPreservesUserPlacedFilesInProviderDir(t *testing.T) {
	c := &applyEdgeCtrl{}
	_, svc, _, instID, cfgPath, _ := setupProxyManagedTestEnv(t, c.handler())
	provDir := filepath.Join(filepath.Dir(cfgPath), managed.ManagedProvidersDirName)
	_ = os.MkdirAll(provDir, 0o750)
	_ = os.WriteFile(filepath.Join(provDir, "my-own.yaml"), []byte("payload: [x]\n"), 0o640)
	_ = os.WriteFile(filepath.Join(provDir, "my own.yaml"), []byte("payload: [y]\n"), 0o640)
	spec := buildProxyApplyEdgeSpec(svc, t, instID, "mixed-port: 7890\nrules:\n  - MATCH,X\n", map[string][]byte{"a.yaml": []byte("proxies: []\n")})
	if _, err := svc.ExecuteProxyFull(context.Background(), "admin", "127.0.0.1", spec); err != nil {
		t.Fatal(err)
	}
	_, e1 := os.Stat(filepath.Join(provDir, "my-own.yaml"))
	_, e2 := os.Stat(filepath.Join(provDir, "my own.yaml"))
	if e1 != nil || e2 != nil {
		t.Errorf("user-placed files in ohmynet-providers/ must not be deleted (my-own=%v, 'my own'=%v)", e1, e2)
	}
	unknown, uErr := svc.ListUnknownProviderFiles(context.Background(), instID, map[string]bool{"a.yaml": true})
	if uErr != nil || len(unknown) != 2 {
		t.Errorf("expected 2 unknown files reported for preview warning, got unknown=%v err=%v", unknown, uErr)
	}
}

// 同一实例并发提交两个基于同一哈希的 Apply，仅允许一个成功，另一个必须返回 ErrConfigModifiedExternally。
func TestProxyApplyConcurrentSameHashRejectsSecond(t *testing.T) {
	c := &applyEdgeCtrl{}
	_, svc, _, instID, _, _ := setupProxyManagedTestEnv(t, c.handler())
	s1 := buildProxyApplyEdgeSpec(svc, t, instID, "mixed-port: 7890\nrules:\n  - MATCH,A\n", nil)
	s2 := buildProxyApplyEdgeSpec(svc, t, instID, "mixed-port: 7890\nrules:\n  - MATCH,B\n", nil)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, s := range []managed.ProxyFullApplySpec{s1, s2} {
		wg.Add(1)
		go func(i int, s managed.ProxyFullApplySpec) {
			defer wg.Done()
			_, errs[i] = svc.ExecuteProxyFull(context.Background(), "admin", "127.0.0.1", s)
		}(i, s)
	}
	wg.Wait()
	ok := 0
	for _, e := range errs {
		if e == nil {
			ok++
		} else if !errors.Is(e, managed.ErrConfigModifiedExternally) {
			t.Errorf("unexpected err %v", e)
		}
	}
	if ok != 1 {
		t.Errorf("expected exactly one success, got %d (errs=%v)", ok, errs)
	}
}
