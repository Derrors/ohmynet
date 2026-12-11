package managed_test

// 审阅探针（M4a 后端预审）：多文件写入 / 回滚 / 路径安全 / 并发。

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Derrors/ohmynet/internal/mihomo/managed"
)

type zzCtrl struct {
	reloads    atomic.Int32
	failReload atomic.Bool
}

func (c *zzCtrl) handler() http.Handler {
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

func zzSpec(svc *managed.Service, t *testing.T, instID string, newCfg string, provs map[string][]byte) managed.ProxyFullApplySpec {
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

// A：ohmynet-providers 本身是指向外部目录的符号链接。
func TestZZReviewSymlinkProviderDir(t *testing.T) {
	c := &zzCtrl{}
	_, svc, _, instID, cfgPath, _ := setupProxyManagedTestEnv(t, c.handler())
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(filepath.Dir(cfgPath), managed.ManagedProvidersDirName)); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, err := svc.ReadConfigAndProviders(context.Background(), instID)
	t.Logf("ReadConfigAndProviders with symlinked dir: err=%v", err)
	if err == nil {
		t.Errorf("expected symlinked provider dir rejected")
	}
	ents, _ := os.ReadDir(outside)
	if len(ents) != 0 {
		t.Errorf("files written outside: %v", ents)
	}
}

// B：provider 目录原本不存在，第一个 provider 文件写入就失败 -> 回滚不应重载；目录是否残留？
func TestZZReviewFirstWriteFailNoReload(t *testing.T) {
	c := &zzCtrl{}
	_, svc, _, instID, cfgPath, _ := setupProxyManagedTestEnv(t, c.handler())
	rfs := &recordingFS{failOnWrite: map[string]error{"a.yaml": errors.New("injected")}}
	svc.SetFileSystem(rfs)
	spec := zzSpec(svc, t, instID, "mixed-port: 7890\nrules:\n  - MATCH,PROXY\n", map[string][]byte{"a.yaml": []byte("proxies: []\n")})
	_, err := svc.ExecuteProxyFull(context.Background(), "admin", "127.0.0.1", spec)
	provDir := filepath.Join(filepath.Dir(cfgPath), managed.ManagedProvidersDirName)
	_, stErr := os.Stat(provDir)
	t.Logf("err=%v reloads=%d ops=%v providerDirLeft=%v", err, c.reloads.Load(), rfs.ops, stErr == nil)
	if c.reloads.Load() != 0 {
		t.Errorf("revert reloaded mihomo although nothing was written")
	}
	if stErr == nil {
		t.Errorf("S3: newly created empty ohmynet-providers directory should be removed on first-write failure")
	}
}

// C：只改 provider（config.yaml 字节不变），重载失败 -> 回滚不应写 config.yaml，应再重载一次。
func TestZZReviewProviderOnlyReloadFail(t *testing.T) {
	c := &zzCtrl{}
	_, svc, _, instID, cfgPath, _ := setupProxyManagedTestEnv(t, c.handler())
	provDir := filepath.Join(filepath.Dir(cfgPath), managed.ManagedProvidersDirName)
	_ = os.MkdirAll(provDir, 0o750)
	_ = os.WriteFile(filepath.Join(provDir, "a.yaml"), []byte("proxies: [old]\n"), 0o640)
	_ = os.WriteFile(filepath.Join(provDir, "untouched.yaml"), []byte("proxies: [u]\n"), 0o640)
	cur, _ := os.ReadFile(cfgPath)
	rfs := &recordingFS{failOnWrite: map[string]error{}}
	svc.SetFileSystem(rfs)
	c.failReload.Store(true)
	spec := zzSpec(svc, t, instID, string(cur), map[string][]byte{
		"a.yaml": []byte("proxies: [new]\n"), "untouched.yaml": []byte("proxies: [u]\n"), "b.yaml": []byte("proxies: [b]\n"),
	})
	_, err := svc.ExecuteProxyFull(context.Background(), "admin", "127.0.0.1", spec)
	a, _ := os.ReadFile(filepath.Join(provDir, "a.yaml"))
	_, bErr := os.Stat(filepath.Join(provDir, "b.yaml"))
	t.Logf("err=%v reloads=%d ops=%v a=%q bExists=%v", err != nil, c.reloads.Load(), rfs.ops, a, bErr == nil)
	for _, op := range rfs.ops {
		if op == "write:config.yaml" || op == "write:untouched.yaml" {
			t.Errorf("revert/apply touched file not written in this step: %s", op)
		}
	}
	if string(a) != "proxies: [old]\n" || bErr == nil || c.reloads.Load() != 2 {
		t.Errorf("unexpected rollback outcome")
	}
}

// E：用户手放进 ohmynet-providers/ 的同名规则文件，在成功 Apply 后被当作过期文件删除（已入快照）。
func TestZZReviewUserFileInProviderDirDeleted(t *testing.T) {
	c := &zzCtrl{}
	_, svc, _, instID, cfgPath, _ := setupProxyManagedTestEnv(t, c.handler())
	provDir := filepath.Join(filepath.Dir(cfgPath), managed.ManagedProvidersDirName)
	_ = os.MkdirAll(provDir, 0o750)
	_ = os.WriteFile(filepath.Join(provDir, "my-own.yaml"), []byte("payload: [x]\n"), 0o640)
	_ = os.WriteFile(filepath.Join(provDir, "my own.yaml"), []byte("payload: [y]\n"), 0o640)
	spec := zzSpec(svc, t, instID, "mixed-port: 7890\nrules:\n  - MATCH,X\n", map[string][]byte{"a.yaml": []byte("proxies: []\n")})
	if _, err := svc.ExecuteProxyFull(context.Background(), "admin", "127.0.0.1", spec); err != nil {
		t.Fatal(err)
	}
	_, e1 := os.Stat(filepath.Join(provDir, "my-own.yaml"))
	_, e2 := os.Stat(filepath.Join(provDir, "my own.yaml"))
	t.Logf("my-own.yaml exists=%v; 'my own.yaml' exists=%v", e1 == nil, e2 == nil)
	if e1 != nil || e2 != nil {
		t.Errorf("M9: user-placed files in ohmynet-providers/ must not be deleted (my-own=%v, 'my own'=%v)", e1, e2)
	}
	unknown, uErr := svc.ListUnknownProviderFiles(context.Background(), instID, map[string]bool{"a.yaml": true})
	if uErr != nil || len(unknown) != 2 {
		t.Errorf("M9: expected 2 unknown files reported for preview warning, got unknown=%v err=%v", unknown, uErr)
	}
}

// F：同一实例并发两个基于同一哈希的 Apply，第二个必须 409。
func TestZZReviewConcurrentApply(t *testing.T) {
	c := &zzCtrl{}
	_, svc, _, instID, _, _ := setupProxyManagedTestEnv(t, c.handler())
	s1 := zzSpec(svc, t, instID, "mixed-port: 7890\nrules:\n  - MATCH,A\n", nil)
	s2 := zzSpec(svc, t, instID, "mixed-port: 7890\nrules:\n  - MATCH,B\n", nil)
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
	t.Logf("concurrent: successes=%d errs=%v", ok, errs)
	if ok != 1 {
		t.Errorf("expected exactly one success")
	}
	_ = strings.TrimSpace
}
