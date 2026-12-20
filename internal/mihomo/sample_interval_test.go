package mihomo_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/coder/websocket"
)

// TestSampleIntervalWhitelistAndByteExactWSURL 验证：
//  1. 默认 1000ms 时，WS 请求路径与 query 逐字节等于 "/connections"（无任何 query）；
//  2. 500ms 时，WS 请求路径与 query 逐字节等于 "/connections?interval=500"；
//  3. secret 仅出现在 Authorization: Bearer 请求头中，绝不出现在 URL query 中；
//  4. checkReadOnlyEndpoint 仅放行 GET /connections?interval=500，拒绝所有其他 query（含 interval=250/1000、token 等）及其他路径带 query；
//  5. HTTP 回退 GetConnections 不受 500ms 影响，始终请求无 query 的 GET /connections。
func TestSampleIntervalWhitelistAndByteExactWSURL(t *testing.T) {
	t.Parallel()
	const testSecret = "super-secret-m7-token"
	var (
		mu              sync.Mutex
		wsRequestURIs   []string
		wsAuthHeaders   []string
		httpRequestURIs []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			mu.Lock()
			wsRequestURIs = append(wsRequestURIs, r.RequestURI)
			wsAuthHeaders = append(wsAuthHeaders, r.Header.Get("Authorization"))
			mu.Unlock()
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			_ = c.Write(r.Context(), websocket.MessageText, []byte(`{"downloadTotal":0,"uploadTotal":0,"connections":[]}`))
			<-r.Context().Done()
			return
		}
		mu.Lock()
		httpRequestURIs = append(httpRequestURIs, r.RequestURI)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"downloadTotal":0,"uploadTotal":0,"connections":[]}`))
	}))
	defer srv.Close()

	client := mihomo.NewReadOnlyClient(netx.NewManager(netx.Config{}))

	// 1. 1000ms（默认）与 0（归一化为 1000ms）必须发送精确 "/connections"，零 query
	for _, iv := range []int{mihomo.DefaultSampleIntervalMS, 0} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := client.DialConnectionsWithInterval(ctx, srv.URL, testSecret, iv)
		if err != nil {
			cancel()
			t.Fatalf("DialConnectionsWithInterval(%d) failed: %v", iv, err)
		}
		_ = conn.CloseNow()
		cancel()
	}

	// 2. 500ms 必须发送精确 "/connections?interval=500"
	{
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := client.DialConnectionsWithInterval(ctx, srv.URL, testSecret, mihomo.FastSampleIntervalMS)
		if err != nil {
			cancel()
			t.Fatalf("DialConnectionsWithInterval(500) failed: %v", err)
		}
		_ = conn.CloseNow()
		cancel()
	}

	// 3. 带反向代理前缀的路径同样精确拼接
	{
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := client.DialConnectionsWithInterval(ctx, srv.URL+"/clash", testSecret, mihomo.FastSampleIntervalMS)
		if err != nil {
			cancel()
			t.Fatalf("DialConnectionsWithInterval(500, /clash) failed: %v", err)
		}
		_ = conn.CloseNow()
		cancel()
	}

	// 4. 非法采样间隔一律拒绝，不得建连
	for _, bad := range []int{250, 100, -1, 501, 2000} {
		if _, err := client.DialConnectionsWithInterval(context.Background(), srv.URL, testSecret, bad); !errors.Is(err, mihomo.ErrInvalidInput) {
			t.Fatalf("DialConnectionsWithInterval(%d) expected ErrInvalidInput, got %v", bad, err)
		}
	}

	// 5. 白名单拒绝除 GET /connections?interval=500 外的一切 query 组合
	rejectedEndpoints := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/connections?interval=250"},
		{http.MethodGet, "/connections?interval=1000"},
		{http.MethodGet, "/connections?interval=500&token=leak"},
		{http.MethodGet, "/connections?token=leak"},
		{http.MethodGet, "/connections?interval=500&foo=bar"},
		{http.MethodGet, "/version?interval=500"},
		{http.MethodGet, "/proxies?interval=500"},
		{http.MethodGet, "/rules?interval=500"},
		{http.MethodPost, "/connections?interval=500"},
		{http.MethodPut, "/connections?interval=500"},
		{http.MethodDelete, "/connections?interval=500"},
	}
	for _, tc := range rejectedEndpoints {
		err := client.DoReadOnlyJSON(context.Background(), tc.method, srv.URL, tc.path, testSecret, nil)
		if !errors.Is(err, mihomo.ErrWriteMethodForbidden) {
			t.Fatalf("endpoint %s %s expected ErrWriteMethodForbidden, got %v", tc.method, tc.path, err)
		}
	}

	// 6. GET /connections?interval=500 在只读白名单中放行，且 HTTP 回退 GetConnections 仍无 query
	if _, err := client.GetConnections(context.Background(), srv.URL, testSecret); err != nil {
		t.Fatalf("GetConnections fallback failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	wantWS := []string{
		"/connections",
		"/connections",
		"/connections?interval=500",
		"/clash/connections?interval=500",
	}
	if len(wsRequestURIs) != len(wantWS) {
		t.Fatalf("wsRequestURIs = %v, want %v", wsRequestURIs, wantWS)
	}
	for i, want := range wantWS {
		if wsRequestURIs[i] != want {
			t.Fatalf("wsRequestURIs[%d] = %q, want %q", i, wsRequestURIs[i], want)
		}
		if strings.Contains(wsRequestURIs[i], testSecret) {
			t.Fatalf("secret leaked in WS URL %q", wsRequestURIs[i])
		}
		if wsAuthHeaders[i] != "Bearer "+testSecret {
			t.Fatalf("wsAuthHeaders[%d] = %q, want Bearer secret", i, wsAuthHeaders[i])
		}
	}
	if len(httpRequestURIs) != 1 || httpRequestURIs[0] != "/connections" {
		t.Fatalf("HTTP fallback URIs = %v, want [\"/connections\"]", httpRequestURIs)
	}
}

// TestSampleIntervalCRUDLegacyNormalizationAndReconnect 验证采样周期 CRUD 与重连：
//  1. 存量记录 sample_interval_ms=0 读出归一化为 1000；
//  2. Create/Update 仅接受 1000/500，拒绝其他值（ErrInvalidInput -> 400）；
//  3. UpdateInstance 修改 sample_interval_ms（1000 → 500 → 1000）经 NotifyInstanceChanged 自动重连并发送精确 WS URL。
func TestSampleIntervalCRUDLegacyNormalizationAndReconnect(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{
		DataDir: filepath.Join(tmpDir, "pb_data"),
	})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap app: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })
	if _, err := core.NewMigrationsRunner(app, core.AppMigrations).Up(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	// 验证存量记录 sample_interval_ms=0 读出为 1000
	col, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatalf("find collection: %v", err)
	}
	legacyRec := core.NewRecord(col)
	legacyRec.Set("name", "legacy-zero")
	legacyRec.Set("controller_url", "http://127.0.0.1:19090")
	legacyRec.Set("enabled", true)
	legacyRec.Set("collect_traffic", true)
	legacyRec.Set("sample_interval_ms", 0)
	if err := app.Save(legacyRec); err != nil {
		t.Fatalf("save legacy rec: %v", err)
	}

	var (
		mu       sync.Mutex
		dialURIs []string
		dialCh   = make(chan string, 10)
	)
	fakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			mu.Lock()
			dialURIs = append(dialURIs, r.RequestURI)
			mu.Unlock()
			select {
			case dialCh <- r.RequestURI:
			default:
			}
			payload, _ := json.Marshal(mihomo.ConnectionsData{
				DownloadTotal: 100,
				UploadTotal:   50,
				Connections:   []mihomo.Connection{},
			})
			_ = c.Write(r.Context(), websocket.MessageText, payload)
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"version":"v1.19.34"}`))
	}))
	defer fakeSrv.Close()

	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{DataRootDir: tmpDir})
	if err != nil {
		t.Fatalf("load master key: %v", err)
	}
	secSvc, err := secret.NewService(app, mk, nil)
	if err != nil {
		t.Fatalf("new secret svc: %v", err)
	}
	netMgr := netx.NewManager(netx.Config{})
	svc, err := mihomo.NewService(mihomo.ServiceConfig{
		App:     app,
		NetMgr:  netMgr,
		Secrets: secSvc,
		HubOptions: &mihomo.HubOptions{
			ReconnectBase: 20 * time.Millisecond,
			ReconnectMax:  50 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("new mihomo svc: %v", err)
	}
	t.Cleanup(svc.Stop)

	ctx := context.Background()
	legacyDTO, err := svc.GetInstance(ctx, legacyRec.Id)
	if err != nil {
		t.Fatalf("get legacy dto: %v", err)
	}
	if legacyDTO.SampleIntervalMS != 1000 {
		t.Fatalf("legacy DTO SampleIntervalMS = %d, want 1000", legacyDTO.SampleIntervalMS)
	}
	legacyConnCfg, err := svc.ResolveConnectionConfig(ctx, legacyRec.Id)
	if err != nil {
		t.Fatalf("resolve legacy conn cfg: %v", err)
	}
	if legacyConnCfg.SampleIntervalMS != 1000 {
		t.Fatalf("legacy conn cfg SampleIntervalMS = %d, want 1000", legacyConnCfg.SampleIntervalMS)
	}

	// Create 拒绝非法值
	bad250 := 250
	if _, err := svc.CreateInstance(ctx, "admin", "127.0.0.1", mihomo.InstanceInput{
		Name:             "bad-250",
		ControllerURL:    fakeSrv.URL,
		SampleIntervalMS: &bad250,
	}); !errors.Is(err, mihomo.ErrInvalidInput) {
		t.Fatalf("CreateInstance(250) expected ErrInvalidInput, got %v", err)
	}

	// Create 默认 1000ms
	inst, err := svc.CreateInstance(ctx, "admin", "127.0.0.1", mihomo.InstanceInput{
		Name:          "switch-test",
		ControllerURL: fakeSrv.URL,
	})
	if err != nil {
		t.Fatalf("CreateInstance default: %v", err)
	}
	if inst.SampleIntervalMS != 1000 {
		t.Fatalf("default SampleIntervalMS = %d, want 1000", inst.SampleIntervalMS)
	}

	// Update 拒绝非法值
	badZero := 0
	if _, err := svc.UpdateInstance(ctx, "admin", "127.0.0.1", inst.ID, mihomo.InstanceInput{
		SampleIntervalMS: &badZero,
	}); !errors.Is(err, mihomo.ErrInvalidInput) {
		t.Fatalf("UpdateInstance(0) expected ErrInvalidInput, got %v", err)
	}

	// 订阅并执行 1000 -> 500 -> 1000 切换
	sub, err := svc.Subscribe(inst.ID)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Unsubscribe()

	waitDial := func(want string) {
		t.Helper()
		select {
		case got := <-dialCh:
			if got != want {
				t.Fatalf("dialed WS URI = %q, want %q", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for WS dial %q", want)
		}
	}

	waitDial("/connections")

	iv500 := 500
	updated500, err := svc.UpdateInstance(ctx, "admin", "127.0.0.1", inst.ID, mihomo.InstanceInput{
		SampleIntervalMS: &iv500,
	})
	if err != nil || updated500.SampleIntervalMS != 500 {
		t.Fatalf("UpdateInstance(500) failed: dto=%+v err=%v", updated500, err)
	}
	waitDial("/connections?interval=500")

	// 未传 SampleIntervalMS 的局部更新保留 500
	updatedSame, err := svc.UpdateInstance(ctx, "admin", "127.0.0.1", inst.ID, mihomo.InstanceInput{
		Name: "switch-test-renamed",
	})
	if err != nil || updatedSame.SampleIntervalMS != 500 {
		t.Fatalf("partial update should preserve 500, got dto=%+v err=%v", updatedSame, err)
	}
	waitDial("/connections?interval=500")

	iv1000 := 1000
	updated1000, err := svc.UpdateInstance(ctx, "admin", "127.0.0.1", inst.ID, mihomo.InstanceInput{
		SampleIntervalMS: &iv1000,
	})
	if err != nil || updated1000.SampleIntervalMS != 1000 {
		t.Fatalf("UpdateInstance(1000) failed: dto=%+v err=%v", updated1000, err)
	}
	waitDial("/connections")
}
