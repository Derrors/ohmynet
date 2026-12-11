package mihomo_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
)

type reviewSwitchResolver struct {
	mu  sync.Mutex
	url string
}

func (r *reviewSwitchResolver) set(u string) { r.mu.Lock(); r.url = u; r.mu.Unlock() }
func (r *reviewSwitchResolver) ResolveConnectionConfig(_ context.Context, id string) (*mihomo.ConnectionConfig, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return &mihomo.ConnectionConfig{InstanceID: id, ControllerURL: r.url, Enabled: true}, nil
}

// 审阅探针：controller 地址变更（NotifyInstanceChanged → InvalidateConnectionsCache）发生在 HTTP 回退请求飞行期间时，
// 旧 controller 的结果在失效之后仍被写入 10 秒缓存，后续调用（含 DELETE 存在性校验）继续使用旧 controller 的连接列表。
func TestReviewFallbackCacheInvalidationDuringInflight(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	oldSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
		_ = json.NewEncoder(w).Encode(mihomo.ConnectionsData{Connections: []mihomo.Connection{{ID: "old-ctrl-conn"}}})
	}))
	defer oldSrv.Close()
	newSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(mihomo.ConnectionsData{Connections: []mihomo.Connection{{ID: "new-ctrl-conn"}}})
	}))
	defer newSrv.Close()

	res := &reviewSwitchResolver{url: oldSrv.URL}
	hub := mihomo.NewHub(mihomo.HubOptions{
		Client:   mihomo.NewReadOnlyClient(netx.NewManager(netx.Config{})),
		Resolver: res,
	})
	defer hub.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = hub.GetConnectionsSnapshot(context.Background(), "inst1")
	}()
	<-started
	// 飞行期间切换 controller 并通知
	res.set(newSrv.URL)
	hub.NotifyInstanceChanged("inst1")
	close(release)
	<-done
	time.Sleep(20 * time.Millisecond)

	snap, err := hub.GetConnectionsForDeleteCheck(context.Background(), "inst1")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Data.Connections) == 1 && snap.Data.Connections[0].ID == "old-ctrl-conn" {
		t.Errorf("stale snapshot from previous controller served after invalidation: %+v", snap.Data.Connections)
	}
}
