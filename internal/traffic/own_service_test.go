package traffic_test

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

type stubOwnDomainSource struct {
	mu      sync.RWMutex
	domains map[string]struct{}
	calls   atomic.Int64
}

func newStubOwnDomainSource(hosts ...string) *stubOwnDomainSource {
	m := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		m[h] = struct{}{}
	}
	return &stubOwnDomainSource{domains: m}
}

func (s *stubOwnDomainSource) set(hosts ...string) {
	s.mu.Lock()
	m := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		m[h] = struct{}{}
	}
	s.domains = m
	s.mu.Unlock()
}

func (s *stubOwnDomainSource) EnabledHostnames(_ context.Context) (map[string]struct{}, error) {
	s.calls.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]struct{}, len(s.domains))
	for k := range s.domains {
		out[k] = struct{}{}
	}
	return out, nil
}

// TestOwnServiceTaggingFilteringAndCacheInvalidation 验证：
// 1. /api/traffic/domains 与 /api/traffic/summary 对自有服务域名标注 own_service=true，其余为 false；
// 2. ?own_service=true 精确过滤 DB 与实时增量并保持分页 total 准确；
// 3. 自有域名集合在内存中缓存，Exposure 变更调用 InvalidateOwnDomains 后立刻生效；
// 4. 既有 neko-master 字段（domain/ips/totalUpload/totalDownload/totalConnections/lastSeen/rules/chains）完全不变。
func TestOwnServiceTaggingFilteringAndCacheInvalidation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)

	src := newStubOwnDomainSource("app.example.com", "rt-own.example.com")
	env.trafficSvc.SetOwnDomainSource(src)

	// 写入 DB：2 条普通域名 + 1 条自有服务域名（app.example.com）
	if err := env.trafficSvc.Writer().WriteTrafficBatch(context.Background(), env.instID, []writer.TrafficUpdate{
		{
			Domain: "other-a.example.com", IP: "192.0.2.10", SourceIP: "192.168.1.10",
			Chain: "Proxy", Chains: []string{"Proxy"}, Rule: "MATCH", Upload: 100, Download: 9000, TimestampMS: now.UnixMilli(),
		},
		{
			Domain: "app.example.com", IP: "198.51.100.20", SourceIP: "192.168.1.11",
			Chain: "DIRECT", Chains: []string{"DIRECT"}, Rule: "DOMAIN", Upload: 200, Download: 5000, TimestampMS: now.UnixMilli(),
		},
		{
			Domain: "other-b.example.com", IP: "192.0.2.11", SourceIP: "192.168.1.12",
			Chain: "Proxy", Chains: []string{"Proxy"}, Rule: "MATCH", Upload: 50, Download: 1000, TimestampMS: now.UnixMilli(),
		},
	}); err != nil {
		t.Fatal(err)
	}

	// 写入实时层：1 条未刷盘自有服务域名 + 1 条未刷盘普通域名
	env.trafficSvc.Realtime().RecordTraffic(env.instID, realtime.TrafficMeta{
		Domain: "rt-own.example.com", IP: "198.51.100.21", SourceIP: "192.168.1.15",
		Chains: []string{"DIRECT"}, Rule: "DOMAIN", RulePayload: "rt-own.example.com",
		Upload: 300, Download: 7000,
	}, 1, now.UnixMilli())
	env.trafficSvc.Realtime().RecordTraffic(env.instID, realtime.TrafficMeta{
		Domain: "rt-ext.example.com", IP: "203.0.113.5", SourceIP: "192.168.1.16",
		Chains: []string{"Proxy"}, Rule: "MATCH",
		Upload: 400, Download: 8000,
	}, 1, now.UnixMilli())

	// 1. 全量查询：5 条域名，仅 app.example.com 与 rt-own.example.com 标为 own_service=true，且校验 JSON 契约字段完整
	recAll := env.doReq(http.MethodGet, "/api/traffic/domains?offset=0&limit=20&sortBy=totalDownload&sortOrder=desc", env.viewerTok, "")
	if recAll.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/domains failed: %d %s", recAll.Code, recAll.Body.String())
	}
	var rawAll struct {
		Data  []map[string]any `json:"data"`
		Total int              `json:"total"`
	}
	if err := json.Unmarshal(recAll.Body.Bytes(), &rawAll); err != nil {
		t.Fatal(err)
	}
	if rawAll.Total != 5 || len(rawAll.Data) != 5 {
		t.Fatalf("expected 5 domains total, got total=%d len=%d", rawAll.Total, len(rawAll.Data))
	}
	requiredKeys := []string{"domain", "ips", "totalUpload", "totalDownload", "totalConnections", "lastSeen", "rules", "chains", "own_service"}
	ownMap := map[string]bool{}
	for _, row := range rawAll.Data {
		for _, k := range requiredKeys {
			if _, exists := row[k]; !exists {
				t.Fatalf("missing required JSON key %q in domain row: %+v", k, row)
			}
		}
		ownMap[row["domain"].(string)] = row["own_service"].(bool)
	}
	if !ownMap["app.example.com"] || !ownMap["rt-own.example.com"] || ownMap["other-a.example.com"] || ownMap["other-b.example.com"] || ownMap["rt-ext.example.com"] {
		t.Fatalf("unexpected own_service map: %+v", ownMap)
	}

	// 2. own_service=true 过滤：仅返回 2 条（rt-own 与 app），且 total=2
	recOwn := env.doReq(http.MethodGet, "/api/traffic/domains?own_service=true&offset=0&limit=20&sortBy=totalDownload&sortOrder=desc", env.viewerTok, "")
	if recOwn.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/domains?own_service=true failed: %d %s", recOwn.Code, recOwn.Body.String())
	}
	var ownPage realtime.PaginatedDomainStats
	if err := json.Unmarshal(recOwn.Body.Bytes(), &ownPage); err != nil {
		t.Fatal(err)
	}
	if ownPage.Total != 2 || len(ownPage.Data) != 2 {
		t.Fatalf("expected total=2 len=2 for own_service=true, got total=%d len=%d (%+v)", ownPage.Total, len(ownPage.Data), ownPage.Data)
	}
	if ownPage.Data[0].Domain != "rt-own.example.com" || !ownPage.Data[0].OwnService ||
		ownPage.Data[1].Domain != "app.example.com" || !ownPage.Data[1].OwnService {
		t.Fatalf("unexpected own_service filtered order/flags: %+v", ownPage.Data)
	}

	// 3. 时间范围过滤 + own_service=true（走分表 SQL 查询路径）
	startStr := now.Add(-10 * time.Minute).UTC().Format(time.RFC3339)
	endStr := now.Add(10 * time.Minute).UTC().Format(time.RFC3339)
	recRange := env.doReq(http.MethodGet, "/api/traffic/domains?own_service=true&start="+startStr+"&end="+endStr, env.viewerTok, "")
	if recRange.Code != http.StatusOK {
		t.Fatalf("range own_service query failed: %d %s", recRange.Code, recRange.Body.String())
	}
	var rangePage realtime.PaginatedDomainStats
	if err := json.Unmarshal(recRange.Body.Bytes(), &rangePage); err != nil {
		t.Fatal(err)
	}
	if rangePage.Total != 2 || len(rangePage.Data) != 2 {
		t.Fatalf("expected 2 own_service domains in time range, got total=%d len=%d", rangePage.Total, len(rangePage.Data))
	}

	// 4. 缓存命中验证：上述三次查询应只触发 1 次 EnabledHostnames 读取
	if got := src.calls.Load(); got != 1 {
		t.Fatalf("expected EnabledHostnames cached (1 call), got %d calls", got)
	}

	// 5. Exposure 变更后调用 InvalidateOwnDomains：缓存失效，重新拉取新集合
	src.set("other-b.example.com")
	env.trafficSvc.InvalidateOwnDomains()

	recAfter := env.doReq(http.MethodGet, "/api/traffic/domains?own_service=true&offset=0&limit=20", env.viewerTok, "")
	if recAfter.Code != http.StatusOK {
		t.Fatalf("post-invalidate own_service query failed: %d %s", recAfter.Code, recAfter.Body.String())
	}
	var afterPage realtime.PaginatedDomainStats
	if err := json.Unmarshal(recAfter.Body.Bytes(), &afterPage); err != nil {
		t.Fatal(err)
	}
	if afterPage.Total != 1 || len(afterPage.Data) != 1 || afterPage.Data[0].Domain != "other-b.example.com" || !afterPage.Data[0].OwnService {
		t.Fatalf("expected only other-b.example.com after cache invalidation, got %+v", afterPage)
	}
	if got := src.calls.Load(); got != 2 {
		t.Fatalf("expected EnabledHostnames called twice after invalidation, got %d", got)
	}

	// 6. Summary topDomains 同样正确标注 own_service
	recSum := env.doReq(http.MethodGet, "/api/traffic/summary", env.viewerTok, "")
	if recSum.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/summary failed: %d %s", recSum.Code, recSum.Body.String())
	}
	var sum realtime.StatsSummary
	if err := json.Unmarshal(recSum.Body.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	foundOtherB := false
	for _, d := range sum.TopDomains {
		if d.Domain == "other-b.example.com" {
			foundOtherB = true
			if !d.OwnService {
				t.Fatalf("expected other-b.example.com marked own_service=true in summary.topDomains")
			}
		} else if d.OwnService {
			t.Fatalf("unexpected own_service=true on %q in summary.topDomains", d.Domain)
		}
	}
	if !foundOtherB {
		t.Fatalf("expected other-b.example.com in summary.topDomains: %+v", sum.TopDomains)
	}
}
