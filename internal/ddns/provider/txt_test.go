package provider_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"
)

func TestNormalizeTXTValue(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"plain-token", "plain-token"},
		{`"quoted-token"`, "quoted-token"},
		{`  "trimmed-token"  `, "trimmed-token"},
		{`"chunk-one" "chunk-two"`, "chunk-onechunk-two"},
		{`"escaped\"quote"`, `escaped"quote`},
	}
	for _, tc := range cases {
		if got := provider.NormalizeTXTValue(tc.in); got != tc.want {
			t.Fatalf("NormalizeTXTValue(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCloudflareTXTCoexistenceAndQuotedMatching(t *testing.T) {
	type cfRec struct {
		ID      string `json:"id"`
		ZoneID  string `json:"zone_id"`
		Name    string `json:"name"`
		Type    string `json:"type"`
		Content string `json:"content"`
		TTL     int    `json:"ttl"`
	}

	var (
		mu      sync.Mutex
		records = make(map[string]cfRec)
		seq     = 0
		methods []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		methods = append(methods, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":     true,
				"result":      []map[string]any{{"id": "zone-123", "name": "example.com"}},
				"result_info": map[string]any{"page": 1, "per_page": 50, "total_pages": 1, "count": 1, "total_count": 1},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone-123/dns_records":
			var body struct {
				Type    string `json:"type"`
				Name    string `json:"name"`
				Content string `json:"content"`
				TTL     int    `json:"ttl"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			seq++
			id := "cf-rec-" + string(rune('0'+seq))
			// 模拟 Cloudflare 真实响应：TXT 记录内容往往带外层双引号返回
			rec := cfRec{
				ID:      id,
				ZoneID:  "zone-123",
				Name:    body.Name,
				Type:    body.Type,
				Content: `"` + body.Content + `"`,
				TTL:     body.TTL,
			}
			records[id] = rec
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": rec})
		case r.Method == http.MethodGet && r.URL.Path == "/zones/zone-123/dns_records":
			nameFilter := r.URL.Query().Get("name")
			typeFilter := r.URL.Query().Get("type")
			var out []cfRec
			for _, rec := range records {
				if (nameFilter == "" || rec.Name == nameFilter) && (typeFilter == "" || rec.Type == typeFilter) {
					out = append(out, rec)
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":     true,
				"result":      out,
				"result_info": map[string]any{"page": 1, "per_page": 100, "total_pages": 1, "count": len(out), "total_count": len(out)},
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/zone-123/dns_records/"):
			id := strings.TrimPrefix(r.URL.Path, "/zones/zone-123/dns_records/")
			delete(records, id)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"id": id}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	mgr := netx.NewManager(netx.Config{})
	cf, err := provider.NewCloudflare(provider.CloudflareConfig{
		BaseURL:    srv.URL,
		Token:      "cf-test-token-12345",
		HTTPClient: mgr.NewHTTPClient(netx.HTTPClientOptions{Timeout: 5 * time.Second}),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	// 同时写入 example.com 与 *.example.com 对应的两个 _acme-challenge 值
	if err := cf.AddTXT(ctx, "example.com", "_acme-challenge.example.com", "val-apex-111", 60); err != nil {
		t.Fatalf("AddTXT #1: %v", err)
	}
	if err := cf.AddTXT(ctx, "example.com", "_acme-challenge.example.com", "val-wild-222", 60); err != nil {
		t.Fatalf("AddTXT #2: %v", err)
	}

	mu.Lock()
	if len(records) != 2 {
		t.Fatalf("expected 2 simultaneous TXT records in Cloudflare, got %d: %+v", len(records), records)
	}
	for _, m := range methods {
		if strings.HasPrefix(m, "PUT ") {
			t.Fatalf("AddTXT must NEVER use PUT/Upsert, saw %q", m)
		}
	}
	mu.Unlock()

	// 只删除 val-apex-111（服务端返回带双引号 `"val-apex-111"`，必须正确规范化匹配）
	if err := cf.RemoveTXT(ctx, "example.com", "_acme-challenge.example.com", "val-apex-111"); err != nil {
		t.Fatalf("RemoveTXT #1: %v", err)
	}

	mu.Lock()
	if len(records) != 1 {
		t.Fatalf("expected 1 remaining TXT record after deleting val-apex-111, got %d: %+v", len(records), records)
	}
	for _, rec := range records {
		if provider.NormalizeTXTValue(rec.Content) != "val-wild-222" {
			t.Fatalf("wrong TXT record remained: %+v", rec)
		}
	}
	mu.Unlock()

	// 删除第二个值后全部清空
	if err := cf.RemoveTXT(ctx, "example.com", "_acme-challenge.example.com", "val-wild-222"); err != nil {
		t.Fatalf("RemoveTXT #2: %v", err)
	}
	mu.Lock()
	if len(records) != 0 {
		t.Fatalf("expected 0 TXT records remaining, got %d", len(records))
	}
	mu.Unlock()
}

func TestAliyunTXTCoexistenceAndExactValueRemoval(t *testing.T) {
	type aliRec struct {
		RecordID   string `json:"RecordId"`
		DomainName string `json:"DomainName"`
		RR         string `json:"RR"`
		Type       string `json:"Type"`
		Value      string `json:"Value"`
		TTL        int    `json:"TTL"`
	}

	var (
		mu      sync.Mutex
		records = make(map[string]aliRec)
		seq     = 0
		actions []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		action := r.Header.Get("x-acs-action")
		actions = append(actions, action)
		q := r.URL.Query()
		w.Header().Set("Content-Type", "application/json")

		switch action {
		case "AddDomainRecord":
			ttlVal := 0
			if rawTTL := q.Get("TTL"); rawTTL != "" {
				for _, ch := range rawTTL {
					if ch >= '0' && ch <= '9' {
						ttlVal = ttlVal*10 + int(ch-'0')
					}
				}
			}
			// M8：模拟阿里云真实校验，低于 600 的 TTL 返回 InvalidTTL.ValueOutOfRange 错误
			if ttlVal < 600 || ttlVal > 86400 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"RequestId": "req-ttl-err",
					"Code":      "InvalidTTL.ValueOutOfRange",
					"Message":   "The TTL value is out of range [600, 86400].",
				})
				return
			}
			seq++
			id := "ali-rec-" + string(rune('0'+seq))
			records[id] = aliRec{
				RecordID:   id,
				DomainName: q.Get("DomainName"),
				RR:         q.Get("RR"),
				Type:       q.Get("Type"),
				Value:      q.Get("Value"),
				TTL:        ttlVal,
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"RequestId": "req-1", "RecordId": id})
		case "DescribeSubDomainRecords":
			sub := q.Get("SubDomain")
			typ := q.Get("Type")
			var list []aliRec
			for _, rec := range records {
				fqdn := rec.RR + "." + rec.DomainName
				if fqdn == sub && (typ == "" || rec.Type == typ) {
					list = append(list, rec)
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"RequestId":  "req-2",
				"TotalCount": len(list),
				"PageNumber": 1,
				"PageSize":   100,
				"DomainRecords": map[string]any{
					"Record": list,
				},
			})
		case "DeleteDomainRecord":
			delete(records, q.Get("RecordId"))
			_ = json.NewEncoder(w).Encode(map[string]any{"RequestId": "req-3", "RecordId": q.Get("RecordId")})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	mgr := netx.NewManager(netx.Config{})
	ali, err := provider.NewAliyun(provider.AliyunConfig{
		BaseURL:    srv.URL,
		Credential: `{"access_key_id":"ak-test-123","access_key_secret":"sk-test-456"}`,
		HTTPClient: mgr.NewHTTPClient(netx.HTTPClientOptions{Timeout: 5 * time.Second}),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	// M8：传入 ACME 默认的 ttl=60，AliyunProvider 必须自动钳位到 600 秒，否则上面的模拟服务会返回 400 InvalidTTL.ValueOutOfRange
	if err := ali.AddTXT(ctx, "example.com", "_acme-challenge.example.com", "ali-token-A", 60); err != nil {
		t.Fatalf("AddTXT A with ttl=60 (should clamp to 600): %v", err)
	}
	if err := ali.AddTXT(ctx, "example.com", "_acme-challenge.example.com", "ali-token-B", 60); err != nil {
		t.Fatalf("AddTXT B with ttl=60 (should clamp to 600): %v", err)
	}

	mu.Lock()
	if len(records) != 2 {
		t.Fatalf("expected 2 Aliyun TXT records, got %d", len(records))
	}
	for _, rec := range records {
		if rec.TTL != 600 {
			t.Fatalf("expected Aliyun TXT TTL clamped to 600, got %d", rec.TTL)
		}
	}
	for _, act := range actions {
		if act == "UpdateDomainRecord" {
			t.Fatalf("AddTXT must NEVER call UpdateDomainRecord")
		}
	}
	mu.Unlock()

	// 删除 ali-token-A，ali-token-B 保持不动
	if err := ali.RemoveTXT(ctx, "example.com", "_acme-challenge.example.com", "ali-token-A"); err != nil {
		t.Fatalf("RemoveTXT A: %v", err)
	}

	mu.Lock()
	if len(records) != 1 {
		t.Fatalf("expected 1 Aliyun TXT record left, got %d: %+v", len(records), records)
	}
	for _, rec := range records {
		if rec.Value != "ali-token-B" {
			t.Fatalf("unexpected remaining Aliyun TXT record: %+v", rec)
		}
	}
	mu.Unlock()
}

func TestFakeProviderTXTChalltestsrvModeCoexistence(t *testing.T) {
	var (
		mu    sync.Mutex
		state = make(map[string][]string)
	)
	challSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Host  string `json:"host"`
			Value string `json:"value"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/set-txt":
			state[body.Host] = append(state[body.Host], body.Value)
			w.WriteHeader(http.StatusOK)
		case "/clear-txt":
			delete(state, body.Host)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer challSrv.Close()

	mgr := netx.NewManager(netx.Config{})
	reg := provider.NewRegistry(provider.RegistryConfig{
		NetMgr:     mgr,
		EnableFake: true,
	})
	cred := `{"challtestsrv_url":"` + challSrv.URL + `"}`
	p, err := reg.Build(provider.TypeFake, "prov-fake-1", cred)
	if err != nil {
		t.Fatal(err)
	}
	tp, ok := p.(provider.TXTProvider)
	if !ok {
		t.Fatalf("expected FakeProvider to implement TXTProvider")
	}

	ctx := context.Background()
	if err := tp.AddTXT(ctx, "example.com", "_acme-challenge.example.com", "tok-1", 60); err != nil {
		t.Fatal(err)
	}
	if err := tp.AddTXT(ctx, "example.com", "_acme-challenge.example.com", "tok-2", 60); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	gotTwo := append([]string(nil), state["_acme-challenge.example.com."]...)
	mu.Unlock()
	if len(gotTwo) != 2 {
		t.Fatalf("expected 2 TXT values on challtestsrv, got %v", gotTwo)
	}

	// 删除 tok-1 后，challtestsrv 上仍保留 tok-2
	if err := tp.RemoveTXT(ctx, "example.com", "_acme-challenge.example.com", "tok-1"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotOne := append([]string(nil), state["_acme-challenge.example.com."]...)
	mu.Unlock()
	if len(gotOne) != 1 || gotOne[0] != "tok-2" {
		t.Fatalf("expected only tok-2 remaining on challtestsrv, got %v", gotOne)
	}

	// 删除 tok-2 后清空
	if err := tp.RemoveTXT(ctx, "example.com", "_acme-challenge.example.com", "tok-2"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotZero := state["_acme-challenge.example.com."]
	mu.Unlock()
	if len(gotZero) != 0 {
		t.Fatalf("expected 0 TXT values remaining on challtestsrv, got %v", gotZero)
	}
}
