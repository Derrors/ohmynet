package provider_test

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
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return data
}

// TestAliyunV3SignatureOfficialKnownAnswerVector 使用阿里云官方 V3 签名文档中的完整示例参数与期望签名：
// 文档出处：https://www.alibabacloud.com/help/en/sdk/product-overview/v3-request-structure-and-signature
func TestAliyunV3SignatureOfficialKnownAnswerVector(t *testing.T) {
	res := provider.SignAliyunV3(provider.AliyunV3SignInput{
		Method:       http.MethodPost,
		CanonicalURI: "/",
		Host:         "ecs.cn-shanghai.aliyuncs.com",
		Action:       "RunInstances",
		Version:      "2014-05-26",
		Date:         "2023-10-26T10:22:32Z",
		Nonce:        "3156853299f313e23d1673dc12e1703d",
		QueryParams: map[string]string{
			"RegionId": "cn-shanghai",
			"ImageId":  "win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd",
		},
		Body:            nil,
		AccessKeyID:     "YourAccessKeyId",
		AccessKeySecret: "YourAccessKeySecret",
	})

	const (
		wantEmptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		wantSTS       = "ACS3-HMAC-SHA256\n7ea06492da5221eba5297e897ce16e55f964061054b7695beedaac1145b1e259"
		wantSig       = "06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0"
		wantAuth      = "ACS3-HMAC-SHA256 Credential=YourAccessKeyId,SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version,Signature=06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0"
	)

	if res.HashedPayload != wantEmptyHash {
		t.Fatalf("HashedPayload = %q, want %q", res.HashedPayload, wantEmptyHash)
	}
	if res.StringToSign != wantSTS {
		t.Fatalf("StringToSign =\n%s\nwant:\n%s", res.StringToSign, wantSTS)
	}
	if res.Signature != wantSig {
		t.Fatalf("Signature = %q, want %q", res.Signature, wantSig)
	}
	if res.Authorization != wantAuth {
		t.Fatalf("Authorization = %q, want %q", res.Authorization, wantAuth)
	}
}

// TestCloudflareContract 验证 Cloudflare API v4 契约：
// 文档出处：
//   - https://developers.cloudflare.com/api/resources/zones/methods/list/
//   - https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/list/
//   - https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/create/
//   - https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/update/
//   - https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/delete/
func TestCloudflareContract(t *testing.T) {
	const testToken = "cf-test-bearer-token-do-not-leak"
	zonesJSON := loadFixture(t, "cloudflare_zones.json")
	page1JSON := loadFixture(t, "cloudflare_records_page1.json")
	page2JSON := loadFixture(t, "cloudflare_records_page2.json")

	var zoneHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/client/v4/user/tokens/verify":
			_, _ = io.WriteString(w, `{"success":true,"errors":[],"result":{"id":"tok-1","status":"active"}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones":
			zoneHits.Add(1)
			if r.URL.Query().Get("name") != "example.com" {
				t.Errorf("unexpected zone query name=%q", r.URL.Query().Get("name"))
			}
			_, _ = w.Write(zonesJSON)
		case r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones/023e105f4ecef8ad9ca31a8372d0c353/dns_records":
			if r.URL.Query().Get("name") != "nas.example.com" || r.URL.Query().Get("type") != "AAAA" {
				t.Errorf("unexpected list query: %s", r.URL.RawQuery)
			}
			if r.URL.Query().Get("page") == "2" {
				_, _ = w.Write(page2JSON)
			} else {
				_, _ = w.Write(page1JSON)
			}
		case r.Method == http.MethodPost && r.URL.Path == "/client/v4/zones/023e105f4ecef8ad9ca31a8372d0c353/dns_records":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode create body: %v", err)
			}
			if body["type"] != "AAAA" || body["name"] != "nas.example.com" || body["content"] != "2001:db8::20" || body["proxied"] != true {
				t.Errorf("unexpected create body: %+v", body)
			}
			_, _ = io.WriteString(w, `{"success":true,"errors":[],"result":{"id":"rec-created","name":"nas.example.com","type":"AAAA","content":"2001:db8::20","ttl":300,"proxied":true}}`)
		case r.Method == http.MethodPut && r.URL.Path == "/client/v4/zones/023e105f4ecef8ad9ca31a8372d0c353/dns_records/rec-created":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode update body: %v", err)
			}
			if body["content"] != "2001:db8::30" {
				t.Errorf("unexpected update content: %+v", body)
			}
			_, _ = io.WriteString(w, `{"success":true,"errors":[],"result":{"id":"rec-created","name":"nas.example.com","type":"AAAA","content":"2001:db8::30","ttl":300,"proxied":false}}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/client/v4/zones/023e105f4ecef8ad9ca31a8372d0c353/dns_records/rec-created":
			_, _ = io.WriteString(w, `{"success":true,"errors":[],"result":{"id":"rec-created"}}`)
		default:
			t.Errorf("unexpected Cloudflare request: %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	reg := provider.NewRegistry(provider.RegistryConfig{
		NetMgr:         netx.NewManager(netx.Config{}),
		CloudflareBase: srv.URL + "/client/v4",
	})
	p, err := reg.Build(provider.TypeCloudflare, "p1", testToken)
	if err != nil {
		t.Fatalf("build cloudflare provider: %v", err)
	}

	ctx := context.Background()
	if err := p.ValidateCredential(ctx); err != nil {
		t.Fatalf("ValidateCredential: %v", err)
	}

	// List 自动翻页拿到 2 条记录
	recs, err := p.List(ctx, "example.com", "nas", "AAAA")
	if err != nil || len(recs) != 2 {
		t.Fatalf("List = %+v, err=%v (want 2 paginated records)", recs, err)
	}
	if recs[0].Value != "2001:db8::10" || recs[1].Value != "2001:db8::11" {
		t.Fatalf("unexpected paginated records: %+v", recs)
	}

	// Create + Update + Delete 应复用 Zone ID 缓存（/zones 仅命中 1 次）
	created, err := p.Upsert(ctx, provider.Record{
		Zone:    "example.com",
		Name:    "nas",
		Type:    "AAAA",
		Value:   "2001:db8::20",
		TTL:     300,
		Proxied: true,
	})
	if err != nil || created.ID != "rec-created" || !created.Proxied {
		t.Fatalf("Create Upsert = %+v, %v", created, err)
	}
	updated, err := p.Upsert(ctx, provider.Record{
		ID:      created.ID,
		Zone:    "example.com",
		Name:    "nas.example.com",
		Type:    "AAAA",
		Value:   "2001:db8::30",
		TTL:     300,
		Proxied: false,
	})
	if err != nil || updated.Value != "2001:db8::30" {
		t.Fatalf("Update Upsert = %+v, %v", updated, err)
	}
	if err := p.Delete(ctx, updated); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if zoneHits.Load() != 1 {
		t.Fatalf("expected zone ID cached (1 /zones call), got %d", zoneHits.Load())
	}

	// 错误凭据不应把 token 泄露到 error 文本中
	badP, err := reg.Build(provider.TypeCloudflare, "p-bad", "wrong-secret-token-xyz")
	if err != nil {
		t.Fatal(err)
	}
	err = badP.ValidateCredential(ctx)
	if err == nil {
		t.Fatalf("expected error for invalid token")
	}
	if strings.Contains(err.Error(), "wrong-secret-token-xyz") {
		t.Fatalf("credential leaked into error: %v", err)
	}
}

// TestAliyunDNSContract 验证阿里云云解析 DNS OpenAPI V3 契约与服务端验签：
// 文档出处：
//   - https://www.alibabacloud.com/help/en/sdk/product-overview/v3-request-structure-and-signature
//   - https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-describesubdomainrecords
//   - https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-adddomainrecord
//   - https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-updatedomainrecord
//   - https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-deletedomainrecord
func TestAliyunDNSContract(t *testing.T) {
	const (
		ak = "LTAI-test-access-key-id"
		sk = "test-access-key-secret-do-not-leak"
	)
	listJSON := loadFixture(t, "aliyun_describe_subdomain_records.json")
	mutJSON := loadFixture(t, "aliyun_record_mutation.json")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/" {
			t.Errorf("unexpected Aliyun method/path: %s %s", r.Method, r.URL.Path)
		}
		action := r.Header.Get("x-acs-action")
		version := r.Header.Get("x-acs-version")
		dateStr := r.Header.Get("x-acs-date")
		nonce := r.Header.Get("x-acs-signature-nonce")
		if version != provider.AliyunDNSAPIVersion {
			t.Errorf("unexpected x-acs-version=%q", version)
		}

		// 在模拟服务端侧重算 V3 签名并校验 Authorization 头完全一致！
		qParams := make(map[string]string, len(r.URL.Query()))
		for k, vals := range r.URL.Query() {
			if len(vals) > 0 {
				qParams[k] = vals[0]
			}
		}
		expected := provider.SignAliyunV3(provider.AliyunV3SignInput{
			Method:          r.Method,
			CanonicalURI:    r.URL.Path,
			Host:            r.Host,
			Action:          action,
			Version:         version,
			Date:            dateStr,
			Nonce:           nonce,
			QueryParams:     qParams,
			AccessKeyID:     ak,
			AccessKeySecret: sk,
		})
		if r.Header.Get("Authorization") != expected.Authorization {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"RequestId":"err-1","Code":"SignatureDoesNotMatch","Message":"signature mismatch"}`)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		switch action {
		case "DescribeDomains":
			_, _ = io.WriteString(w, `{"RequestId":"req-1","TotalCount":1}`)
		case "DescribeSubDomainRecords":
			if qParams["SubDomain"] != "nas.example.com" || qParams["DomainName"] != "example.com" || qParams["Type"] != "AAAA" {
				t.Errorf("unexpected DescribeSubDomainRecords params: %+v", qParams)
			}
			_, _ = w.Write(listJSON)
		case "AddDomainRecord":
			if qParams["DomainName"] != "example.com" || qParams["RR"] != "nas" || qParams["Type"] != "AAAA" || qParams["Value"] != "2001:db8::20" || qParams["TTL"] != "600" {
				t.Errorf("unexpected AddDomainRecord params: %+v", qParams)
			}
			_, _ = w.Write(mutJSON)
		case "UpdateDomainRecord":
			if qParams["RecordId"] != "9999986" || qParams["RR"] != "nas" || qParams["Value"] != "2001:db8::30" {
				t.Errorf("unexpected UpdateDomainRecord params: %+v", qParams)
			}
			_, _ = w.Write(mutJSON)
		case "DeleteDomainRecord":
			if qParams["RecordId"] != "9999986" {
				t.Errorf("unexpected DeleteDomainRecord params: %+v", qParams)
			}
			_, _ = w.Write(mutJSON)
		default:
			t.Errorf("unexpected Aliyun action %q", action)
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	httpClient := netx.NewManager(netx.Config{}).NewHTTPClient(netx.HTTPClientOptions{Timeout: 5 * time.Second})
	p, err := provider.NewAliyun(provider.AliyunConfig{
		BaseURL:    srv.URL,
		Credential: `{"access_key_id":"` + ak + `","access_key_secret":"` + sk + `"}`,
		HTTPClient: httpClient,
		Now:        func() time.Time { return time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) },
		Nonce:      func() string { return "fixed-nonce-1234567890" },
	})
	if err != nil {
		t.Fatalf("NewAliyun: %v", err)
	}

	ctx := context.Background()
	if err := p.ValidateCredential(ctx); err != nil {
		t.Fatalf("ValidateCredential: %v", err)
	}
	recs, err := p.List(ctx, "example.com", "nas.example.com", "AAAA")
	if err != nil || len(recs) != 1 || recs[0].ID != "9999985" || recs[0].Value != "2001:db8::10" {
		t.Fatalf("List = %+v, err=%v", recs, err)
	}
	created, err := p.Upsert(ctx, provider.Record{
		Zone:  "example.com",
		Name:  "nas",
		Type:  "AAAA",
		Value: "2001:db8::20",
		TTL:   600,
	})
	if err != nil || created.ID != "9999986" {
		t.Fatalf("AddDomainRecord = %+v, err=%v", created, err)
	}
	updated, err := p.Upsert(ctx, provider.Record{
		ID:    created.ID,
		Zone:  "example.com",
		Name:  "nas.example.com",
		Type:  "AAAA",
		Value: "2001:db8::30",
		TTL:   600,
	})
	if err != nil || updated.Value != "2001:db8::30" {
		t.Fatalf("UpdateDomainRecord = %+v, err=%v", updated, err)
	}
	if err := p.Delete(ctx, updated); err != nil {
		t.Fatalf("DeleteDomainRecord: %v", err)
	}

	// 错误密钥验签失败时不得泄露 AK/SK
	badP, err := provider.NewAliyun(provider.AliyunConfig{
		BaseURL:    srv.URL,
		Credential: `{"access_key_id":"` + ak + `","access_key_secret":"wrong-aliyun-secret-999"}`,
		HTTPClient: httpClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = badP.ValidateCredential(ctx)
	if err == nil {
		t.Fatalf("expected signature error for wrong Aliyun secret")
	}
	if strings.Contains(err.Error(), "wrong-aliyun-secret-999") || strings.Contains(err.Error(), ak) {
		t.Fatalf("aliyun credential leaked in error: %v", err)
	}
}

func TestFakeProviderHiddenByDefaultAndWorksWhenEnabled(t *testing.T) {
	defaultReg := provider.NewRegistry(provider.RegistryConfig{EnableFake: false})
	if defaultReg.FakeEnabled() || defaultReg.IsSupported(provider.TypeFake) {
		t.Fatalf("fake provider must be hidden by default")
	}
	for _, typ := range defaultReg.SupportedTypes() {
		if typ == provider.TypeFake {
			t.Fatalf("fake provider must not appear in SupportedTypes by default")
		}
	}
	if _, err := defaultReg.Build(provider.TypeFake, "p-fake", ""); !errors.Is(err, provider.ErrUnsupportedProvider) {
		t.Fatalf("expected ErrUnsupportedProvider when fake disabled, got %v", err)
	}

	devReg := provider.NewRegistry(provider.RegistryConfig{EnableFake: true})
	if !devReg.FakeEnabled() || !devReg.IsSupported(provider.TypeFake) {
		t.Fatalf("expected fake provider enabled in dev registry")
	}
	p, err := devReg.Build(provider.TypeFake, "p-fake", "")
	if err != nil {
		t.Fatalf("build fake provider: %v", err)
	}
	ctx := context.Background()
	r, err := p.Upsert(ctx, provider.Record{Zone: "example.com", Name: "nas", Type: "AAAA", Value: "2001:db8::1", TTL: 300})
	if err != nil || r.ID == "" {
		t.Fatalf("fake upsert: %+v %v", r, err)
	}
	list, err := p.List(ctx, "example.com", "nas.example.com", "AAAA")
	if err != nil || len(list) != 1 || list[0].Value != "2001:db8::1" {
		t.Fatalf("fake list: %+v %v", list, err)
	}
	if err := p.Delete(ctx, r); err != nil {
		t.Fatalf("fake delete: %v", err)
	}
	list, _ = p.List(ctx, "example.com", "nas.example.com", "AAAA")
	if len(list) != 0 {
		t.Fatalf("expected empty after delete, got %+v", list)
	}
}
