package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
)

// FakeFaultOp 定义 fake 服务商支持注入写故障的操作类型（仅作用于写操作，M3d A1）。
const (
	FakeFaultOpAll       = "all"
	FakeFaultOpUpsert    = "upsert"
	FakeFaultOpDelete    = "delete"
	FakeFaultOpAddTXT    = "add_txt"
	FakeFaultOpRemoveTXT = "remove_txt"
)

// FakeStore 是仅供 --dev 或 OHMYNET_ENABLE_FAKE_DNS=1 使用的内存远端 DNS 存储。
// 默认生产模式下不注册，不可见。
type FakeStore struct {
	mu      sync.RWMutex
	records map[string]map[string]Record // providerID -> recordID -> Record
	faults  map[string]map[string]string // providerID -> op -> error message
	seq     atomic.Uint64
}

// NewFakeStore 创建内存模拟 DNS 存储。
func NewFakeStore() *FakeStore {
	return &FakeStore{
		records: make(map[string]map[string]Record),
		faults:  make(map[string]map[string]string),
	}
}

// SetFault 按 providerID 与写操作类型注入故障（errMsg 为空表示清除该故障，M3d A1）。
func (s *FakeStore) SetFault(providerID, op, errMsg string) error {
	pid := strings.TrimSpace(providerID)
	normOp := strings.ToLower(strings.TrimSpace(op))
	if normOp == "" {
		normOp = FakeFaultOpAll
	}
	switch normOp {
	case FakeFaultOpAll, FakeFaultOpUpsert, FakeFaultOpDelete, FakeFaultOpAddTXT, FakeFaultOpRemoveTXT:
	default:
		return fmt.Errorf("unsupported fake fault op %q (allowed: all, upsert, delete, add_txt, remove_txt)", op)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(errMsg) == "" {
		if m := s.faults[pid]; m != nil {
			delete(m, normOp)
			if len(m) == 0 {
				delete(s.faults, pid)
			}
		}
		return nil
	}
	if s.faults[pid] == nil {
		s.faults[pid] = make(map[string]string)
	}
	s.faults[pid][normOp] = strings.TrimSpace(errMsg)
	return nil
}

// ClearFaults 清除指定 providerID（为空时清除全部）的所有写故障注入。
func (s *FakeStore) ClearFaults(providerID string) {
	pid := strings.TrimSpace(providerID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if pid == "" {
		s.faults = make(map[string]map[string]string)
		return
	}
	delete(s.faults, pid)
}

func (s *FakeStore) checkFault(providerID, op string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if m := s.faults[providerID]; m != nil {
		if msg := m[op]; msg != "" {
			return fmt.Errorf("fake dns injected %s fault: %s", op, msg)
		}
		if msg := m[FakeFaultOpAll]; msg != "" {
			return fmt.Errorf("fake dns injected %s fault: %s", op, msg)
		}
	}
	if m := s.faults[""]; m != nil {
		if msg := m[op]; msg != "" {
			return fmt.Errorf("fake dns injected %s fault: %s", op, msg)
		}
		if msg := m[FakeFaultOpAll]; msg != "" {
			return fmt.Errorf("fake dns injected %s fault: %s", op, msg)
		}
	}
	return nil
}

// SnapshotAll 返回全部 fake provider 的当前远端记录快照。
func (s *FakeStore) SnapshotAll() map[string][]Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string][]Record, len(s.records))
	for pid, bucket := range s.records {
		list := make([]Record, 0, len(bucket))
		for _, r := range bucket {
			list = append(list, r)
		}
		out[pid] = list
	}
	return out
}

// Seed 在测试或演示中预先写入一条远端记录（如模拟外部已存在的同名记录）。
func (s *FakeStore) Seed(providerID string, rec Record) Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.records[providerID] == nil {
		s.records[providerID] = make(map[string]Record)
	}
	normZone, fqdn, _, err := NormalizeZoneAndName(rec.Zone, rec.Name)
	if err == nil {
		rec.Zone = normZone
		rec.Name = fqdn
	}
	rec.Type = strings.ToUpper(rec.Type)
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("fake-%d", s.seq.Add(1))
	}
	s.records[providerID][rec.ID] = rec
	return rec
}

// Snapshot 返回指定 providerID 下当前内存远端记录快照（供测试断言）。
func (s *FakeStore) Snapshot(providerID string) []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	bucket := s.records[providerID]
	out := make([]Record, 0, len(bucket))
	for _, r := range bucket {
		out = append(out, r)
	}
	return out
}

// FakeProviderOptions 配置 fake 服务商（支持可选的 pebble-challtestsrv 管理 API 同步）。
type FakeProviderOptions struct {
	ProviderID      string
	Store           *FakeStore
	ChalltestsrvURL string       // 如 http://127.0.0.1:8055；为空时仅使用内存存储
	HTTPClient      *http.Client // 来自 netx.Manager，仅在 ChalltestsrvURL 非空时使用
}

// FakeProvider 是内存模拟 DDNS / ACME DNS-01 服务商实现。
// 当配置了 ChalltestsrvURL 时，AddTXT / RemoveTXT 还会同步到 pebble-challtestsrv 管理 API。
type FakeProvider struct {
	providerID      string
	store           *FakeStore
	challtestsrvURL string
	httpClient      *http.Client
}

// NewFakeProvider 创建指向共享 FakeStore 的模拟服务商。
func NewFakeProvider(providerID string, store *FakeStore) *FakeProvider {
	return NewFakeProviderWithOptions(FakeProviderOptions{
		ProviderID: providerID,
		Store:      store,
	})
}

// NewFakeProviderWithOptions 创建带可选 challtestsrv 同步能力的模拟服务商。
func NewFakeProviderWithOptions(opts FakeProviderOptions) *FakeProvider {
	store := opts.Store
	if store == nil {
		store = NewFakeStore()
	}
	return &FakeProvider{
		providerID:      opts.ProviderID,
		store:           store,
		challtestsrvURL: strings.TrimRight(strings.TrimSpace(opts.ChalltestsrvURL), "/"),
		httpClient:      opts.HTTPClient,
	}
}

type fakeCredentialJSON struct {
	ChalltestsrvURL string `json:"challtestsrv_url"`
}

func parseFakeChalltestsrvURL(credentialPlaintext, fallback string) string {
	trimmed := strings.TrimSpace(credentialPlaintext)
	if strings.HasPrefix(trimmed, "{") {
		var parsed fakeCredentialJSON
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			if u := strings.TrimRight(strings.TrimSpace(parsed.ChalltestsrvURL), "/"); u != "" {
				if parsedURL, err := url.Parse(u); err == nil && (parsedURL.Scheme == "http" || parsedURL.Scheme == "https") && parsedURL.Host != "" {
					return u
				}
			}
		}
	}
	return strings.TrimRight(strings.TrimSpace(fallback), "/")
}

// Type 返回服务商类型标识 "fake"。
func (p *FakeProvider) Type() string {
	return TypeFake
}

// ValidateCredential 内存服务商始终校验通过。
func (p *FakeProvider) ValidateCredential(context.Context) error {
	return nil
}

// List 查询内存存储中匹配 (zone, name, recordType) 的记录。
func (p *FakeProvider) List(_ context.Context, zone, name, recordType string) ([]Record, error) {
	normZone, fqdn, _, err := NormalizeZoneAndName(zone, name)
	if err != nil {
		return nil, err
	}
	rt := strings.ToUpper(strings.TrimSpace(recordType))

	p.store.mu.RLock()
	defer p.store.mu.RUnlock()

	bucket := p.store.records[p.providerID]
	out := make([]Record, 0, 2)
	for _, rec := range bucket {
		if rec.Zone == normZone && rec.Name == fqdn && (rt == "" || rec.Type == rt) {
			out = append(out, rec)
		}
	}
	return out, nil
}

// Upsert 在内存中创建或更新远端记录（幂等）。
func (p *FakeProvider) Upsert(_ context.Context, rec Record) (Record, error) {
	if err := p.store.checkFault(p.providerID, FakeFaultOpUpsert); err != nil {
		return Record{}, err
	}
	normZone, fqdn, _, err := NormalizeZoneAndName(rec.Zone, rec.Name)
	if err != nil {
		return Record{}, err
	}
	rec.Zone = normZone
	rec.Name = fqdn
	rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
	if rec.TTL <= 0 {
		rec.TTL = 300
	}

	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	if p.store.records[p.providerID] == nil {
		p.store.records[p.providerID] = make(map[string]Record)
	}
	bucket := p.store.records[p.providerID]

	if rec.ID == "" {
		// 幂等检查：若已存在同 (zone, name, type) 记录则更新该记录，避免重复创建。
		for id, existing := range bucket {
			if existing.Zone == rec.Zone && existing.Name == rec.Name && existing.Type == rec.Type {
				rec.ID = id
				break
			}
		}
	}
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("fake-%d", p.store.seq.Add(1))
	}
	bucket[rec.ID] = rec
	return rec, nil
}

// Delete 从内存存储中删除目标记录（幂等）。
func (p *FakeProvider) Delete(_ context.Context, rec Record) error {
	if err := p.store.checkFault(p.providerID, FakeFaultOpDelete); err != nil {
		return err
	}
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	bucket := p.store.records[p.providerID]
	if bucket == nil {
		return nil
	}
	if rec.ID != "" {
		delete(bucket, rec.ID)
		return nil
	}
	normZone, fqdn, _, err := NormalizeZoneAndName(rec.Zone, rec.Name)
	if err != nil {
		return err
	}
	rt := strings.ToUpper(strings.TrimSpace(rec.Type))
	for id, existing := range bucket {
		if existing.Zone == normZone && existing.Name == fqdn && (rt == "" || existing.Type == rt) {
			delete(bucket, id)
		}
	}
	return nil
}

// AddTXT 新增一条 TXT 记录（严格按值共存，不覆盖同 FQDN 的其他 TXT 记录）。
// 若配置了 pebble-challtestsrv 管理 API，同时调用 POST /set-txt。
func (p *FakeProvider) AddTXT(ctx context.Context, zone, fqdn, value string, ttl int) error {
	if err := p.store.checkFault(p.providerID, FakeFaultOpAddTXT); err != nil {
		return err
	}
	normZone, normFQDN, _, err := NormalizeZoneAndName(zone, fqdn)
	if err != nil {
		return err
	}
	val := NormalizeTXTValue(value)
	if val == "" {
		return fmt.Errorf("fake AddTXT: value is required")
	}
	if ttl <= 0 {
		ttl = 60
	}

	if p.challtestsrvURL != "" {
		if err := p.postChalltestsrv(ctx, "/set-txt", map[string]string{
			"host":  normFQDN + ".",
			"value": val,
		}); err != nil {
			return err
		}
	}

	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	if p.store.records[p.providerID] == nil {
		p.store.records[p.providerID] = make(map[string]Record)
	}
	bucket := p.store.records[p.providerID]
	for _, existing := range bucket {
		if existing.Zone == normZone && existing.Name == normFQDN && existing.Type == "TXT" && NormalizeTXTValue(existing.Value) == val {
			return nil
		}
	}
	id := fmt.Sprintf("fake-txt-%d", p.store.seq.Add(1))
	bucket[id] = Record{
		ID:    id,
		Zone:  normZone,
		Name:  normFQDN,
		Type:  "TXT",
		Value: val,
		TTL:   ttl,
	}
	return nil
}

// RemoveTXT 仅删除值完全匹配的 TXT 记录；保留同 FQDN 下其他值。
// 若配置了 pebble-challtestsrv 管理 API，先清理该 host 再重放剩余活跃值，避免 /clear-txt 误删并发挑战值。
func (p *FakeProvider) RemoveTXT(ctx context.Context, zone, fqdn, value string) error {
	if err := p.store.checkFault(p.providerID, FakeFaultOpRemoveTXT); err != nil {
		return err
	}
	normZone, normFQDN, _, err := NormalizeZoneAndName(zone, fqdn)
	if err != nil {
		return err
	}
	want := NormalizeTXTValue(value)
	if want == "" {
		return nil
	}

	p.store.mu.Lock()
	bucket := p.store.records[p.providerID]
	for id, existing := range bucket {
		if existing.Zone == normZone && existing.Name == normFQDN && existing.Type == "TXT" && NormalizeTXTValue(existing.Value) == want {
			delete(bucket, id)
		}
	}
	var remaining []string
	for _, existing := range bucket {
		if existing.Name == normFQDN && existing.Type == "TXT" {
			remaining = append(remaining, existing.Value)
		}
	}
	p.store.mu.Unlock()

	if p.challtestsrvURL != "" {
		if err := p.postChalltestsrv(ctx, "/clear-txt", map[string]string{
			"host": normFQDN + ".",
		}); err != nil {
			return err
		}
		for _, remVal := range remaining {
			if err := p.postChalltestsrv(ctx, "/set-txt", map[string]string{
				"host":  normFQDN + ".",
				"value": remVal,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *FakeProvider) postChalltestsrv(ctx context.Context, endpoint string, payload map[string]string) error {
	if p.httpClient == nil {
		return fmt.Errorf("fake challtestsrv mode requires a netx http client")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.challtestsrvURL+endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("challtestsrv %s failed: %w", endpoint, err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("challtestsrv %s returned HTTP %d: %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}
