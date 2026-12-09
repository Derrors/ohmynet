package provider

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
)

// FakeStore 是仅供 --dev 或 OHMYNET_ENABLE_FAKE_DNS=1 使用的内存远端 DNS 存储。
// 默认生产模式下不注册，不可见。
type FakeStore struct {
	mu      sync.RWMutex
	records map[string]map[string]Record // providerID -> recordID -> Record
	seq     atomic.Uint64
}

// NewFakeStore 创建内存模拟 DNS 存储。
func NewFakeStore() *FakeStore {
	return &FakeStore{
		records: make(map[string]map[string]Record),
	}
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

// FakeProvider 是内存模拟 DDNS 服务商实现。
type FakeProvider struct {
	providerID string
	store      *FakeStore
}

// NewFakeProvider 创建指向共享 FakeStore 的模拟服务商。
func NewFakeProvider(providerID string, store *FakeStore) *FakeProvider {
	if store == nil {
		store = NewFakeStore()
	}
	return &FakeProvider{
		providerID: providerID,
		store:      store,
	}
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
