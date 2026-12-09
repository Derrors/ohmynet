package ddns

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
)

// PendingPlan 保存在内存中的待确认预览计划（默认有效期 10 分钟、单次执行、绑定创建用户）。
type PendingPlan struct {
	ID                       string
	CreatedBy                string
	CreatedAt                time.Time
	ExpiresAt                time.Time
	Used                     bool
	Action                   string // create | update | sync | delete
	RecordID                 string
	Draft                    RecordDraft
	DeleteRemote             bool
	DesiredIP                string
	OverwriteExisting        bool
	ExpectedRemote           *provider.Record
	ExpectedLocalUpdated     string
	ExpectedLocalFingerprint string
	Plan                     *reconcile.Plan
	LockKeys                 []string
}

type planStore struct {
	mu    sync.Mutex
	ttl   time.Duration
	now   func() time.Time
	plans map[string]*PendingPlan
}

func newPlanStore(ttl time.Duration, nowFn func() time.Time) *planStore {
	if ttl <= 0 {
		ttl = DefaultPlanTTL
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &planStore{
		ttl:   ttl,
		now:   nowFn,
		plans: make(map[string]*PendingPlan),
	}
}

func (s *planStore) Put(p *PendingPlan) *PendingPlan {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	s.pruneLocked(now)

	if p.ID == "" {
		p.ID = newPlanID()
	}
	p.CreatedAt = now
	p.ExpiresAt = now.Add(s.ttl)
	if p.Plan != nil && p.Plan.ID == "" {
		p.Plan.ID = p.ID
	}
	s.plans[p.ID] = p
	return p
}

// CheckForApply 校验 Plan 存在性、归属用户、过期状态与是否已消费，并返回 Plan 快照（不立即标记消费，
// 以便在远端漂移检查之前锁定与校验，或在 MarkUsed 中原子消费）。
func (s *planStore) InspectForApply(id, actor string) (*PendingPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	s.pruneLocked(now)

	p, ok := s.plans[id]
	if !ok {
		return nil, ErrNotFound
	}
	if p.CreatedBy != "" && actor != p.CreatedBy {
		return nil, ErrPlanForbidden
	}
	if now.After(p.ExpiresAt) {
		delete(s.plans, id)
		return nil, ErrPlanExpired
	}
	if p.Used {
		return nil, ErrPlanAlreadyUsed
	}
	cp := *p
	return &cp, nil
}

// Consume 原子地将 Plan 标记为已消费，确保同一 Plan 即使在并发请求下也只能执行一次。
func (s *planStore) Consume(id, actor string) (*PendingPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	s.pruneLocked(now)

	p, ok := s.plans[id]
	if !ok {
		return nil, ErrNotFound
	}
	if p.CreatedBy != "" && actor != p.CreatedBy {
		return nil, ErrPlanForbidden
	}
	if now.After(p.ExpiresAt) {
		delete(s.plans, id)
		return nil, ErrPlanExpired
	}
	if p.Used {
		return nil, ErrPlanAlreadyUsed
	}
	p.Used = true
	cp := *p
	return &cp, nil
}

func (s *planStore) pruneLocked(now time.Time) {
	for id, p := range s.plans {
		if now.After(p.ExpiresAt.Add(time.Minute)) {
			delete(s.plans, id)
		}
	}
}

func newPlanID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "ddns-plan-" + hex.EncodeToString(b)
}
