package ddns

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
)

const ddnsPlanStoreMaxEntries = 128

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
	active *planstore.Store[*PendingPlan]
	used   *planstore.Store[string] // planID -> CreatedBy，用于在短窗口内将重复执行区分返回 409 ErrPlanAlreadyUsed
}

func newPlanStore(ttl time.Duration, nowFn func() time.Time) *planStore {
	if ttl <= 0 {
		ttl = DefaultPlanTTL
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &planStore{
		active: planstore.New[*PendingPlan](planstore.Config[*PendingPlan]{
			TTL:        ttl,
			MaxEntries: ddnsPlanStoreMaxEntries,
			Now:        nowFn,
		}),
		used: planstore.New[string](planstore.Config[string]{
			TTL:        ttl + time.Minute,
			MaxEntries: ddnsPlanStoreMaxEntries,
			Now:        nowFn,
		}),
	}
}

func (s *planStore) Put(p *PendingPlan) *PendingPlan {
	if p.ID == "" {
		p.ID = newPlanID()
	}
	if p.Plan != nil && p.Plan.ID == "" {
		p.Plan.ID = p.ID
	}
	entry := s.active.Put(p.ID, p.RecordID, p.CreatedBy, p)
	p.CreatedAt = entry.CreatedAt
	p.ExpiresAt = entry.ExpiresAt
	return p
}

// InspectForApply 校验 Plan 存在性、归属用户、过期状态与是否已消费，并返回 Plan 快照（不立即标记消费，
// 以便在远端漂移检查之前锁定与校验，或在 Consume 中原子消费）。
func (s *planStore) InspectForApply(id, actor string) (*PendingPlan, error) {
	if entry, ok := s.active.PeekEntry(id); ok {
		p := entry.Value
		if p.CreatedBy != "" && actor != p.CreatedBy {
			return nil, ErrPlanForbidden
		}
		cp := *p
		return &cp, nil
	}
	if usedActor, ok := s.used.Peek(id); ok {
		if usedActor != "" && actor != usedActor {
			return nil, ErrPlanForbidden
		}
		return nil, ErrPlanAlreadyUsed
	}
	return nil, ErrNotFound
}

// Consume 原子地消费一条 Plan，确保同一 Plan 即使在并发请求下也只能执行一次。
func (s *planStore) Consume(id, actor string) (*PendingPlan, error) {
	p, err := s.active.ConsumeIf(id, actor, func(item *PendingPlan) error {
		if item.CreatedBy != "" && actor != item.CreatedBy {
			return ErrPlanForbidden
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, planstore.ErrActorMismatch) || errors.Is(err, ErrPlanForbidden) {
			return nil, ErrPlanForbidden
		}
		if usedActor, ok := s.used.Peek(id); ok {
			if usedActor != "" && actor != usedActor {
				return nil, ErrPlanForbidden
			}
			return nil, ErrPlanAlreadyUsed
		}
		return nil, ErrNotFound
	}
	s.used.Put(id, p.RecordID, p.CreatedBy, p.CreatedBy)
	cp := *p
	cp.Used = true
	return &cp, nil
}

func newPlanID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "ddns-plan-" + hex.EncodeToString(b)
}
