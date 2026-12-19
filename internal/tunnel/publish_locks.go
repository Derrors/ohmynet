package tunnel

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

type refMutex struct {
	mu   sync.Mutex
	refs int
}

func (s *Service) lockServer(serverID string) func() {
	s.serverLocksMu.Lock()
	if s.serverLocks == nil {
		s.serverLocks = make(map[string]*refMutex)
	}
	rm, ok := s.serverLocks[serverID]
	if !ok {
		rm = &refMutex{}
		s.serverLocks[serverID] = rm
	}
	rm.refs++
	s.serverLocksMu.Unlock()

	rm.mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			rm.mu.Unlock()
			s.serverLocksMu.Lock()
			rm.refs--
			if rm.refs <= 0 && s.serverLocks[serverID] == rm {
				delete(s.serverLocks, serverID)
			}
			s.serverLocksMu.Unlock()
		})
	}
}

type manualPublishReservations struct {
	ServerIDs []string
	Names     []string
	AgentIDs  []string
	SecretIDs []string
}

func (s *Service) acquireManualPublish(planID string, res manualPublishReservations) error {
	s.publishMu.Lock()
	defer s.publishMu.Unlock()
	if s.activeManualPlanID != "" && s.activeManualPlanID != planID {
		return fmt.Errorf("%w: another frp publish plan is currently in progress", ErrConflict)
	}
	if s.publishingServers == nil {
		s.publishingServers = make(map[string]string)
	}
	if s.publishingServerNames == nil {
		s.publishingServerNames = make(map[string]string)
	}
	if s.publishingAgentIDs == nil {
		s.publishingAgentIDs = make(map[string]string)
	}
	if s.publishingSecretIDs == nil {
		s.publishingSecretIDs = make(map[string]string)
	}
	for _, sid := range res.ServerIDs {
		clean := strings.TrimSpace(sid)
		if clean == "" {
			continue
		}
		if activePlan, busy := s.publishingServers[clean]; busy && activePlan != "" && activePlan != planID {
			return fmt.Errorf("%w: frp server %s has an active publish in progress", ErrConflict, clean)
		}
	}
	s.publishGen++
	s.activeManualPlanID = planID
	for _, sid := range res.ServerIDs {
		if clean := strings.TrimSpace(sid); clean != "" {
			s.publishingServers[clean] = planID
		}
	}
	for _, name := range res.Names {
		if clean := strings.TrimSpace(name); clean != "" {
			s.publishingServerNames[clean] = planID
		}
	}
	for _, aid := range res.AgentIDs {
		if clean := strings.TrimSpace(aid); clean != "" {
			s.publishingAgentIDs[clean] = planID
		}
	}
	for _, secID := range res.SecretIDs {
		if clean := strings.TrimSpace(secID); clean != "" {
			s.publishingSecretIDs[clean] = planID
		}
	}
	return nil
}

func (s *Service) releaseManualPublish(planID string) []string {
	s.publishMu.Lock()
	defer s.publishMu.Unlock()
	s.publishGen++
	if s.activeManualPlanID == planID {
		s.activeManualPlanID = ""
	}
	for sid, owner := range s.publishingServers {
		if owner == planID {
			delete(s.publishingServers, sid)
		}
	}
	for name, owner := range s.publishingServerNames {
		if owner == planID {
			delete(s.publishingServerNames, name)
		}
	}
	for aid, owner := range s.publishingAgentIDs {
		if owner == planID {
			delete(s.publishingAgentIDs, aid)
		}
	}
	for secID, owner := range s.publishingSecretIDs {
		if owner == planID {
			delete(s.publishingSecretIDs, secID)
		}
	}
	if s.activeManualPlanID != "" || len(s.pendingAgentSync) == 0 {
		return nil
	}
	agentIDs := make([]string, 0, len(s.pendingAgentSync))
	for aid := range s.pendingAgentSync {
		agentIDs = append(agentIDs, aid)
	}
	s.pendingAgentSync = nil
	sort.Strings(agentIDs)
	return agentIDs
}

func (s *Service) agentPublishingState(agentID string) (uint64, string) {
	clean := strings.TrimSpace(agentID)
	s.publishMu.Lock()
	gen := s.publishGen
	activePlan := s.publishingAgentIDs[clean]
	s.publishMu.Unlock()
	return gen, activePlan
}

func (s *Service) secretPublishingState(secretID string) (uint64, string) {
	clean := strings.TrimSpace(secretID)
	s.publishMu.Lock()
	gen := s.publishGen
	activePlan := s.publishingSecretIDs[clean]
	s.publishMu.Unlock()
	return gen, activePlan
}

func (s *Service) ensureNoManualPublishActive() error {
	s.publishMu.Lock()
	activePlan := s.activeManualPlanID
	s.publishMu.Unlock()
	if activePlan != "" {
		return fmt.Errorf("%w: another frp publish plan is currently in progress", ErrConflict)
	}
	return nil
}

func (s *Service) ensureServerNotPublishing(serverID string) error {
	clean := strings.TrimSpace(serverID)
	s.publishMu.Lock()
	activePlan := s.publishingServers[clean]
	s.publishMu.Unlock()
	if activePlan != "" {
		return fmt.Errorf("%w: frp server %s is currently publishing changes", ErrConflict, clean)
	}
	return nil
}

func (s *Service) ensureServerNameNotPublishing(name string) error {
	clean := strings.TrimSpace(name)
	if clean == "" {
		return nil
	}
	s.publishMu.Lock()
	activePlan := s.publishingServerNames[clean]
	s.publishMu.Unlock()
	if activePlan != "" {
		return fmt.Errorf("%w: frp server name %q is reserved by an active publish", ErrConflict, clean)
	}
	return nil
}

func (s *Service) isServerNamePublishing(name string) bool {
	clean := strings.TrimSpace(name)
	if clean == "" {
		return false
	}
	s.publishMu.Lock()
	activePlan := s.publishingServerNames[clean]
	s.publishMu.Unlock()
	return activePlan != ""
}

func (s *Service) snapshotPublishingServerNames() []string {
	s.publishMu.Lock()
	defer s.publishMu.Unlock()
	if len(s.publishingServerNames) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.publishingServerNames))
	for name := range s.publishingServerNames {
		out = append(out, name)
	}
	return out
}

func (s *Service) lockAgentSync(agentID string) func() {
	s.agentSyncLocksMu.Lock()
	if s.agentSyncLocks == nil {
		s.agentSyncLocks = make(map[string]*refMutex)
	}
	rm, ok := s.agentSyncLocks[agentID]
	if !ok {
		rm = &refMutex{}
		s.agentSyncLocks[agentID] = rm
	}
	rm.refs++
	s.agentSyncLocksMu.Unlock()

	if !rm.mu.TryLock() {
		if hook := s.getOnAgentSyncLockContendedHook(); hook != nil {
			hook(agentID)
		}
		rm.mu.Lock()
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			rm.mu.Unlock()
			s.agentSyncLocksMu.Lock()
			rm.refs--
			if rm.refs <= 0 && s.agentSyncLocks[agentID] == rm {
				delete(s.agentSyncLocks, agentID)
			}
			s.agentSyncLocksMu.Unlock()
		})
	}
}

func (s *Service) recordDeferredAgentSyncAndCheckGen(agentID string) (uint64, bool) {
	clean := strings.TrimSpace(agentID)
	s.publishMu.Lock()
	gen := s.publishGen
	active := s.activeManualPlanID != ""
	if active && clean != "" {
		if s.pendingAgentSync == nil {
			s.pendingAgentSync = make(map[string]struct{})
		}
		s.pendingAgentSync[clean] = struct{}{}
	}
	s.publishMu.Unlock()
	return gen, active
}

func (s *Service) deferAgentSyncIfServerPublishing(serverID, agentID string) bool {
	cleanSrv := strings.TrimSpace(serverID)
	cleanAgent := strings.TrimSpace(agentID)
	s.publishMu.Lock()
	busy := s.publishingServers[cleanSrv] != ""
	if busy && cleanAgent != "" {
		if s.pendingAgentSync == nil {
			s.pendingAgentSync = make(map[string]struct{})
		}
		s.pendingAgentSync[cleanAgent] = struct{}{}
	}
	s.publishMu.Unlock()
	return busy
}
