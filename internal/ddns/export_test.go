package ddns

// SetLocalPersistHook 仅供包内测试模拟本地落库异常。
func (s *Service) SetLocalPersistHook(fn func(action string) error) {
	s.localPersistHook = fn
}

// SetSyncLockHooks 仅供包内测试在同步加锁前/持稳正确锁后插入回调。
func (s *Service) SetSyncLockHooks(beforeLock func(recordID, lockKey string), onLocked func(heldKey, recordName string)) {
	s.beforeSyncLockHook = beforeLock
	s.onSyncLockedHook = onLocked
}

// IsLockKeyHeldForTest 仅供包内测试非阻塞探测指定 (provider, zone, name, type) 的记录锁是否正被持有。
func (s *Service) IsLockKeyHeldForTest(providerID, zone, name, recType string) bool {
	key := recordLockKey(providerID, zone, name, recType)
	s.locksMu.Lock()
	m, ok := s.recordLocks[key]
	s.locksMu.Unlock()
	if !ok {
		return false
	}
	if m.TryLock() {
		m.Unlock()
		return false
	}
	return true
}
