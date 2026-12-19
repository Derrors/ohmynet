package geoip

import (
	"crypto/x509"
	"net/netip"
	"time"
)

// SetCheckTargetIPForTest 仅在单元测试编译期暴露，允许本地 127.0.0.1 桩服务器测试正常流程。
func (s *Service) SetCheckTargetIPForTest(fn func(netip.Addr) error) {
	s.testCheckTargetIP = fn
}

// SetRootCAsForTest 仅在单元测试编译期暴露，允许测试本地自签 HTTPS 服务器的重定向与降级拦截。
func (s *Service) SetRootCAsForTest(pool *x509.CertPool) {
	s.testRootCAs = pool
}

// SetOnOnlineJoinForTest 仅在单元测试编译期暴露，用于确定性观测单飞合并等待者加入时机。
func (s *Service) SetOnOnlineJoinForTest(fn func()) {
	s.inflightMu.Lock()
	s.testOnOnlineJoin = fn
	s.inflightMu.Unlock()
}

// OnlineQueueLenForTest 仅在单元测试编译期暴露，返回当前在线查询等待队列长度。
func (s *Service) OnlineQueueLenForTest() int {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	return len(s.queue)
}

// SetClassifyIPForTest 仅在单元测试编译期暴露，允许使用 RFC 5737 保留地址批量演练本地 MMDB 与持久缓存路径。
func (s *Service) SetClassifyIPForTest(fn func(string) (IPClass, netip.Addr)) {
	s.testClassifyIP = fn
}

// EnqueuePersistForTest 仅在单元测试编译期暴露，用于以确定时间戳演练待落盘队列的新旧/未来偏斜合并序。
func (s *Service) EnqueuePersistForTest(ip string, loc *Location, queriedAt time.Time) {
	s.enqueuePersistWithTime(ip, loc, queriedAt)
}
