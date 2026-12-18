package frpengine

// InboundFactoryInstallCount 仅供包内测试断言 RegisterProxyFactory 包装初始化严格执行 1 次。
func InboundFactoryInstallCount() int64 {
	return inboundFactoryInstallCount.Load()
}

// Reset 仅供包内测试清空注册表内全部计数以实现测试隔离。
func (r *InboundTunnelRegistry) Reset() {
	r.mu.Lock()
	r.counters = make(map[TunnelCounterKey]*TunnelCounter)
	r.deletedServers = make(map[string]bool)
	r.mu.Unlock()
}
