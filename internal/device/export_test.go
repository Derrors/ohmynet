package device

// SetOUILookup 仅供包内测试替换 OUI 厂商查询函数。
func (s *Service) SetOUILookup(fn OUILookupFunc) {
	s.writeMu.Lock()
	s.ouiLookup = fn
	s.writeMu.Unlock()
}

// SetNetdiagProvider 仅供包内测试注入只读 netdiag 快照提供者。
func (s *Service) SetNetdiagProvider(p NetdiagTopologyProvider) {
	s.netdiagMu.Lock()
	s.netdiag = p
	s.netdiagMu.Unlock()
}
