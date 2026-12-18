package agentd

import (
	"context"
	"net"
)

// SetServerProberDialHookForTest 仅在单元测试中替换 Server 内嵌 Prober 的底层拨号入口，避免测试误向非回环地址发包。
func SetServerProberDialHookForTest(s *Server, fn func(ctx context.Context, network, addr string) (net.Conn, error)) {
	if s != nil && s.prober != nil {
		s.prober.dialContext = fn
	}
}

func (l *slidingWindowLimiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.events)
}
