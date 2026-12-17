package mcp

// RegisteredTools 仅供包内测试读取全部已注册工具元数据副本。
func (s *Service) RegisteredTools() []ToolDescriptor {
	out := make([]ToolDescriptor, 0, len(s.tools))
	for _, t := range s.tools {
		out = append(out, t.descriptor)
	}
	return out
}
