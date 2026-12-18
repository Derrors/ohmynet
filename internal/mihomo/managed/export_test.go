package managed

// EditConfig 仅供包内测试调用默认选项的托管块行级编辑。
func EditConfig(raw []byte, desiredEntries []Entry) (*EditResult, error) {
	return EditConfigWithOptions(raw, desiredEntries, EditOptions{})
}

// SetFileSystem 仅供包内测试替换底层文件系统实现以验证多文件写入顺序与故障注入。
func (s *Service) SetFileSystem(fs FileSystem) {
	if fs == nil {
		s.fs = osFileSystem{}
		return
	}
	s.fs = fs
}

// SetBeforeRevertHook 仅供包内测试在 RevertChange 读取文件前模拟外部篡改。
func (s *Service) SetBeforeRevertHook(fn func(configPath string)) {
	s.beforeRevertHook = fn
}
