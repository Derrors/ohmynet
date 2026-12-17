package oui

// EntryCount 仅供包内测试核验内嵌 OUI 条目数。
func EntryCount() int {
	return len(loadTable())
}
