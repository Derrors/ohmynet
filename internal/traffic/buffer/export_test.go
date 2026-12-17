package buffer

// SetMaxGeoQueueSize 仅供包内测试配置国家增量缓冲硬容量上限。
func (b *BatchBuffer) SetMaxGeoQueueSize(n int) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.maxGeoEntries = n
	b.mu.Unlock()
}
