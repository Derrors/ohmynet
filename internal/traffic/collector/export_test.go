package collector

// SetSnapshotHooksForTest 仅供单测在订阅消费循环前后设置确定性同步屏障。
func (c *Collector) SetSnapshotHooksForTest(before, after func()) {
	c.beforeSnapshotHook = before
	c.afterSnapshotHook = after
}
