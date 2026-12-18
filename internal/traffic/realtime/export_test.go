package realtime

func (c cappedRefSet) len() int {
	return len(c.entries)
}
