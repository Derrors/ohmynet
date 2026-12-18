package upnpigd

// SetSOAPCallHook 仅供包内测试动态注册 SOAP 请求观测回调。
func (c *Client) SetSOAPCallHook(fn func(SOAPCallRecord)) {
	c.hookMu.Lock()
	c.onSOAPCall = fn
	c.hookMu.Unlock()
}
