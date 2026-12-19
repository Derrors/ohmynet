// Package igdmock 提供用于 device 与 exposure 端到端测试的进程内有状态模拟 UPnP IGD SOAP 服务。
// 仅监听 127.0.0.1，绝不连接真实路由器。
package igdmock

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"
	"github.com/Derrors/ohmynet/internal/upnp"
)

const (
	// DefaultServiceType 为模拟 IGD 默认提供的 UPnP 服务类型。
	DefaultServiceType = "urn:schemas-upnp-org:service:WANIPConnection:1"
)

// RecordedRequest 记录模拟 IGD 收到的单次 HTTP/SOAP 请求。
type RecordedRequest struct {
	At             time.Time
	Method         string
	Path           string
	Action         string
	ServiceType    string
	ExternalPort   int
	InternalPort   int
	InternalClient string
	Protocol       string
	Description    string
	LeaseDuration  int
}

type storedMapping struct {
	entry     adapter.PortMappingEntry
	createdAt time.Time
	expiresAt time.Time // zero means permanent (lease=0)
}

type mappingKey struct {
	extPort int
	proto   string
}

// Config 配置模拟 IGD 初始状态。
type Config struct {
	WANIPv4             string
	ServiceType         string
	Manufacturer        string
	ModelName           string
	FriendlyName        string
	Now                 func() time.Time
	OnlyPermanentLeases bool
	SamePortRequired    bool
}

// Server 是一个基于 httptest 的进程内有状态 UPnP IGD 模拟器。
type Server struct {
	httpSrv *httptest.Server
	now     func() time.Time

	mu                  sync.Mutex
	wanIPv4             string
	serviceType         string
	manufacturer        string
	modelName           string
	friendlyName        string
	onlyPermanentLeases bool
	samePortRequired    bool
	faultByAction       map[string]int // action -> UPnP errorCode (606/714/718/724/725/501)
	delayByAction       map[string]time.Duration
	redirectByAction    map[string]string
	oversizeByAction    map[string]int
	mappings            map[mappingKey]storedMapping
	requests            []RecordedRequest
}

// New 启动新的模拟 IGD 服务（调用方应在测试结束时 Close）。
func New(cfg Config) *Server {
	st := strings.TrimSpace(cfg.ServiceType)
	if st == "" {
		st = DefaultServiceType
	}
	wan := strings.TrimSpace(cfg.WANIPv4)
	if wan == "" {
		wan = "203.0.113.10"
	}
	mfr := strings.TrimSpace(cfg.Manufacturer)
	if mfr == "" {
		mfr = "MockRouter"
	}
	model := strings.TrimSpace(cfg.ModelName)
	if model == "" {
		model = "IGD-Sim-1"
	}
	friendly := strings.TrimSpace(cfg.FriendlyName)
	if friendly == "" {
		friendly = "Mock Home Gateway"
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	s := &Server{
		now:                 nowFn,
		wanIPv4:             wan,
		serviceType:         st,
		manufacturer:        mfr,
		modelName:           model,
		friendlyName:        friendly,
		onlyPermanentLeases: cfg.OnlyPermanentLeases,
		samePortRequired:    cfg.SamePortRequired,
		faultByAction:       make(map[string]int),
		delayByAction:       make(map[string]time.Duration),
		redirectByAction:    make(map[string]string),
		oversizeByAction:    make(map[string]int),
		mappings:            make(map[mappingKey]storedMapping),
	}
	s.httpSrv = httptest.NewServer(http.HandlerFunc(s.serveHTTP))
	return s
}

// Close 关闭模拟 HTTP 服务。
func (s *Server) Close() {
	if s != nil && s.httpSrv != nil {
		s.httpSrv.Close()
	}
}

// DescriptionURL 返回设备描述 XML 地址。
func (s *Server) DescriptionURL() string {
	return s.httpSrv.URL + "/desc.xml"
}

// ControlURL 返回 SOAP 控制端点地址。
func (s *Server) ControlURL() string {
	return s.httpSrv.URL + "/ctl/wan"
}

// SetWANIPv4 动态修改模拟 IGD 返回的 WAN IPv4 地址（支持公网/私网/CGNAT/0.0.0.0）。
func (s *Server) SetWANIPv4(ip string) {
	s.mu.Lock()
	s.wanIPv4 = strings.TrimSpace(ip)
	s.mu.Unlock()
}

// SetOnlyPermanentLeases 控制是否对非 0 租期返回 SOAP 725 OnlyPermanentLeasesSupported。
func (s *Server) SetOnlyPermanentLeases(v bool) {
	s.mu.Lock()
	s.onlyPermanentLeases = v
	s.mu.Unlock()
}

// SetSamePortRequired 控制是否要求外部端口等于内部端口（不等时返回 SOAP 724）。
func (s *Server) SetSamePortRequired(v bool) {
	s.mu.Lock()
	s.samePortRequired = v
	s.mu.Unlock()
}

// SetActionFault 为指定动作注入固定 UPnP SOAP 错误码（传 0 清除）。
func (s *Server) SetActionFault(action string, code int) {
	s.mu.Lock()
	if code <= 0 {
		delete(s.faultByAction, action)
	} else {
		s.faultByAction[action] = code
	}
	s.mu.Unlock()
}

// SetActionDelay 为指定动作注入响应延迟（用于超时测试）。
func (s *Server) SetActionDelay(action string, d time.Duration) {
	s.mu.Lock()
	if d <= 0 {
		delete(s.delayByAction, action)
	} else {
		s.delayByAction[action] = d
	}
	s.mu.Unlock()
}

// SetActionRedirect 为指定动作注入 HTTP 302 重定向（用于禁重定向测试）。
func (s *Server) SetActionRedirect(action, target string) {
	s.mu.Lock()
	if target == "" {
		delete(s.redirectByAction, action)
	} else {
		s.redirectByAction[action] = target
	}
	s.mu.Unlock()
}

// SetActionOversizeResponse 为指定动作注入超过上限的大响应体（用于大小限制测试）。
func (s *Server) SetActionOversizeResponse(action string, sizeBytes int) {
	s.mu.Lock()
	if sizeBytes <= 0 {
		delete(s.oversizeByAction, action)
	} else {
		s.oversizeByAction[action] = sizeBytes
	}
	s.mu.Unlock()
}

// SeedMapping 预置一条路由器端口映射（例如模拟他人映射或孤儿映射）。
func (s *Server) SeedMapping(entry adapter.PortMappingEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.Protocol == "" {
		entry.Protocol = upnpigd.ProtocolTCP
	}
	now := s.now().UTC()
	var exp time.Time
	if entry.LeaseDuration > 0 {
		exp = now.Add(time.Duration(entry.LeaseDuration) * time.Second)
	}
	s.mappings[mappingKey{extPort: entry.ExternalPort, proto: strings.ToUpper(entry.Protocol)}] = storedMapping{
		entry:     entry,
		createdAt: now,
		expiresAt: exp,
	}
}

// RemoveMapping 直接从模拟路由器内存表移除一条映射（模拟路由器重启或手工删除导致的漂移）。
func (s *Server) RemoveMapping(externalPort int, proto string) {
	s.mu.Lock()
	if proto == "" {
		proto = upnpigd.ProtocolTCP
	}
	delete(s.mappings, mappingKey{extPort: externalPort, proto: strings.ToUpper(proto)})
	s.mu.Unlock()
}

// Mappings 返回当前未过期的全部模拟映射快照（按外部端口升序）。
func (s *Server) Mappings() []adapter.PortMappingEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredLocked()
	out := make([]adapter.PortMappingEntry, 0, len(s.mappings))
	for _, m := range s.mappings {
		out = append(out, m.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ExternalPort != out[j].ExternalPort {
			return out[i].ExternalPort < out[j].ExternalPort
		}
		return out[i].Protocol < out[j].Protocol
	})
	return out
}

// Requests 返回收到的全部请求副本。
func (s *Server) Requests() []RecordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]RecordedRequest(nil), s.requests...)
}

// ResetRequests 清空请求记录，便于断言后续阶段零写请求。
func (s *Server) ResetRequests() {
	s.mu.Lock()
	s.requests = nil
	s.mu.Unlock()
}

// WriteRequestCount 返回收到的写动作（AddPortMapping / DeletePortMapping）请求总数。
func (s *Server) WriteRequestCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.requests {
		if upnpigd.IsWriteAction(r.Action) {
			n++
		}
	}
	return n
}

// ActionCount 返回指定 SOAP 动作的请求次数。
func (s *Server) ActionCount(action string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.requests {
		if r.Action == action {
			n++
		}
	}
	return n
}

// Locator 返回指向本模拟器的 upnpigd.IGDLocator（供单元测试与端到端测试注入）。
func (s *Server) Locator(egressIPv4 string, locationHost string) *MockLocator {
	if strings.TrimSpace(egressIPv4) == "" {
		egressIPv4 = "192.168.1.10"
	}
	if strings.TrimSpace(locationHost) == "" {
		locationHost = "192.168.1.1"
	}
	return &MockLocator{
		srv:          s,
		egressIPv4:   netip.MustParseAddr(egressIPv4).Unmap(),
		locationHost: locationHost,
		senderIP:     netip.MustParseAddr(locationHost).Unmap(),
	}
}

// MockLocator 实现 upnpigd.IGDLocator，可在测试中动态切换返回正常端点或模拟未找到/非默认网关错误。
type MockLocator struct {
	mu           sync.RWMutex
	srv          *Server
	egressIPv4   netip.Addr
	locationHost string
	senderIP     netip.Addr
	serviceType  string
	err          error
}

// SetError 注入定位错误（如 upnpigd.ErrIGDNotFound 或 upnpigd.ErrIGDNotGateway）；nil 恢复正常。
func (l *MockLocator) SetError(err error) {
	l.mu.Lock()
	l.err = err
	l.mu.Unlock()
}

// SetServiceType 覆盖返回的 UPnP 服务类型（用于测试服务类型白名单）。
func (l *MockLocator) SetServiceType(st string) {
	l.mu.Lock()
	l.serviceType = st
	l.mu.Unlock()
}

// Locate 实现 upnpigd.IGDLocator。
func (l *MockLocator) Locate(_ context.Context) (*upnpigd.GatewayEndpoint, error) {
	l.mu.RLock()
	err := l.err
	st := l.serviceType
	egress := l.egressIPv4
	locHost := l.locationHost
	sender := l.senderIP
	srv := l.srv
	l.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	srv.mu.Lock()
	if st == "" {
		st = srv.serviceType
	}
	mfr := srv.manufacturer
	model := srv.modelName
	friendly := srv.friendlyName
	srv.mu.Unlock()

	return &upnpigd.GatewayEndpoint{
		Location:     srv.DescriptionURL(),
		LocationHost: locHost,
		ControlURL:   srv.ControlURL(),
		ServiceType:  st,
		SenderIP:     sender,
		EgressIPv4:   egress,
		Manufacturer: mfr,
		ModelName:    model,
		FriendlyName: friendly,
	}, nil
}

// DiscoverAndQuery 使 igdmock.Server 实现 upnp.Client（供 exposure 端到端测试注入 ipsource）。
func (s *Server) DiscoverAndQuery(_ context.Context) (*upnp.RouterReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &upnp.RouterReport{
		Discovered:       true,
		SenderIP:         "192.168.1.1",
		IsDefaultGateway: true,
		Manufacturer:     s.manufacturer,
		ModelName:        s.modelName,
		FriendlyName:     s.friendlyName,
		Location:         s.DescriptionURL(),
		ControlURL:       s.ControlURL(),
		ServiceType:      s.serviceType,
		WANIPv4:          s.wanIPv4,
		ConnectionStatus: "Connected",
		ConnectionType:   "IP_Routed",
	}, nil
}

// ExternalIPv4 实现 upnp.Client，返回模拟器当前配置的 WAN IPv4 地址。
func (s *Server) ExternalIPv4(_ context.Context) (netip.Addr, error) {
	s.mu.Lock()
	wan := s.wanIPv4
	s.mu.Unlock()
	if wan == "" {
		return netip.Addr{}, errors.New("mock WAN IPv4 empty")
	}
	ip, err := netip.ParseAddr(wan)
	if err != nil {
		return netip.Addr{}, err
	}
	return ip.Unmap(), nil
}

func (s *Server) pruneExpiredLocked() {
	now := s.now().UTC()
	for k, m := range s.mappings {
		if !m.expiresAt.IsZero() && !now.Before(m.expiresAt) {
			delete(s.mappings, k)
		}
	}
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/desc.xml" {
		s.serveDeviceDescXML(w)
		return
	}
	if r.URL.Path != "/ctl/wan" {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	rawBody, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	soapAction := strings.Trim(r.Header.Get("SOAPAction"), `" `)
	svcType, action, _ := strings.Cut(soapAction, "#")

	extPort, _ := strconv.Atoi(extractTag(rawBody, "NewExternalPort"))
	intPort, _ := strconv.Atoi(extractTag(rawBody, "NewInternalPort"))
	leaseDur, _ := strconv.Atoi(extractTag(rawBody, "NewLeaseDuration"))
	rec := RecordedRequest{
		At:             s.now().UTC(),
		Method:         r.Method,
		Path:           r.URL.Path,
		Action:         action,
		ServiceType:    svcType,
		ExternalPort:   extPort,
		InternalPort:   intPort,
		InternalClient: extractTag(rawBody, "NewInternalClient"),
		Protocol:       strings.ToUpper(extractTag(rawBody, "NewProtocol")),
		Description:    extractTag(rawBody, "NewPortMappingDescription"),
		LeaseDuration:  leaseDur,
	}

	s.mu.Lock()
	s.requests = append(s.requests, rec)
	delay := s.delayByAction[action]
	redir := s.redirectByAction[action]
	oversize := s.oversizeByAction[action]
	injectedFault := s.faultByAction[action]
	s.mu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	if redir != "" {
		w.Header().Set("Location", redir)
		w.WriteHeader(http.StatusFound)
		return
	}
	if oversize > 0 {
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("A"), oversize))
		return
	}
	if injectedFault > 0 {
		writeFault(w, injectedFault, faultDescForCode(injectedFault))
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredLocked()

	switch action {
	case upnpigd.ActionGetExternalIPAddress:
		writeSOAPResponse(w, svcType, action, fmt.Sprintf(`<NewExternalIPAddress>%s</NewExternalIPAddress>`, s.wanIPv4))
	case upnpigd.ActionGetSpecificPortMappingEntry:
		s.handleGetSpecificPortMappingLocked(w, svcType, action, rec)
	case upnpigd.ActionGetGenericPortMappingEntry:
		s.handleGetGenericPortMappingLocked(w, svcType, action, rawBody)
	case upnpigd.ActionAddPortMapping:
		s.handleAddPortMappingLocked(w, svcType, action, rec)
	case upnpigd.ActionDeletePortMapping:
		s.handleDeletePortMappingLocked(w, svcType, action, rec)
	default:
		writeFault(w, 401, "Invalid Action")
	}
}

func (s *Server) serveDeviceDescXML(w http.ResponseWriter) {
	s.mu.Lock()
	st, mfr, model, friendly := s.serviceType, s.manufacturer, s.modelName, s.friendlyName
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>%s</friendlyName>
    <manufacturer>%s</manufacturer>
    <modelName>%s</modelName>
    <deviceList><device>
      <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
      <deviceList><device>
        <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
        <serviceList><service>
          <serviceType>%s</serviceType>
          <controlURL>/ctl/wan</controlURL>
        </service></serviceList>
      </device></deviceList>
    </device></deviceList>
  </device>
</root>`, friendly, mfr, model, st)
}

func (s *Server) handleGetSpecificPortMappingLocked(w http.ResponseWriter, svcType, action string, rec RecordedRequest) {
	proto := rec.Protocol
	if proto == "" {
		proto = upnpigd.ProtocolTCP
	}
	m, ok := s.mappings[mappingKey{extPort: rec.ExternalPort, proto: proto}]
	if !ok {
		writeFault(w, 714, "NoSuchEntryInArray")
		return
	}
	enabledVal := 0
	if m.entry.Enabled {
		enabledVal = 1
	}
	remLease := m.entry.LeaseDuration
	if !m.expiresAt.IsZero() {
		rem := int(time.Until(m.expiresAt).Seconds())
		if s.now != nil {
			rem = int(m.expiresAt.Sub(s.now().UTC()).Seconds())
		}
		if rem < 0 {
			rem = 0
		}
		remLease = rem
	}
	writeSOAPResponse(w, svcType, action, fmt.Sprintf(
		`<NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient><NewEnabled>%d</NewEnabled><NewPortMappingDescription>%s</NewPortMappingDescription><NewLeaseDuration>%d</NewLeaseDuration>`,
		m.entry.InternalPort, xmlEscape(m.entry.InternalClient), enabledVal, xmlEscape(m.entry.Description), remLease,
	))
}

func (s *Server) handleGetGenericPortMappingLocked(w http.ResponseWriter, svcType, action string, rawBody []byte) {
	idx, err := strconv.Atoi(extractTag(rawBody, "NewPortMappingIndex"))
	if err != nil || idx < 0 {
		writeFault(w, 713, "SpecifiedArrayIndexInvalid")
		return
	}
	all := make([]storedMapping, 0, len(s.mappings))
	for _, m := range s.mappings {
		all = append(all, m)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].entry.ExternalPort != all[j].entry.ExternalPort {
			return all[i].entry.ExternalPort < all[j].entry.ExternalPort
		}
		return all[i].entry.Protocol < all[j].entry.Protocol
	})
	if idx >= len(all) {
		writeFault(w, 713, "SpecifiedArrayIndexInvalid")
		return
	}
	m := all[idx]
	enabledVal := 0
	if m.entry.Enabled {
		enabledVal = 1
	}
	writeSOAPResponse(w, svcType, action, fmt.Sprintf(
		`<NewRemoteHost>%s</NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>%s</NewProtocol><NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient><NewEnabled>%d</NewEnabled><NewPortMappingDescription>%s</NewPortMappingDescription><NewLeaseDuration>%d</NewLeaseDuration>`,
		xmlEscape(m.entry.RemoteHost), m.entry.ExternalPort, xmlEscape(m.entry.Protocol),
		m.entry.InternalPort, xmlEscape(m.entry.InternalClient), enabledVal,
		xmlEscape(m.entry.Description), m.entry.LeaseDuration,
	))
}

func (s *Server) handleAddPortMappingLocked(w http.ResponseWriter, svcType, action string, rec RecordedRequest) {
	if s.samePortRequired && rec.ExternalPort != rec.InternalPort {
		writeFault(w, 724, "SamePortValuesRequired")
		return
	}
	if s.onlyPermanentLeases && rec.LeaseDuration > 0 {
		writeFault(w, 725, "OnlyPermanentLeasesSupported")
		return
	}
	proto := rec.Protocol
	if proto == "" {
		proto = upnpigd.ProtocolTCP
	}
	key := mappingKey{extPort: rec.ExternalPort, proto: proto}
	if existing, exists := s.mappings[key]; exists {
		if existing.entry.InternalClient != rec.InternalClient || existing.entry.Description != rec.Description {
			writeFault(w, 718, "ConflictInMappingEntry")
			return
		}
	}
	now := s.now().UTC()
	var exp time.Time
	if rec.LeaseDuration > 0 {
		exp = now.Add(time.Duration(rec.LeaseDuration) * time.Second)
	}
	s.mappings[key] = storedMapping{
		entry: adapter.PortMappingEntry{
			RemoteHost:     "",
			ExternalPort:   rec.ExternalPort,
			Protocol:       proto,
			InternalPort:   rec.InternalPort,
			InternalClient: rec.InternalClient,
			Enabled:        true,
			Description:    rec.Description,
			LeaseDuration:  rec.LeaseDuration,
		},
		createdAt: now,
		expiresAt: exp,
	}
	writeSOAPResponse(w, svcType, action, "")
}

func (s *Server) handleDeletePortMappingLocked(w http.ResponseWriter, svcType, action string, rec RecordedRequest) {
	proto := rec.Protocol
	if proto == "" {
		proto = upnpigd.ProtocolTCP
	}
	key := mappingKey{extPort: rec.ExternalPort, proto: proto}
	if _, exists := s.mappings[key]; !exists {
		writeFault(w, 714, "NoSuchEntryInArray")
		return
	}
	delete(s.mappings, key)
	writeSOAPResponse(w, svcType, action, "")
}

func writeSOAPResponse(w http.ResponseWriter, svcType, action, innerXML string) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w,
		`<?xml version="1.0" encoding="utf-8"?>`+
			`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>`+
			`<u:%sResponse xmlns:u="%s">%s</u:%sResponse>`+
			`</s:Body></s:Envelope>`,
		action, svcType, innerXML, action,
	)
}

func writeFault(w http.ResponseWriter, code int, desc string) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = fmt.Fprintf(w,
		`<?xml version="1.0" encoding="utf-8"?>`+
			`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>`+
			`<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>`+
			`<detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">`+
			`<errorCode>%d</errorCode><errorDescription>%s</errorDescription>`+
			`</UPnPError></detail></s:Fault>`+
			`</s:Body></s:Envelope>`,
		code, xmlEscape(desc),
	)
}

func faultDescForCode(code int) string {
	switch code {
	case 401:
		return "Invalid Action"
	case 501:
		return "Action Failed"
	case 606:
		return "Action Not Authorized"
	case 713:
		return "SpecifiedArrayIndexInvalid"
	case 714:
		return "NoSuchEntryInArray"
	case 718:
		return "ConflictInMappingEntry"
	case 724:
		return "SamePortValuesRequired"
	case 725:
		return "OnlyPermanentLeasesSupported"
	default:
		return "UPnP Fault"
	}
}

func extractTag(data []byte, localName string) string {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if strings.EqualFold(start.Name.Local, localName) {
			var val string
			if err := dec.DecodeElement(&val, &start); err == nil {
				return strings.TrimSpace(val)
			}
		}
	}
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
