package upnpigd_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd/igdmock"
	"github.com/Derrors/ohmynet/internal/netx"
)

func newTestClient(mock *igdmock.Server, loc upnpigd.IGDLocator, enabled *atomic.Bool, adminPort int, minInterval time.Duration) *upnpigd.Client {
	return upnpigd.NewClient(upnpigd.ClientConfig{
		NetMgr:  netx.NewManager(netx.Config{}),
		Locator: loc,
		EnabledCheck: func() bool {
			return enabled.Load()
		},
		AdminPort: func() int {
			return adminPort
		},
		MinRequestInterval: minInterval,
		Timeout:            2 * time.Second,
	})
}

// TestWhitelistRejectsUnlistedActionsAndServicesWithoutSendingRequests 验证 M6b D2 / §7 #1：
// 不在白名单内的动作与不支持的服务类型在发包前直接被拒绝，mock 收到的请求数为 0。
func TestWhitelistRejectsUnlistedActionsAndServicesWithoutSendingRequests(t *testing.T) {
	mock := igdmock.New(igdmock.Config{WANIPv4: "203.0.113.10"})
	defer mock.Close()
	loc := mock.Locator("192.168.1.10", "192.168.1.1")
	enabled := &atomic.Bool{}
	enabled.Store(true)
	client := newTestClient(mock, loc, enabled, 8090, -1)

	ep, err := client.LocateGateway(context.Background())
	if err != nil {
		t.Fatalf("Locate: %v", err)
	}

	// 1. 白名单外动作：直接拒绝，0 请求到达 mock。
	for _, badAction := range []string{
		"",
		"UnknownAction",
		"MutateRouterConfig",
		"OpenIPv6Pinhole",
		"DeleteAllEntries",
		"GetStatusInfo", // 仅允许在 netdiag 只读客户端使用，不在写客户端 D2 白名单内
	} {
		if upnpigd.IsAllowedAction(badAction) {
			t.Fatalf("expected action %q to NOT be in D2 whitelist", badAction)
		}
		_, err := client.CallSOAP(context.Background(), ep, badAction, "")
		if !errors.Is(err, upnpigd.ErrActionNotAllowed) {
			t.Fatalf("CallSOAP(%q) err = %v, want ErrActionNotAllowed", badAction, err)
		}
	}

	// 2. 不支持的服务类型（含 IPv6 防火墙等非 WANIP/WANPPP 服务）：直接拒绝，0 请求到达 mock。
	badEP := *ep
	badEP.ServiceType = "urn:schemas-upnp-org:service:UnsupportedControl:1"
	if _, err := client.CallSOAP(context.Background(), &badEP, upnpigd.ActionGetExternalIPAddress, ""); !errors.Is(err, upnpigd.ErrServiceTypeNotAllowed) {
		t.Fatalf("unsupported service type err = %v, want ErrServiceTypeNotAllowed", err)
	}

	loc.SetServiceType("urn:schemas-upnp-org:service:Layer3Forwarding:1")
	if _, err := client.LocateGateway(context.Background()); !errors.Is(err, upnpigd.ErrServiceTypeNotAllowed) {
		t.Fatalf("Locate unsupported service type err = %v, want ErrServiceTypeNotAllowed", err)
	}

	if got := len(mock.Requests()); got != 0 {
		t.Fatalf("expected 0 requests sent to mock for rejected actions/services, got %d: %+v", got, mock.Requests())
	}
}

// TestGlobalSwitchSecondLineBlocksWritesWithZeroRequests 验证 M6b D6 第二道防线：
// 全局开关关闭时，写客户端在发包前即拒绝写操作，mock 收到的写请求数与总请求数均为 0。
func TestGlobalSwitchSecondLineBlocksWritesWithZeroRequests(t *testing.T) {
	mock := igdmock.New(igdmock.Config{WANIPv4: "203.0.113.10"})
	defer mock.Close()
	loc := mock.Locator("192.168.1.10", "192.168.1.1")
	enabled := &atomic.Bool{} // 默认 false
	client := newTestClient(mock, loc, enabled, 8090, -1)

	_, err := client.AddMapping(context.Background(), adapter.PortMappingAddRequest{
		ExternalPort:  8443,
		InternalPort:  8443,
		LeaseDuration: 3600,
		Description:   "ohmynet:exp_test_1",
	})
	if !errors.Is(err, upnpigd.ErrPortMappingDisabled) {
		t.Fatalf("AddMapping when disabled err = %v, want ErrPortMappingDisabled", err)
	}

	if err := client.DeleteMapping(context.Background(), 8443); !errors.Is(err, upnpigd.ErrPortMappingDisabled) {
		t.Fatalf("DeleteMapping when disabled err = %v, want ErrPortMappingDisabled", err)
	}

	ep, err := client.LocateGateway(context.Background())
	if err != nil {
		t.Fatalf("Locate: %v", err)
	}
	if _, err := client.CallSOAP(context.Background(), ep, upnpigd.ActionAddPortMapping, ""); !errors.Is(err, upnpigd.ErrPortMappingDisabled) {
		t.Fatalf("CallSOAP write when disabled err = %v, want ErrPortMappingDisabled", err)
	}

	if got := mock.WriteRequestCount(); got != 0 {
		t.Fatalf("expected 0 write requests when disabled, got %d", got)
	}
	if got := len(mock.Requests()); got != 0 {
		t.Fatalf("expected 0 total requests when disabled, got %d", got)
	}
}

// TestFixedParametersD3AndPortValidation 验证 M6b D3 / §7 #1：
// NewRemoteHost=""、NewProtocol="TCP"、NewInternalClient 强制取物理网卡 IPv4 源地址、
// 端口范围 1024–65535 且拒绝管理界面端口、描述必须以 ohmynet: 开头。
func TestFixedParametersD3AndPortValidation(t *testing.T) {
	mock := igdmock.New(igdmock.Config{WANIPv4: "203.0.113.10"})
	defer mock.Close()
	loc := mock.Locator("192.168.1.42", "192.168.1.1")
	enabled := &atomic.Bool{}
	enabled.Store(true)
	client := newTestClient(mock, loc, enabled, 8090, -1)

	// 非法端口与管理界面端口均应在发包前被拒绝。
	for _, badPort := range []int{0, 80, 443, 1023, 8090, 65536} {
		_, err := client.AddMapping(context.Background(), adapter.PortMappingAddRequest{
			ExternalPort:  badPort,
			InternalPort:  8443,
			LeaseDuration: 3600,
			Description:   "ohmynet:exp1",
		})
		if !errors.Is(err, upnpigd.ErrInvalidPort) {
			t.Fatalf("port %d: err = %v, want ErrInvalidPort", badPort, err)
		}
	}

	// 非 ohmynet: 前缀描述被拒绝。
	if _, err := client.AddMapping(context.Background(), adapter.PortMappingAddRequest{
		ExternalPort:  8443,
		InternalPort:  8443,
		LeaseDuration: 3600,
		Description:   "otherapp:1",
	}); err == nil {
		t.Fatal("expected error for non-ohmynet description")
	}
	if got := mock.WriteRequestCount(); got != 0 {
		t.Fatalf("expected 0 write requests on invalid params, got %d", got)
	}

	// 合法写入：验证请求里的固定参数。
	entry, err := client.AddMapping(context.Background(), adapter.PortMappingAddRequest{
		ExternalPort:  18443,
		InternalPort:  8443,
		LeaseDuration: 3600,
		Description:   "ohmynet:exp_abc",
	})
	if err != nil {
		t.Fatalf("AddMapping: %v", err)
	}
	if entry.InternalClient != "192.168.1.42" || entry.Protocol != "TCP" || entry.RemoteHost != "" || !entry.Enabled {
		t.Fatalf("unexpected returned entry: %+v", entry)
	}

	reqs := mock.Requests()
	if len(reqs) != 1 {
		t.Fatalf("expected 1 request, got %d", len(reqs))
	}
	r := reqs[0]
	if r.Action != upnpigd.ActionAddPortMapping || r.Protocol != "TCP" || r.InternalClient != "192.168.1.42" ||
		r.ExternalPort != 18443 || r.InternalPort != 8443 || r.LeaseDuration != 3600 || r.Description != "ohmynet:exp_abc" {
		t.Fatalf("unexpected recorded SOAP request: %+v", r)
	}

	// GetMapping 与 ListMappings 回读验证。
	gotEntry, err := client.GetMapping(context.Background(), 18443)
	if err != nil {
		t.Fatalf("GetMapping: %v", err)
	}
	if gotEntry.InternalClient != "192.168.1.42" || gotEntry.Description != "ohmynet:exp_abc" || gotEntry.InternalPort != 8443 {
		t.Fatalf("GetMapping mismatch: %+v", gotEntry)
	}

	list, err := client.ListMappings(context.Background(), 128)
	if err != nil {
		t.Fatalf("ListMappings: %v", err)
	}
	if len(list) != 1 || list[0].ExternalPort != 18443 {
		t.Fatalf("ListMappings mismatch: %+v", list)
	}

	// DeleteMapping 成功删除；再次删除返回 714 但仍视为成功（D8 / §3 #3）。
	if err := client.DeleteMapping(context.Background(), 18443); err != nil {
		t.Fatalf("DeleteMapping first: %v", err)
	}
	if err := client.DeleteMapping(context.Background(), 18443); err != nil {
		t.Fatalf("DeleteMapping second (714 should succeed): %v", err)
	}
	if _, err := client.GetMapping(context.Background(), 18443); !errors.Is(err, upnpigd.ErrMappingNotFound) {
		t.Fatalf("GetMapping after delete err = %v, want ErrMappingNotFound", err)
	}
}

// TestSOAPFaultCodeMappingAndNoRawHTMLOrXML 验证 M6b §3 #3 / §7 #1：
// 718 / 724 / 725 / 714 / 606 / 401 / 501 错误码映射准确，且错误信息绝不含原始 HTML/XML。
func TestSOAPFaultCodeMappingAndNoRawHTMLOrXML(t *testing.T) {
	cases := []struct {
		name           string
		faultCode      int
		wantErr        error
		wantReasonCode string
	}{
		{name: "718 conflict", faultCode: 718, wantErr: upnpigd.ErrPortMappingConflict, wantReasonCode: "port_mapping_conflict"},
		{name: "724 same port", faultCode: 724, wantErr: upnpigd.ErrSamePortRequired, wantReasonCode: "same_port_required"},
		{name: "725 permanent only", faultCode: 725, wantErr: upnpigd.ErrOnlyPermanentLeases},
		{name: "606 unauthorized", faultCode: 606, wantErr: upnpigd.ErrRouterDenied, wantReasonCode: "router_denied"},
		{name: "401 invalid action", faultCode: 401, wantErr: upnpigd.ErrRouterDenied, wantReasonCode: "router_denied"},
		{name: "501 action failed", faultCode: 501, wantErr: upnpigd.ErrRouterDenied, wantReasonCode: "router_denied"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mock := igdmock.New(igdmock.Config{WANIPv4: "203.0.113.10"})
			defer mock.Close()
			mock.SetActionFault(upnpigd.ActionAddPortMapping, tc.faultCode)
			enabled := &atomic.Bool{}
			enabled.Store(true)
			client := newTestClient(mock, mock.Locator("192.168.1.10", "192.168.1.1"), enabled, 8090, -1)

			_, err := client.AddMapping(context.Background(), adapter.PortMappingAddRequest{
				ExternalPort:  18443,
				InternalPort:  8443,
				LeaseDuration: 3600,
				Description:   "ohmynet:exp_fault",
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			var faultErr *upnpigd.SOAPFaultError
			if !errors.As(err, &faultErr) {
				t.Fatalf("expected *SOAPFaultError, got %T", err)
			}
			if faultErr.Code != tc.faultCode {
				t.Fatalf("fault code = %d, want %d", faultErr.Code, tc.faultCode)
			}
			if tc.wantReasonCode != "" && faultErr.ReasonCode != tc.wantReasonCode {
				t.Fatalf("reason code = %q, want %q", faultErr.ReasonCode, tc.wantReasonCode)
			}
			if strings.ContainsAny(err.Error(), "<>") || strings.Contains(err.Error(), "Envelope") {
				t.Fatalf("fault error must not expose raw XML/HTML: %q", err.Error())
			}
		})
	}
}

// TestRedirectRejectedAndResponseSizeLimitAndTimeout 验证 M6b §7 #1：
// 禁止重定向、响应体超过 64 KiB 上限报错、超时返回错误，并验证 D13 同 IGD 串行最小间隔。
func TestRedirectRejectedAndResponseSizeLimitAndTimeout(t *testing.T) {
	mock := igdmock.New(igdmock.Config{WANIPv4: "203.0.113.10"})
	defer mock.Close()
	enabled := &atomic.Bool{}
	enabled.Store(true)
	loc := mock.Locator("192.168.1.10", "192.168.1.1")
	client := upnpigd.NewClient(upnpigd.ClientConfig{
		NetMgr:             netx.NewManager(netx.Config{}),
		Locator:            loc,
		EnabledCheck:       enabled.Load,
		MinRequestInterval: -1,
		Timeout:            150 * time.Millisecond,
		MaxResponseBytes:   64 * 1024,
	})

	// 1. 禁止重定向
	mock.SetActionRedirect(upnpigd.ActionGetExternalIPAddress, "http://127.0.0.1:9999/evil")
	if _, err := client.GetExternalIPv4(context.Background()); !errors.Is(err, upnpigd.ErrRedirectNotAllowed) {
		t.Fatalf("redirect err = %v, want ErrRedirectNotAllowed", err)
	}
	mock.SetActionRedirect(upnpigd.ActionGetExternalIPAddress, "")

	// 2. 响应体超过 64 KiB 上限
	mock.SetActionOversizeResponse(upnpigd.ActionGetExternalIPAddress, 80*1024)
	if _, err := client.GetExternalIPv4(context.Background()); !errors.Is(err, upnpigd.ErrResponseTooLarge) {
		t.Fatalf("oversize err = %v, want ErrResponseTooLarge", err)
	}
	mock.SetActionOversizeResponse(upnpigd.ActionGetExternalIPAddress, 0)

	// 3. 超时控制
	mock.SetActionDelay(upnpigd.ActionGetExternalIPAddress, 400*time.Millisecond)
	if _, err := client.GetExternalIPv4(context.Background()); err == nil {
		t.Fatal("expected timeout error on delayed SOAP response")
	}
	mock.SetActionDelay(upnpigd.ActionGetExternalIPAddress, 0)

	// 4. D13 同 IGD 串行与 200ms 最小间隔 + SOAP Call Hook 观测
	var hookMu sync.Mutex
	var hooked []upnpigd.SOAPCallRecord
	serialClient := upnpigd.NewClient(upnpigd.ClientConfig{
		NetMgr:             netx.NewManager(netx.Config{}),
		Locator:            loc,
		EnabledCheck:       enabled.Load,
		MinRequestInterval: 200 * time.Millisecond,
		Timeout:            2 * time.Second,
	})
	serialClient.SetSOAPCallHook(func(rec upnpigd.SOAPCallRecord) {
		hookMu.Lock()
		hooked = append(hooked, rec)
		hookMu.Unlock()
	})
	start := time.Now()
	if _, err := serialClient.GetExternalIPv4(context.Background()); err != nil {
		t.Fatalf("first GetExternalIPv4: %v", err)
	}
	if _, err := serialClient.GetExternalIPv4(context.Background()); err != nil {
		t.Fatalf("second GetExternalIPv4: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 180*time.Millisecond {
		t.Fatalf("expected >= ~200ms serial spacing between SOAP calls to same IGD, got %v", elapsed)
	}
	hookMu.Lock()
	if len(hooked) != 2 || hooked[0].Action != upnpigd.ActionGetExternalIPAddress || hooked[0].IsWrite {
		t.Fatalf("unexpected SOAP hook records: %+v", hooked)
	}
	hookMu.Unlock()
}

// TestListMappingsStopsAtMax128Entries 验证 M6b D13：遍历 GetGenericPortMappingEntry 最多 128 条。
func TestListMappingsStopsAtMax128Entries(t *testing.T) {
	mock := igdmock.New(igdmock.Config{WANIPv4: "203.0.113.10"})
	defer mock.Close()
	for i := 0; i < 140; i++ {
		mock.SeedMapping(adapter.PortMappingEntry{
			ExternalPort:   10000 + i,
			Protocol:       "TCP",
			InternalPort:   8443,
			InternalClient: "192.168.1.10",
			Enabled:        true,
			Description:    "ohmynet:bulk",
			LeaseDuration:  3600,
		})
	}
	enabled := &atomic.Bool{}
	enabled.Store(true)
	client := newTestClient(mock, mock.Locator("192.168.1.10", "192.168.1.1"), enabled, 8090, -1)

	entries, err := client.ListMappings(context.Background(), 500)
	if err != nil {
		t.Fatalf("ListMappings: %v", err)
	}
	if len(entries) != upnpigd.MaxGenericScanEntries {
		t.Fatalf("expected capped at %d entries, got %d", upnpigd.MaxGenericScanEntries, len(entries))
	}
	if got := mock.ActionCount(upnpigd.ActionGetGenericPortMappingEntry); got != upnpigd.MaxGenericScanEntries {
		t.Fatalf("expected %d GetGenericPortMappingEntry calls, got %d", upnpigd.MaxGenericScanEntries, got)
	}
}
