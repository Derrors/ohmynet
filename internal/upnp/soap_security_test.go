package upnp

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCallReadOnlySOAPRejectsInvalidServiceTypeWithoutSendingRequest(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cli := NewReadOnlyUPnPClient(nil, logger)

	badTypes := []string{
		"",
		"urn:evil:service:WANIPConnection:1",
		`urn:schemas-upnp-org:service:WANIPConnection:1"/><u:InjectedAction xmlns:u="x`,
		"urn:schemas-upnp-org:service:WANIPConnection:3",
		"urn:schemas-upnp-org:service:Layer3Forwarding:1",
	}
	for _, st := range badTypes {
		if _, err := cli.CallReadOnlySOAP(context.Background(), srv.Client(), srv.URL, st, ActionGetExternalIPAddress); err == nil {
			t.Errorf("expected CallReadOnlySOAP to reject serviceType %q", st)
		}
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("expected 0 HTTP requests sent for invalid service types, got %d", got)
	}
}

func TestParseIGDDescriptionRequiresExactSupportedServiceType(t *testing.T) {
	xmlEvil := []byte(`<?xml version="1.0"?>
<root><device>
  <friendlyName>FakeIGD</friendlyName>
  <serviceList><service>
    <serviceType>urn:evil.example:WANIPConnection:1</serviceType>
    <controlURL>/ctl</controlURL>
  </service></serviceList>
</device></root>`)

	desc, err := parseIGDDescription(xmlEvil)
	if err != nil {
		t.Fatalf("parseIGDDescription: %v", err)
	}
	if desc.ServiceType != "" || desc.ControlURL != "" {
		t.Fatalf("expected non-exact serviceType rejected, got %+v", desc)
	}

	xmlValid := []byte(`<?xml version="1.0"?>
<root><device>
  <friendlyName>ValidIGD</friendlyName>
  <serviceList><service>
    <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
    <controlURL>/ctl/wanip</controlURL>
  </service></serviceList>
</device></root>`)
	descOK, err := parseIGDDescription(xmlValid)
	if err != nil {
		t.Fatalf("parseIGDDescription valid: %v", err)
	}
	if descOK.ServiceType != "urn:schemas-upnp-org:service:WANIPConnection:2" || descOK.ControlURL != "/ctl/wanip" {
		t.Fatalf("unexpected valid desc: %+v", descOK)
	}
}

func TestCallReadOnlySOAPLogsAtDebugNotInfo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>198.51.100.1</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`))
	}))
	defer srv.Close()

	var infoBuf bytes.Buffer
	infoLogger := slog.New(slog.NewTextHandler(&infoBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cli := NewReadOnlyUPnPClient(nil, infoLogger)

	if _, err := cli.CallReadOnlySOAP(context.Background(), srv.Client(), srv.URL, "urn:schemas-upnp-org:service:WANIPConnection:1", ActionGetExternalIPAddress); err != nil {
		t.Fatalf("CallReadOnlySOAP: %v", err)
	}
	if strings.Contains(infoBuf.String(), "upnp read-only soap call") {
		t.Fatalf("expected SOAP call log downgraded to Debug, got Info log: %s", infoBuf.String())
	}
}
