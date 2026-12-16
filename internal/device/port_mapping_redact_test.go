package device

import (
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/migrations"
)

func TestPortMappingErrorRedactsCredentials(t *testing.T) {
	const (
		probePass  = "UPNP_ERR_PW_12121"
		probeToken = "UPNP_ERR_TOK_34343"
	)
	fault := &upnpigd.SOAPFaultError{
		Action:     "AddPortMapping",
		Code:       718,
		ReasonCode: ReasonPortMappingConflict,
		ShortDesc:  "conflict https://router:" + probePass + "@192.168.1.1:5000/ctl?token=" + probeToken,
	}
	wrapped := wrapUPnPError(fault)
	for _, s := range []string{probePass, probeToken} {
		if strings.Contains(wrapped.Error(), s) {
			t.Fatalf("wrapUPnPError leaked %q: %s", s, wrapped.Error())
		}
	}

	app := pbtest.NewApp(t)
	svc := &Service{app: app}
	ep := &upnpigd.GatewayEndpoint{
		ControlURL: "http://192.168.1.1:5000/ctl/IPConn",
	}
	entry := adapter.PortMappingEntry{
		ExternalPort:   8443,
		Protocol:       upnpigd.ProtocolTCP,
		InternalClient: "192.168.1.10",
		InternalPort:   8443,
		Description:    "ohmynet:test",
	}
	rawErr := "router failed https://admin:" + probePass + "@192.168.1.1/upnp?token=" + probeToken
	if err := svc.upsertPortMappingRecord("exposure:test", ep, &entry, 3600, PortMappingStatusDegraded, time.Now().UTC(), rawErr); err != nil {
		t.Fatalf("upsertPortMappingRecord: %v", err)
	}
	recs, err := app.FindAllRecords(migrations.CollectionPortMappings)
	if err != nil || len(recs) != 1 {
		t.Fatalf("expected 1 port mapping record, got %d (err=%v)", len(recs), err)
	}
	lastErr := recs[0].GetString("last_error")
	if !strings.Contains(lastErr, "«redacted:") {
		t.Fatalf("expected redacted marker in port_mappings.last_error, got: %s", lastErr)
	}
	for _, s := range []string{probePass, probeToken} {
		if strings.Contains(lastErr, s) {
			t.Fatalf("port_mappings.last_error leaked %q: %s", s, lastErr)
		}
	}
}
