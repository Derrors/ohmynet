package notify_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/notify"
)

type recordingAudit struct {
	events []audit.Event
}

func (r *recordingAudit) Record(_ context.Context, ev audit.Event) error {
	r.events = append(r.events, ev)
	return nil
}

func TestAuditLogNotifierRecordsLogAndAudit(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	rec := &recordingAudit{}

	n := notify.NewAuditLogNotifier(rec, logger)
	if err := n.Notify(context.Background(), notify.Event{
		Module:     "device",
		Event:      "ont_optical_low",
		Severity:   notify.SeverityWarn,
		TargetID:   "dev-ont-1",
		TargetName: "Main ONT",
		Title:      "ONT optical power low",
		Message:    "Rx power -28.5 dBm below -27.0 dBm",
		Detail:     map[string]any{"rx_power_dbm": -28.5},
		OccurredAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("Notify: %v", err)
	}

	if len(rec.events) != 1 {
		t.Fatalf("expected 1 audit event, got %d", len(rec.events))
	}
	ev := rec.events[0]
	if ev.Action != "device.notification.ont_optical_low" || ev.Target != "dev-ont-1" || ev.Actor != "system:device" {
		t.Fatalf("unexpected audit event: %+v", ev)
	}
	if !strings.Contains(buf.String(), "ont_optical_low") || !strings.Contains(buf.String(), "dev-ont-1") {
		t.Fatalf("expected slog output to mention event and target, got %s", buf.String())
	}
}
