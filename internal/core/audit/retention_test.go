package audit_test

import (
	"context"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
)

func TestAuditPruneOldLogs(t *testing.T) {
	t.Parallel()
	app := pbtest.NewApp(t)
	ctx := context.Background()

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	svc := audit.NewService(app, nil)
	svc.SetClock(func() time.Time { return now })

	events := []audit.Event{
		{Time: now.AddDate(0, 0, -120), Actor: "admin", Action: "old.expired", Result: audit.ResultOK},
		{Time: now.AddDate(0, 0, -91), Actor: "admin", Action: "old.expired", Result: audit.ResultOK},
		{Time: now.AddDate(0, 0, -89), Actor: "admin", Action: "recent.kept", Result: audit.ResultOK},
		{Time: now.Add(-1 * time.Hour), Actor: "admin", Action: "recent.kept", Result: audit.ResultOK},
	}
	for _, ev := range events {
		if err := svc.Record(ctx, ev); err != nil {
			t.Fatalf("record audit event: %v", err)
		}
	}

	deleted, err := svc.PruneOldLogs(ctx, audit.DefaultRetentionDays)
	if err != nil {
		t.Fatalf("prune old logs: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("expected 2 expired logs deleted, got %d", deleted)
	}

	page, err := svc.Query(ctx, audit.QueryFilter{Page: 1, PerPage: 20})
	if err != nil {
		t.Fatalf("query remaining logs: %v", err)
	}
	if page.TotalItems != 2 {
		t.Fatalf("expected 2 remaining logs, got %d", page.TotalItems)
	}
	for _, item := range page.Items {
		if item.Action != "recent.kept" {
			t.Fatalf("unexpected remaining action %q", item.Action)
		}
	}
}
