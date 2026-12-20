package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type captureAuditRecorder struct {
	events []audit.Event
}

func (c *captureAuditRecorder) Record(_ context.Context, ev audit.Event) error {
	c.events = append(c.events, ev)
	return nil
}

func TestMarkSyncFailureRedactsCredentialsInLastErrorAndAudit(t *testing.T) {
	t.Parallel()
	app := pbtest.NewApp(t)
	aud := &captureAuditRecorder{}
	svc := &Service{
		app:   app,
		audit: aud,
		now:   func() time.Time { return time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC) },
	}

	provCol, err := app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	if err != nil {
		t.Fatal(err)
	}
	provRec := core.NewRecord(provCol)
	provRec.Set("name", "p1")
	provRec.Set("type", "fake")
	if err := app.Save(provRec); err != nil {
		t.Fatal(err)
	}

	srcCol, err := app.FindCollectionByNameOrId(collections.CollectionIPSources)
	if err != nil {
		t.Fatal(err)
	}
	srcRec := core.NewRecord(srcCol)
	srcRec.Set("name", "s1")
	srcRec.Set("kind", "interface")
	srcRec.Set("family", 6)
	srcRec.Set("params", `{"interface":"eth0"}`)
	if err := app.Save(srcRec); err != nil {
		t.Fatal(err)
	}

	recCol, err := app.FindCollectionByNameOrId(collections.CollectionDNSRecords)
	if err != nil {
		t.Fatal(err)
	}
	rec := core.NewRecord(recCol)
	rec.Set("provider", provRec.Id)
	rec.Set("zone", "example.com")
	rec.Set("name", "sync-redact")
	rec.Set("type", "AAAA")
	rec.Set("source", srcRec.Id)
	rec.Set("ttl", 300)
	rec.Set("enabled", true)
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}

	const (
		probePass  = "DDNS_SYNC_PW_11223"
		probeToken = "DDNS_SYNC_TOK_44556"
	)
	syncErr := errors.New("provider error https://user:" + probePass + "@dns.example.com/zones?token=" + probeToken)
	svc.markSyncFailure(context.Background(), rec, "system:ddns", "127.0.0.1", syncErr)

	saved, err := app.FindRecordById(collections.CollectionDNSRecords, rec.Id)
	if err != nil {
		t.Fatal(err)
	}
	lastErr := saved.GetString("last_error")
	if !strings.Contains(lastErr, "«redacted:") {
		t.Fatalf("expected last_error to contain redacted marker, got: %s", lastErr)
	}
	for _, secretVal := range []string{probePass, probeToken} {
		if strings.Contains(lastErr, secretVal) {
			t.Fatalf("dns_records.last_error leaked credential %q: %s", secretVal, lastErr)
		}
	}

	if len(aud.events) != 1 {
		t.Fatalf("expected 1 audit event, got %d", len(aud.events))
	}
	detailRaw, _ := json.Marshal(aud.events[0].Detail)
	detailStr := string(detailRaw)
	for _, secretVal := range []string{probePass, probeToken} {
		if strings.Contains(detailStr, secretVal) {
			t.Fatalf("audit detail leaked credential %q: %s", secretVal, detailStr)
		}
	}
}
