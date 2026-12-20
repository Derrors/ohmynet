package ddns_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
)

func TestApplyLocalPersistFailureRedactsCredentialsInManualActionAndAudit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupDDNSTestEnv(t, true, "")

	prov, err := env.ddnsSvc.CreateProvider(ctx, env.adminID, "", ddns.ProviderInput{Name: "p-redact", Type: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	src, err := env.ddnsSvc.CreateIPSource(ctx, env.adminID, "", ddns.IPSourceInput{
		Name:   "v6-redact",
		Kind:   ipsource.KindInterface,
		Family: 6,
		Params: json.RawMessage(`{"interface":"eth0"}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	prev, err := env.ddnsSvc.PreviewCreatePlan(ctx, env.adminID, ddns.RecordDraft{
		Provider: prov.ID,
		Zone:     "example.com",
		Name:     "redact-check",
		Type:     "AAAA",
		Source:   src.ID,
		TTL:      300,
	})
	if err != nil {
		t.Fatal(err)
	}

	const (
		probePass  = "DDNS_PERSIST_PW_98765"
		probeToken = "DDNS_PERSIST_TOK_54321"
	)
	env.ddnsSvc.SetLocalPersistHook(func(string) error {
		return errors.New("sqlite hook error contacting https://admin:" + probePass + "@api.example.com/sync?token=" + probeToken)
	})
	defer env.ddnsSvc.SetLocalPersistHook(nil)

	resp, applyErr := env.ddnsSvc.ApplyPlan(ctx, env.adminID, "192.0.2.1", prev.PlanID)
	if applyErr == nil || resp == nil || !resp.LocalPersistFailed || len(resp.ManualActions) == 0 {
		t.Fatalf("expected LocalPersistFailed with ManualActions, got resp=%+v err=%v", resp, applyErr)
	}

	reason := resp.ManualActions[0].Reason
	if !strings.Contains(reason, "«redacted:") {
		t.Fatalf("expected ManualAction.Reason to contain redacted marker, got: %s", reason)
	}
	for _, secretVal := range []string{probePass, probeToken} {
		if strings.Contains(reason, secretVal) {
			t.Fatalf("ManualAction.Reason leaked credential %q: %s", secretVal, reason)
		}
	}

	audits, err := env.auditSvc.Query(ctx, audit.QueryFilter{Action: "ddns.apply.local_persist_failed"})
	if err != nil || audits.TotalItems != 1 {
		t.Fatalf("expected 1 local_persist_failed audit log, got %d (err=%v)", audits.TotalItems, err)
	}
	detailRaw, err := json.Marshal(audits.Items[0].Detail)
	if err != nil {
		t.Fatalf("marshal audit detail: %v", err)
	}
	detailStr := string(detailRaw)
	for _, secretVal := range []string{probePass, probeToken} {
		if strings.Contains(detailStr, secretVal) {
			t.Fatalf("audit detail leaked credential %q: %s", secretVal, detailStr)
		}
	}
}
