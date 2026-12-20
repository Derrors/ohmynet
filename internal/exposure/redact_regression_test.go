package exposure_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/exposure"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type failingCompensateModule struct {
	reconcile.StepApplier
	err error
}

func (m *failingCompensateModule) ApplyChange(context.Context, reconcile.Change) error {
	return m.err
}

func TestStartupRecoveryCompensationFailureRedactsCredentials(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "comp-redact-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "comp-redact-frp", "tok-comp-redact", true)
	svc, err := env.expSvc.CreateService(ctx, "admin", "127.0.0.1", exposure.ServiceInput{
		Name: "comp-redact-svc", Scheme: "http", Host: "192.168.1.92", Port: 8080,
	})
	if err != nil {
		t.Fatal(err)
	}
	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "comp-redact.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}

	prev, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	var ingressChange *reconcile.Change
	for i := range prev.Plan.Changes {
		if prev.Plan.Changes[i].Module == "ingress" {
			c := prev.Plan.Changes[i]
			ingressChange = &c
			break
		}
	}
	if ingressChange == nil {
		t.Fatalf("expected ingress change in plan: %+v", prev.Plan.Changes)
	}
	if err := env.ingressMod.ApplyChange(ctx, *ingressChange); err != nil {
		t.Fatalf("seed partial ingress change: %v", err)
	}

	jobCol, err := env.app.FindCollectionByNameOrId(collections.CollectionExposureJobs)
	if err != nil {
		t.Fatal(err)
	}
	crashJob := core.NewRecord(jobCol)
	crashJob.Set("exposure", exp.ID)
	crashJob.Set("plan_id", prev.PlanID)
	crashJob.Set("action", exposure.PlanActionApply)
	crashJob.Set("status", exposure.JobStatusRunning)
	crashJob.Set("started_at", env.nowFn().UTC().Format(time.RFC3339))
	if err := env.app.Save(crashJob); err != nil {
		t.Fatal(err)
	}
	expRec, err := env.app.FindRecordById(collections.CollectionExposures, exp.ID)
	if err != nil {
		t.Fatal(err)
	}
	expRec.Set("status", exposure.StatusApplying)
	if err := env.app.Save(expRec); err != nil {
		t.Fatal(err)
	}

	const (
		probePass   = "EXP_COMP_PW_77889"
		probeToken  = "EXP_COMP_TOK_99001"
		probeBearer = "EXP_COMP_BEARER_XYZ987654321"
	)
	origIngress := env.ingressMod.inner
	env.ingressMod.inner = &failingCompensateModule{
		StepApplier: origIngress,
		err: errors.New("upstream teardown failed at https://ops:" + probePass +
			"@downstream.example.com/reset?token=" + probeToken + " auth=Bearer " + probeBearer),
	}
	t.Cleanup(func() { env.ingressMod.inner = origIngress })

	env.expSvc.Start(ctx)
	if err := env.expSvc.WaitStartupRecovery(ctx); err != nil {
		t.Fatalf("WaitStartupRecovery: %v", err)
	}
	env.expSvc.Stop()

	secrets := []string{probePass, probeToken, probeBearer}

	gotExp, err := env.expSvc.GetExposure(ctx, exp.ID)
	if err != nil {
		t.Fatalf("GetExposure: %v", err)
	}
	if !strings.Contains(gotExp.LastError, "«redacted:") {
		t.Fatalf("expected exposure last_error to contain redacted marker, got: %s", gotExp.LastError)
	}
	for _, s := range secrets {
		if strings.Contains(gotExp.LastError, s) {
			t.Fatalf("exposure last_error leaked %q: %s", s, gotExp.LastError)
		}
	}

	gotJob, err := env.expSvc.GetJob(crashJob.Id)
	if err != nil {
		t.Fatalf("GetJob: %v", err)
	}
	if gotJob.Result == nil || len(gotJob.Result.ManualActions) == 0 {
		t.Fatalf("expected failed startup recovery job to record ManualActions, got %+v", gotJob)
	}
	foundCompReason := false
	for _, ma := range gotJob.Result.ManualActions {
		if ma.Code == "exposure.interrupted_compensation_failed" {
			foundCompReason = true
			if !strings.Contains(ma.Reason, "«redacted:") {
				t.Fatalf("expected ManualAction.Reason to contain redacted marker, got: %s", ma.Reason)
			}
		}
		for _, s := range secrets {
			if strings.Contains(ma.Reason, s) {
				t.Fatalf("ManualAction.Reason leaked %q: %s", s, ma.Reason)
			}
		}
	}
	if !foundCompReason {
		t.Fatalf("expected ManualAction with code exposure.interrupted_compensation_failed, got %+v", gotJob.Result.ManualActions)
	}
	for _, s := range secrets {
		if strings.Contains(gotJob.Error, s) {
			t.Fatalf("job error leaked %q: %s", s, gotJob.Error)
		}
	}

	audits, err := env.auditSvc.Query(ctx, audit.QueryFilter{Action: "exposure.startup_recover"})
	if err != nil || audits.TotalItems == 0 {
		t.Fatalf("expected exposure.startup_recover audit event, got %d (err=%v)", audits.TotalItems, err)
	}
	detailRaw, _ := json.Marshal(audits.Items[0].Detail)
	detailStr := string(detailRaw)
	for _, s := range secrets {
		if strings.Contains(detailStr, s) {
			t.Fatalf("audit detail leaked %q: %s", s, detailStr)
		}
	}
}
