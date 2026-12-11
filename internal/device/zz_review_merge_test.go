package device_test

import (
	"context"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/device"
)

// 审阅探针：把待确认设备合并到已有 MAC 的设备后，下一轮发现是否又把源 MAC 重新建成待确认设备。
func TestReviewMergeIntoDeviceWithMACIsUndoneNextRound(t *testing.T) {
	env := setupDeviceTestEnv(t)
	ctx := context.Background()

	target, err := env.svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{
		Name: "My Phone",
		Kind: device.KindClient,
		MAC:  "00:00:5e:00:53:01",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	// 同一部手机换了随机 MAC 出现
	obs := []device.ObservationInput{{MAC: "02:00:00:00:00:aa", IP: "192.168.1.50", Source: device.ObsSourceNeighbor, ObservedAt: t0}}
	if _, err := env.svc.ApplyObservations(ctx, obs, device.MergeOptions{Now: t0}); err != nil {
		t.Fatal(err)
	}
	list, _ := env.svc.List(ctx)
	var pendingID string
	for _, d := range list {
		if !d.Confirmed {
			pendingID = d.ID
		}
	}
	if pendingID == "" {
		t.Fatal("expected pending device")
	}

	if _, err := env.svc.MergeInto(ctx, "admin1", "192.0.2.1", pendingID, target.ID); err != nil {
		t.Fatalf("MergeInto: %v", err)
	}

	// 下一轮邻居表仍然看到这个随机 MAC
	t1 := t0.Add(time.Minute)
	obs[0].ObservedAt = t1
	res, err := env.svc.ApplyObservations(ctx, obs, device.MergeOptions{Now: t1})
	if err != nil {
		t.Fatal(err)
	}
	list, _ = env.svc.List(ctx)
	pending := 0
	for _, d := range list {
		if !d.Confirmed {
			pending++
		}
	}
	if res.CreatedDevices != 0 || pending != 0 {
		t.Fatalf("merge was undone: next round created=%d pending=%d (source MAC dropped by MergeInto, so it reappears as a new pending device)", res.CreatedDevices, pending)
	}
}

// 审阅探针：MergeInto 允许把已确认的手动设备当作源，删除后其手动 IP、名称、备注全部丢失（D1/D3）。
func TestReviewMergeIntoRejectsConfirmedSource(t *testing.T) {
	env := setupDeviceTestEnv(t)
	ctx := context.Background()

	src, err := env.svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{
		Name:  "NAS",
		Kind:  device.KindHost,
		IPs:   []string{"192.168.1.10"},
		Notes: "important",
	})
	if err != nil {
		t.Fatal(err)
	}
	dst, err := env.svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{
		Name: "Other",
		MAC:  "00:00:5e:00:53:02",
	})
	if err != nil {
		t.Fatal(err)
	}
	merged, err := env.svc.MergeInto(ctx, "admin1", "192.0.2.1", src.ID, dst.ID)
	if err == nil {
		t.Fatalf("MergeInto accepted a confirmed manual source; manual ips of source lost: target ips=%v, source deleted", merged.IPs)
	}
}
