package device_test

import (
	"context"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/device"
)

// 审阅探针：用户把 OUI 填的 vendor 清空（编辑行为）后，下一轮发现又写回 OUI 结果（§3.2「由用户编辑过就不覆盖」）。
func TestReviewUserClearedVendorIsRefilledByOUI(t *testing.T) {
	env := setupDeviceTestEnv(t)
	ctx := context.Background()
	env.svc.SetOUILookup(func(string) string { return "Wrong OUI Vendor" })
	d, err := env.svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{Name: "TV", MAC: "00:00:5e:00:53:01"})
	if err != nil {
		t.Fatal(err)
	}
	empty := ""
	if _, err := env.svc.Update(ctx, "admin1", "192.0.2.1", d.ID, device.UpdateInput{Vendor: &empty}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	if _, err := env.svc.ApplyObservations(ctx, []device.ObservationInput{{MAC: "00:00:5e:00:53:01", IP: "192.168.1.9", Source: device.ObsSourceNeighbor, ObservedAt: t0}}, device.MergeOptions{Now: t0}); err != nil {
		t.Fatal(err)
	}
	got, _ := env.svc.Get(ctx, d.ID)
	if got.Vendor != "" {
		t.Fatalf("user-cleared vendor overwritten by OUI: vendor=%q vendor_source=%q", got.Vendor, got.VendorSource)
	}
}
