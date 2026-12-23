package device_test

import (
	"context"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/device"

	"ganigeorgiev.com/pocketbase/dbx"
)

// TestApplyObservationsThrottlesPureLastSeenWrites 验证：
//  1. 仅 last_seen 推进（60s 后无实质属性或 IP 变更）时跳过 devices 与 device_observations 冗余写盘；
//  2. 实质属性变更（如主机名补充）或新 IP 出现时立即写盘并顺带刷新 last_seen；
//  3. 超过 DefaultLastSeenPersistInterval（5 分钟）后正常落盘刷新 last_seen。
func TestApplyObservationsThrottlesPureLastSeenWrites(t *testing.T) {
	t.Parallel()
	env := setupDeviceTestEnv(t)
	ctx := context.Background()

	t0 := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	env.setNow(t0)

	obs := func(at time.Time, source, hostname string) []device.ObservationInput {
		return []device.ObservationInput{{
			MAC:        "02:00:00:11:22:33",
			IP:         "192.168.1.50",
			Source:     source,
			Hostname:   hostname,
			Interface:  "eth0",
			ObservedAt: at,
		}}
	}

	// 第 1 轮：新建设备与观测记录。
	res1, err := env.svc.ApplyObservations(ctx, obs(t0, device.ObsSourceNeighbor, ""), device.MergeOptions{Now: t0})
	if err != nil {
		t.Fatalf("round 1 apply: %v", err)
	}
	if res1.CreatedDevices != 1 {
		t.Fatalf("expected 1 created device, got %+v", res1)
	}

	var devBeforeUpdated, obsBeforeUpdated string
	devCol, _ := env.app.FindCollectionByNameOrId(collections.CollectionDevices)
	obsCol, _ := env.app.FindCollectionByNameOrId(collections.CollectionDeviceObservations)
	readTimestamps := func(source string) (devUpd, devLast, obsUpd, obsLast string) {
		var devs []*struct {
			Updated  string `db:"updated"`
			LastSeen string `db:"last_seen"`
		}
		if err := env.app.DB().Select("updated", "last_seen").From(devCol.Name).All(&devs); err != nil || len(devs) != 1 {
			t.Fatalf("read device row: len=%d err=%v", len(devs), err)
		}
		var obsRows []*struct {
			Updated  string `db:"updated"`
			LastSeen string `db:"last_seen"`
		}
		if err := env.app.DB().Select("updated", "last_seen").From(obsCol.Name).AndWhere(
			dbx.HashExp{"source": source},
		).All(&obsRows); err != nil || len(obsRows) != 1 {
			t.Fatalf("read obs row (%s): len=%d err=%v", source, len(obsRows), err)
		}
		return devs[0].Updated, devs[0].LastSeen, obsRows[0].Updated, obsRows[0].LastSeen
	}

	var devLast1, obsLast1 string
	devBeforeUpdated, devLast1, obsBeforeUpdated, obsLast1 = readTimestamps(device.ObsSourceNeighbor)

	// 第 2 轮：60 秒后完全相同观测，仅 last_seen 推进（< 5 分钟节流窗）-> 不得触发冗余写盘。
	t1 := t0.Add(60 * time.Second)
	env.setNow(t1)
	res2, err := env.svc.ApplyObservations(ctx, obs(t1, device.ObsSourceNeighbor, ""), device.MergeOptions{Now: t1})
	if err != nil {
		t.Fatalf("round 2 apply: %v", err)
	}
	if res2.UpdatedDevices != 0 {
		t.Fatalf("expected 0 updated devices within throttle window, got %+v", res2)
	}
	devUpd2, devLast2, obsUpd2, obsLast2 := readTimestamps(device.ObsSourceNeighbor)
	if devUpd2 != devBeforeUpdated || devLast2 != devLast1 {
		t.Fatalf("device should not be rewritten within 60s throttle window: before=(%s,%s) after=(%s,%s)", devBeforeUpdated, devLast1, devUpd2, devLast2)
	}
	if obsUpd2 != obsBeforeUpdated || obsLast2 != obsLast1 {
		t.Fatalf("observation should not be rewritten within 60s throttle window: before=(%s,%s) after=(%s,%s)", obsBeforeUpdated, obsLast1, obsUpd2, obsLast2)
	}

	// 第 3 轮：2 分钟后 mDNS 补充主机名（实质变更）-> 必须立即写盘，且顺带刷新设备 last_seen。
	t2 := t0.Add(2 * time.Minute)
	env.setNow(t2)
	res3, err := env.svc.ApplyObservations(ctx, obs(t2, device.ObsSourceMDNS, "nas-box"), device.MergeOptions{Now: t2})
	if err != nil {
		t.Fatalf("round 3 apply: %v", err)
	}
	if res3.UpdatedDevices != 1 {
		t.Fatalf("expected immediate device update on hostname change, got %+v", res3)
	}
	_, devLast3, _, _ := readTimestamps(device.ObsSourceNeighbor)
	if devLast3 == devLast1 {
		t.Fatalf("expected device last_seen refreshed alongside hostname update: dev=%s", devLast3)
	}

	// 第 4 轮：距 t2 满 5 分钟，neighbor 仅 last_seen 推进 -> 达到节流窗，应正常落盘刷新设备与观测记录。
	t3 := t2.Add(device.DefaultLastSeenPersistInterval)
	env.setNow(t3)
	res4, err := env.svc.ApplyObservations(ctx, obs(t3, device.ObsSourceNeighbor, ""), device.MergeOptions{Now: t3})
	if err != nil {
		t.Fatalf("round 4 apply: %v", err)
	}
	if res4.UpdatedDevices != 1 {
		t.Fatalf("expected device update after throttle window elapsed, got %+v", res4)
	}
	_, devLast4, _, obsLast4 := readTimestamps(device.ObsSourceNeighbor)
	if devLast4 == devLast3 || obsLast4 == obsLast1 {
		t.Fatalf("expected last_seen refreshed after 5m: dev=%s (was %s) obs=%s (was %s)", devLast4, devLast3, obsLast4, obsLast1)
	}
}
