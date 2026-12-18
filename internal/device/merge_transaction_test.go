package device_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestApplyObservationsMidRoundFailureRollsBackEntireRound 验证单轮合并中途写失败时
// 整轮原子回滚：既不残留前面已创建的新设备，也不残留观测记录，已有设备保持合并前状态。
func TestApplyObservationsMidRoundFailureRollsBackEntireRound(t *testing.T) {
	t.Parallel()

	t.Run("create failure rolls back earlier creates and observations", func(t *testing.T) {
		t.Parallel()
		env := setupDeviceTestEnv(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

		existing, err := env.svc.Create(ctx, "admin", "127.0.0.1", device.CreateInput{
			Name: "Existing Server",
			Kind: device.KindClient,
			MAC:  "02:00:00:00:44:01",
		})
		if err != nil {
			t.Fatalf("seed existing device: %v", err)
		}
		if _, err := env.svc.ApplyObservations(ctx, []device.ObservationInput{
			{
				MAC:        "02:00:00:00:44:01",
				IP:         "192.168.1.50",
				Source:     device.ObsSourceNeighbor,
				ObservedAt: now,
			},
		}, device.MergeOptions{Now: now}); err != nil {
			t.Fatalf("seed discovered IP: %v", err)
		}

		obsCol, err := env.app.FindCollectionByNameOrId(collections.CollectionDeviceObservations)
		if err != nil {
			t.Fatalf("find observations collection: %v", err)
		}
		var beforeObs []*core.Record
		if err := env.app.RecordQuery(obsCol).All(&beforeObs); err != nil {
			t.Fatalf("list observations before round: %v", err)
		}

		// 注入中途故障：本轮内第 2 次创建新设备时返回错误。
		var createCalls atomic.Int32
		env.app.OnRecordCreate(collections.CollectionDevices).BindFunc(func(e *core.RecordEvent) error {
			if createCalls.Add(1) == 2 {
				return errors.New("simulated mid-round device save failure")
			}
			return e.Next()
		})

		_, mergeErr := env.svc.ApplyObservations(ctx, []device.ObservationInput{
			{
				MAC:        "02:00:00:00:44:02",
				IP:         "192.168.1.50",
				Source:     device.ObsSourceNeighbor,
				ObservedAt: now.Add(time.Minute),
			},
			{
				MAC:        "02:00:00:00:44:03",
				IP:         "192.168.1.51",
				Source:     device.ObsSourceNeighbor,
				ObservedAt: now.Add(time.Minute),
			},
		}, device.MergeOptions{Now: now.Add(time.Minute)})
		if mergeErr == nil {
			t.Fatal("expected ApplyObservations to return mid-round failure")
		}

		allDevs, err := env.svc.List(ctx)
		if err != nil {
			t.Fatalf("list devices after rollback: %v", err)
		}
		if len(allDevs) != 1 || allDevs[0].ID != existing.ID {
			t.Fatalf("mid-round failure left partial merged devices: count=%d (%+v)", len(allDevs), allDevs)
		}
		if len(allDevs[0].DiscoveredIPs) != 1 || allDevs[0].DiscoveredIPs[0].IP != "192.168.1.50" {
			t.Fatalf("existing device discovered_ips were modified despite rollback: %+v", allDevs[0].DiscoveredIPs)
		}

		var afterObs []*core.Record
		if err := env.app.RecordQuery(obsCol).All(&afterObs); err != nil {
			t.Fatalf("list observations after rollback: %v", err)
		}
		if len(afterObs) != len(beforeObs) {
			t.Fatalf("mid-round failure left partial observations: before=%d after=%d", len(beforeObs), len(afterObs))
		}
	})

	t.Run("dirty update failure rolls back newly created device and observations", func(t *testing.T) {
		t.Parallel()
		env := setupDeviceTestEnv(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)

		existing, err := env.svc.Create(ctx, "admin", "127.0.0.1", device.CreateInput{
			Name: "Existing Node",
			Kind: device.KindClient,
			MAC:  "02:00:00:00:44:10",
		})
		if err != nil {
			t.Fatalf("seed existing device: %v", err)
		}
		if _, err := env.svc.ApplyObservations(ctx, []device.ObservationInput{
			{
				MAC:        "02:00:00:00:44:10",
				IP:         "192.168.1.60",
				Source:     device.ObsSourceNeighbor,
				ObservedAt: now,
			},
		}, device.MergeOptions{Now: now}); err != nil {
			t.Fatalf("seed discovered IP: %v", err)
		}

		obsCol, err := env.app.FindCollectionByNameOrId(collections.CollectionDeviceObservations)
		if err != nil {
			t.Fatalf("find observations collection: %v", err)
		}
		var beforeObs []*core.Record
		if err := env.app.RecordQuery(obsCol).All(&beforeObs); err != nil {
			t.Fatalf("list observations before round: %v", err)
		}

		// 在脏设备写回阶段注入失败（新设备与新观测已写入事务，但尚未提交）。
		env.app.OnRecordUpdate(collections.CollectionDevices).BindFunc(func(e *core.RecordEvent) error {
			if e.Record.Id == existing.ID {
				return errors.New("simulated dirty device update failure")
			}
			return e.Next()
		})

		_, mergeErr := env.svc.ApplyObservations(ctx, []device.ObservationInput{
			{
				MAC:        "02:00:00:00:44:11",
				IP:         "192.168.1.60",
				Source:     device.ObsSourceNeighbor,
				ObservedAt: now.Add(time.Minute),
			},
		}, device.MergeOptions{Now: now.Add(time.Minute)})
		if mergeErr == nil {
			t.Fatal("expected ApplyObservations to fail when dirty update fails")
		}

		allDevs, err := env.svc.List(ctx)
		if err != nil {
			t.Fatalf("list devices after rollback: %v", err)
		}
		if len(allDevs) != 1 || allDevs[0].ID != existing.ID {
			t.Fatalf("dirty update failure left partial created device: count=%d", len(allDevs))
		}
		if len(allDevs[0].DiscoveredIPs) != 1 || allDevs[0].DiscoveredIPs[0].IP != "192.168.1.60" {
			t.Fatalf("existing device discovered_ips should remain intact after rollback: %+v", allDevs[0].DiscoveredIPs)
		}

		var afterObs []*core.Record
		if err := env.app.RecordQuery(obsCol).All(&afterObs); err != nil {
			t.Fatalf("list observations after rollback: %v", err)
		}
		if len(afterObs) != len(beforeObs) {
			t.Fatalf("dirty update failure left partial observations: before=%d after=%d", len(beforeObs), len(afterObs))
		}
	})
}

// TestApplyObservationsCountsAndLogsUpsertErrorsAndDeduplicatesWithinRound 验证：
// 1. 观测 upsert 失败不被吞掉，正确计入 MergeResult.ObservationUpsertErrors 并在轮末输出汇总告警日志；
// 2. 同轮内相同 (mac, ip, source) 的重复观测在内存中聚合并只写一次库。
func TestApplyObservationsCountsAndLogsUpsertErrorsAndDeduplicatesWithinRound(t *testing.T) {
	t.Parallel()
	app := pbtest.NewApp(t)
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	svc, err := device.NewService(device.ServiceConfig{
		App:    app,
		Logger: logger,
		Clock:  func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	var obsCreates atomic.Int32
	app.OnRecordCreate(collections.CollectionDeviceObservations).BindFunc(func(e *core.RecordEvent) error {
		n := obsCreates.Add(1)
		if e.Record.GetString("mac") == "02:00:00:00:44:22" {
			return errors.New("simulated observation upsert failure")
		}
		_ = n
		return e.Next()
	})

	res, err := svc.ApplyObservations(context.Background(), []device.ObservationInput{
		// 两条相同 (mac, ip, source) 应在轮内聚合为单次 upsert。
		{
			MAC:        "02:00:00:00:44:21",
			IP:         "192.168.1.71",
			Source:     device.ObsSourceNeighbor,
			Detail:     map[string]any{"k1": "v1"},
			ObservedAt: now,
		},
		{
			MAC:        "02:00:00:00:44:21",
			IP:         "192.168.1.71",
			Source:     device.ObsSourceNeighbor,
			Detail:     map[string]any{"k2": "v2"},
			ObservedAt: now.Add(10 * time.Second),
		},
		// 该条观测触发 upsert 失败。
		{
			MAC:        "02:00:00:00:44:22",
			IP:         "192.168.1.72",
			Source:     device.ObsSourceNeighbor,
			ObservedAt: now,
		},
	}, device.MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("ApplyObservations failed unexpectedly: %v", err)
	}

	if got := obsCreates.Load(); got != 2 {
		t.Fatalf("expected 2 deduplicated observation upsert attempts (not 3), got %d", got)
	}
	if res.ObservationUpsertErrors != 1 {
		t.Fatalf("expected ObservationUpsertErrors=1, got %d", res.ObservationUpsertErrors)
	}
	logged := logBuf.String()
	if !strings.Contains(logged, "observation upsert errors") || !strings.Contains(logged, "failed_count=1") {
		t.Fatalf("expected summary warning log for observation upsert errors, got: %q", logged)
	}
}

// 把待确认设备合并到已有 MAC 的设备后，应保留别名 MAC，下一轮发现不得重新建出待确认设备。
func TestMergeIntoDeviceWithMACPersistsAliasAcrossRounds(t *testing.T) {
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
		t.Fatalf("merge was undone: next round created=%d pending=%d", res.CreatedDevices, pending)
	}
}

// MergeInto 必须拒绝已确认的手动设备作为合并源，避免手动维护的 IP、名称和备注丢失。
func TestMergeIntoRejectsConfirmedSource(t *testing.T) {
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
		t.Fatalf("MergeInto accepted a confirmed manual source; target ips=%v", merged.IPs)
	}
}
