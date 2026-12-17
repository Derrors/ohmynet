package device

import (
	"context"
	"net/netip"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// DeviceIPSummary 表示按规范化 IP 索引的设备只读摘要（供流量排行设备名关联使用）。
type DeviceIPSummary struct {
	ID   string
	Name string
	Kind string
}

// ListStoredIPIndex 从已存储的设备清单构建「规范化 IP -> 设备摘要」索引（零网络探测、不含凭据）。
func (s *Service) ListStoredIPIndex(ctx context.Context) (map[string]DeviceIPSummary, error) {
	devs, err := s.ListStored(ctx)
	if err != nil {
		return nil, err
	}
	byIP := make(map[string]DeviceIPSummary, len(devs)*2)
	for _, d := range devs {
		summary := DeviceIPSummary{ID: d.ID, Name: d.Name, Kind: d.Kind}
		for _, ip := range d.IPs {
			if norm := canonicalDeviceIP(ip); norm != "" {
				if _, exists := byIP[norm]; !exists {
					byIP[norm] = summary
				}
			}
		}
		for _, dip := range d.DiscoveredIPs {
			if norm := canonicalDeviceIP(dip.IP); norm != "" {
				if _, exists := byIP[norm]; !exists {
					byIP[norm] = summary
				}
			}
		}
	}
	return byIP, nil
}

func canonicalDeviceIP(raw string) string {
	s := strings.TrimSpace(raw)
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Unmap().String()
	}
	return s
}

// ListStored 供 M6c MCP 只读工具读取已存储的设备清单（D4/D9）：
// 仅读 devices 集合，剥离全部适配器凭据配置（仅保留只读 adapter_status 已存储状态），不发起任何网络探测或光猫登录。
func (s *Service) ListStored(ctx context.Context) ([]DeviceDTO, error) {
	items, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		items[i].AdapterConfig = nil
	}
	return items, nil
}

// GetStored 供 M6c MCP 只读工具读取单个设备及最近观测记录（D4/D9）：
// 仅读 devices 与 device_observations 集合，剥离全部适配器凭据配置，obsLimit 范围为 1..500（默认 50）。
func (s *Service) GetStored(ctx context.Context, id string, obsLimit int) (*DeviceDTO, []ObservationDTO, error) {
	dev, err := s.Get(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	dev.AdapterConfig = nil

	if obsLimit <= 0 {
		obsLimit = 50
	}
	if obsLimit > 500 {
		obsLimit = 500
	}
	obs, err := s.listObservationsStored(dev.ID, obsLimit)
	if err != nil {
		return nil, nil, err
	}
	return dev, obs, nil
}

func (s *Service) listObservationsStored(deviceID string, limit int) ([]ObservationDTO, error) {
	rec, err := s.app.FindRecordById(collections.CollectionDevices, strings.TrimSpace(deviceID))
	if err != nil {
		return nil, ErrNotFound
	}
	obsCol, err := s.app.FindCollectionByNameOrId(collections.CollectionDeviceObservations)
	if err != nil {
		return nil, err
	}

	macs := make([]any, 0, 1+maxAliasMACsPerDev)
	if mac := strings.TrimSpace(rec.GetString("mac")); mac != "" {
		macs = append(macs, mac)
	}
	for _, am := range decodeStringArrayField(rec, "alias_macs") {
		if nm, mErr := NormalizeMAC(am); mErr == nil && nm != "" {
			macs = append(macs, nm)
		}
	}

	var recs []*core.Record
	if len(macs) > 0 {
		if err := s.app.RecordQuery(obsCol).
			Where(dbx.In("mac", macs...)).
			OrderBy("last_seen DESC", "id DESC").
			Limit(int64(limit)).
			All(&recs); err != nil {
			return nil, err
		}
	} else {
		ips := decodeStringArrayField(rec, "ips")
		if len(ips) == 0 {
			return []ObservationDTO{}, nil
		}
		vals := make([]any, 0, len(ips))
		for _, ip := range ips {
			vals = append(vals, ip)
		}
		if err := s.app.RecordQuery(obsCol).
			Where(dbx.In("ip", vals...)).
			OrderBy("last_seen DESC", "id DESC").
			Limit(int64(limit)).
			All(&recs); err != nil {
			return nil, err
		}
	}
	out := make([]ObservationDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, observationRecordToDTO(r))
	}
	return out, nil
}

// TopologyStored 供 M6c MCP 只读工具读取逻辑拓扑与最近已存储的光猫只读状态（D4/D9）：
// 仅读数据库与本地路由接口元数据，绝不登录光猫或触发任何网络探测。
func (s *Service) TopologyStored(ctx context.Context) (*TopologyDTO, error) {
	return s.BuildTopology(ctx)
}
