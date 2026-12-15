package writer

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
)

// InboundRouteDelta 表示单个 (route_id, exposure_id, listener_type) 桶自上次刷盘以来的原子增量（M7 D2/D4）。
type InboundRouteDelta struct {
	RouteID      string
	ExposureID   string
	ListenerType string
	Requests     int64
	BytesIn      int64
	BytesOut     int64
	Status2xx    int64
	Status3xx    int64
	Status4xx    int64
	Status5xx    int64
	WSUpgrades   int64
	WSBytesIn    int64
	WSBytesOut   int64
}

// IsZero 判断该路由增量是否全为 0。
func (d InboundRouteDelta) IsZero() bool {
	return d.Requests == 0 &&
		d.BytesIn == 0 &&
		d.BytesOut == 0 &&
		d.Status2xx == 0 &&
		d.Status3xx == 0 &&
		d.Status4xx == 0 &&
		d.Status5xx == 0 &&
		d.WSUpgrades == 0 &&
		d.WSBytesIn == 0 &&
		d.WSBytesOut == 0
}

// InboundTunnelDelta 表示单个 (server_id, proxy_name, proxy_type) 桶自上次刷盘以来的原子增量（M7 D3/D4）。
type InboundTunnelDelta struct {
	ServerID  string
	ProxyName string
	ProxyType string
	Conns     int64
	BytesIn   int64
	BytesOut  int64
}

// IsZero 判断该隧道增量是否全为 0。
func (d InboundTunnelDelta) IsZero() bool {
	return d.Conns == 0 && d.BytesIn == 0 && d.BytesOut == 0
}

// InboundBatch 表示单个时间桶对应的一批入站路由与隧道增量，供单事务批量刷盘使用。
type InboundBatch struct {
	Timestamp time.Time
	Routes    []InboundRouteDelta
	Tunnels   []InboundTunnelDelta
}

// FlushInbound 在单个事务内将入站路由与隧道增量同步 upsert 到分钟表与小时表。
// 通过 Writer 单写队列与 storage.DB.WithWriteTx 执行，不另开写连接，确保分钟表与小时表严格一致。
func (w *Writer) FlushInbound(ctx context.Context, ts time.Time, routes []InboundRouteDelta, tunnels []InboundTunnelDelta) error {
	return w.FlushInboundBatches(ctx, []InboundBatch{{
		Timestamp: ts,
		Routes:    routes,
		Tunnels:   tunnels,
	}})
}

// FlushInboundBatches 在单个写事务内按各自时间戳批量落盘多组入站增量（支持失败保留后的跨分钟重试）。
func (w *Writer) FlushInboundBatches(ctx context.Context, batches []InboundBatch) error {
	type preparedBatch struct {
		minuteKey string
		hourKey   string
		routes    []InboundRouteDelta
		tunnels   []InboundTunnelDelta
	}
	prepared := make([]preparedBatch, 0, len(batches))
	for _, b := range batches {
		nonZeroRoutes := make([]InboundRouteDelta, 0, len(b.Routes))
		for _, r := range b.Routes {
			if !r.IsZero() {
				nonZeroRoutes = append(nonZeroRoutes, r)
			}
		}
		nonZeroTunnels := make([]InboundTunnelDelta, 0, len(b.Tunnels))
		for _, tn := range b.Tunnels {
			if !tn.IsZero() {
				nonZeroTunnels = append(nonZeroTunnels, tn)
			}
		}
		if len(nonZeroRoutes) == 0 && len(nonZeroTunnels) == 0 {
			continue
		}
		ts := b.Timestamp
		if ts.IsZero() {
			ts = w.now()
		}
		utc := ts.UTC()
		prepared = append(prepared, preparedBatch{
			minuteKey: normalize.ToMinuteKey(utc),
			hourKey:   normalize.ToHourKey(utc),
			routes:    nonZeroRoutes,
			tunnels:   nonZeroTunnels,
		})
	}
	if len(prepared) == 0 {
		return nil
	}

	return w.enqueue(ctx, func(execCtx context.Context) error {
		return w.db.WithWriteTx(execCtx, func(tx *sql.Tx) error {
			for _, pb := range prepared {
				if len(pb.routes) > 0 {
					if err := upsertInboundRouteTable(execCtx, tx, "inbound_route_minute_stats", "minute", pb.minuteKey, pb.routes); err != nil {
						return err
					}
					if err := upsertInboundRouteTable(execCtx, tx, "inbound_route_hourly_stats", "hour", pb.hourKey, pb.routes); err != nil {
						return err
					}
				}
				if len(pb.tunnels) > 0 {
					if err := upsertInboundTunnelTable(execCtx, tx, "inbound_tunnel_minute_stats", "minute", pb.minuteKey, pb.tunnels); err != nil {
						return err
					}
					if err := upsertInboundTunnelTable(execCtx, tx, "inbound_tunnel_hourly_stats", "hour", pb.hourKey, pb.tunnels); err != nil {
						return err
					}
				}
			}
			if err := w.runBeforeCommitHook(tx); err != nil {
				return err
			}
			return nil
		})
	})
}

func upsertInboundRouteTable(ctx context.Context, tx *sql.Tx, table, timeCol, timeVal string, deltas []InboundRouteDelta) error {
	query := fmt.Sprintf(`INSERT INTO %s (
		route_id, exposure_id, listener_type, %s,
		requests, bytes_in, bytes_out,
		status_2xx, status_3xx, status_4xx, status_5xx,
		ws_upgrades, ws_bytes_in, ws_bytes_out
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(route_id, exposure_id, listener_type, %s) DO UPDATE SET
		requests = requests + excluded.requests,
		bytes_in = bytes_in + excluded.bytes_in,
		bytes_out = bytes_out + excluded.bytes_out,
		status_2xx = status_2xx + excluded.status_2xx,
		status_3xx = status_3xx + excluded.status_3xx,
		status_4xx = status_4xx + excluded.status_4xx,
		status_5xx = status_5xx + excluded.status_5xx,
		ws_upgrades = ws_upgrades + excluded.ws_upgrades,
		ws_bytes_in = ws_bytes_in + excluded.ws_bytes_in,
		ws_bytes_out = ws_bytes_out + excluded.ws_bytes_out`, table, timeCol, timeCol)

	stmt, err := tx.PrepareContext(ctx, query)
	if err != nil {
		return fmt.Errorf("prepare %s upsert: %w", table, err)
	}
	defer stmt.Close()

	for _, d := range deltas {
		listener := strings.TrimSpace(d.ListenerType)
		if listener == "" {
			listener = "direct"
		}
		if _, err := stmt.ExecContext(ctx,
			strings.TrimSpace(d.RouteID),
			strings.TrimSpace(d.ExposureID),
			listener,
			timeVal,
			d.Requests, d.BytesIn, d.BytesOut,
			d.Status2xx, d.Status3xx, d.Status4xx, d.Status5xx,
			d.WSUpgrades, d.WSBytesIn, d.WSBytesOut,
		); err != nil {
			return fmt.Errorf("upsert %s: %w", table, err)
		}
	}
	return nil
}

func upsertInboundTunnelTable(ctx context.Context, tx *sql.Tx, table, timeCol, timeVal string, deltas []InboundTunnelDelta) error {
	query := fmt.Sprintf(`INSERT INTO %s (
		server_id, proxy_name, proxy_type, %s,
		conns, bytes_in, bytes_out
	) VALUES (?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(server_id, proxy_name, proxy_type, %s) DO UPDATE SET
		conns = conns + excluded.conns,
		bytes_in = bytes_in + excluded.bytes_in,
		bytes_out = bytes_out + excluded.bytes_out`, table, timeCol, timeCol)

	stmt, err := tx.PrepareContext(ctx, query)
	if err != nil {
		return fmt.Errorf("prepare %s upsert: %w", table, err)
	}
	defer stmt.Close()

	for _, d := range deltas {
		serverID := strings.TrimSpace(d.ServerID)
		if serverID == "" {
			serverID = "unknown"
		}
		proxyName := strings.TrimSpace(d.ProxyName)
		if proxyName == "" {
			proxyName = "unknown"
		}
		proxyType := strings.ToLower(strings.TrimSpace(d.ProxyType))
		if proxyType == "" {
			proxyType = "unknown"
		}
		if _, err := stmt.ExecContext(ctx,
			serverID, proxyName, proxyType, timeVal,
			d.Conns, d.BytesIn, d.BytesOut,
		); err != nil {
			return fmt.Errorf("upsert %s: %w", table, err)
		}
	}
	return nil
}
