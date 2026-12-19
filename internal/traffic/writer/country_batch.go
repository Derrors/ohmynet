// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/database/repositories/country.repository.ts
package writer

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
)

type countryBucket struct {
	timeKey     string
	country     string
	countryName string
	continent   string
	upload      int64
	download    int64
	connections int64
}

type countryBatchAgg struct {
	cumMap    map[string]*countryBucket
	minuteMap map[string]*countryBucket
	hourlyMap map[string]*countryBucket
}

func aggregateCountryBatch(results []CountryUpdate, now time.Time) *countryBatchAgg {
	agg := &countryBatchAgg{
		cumMap:    make(map[string]*countryBucket),
		minuteMap: make(map[string]*countryBucket),
		hourlyMap: make(map[string]*countryBucket),
	}

	for _, r := range results {
		country := r.Country
		if country == "" {
			country = "Unknown"
		}
		countryName := r.CountryName
		if countryName == "" {
			countryName = country
		}
		continent := r.Continent
		if continent == "" {
			continent = "Unknown"
		}
		conns := NormalizeConnections(r.Connections)
		t := now
		if r.TimestampMS > 0 {
			t = time.UnixMilli(r.TimestampMS).UTC()
		}
		mKey := normalize.ToMinuteKey(t)
		hKey := normalize.ToHourKey(t)

		addCountryBucket(agg.cumMap, country, "", country, countryName, continent, r.Upload, r.Download, conns)
		addCountryBucket(agg.minuteMap, mKey+"\x00"+country, mKey, country, countryName, continent, r.Upload, r.Download, conns)
		addCountryBucket(agg.hourlyMap, hKey+"\x00"+country, hKey, country, countryName, continent, r.Upload, r.Download, conns)
	}
	return agg
}

func addCountryBucket(m map[string]*countryBucket, key, timeKey, country, countryName, continent string, upload, download, conns int64) {
	if cur, ok := m[key]; ok {
		cur.upload += upload
		cur.download += download
		cur.connections += conns
		return
	}
	m[key] = &countryBucket{
		timeKey:     timeKey,
		country:     country,
		countryName: countryName,
		continent:   continent,
		upload:      upload,
		download:    download,
		connections: conns,
	}
}

func (w *Writer) writeCountryBatchTx(ctx context.Context, instanceID string, results []CountryUpdate, commitFn func(commit func() error) error) error {
	now := w.now().UTC()
	timestamp := normalize.FormatCanonicalUTC(now)

	agg := aggregateCountryBatch(results, now)
	if len(agg.cumMap) == 0 {
		return nil
	}

	return w.db.WithWriteTxCommit(ctx, func(tx *sql.Tx) error {
		if err := upsertCountryStatsTx(ctx, tx, instanceID, timestamp, agg); err != nil {
			return err
		}
		return w.runBeforeCommitHook(tx)
	}, commitFn)
}

func upsertCountryStatsTx(ctx context.Context, tx *sql.Tx, instanceID, timestamp string, agg *countryBatchAgg) error {
	cumStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO country_stats (instance_id, country, country_name, continent, total_upload, total_download, total_connections, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(instance_id, country) DO UPDATE SET
			total_upload = total_upload + excluded.total_upload,
			total_download = total_download + excluded.total_download,
			total_connections = total_connections + excluded.total_connections,
			last_seen = CASE WHEN country_stats.last_seen IS NULL OR country_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > country_stats.last_seen THEN excluded.last_seen ELSE country_stats.last_seen END
	`)
	if err != nil {
		return err
	}
	for _, item := range agg.cumMap {
		if _, err := cumStmt.ExecContext(ctx, instanceID, item.country, item.countryName, item.continent, item.upload, item.download, item.connections, timestamp); err != nil {
			_ = cumStmt.Close()
			return fmt.Errorf("upsert country_stats: %w", err)
		}
	}
	_ = cumStmt.Close()

	minStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO minute_country_stats (instance_id, minute, country, country_name, continent, upload, download, connections)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(instance_id, minute, country) DO UPDATE SET
			upload = upload + excluded.upload,
			download = download + excluded.download,
			connections = connections + excluded.connections
	`)
	if err != nil {
		return err
	}
	for _, item := range agg.minuteMap {
		if _, err := minStmt.ExecContext(ctx, instanceID, item.timeKey, item.country, item.countryName, item.continent, item.upload, item.download, item.connections); err != nil {
			_ = minStmt.Close()
			return fmt.Errorf("upsert minute_country_stats: %w", err)
		}
	}
	_ = minStmt.Close()

	hrStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO hourly_country_stats (instance_id, hour, country, country_name, continent, upload, download, connections)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(instance_id, hour, country) DO UPDATE SET
			upload = upload + excluded.upload,
			download = download + excluded.download,
			connections = connections + excluded.connections
	`)
	if err != nil {
		return err
	}
	for _, item := range agg.hourlyMap {
		if _, err := hrStmt.ExecContext(ctx, instanceID, item.timeKey, item.country, item.countryName, item.continent, item.upload, item.download, item.connections); err != nil {
			_ = hrStmt.Close()
			return fmt.Errorf("upsert hourly_country_stats: %w", err)
		}
	}
	_ = hrStmt.Close()
	return nil
}
