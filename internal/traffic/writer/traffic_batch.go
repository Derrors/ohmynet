// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/database/repositories/traffic-writer.repository.ts
package writer

import (
	"context"
	"database/sql"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
)

type domainAgg struct {
	domain      string
	ip          string
	rule        string
	chain       string
	upload      int64
	download    int64
	connections int64
}

type ipAgg struct {
	ip          string
	domain      string
	chain       string
	rule        string
	upload      int64
	download    int64
	connections int64
}

type counterAgg struct {
	upload      int64
	download    int64
	connections int64
}

type ruleProxyAgg struct {
	rule        string
	proxy       string
	upload      int64
	download    int64
	connections int64
}

type ruleChainAgg struct {
	rule        string
	chain       string
	upload      int64
	download    int64
	connections int64
}

type ruleDomainAgg struct {
	rule        string
	domain      string
	upload      int64
	download    int64
	connections int64
}

type ruleIPAgg struct {
	rule        string
	ip          string
	upload      int64
	download    int64
	connections int64
}

type dimAgg struct {
	timeKey     string
	domain      string
	ip          string
	sourceIP    string
	chain       string
	rule        string
	upload      int64
	download    int64
	connections int64
}

type domainProxyAgg struct {
	domain      string
	chain       string
	upload      int64
	download    int64
	connections int64
}

type ipProxyAgg struct {
	ip          string
	chain       string
	upload      int64
	download    int64
	connections int64
	domains     map[string]struct{}
}

type deviceDomainAgg struct {
	sourceIP    string
	domain      string
	upload      int64
	download    int64
	connections int64
}

type deviceIPAgg struct {
	sourceIP    string
	ip          string
	upload      int64
	download    int64
	connections int64
}

type batchTimeKeys struct {
	hourKey   string
	minuteKey string
}

type trafficBatchAgg struct {
	domainMap       map[string]*domainAgg
	ipMap           map[string]*ipAgg
	chainMap        map[string]*counterAgg
	ruleProxyMap    map[string]*ruleProxyAgg
	hourlyMap       map[string]*counterAgg
	ruleChainMap    map[string]*ruleChainAgg
	ruleDomainMap   map[string]*ruleDomainAgg
	ruleIPMap       map[string]*ruleIPAgg
	minuteMap       map[string]*counterAgg
	minuteDimMap    map[string]*dimAgg
	hourlyDimMap    map[string]*dimAgg
	domainProxyMap  map[string]*domainProxyAgg
	ipProxyMap      map[string]*ipProxyAgg
	deviceMap       map[string]*counterAgg
	deviceDomainMap map[string]*deviceDomainAgg
	deviceIPMap     map[string]*deviceIPAgg
}

func newTrafficBatchAgg() *trafficBatchAgg {
	return &trafficBatchAgg{
		domainMap:       make(map[string]*domainAgg),
		ipMap:           make(map[string]*ipAgg),
		chainMap:        make(map[string]*counterAgg),
		ruleProxyMap:    make(map[string]*ruleProxyAgg),
		hourlyMap:       make(map[string]*counterAgg),
		ruleChainMap:    make(map[string]*ruleChainAgg),
		ruleDomainMap:   make(map[string]*ruleDomainAgg),
		ruleIPMap:       make(map[string]*ruleIPAgg),
		minuteMap:       make(map[string]*counterAgg),
		minuteDimMap:    make(map[string]*dimAgg),
		hourlyDimMap:    make(map[string]*dimAgg),
		domainProxyMap:  make(map[string]*domainProxyAgg),
		ipProxyMap:      make(map[string]*ipProxyAgg),
		deviceMap:       make(map[string]*counterAgg),
		deviceDomainMap: make(map[string]*deviceDomainAgg),
		deviceIPMap:     make(map[string]*deviceIPAgg),
	}
}

func addCounterAgg(m map[string]*counterAgg, key string, upload, download, conns int64) {
	if cur, ok := m[key]; ok {
		cur.upload += upload
		cur.download += download
		cur.connections += conns
		return
	}
	m[key] = &counterAgg{upload: upload, download: download, connections: conns}
}

func addDimAgg(m map[string]*dimAgg, key, timeKey string, upd TrafficUpdate, fullChain, ruleName string, conns int64) {
	if cur, ok := m[key]; ok {
		cur.upload += upd.Upload
		cur.download += upd.Download
		cur.connections += conns
		return
	}
	m[key] = &dimAgg{
		timeKey:     timeKey,
		domain:      upd.Domain,
		ip:          upd.IP,
		sourceIP:    upd.SourceIP,
		chain:       fullChain,
		rule:        ruleName,
		upload:      upd.Upload,
		download:    upd.Download,
		connections: conns,
	}
}

// aggregateTrafficBatch 单遍扫描整批 TrafficUpdate，完成归一化与全部维度表的内存预聚合。
func aggregateTrafficBatch(updates []TrafficUpdate, now time.Time) (*trafficBatchAgg, bool) {
	agg := newTrafficBatchAgg()
	timeKeyCache := make(map[int64]batchTimeKeys)
	nowMS := now.UnixMilli()

	hasNonZero := false
	for _, upd := range updates {
		if upd.Upload == 0 && upd.Download == 0 {
			continue
		}
		hasNonZero = true
		conns := NormalizeConnections(upd.Connections)
		chains := upd.Chains
		ruleName := normalize.BuildRuleName(normalize.RuleNameInput{
			Rule:        upd.Rule,
			RulePayload: upd.RulePayload,
			Chains:      chains,
		})
		finalProxy := normalize.FinalProxy(chains)
		fullChain := normalize.FullChain(chains, upd.Chain)
		fullChainForRule := ""
		if len(chains) > 0 {
			fullChainForRule = normalize.FullChain(chains, "")
		}

		tsMS := upd.TimestampMS
		if tsMS <= 0 {
			tsMS = nowMS
		}
		tk, ok := timeKeyCache[tsMS]
		if !ok {
			t := time.UnixMilli(tsMS).UTC()
			tk = batchTimeKeys{
				hourKey:   normalize.ToHourKey(t),
				minuteKey: normalize.ToMinuteKey(t),
			}
			timeKeyCache[tsMS] = tk
		}

		agg.accumulateEntityAndRule(upd, conns, ruleName, finalProxy, fullChain, fullChainForRule)
		agg.accumulateTimeSeries(upd, conns, ruleName, fullChain, tk)
		agg.accumulateProxyAndDevice(upd, conns, fullChain)
	}
	return agg, hasNonZero
}

func (a *trafficBatchAgg) accumulateEntityAndRule(upd TrafficUpdate, conns int64, ruleName, finalProxy, fullChain, fullChainForRule string) {
	// domain_stats
	if upd.Domain != "" {
		dKey := upd.Domain + "\x00" + upd.IP + "\x00" + fullChain
		if cur, ok := a.domainMap[dKey]; ok {
			cur.upload += upd.Upload
			cur.download += upd.Download
			cur.connections += conns
		} else {
			a.domainMap[dKey] = &domainAgg{
				domain:      upd.Domain,
				ip:          upd.IP,
				rule:        ruleName,
				chain:       fullChainForRule,
				upload:      upd.Upload,
				download:    upd.Download,
				connections: conns,
			}
		}
	}

	// ip_stats
	ipKey := upd.IP + "\x00" + upd.Domain + "\x00" + fullChain
	if cur, ok := a.ipMap[ipKey]; ok {
		cur.upload += upd.Upload
		cur.download += upd.Download
		cur.connections += conns
	} else {
		dom := upd.Domain
		if dom == "" {
			dom = "unknown"
		}
		a.ipMap[ipKey] = &ipAgg{
			ip:          upd.IP,
			domain:      dom,
			chain:       fullChainForRule,
			rule:        ruleName,
			upload:      upd.Upload,
			download:    upd.Download,
			connections: conns,
		}
	}

	// proxy_stats
	addCounterAgg(a.chainMap, fullChain, upd.Upload, upd.Download, conns)

	// rule_stats & rule_proxy_map
	rpKey := ruleName + "\x00" + finalProxy
	if cur, ok := a.ruleProxyMap[rpKey]; ok {
		cur.upload += upd.Upload
		cur.download += upd.Download
		cur.connections += conns
	} else {
		a.ruleProxyMap[rpKey] = &ruleProxyAgg{
			rule:        ruleName,
			proxy:       finalProxy,
			upload:      upd.Upload,
			download:    upd.Download,
			connections: conns,
		}
	}

	// rule_chain_traffic
	rcKey := ruleName + "\x00" + fullChainForRule
	if cur, ok := a.ruleChainMap[rcKey]; ok {
		cur.upload += upd.Upload
		cur.download += upd.Download
		cur.connections += conns
	} else {
		a.ruleChainMap[rcKey] = &ruleChainAgg{
			rule:        ruleName,
			chain:       fullChainForRule,
			upload:      upd.Upload,
			download:    upd.Download,
			connections: conns,
		}
	}

	// rule_domain_traffic
	if upd.Domain != "" {
		rdKey := ruleName + "\x00" + upd.Domain
		if cur, ok := a.ruleDomainMap[rdKey]; ok {
			cur.upload += upd.Upload
			cur.download += upd.Download
			cur.connections += conns
		} else {
			a.ruleDomainMap[rdKey] = &ruleDomainAgg{
				rule:        ruleName,
				domain:      upd.Domain,
				upload:      upd.Upload,
				download:    upd.Download,
				connections: conns,
			}
		}
	}

	// rule_ip_traffic
	riKey := ruleName + "\x00" + upd.IP
	if cur, ok := a.ruleIPMap[riKey]; ok {
		cur.upload += upd.Upload
		cur.download += upd.Download
		cur.connections += conns
	} else {
		a.ruleIPMap[riKey] = &ruleIPAgg{
			rule:        ruleName,
			ip:          upd.IP,
			upload:      upd.Upload,
			download:    upd.Download,
			connections: conns,
		}
	}
}

func (a *trafficBatchAgg) accumulateTimeSeries(upd TrafficUpdate, conns int64, ruleName, fullChain string, tk batchTimeKeys) {
	// hourly_stats & minute_stats
	addCounterAgg(a.hourlyMap, tk.hourKey, upd.Upload, upd.Download, conns)
	addCounterAgg(a.minuteMap, tk.minuteKey, upd.Upload, upd.Download, conns)

	// minute_dim_stats & hourly_dim_stats
	dimSuffix := "\x00" + upd.Domain + "\x00" + upd.IP + "\x00" + upd.SourceIP + "\x00" + fullChain + "\x00" + ruleName
	addDimAgg(a.minuteDimMap, tk.minuteKey+dimSuffix, tk.minuteKey, upd, fullChain, ruleName, conns)
	addDimAgg(a.hourlyDimMap, tk.hourKey+dimSuffix, tk.hourKey, upd, fullChain, ruleName, conns)
}

func (a *trafficBatchAgg) accumulateProxyAndDevice(upd TrafficUpdate, conns int64, fullChain string) {
	// domain_proxy_stats
	if upd.Domain != "" {
		dpKey := upd.Domain + "\x00" + fullChain
		if cur, ok := a.domainProxyMap[dpKey]; ok {
			cur.upload += upd.Upload
			cur.download += upd.Download
			cur.connections += conns
		} else {
			a.domainProxyMap[dpKey] = &domainProxyAgg{
				domain:      upd.Domain,
				chain:       fullChain,
				upload:      upd.Upload,
				download:    upd.Download,
				connections: conns,
			}
		}
	}

	// ip_proxy_stats
	ippKey := upd.IP + "\x00" + fullChain
	if cur, ok := a.ipProxyMap[ippKey]; ok {
		cur.upload += upd.Upload
		cur.download += upd.Download
		cur.connections += conns
		if upd.Domain != "" && upd.Domain != "unknown" {
			cur.domains[upd.Domain] = struct{}{}
		}
	} else {
		ds := make(map[string]struct{})
		if upd.Domain != "" && upd.Domain != "unknown" {
			ds[upd.Domain] = struct{}{}
		}
		a.ipProxyMap[ippKey] = &ipProxyAgg{
			ip:          upd.IP,
			chain:       fullChain,
			upload:      upd.Upload,
			download:    upd.Download,
			connections: conns,
			domains:     ds,
		}
	}

	// device_* tables
	if upd.SourceIP != "" {
		addCounterAgg(a.deviceMap, upd.SourceIP, upd.Upload, upd.Download, conns)
		if upd.Domain != "" {
			ddKey := upd.SourceIP + "\x00" + upd.Domain
			if cur, ok := a.deviceDomainMap[ddKey]; ok {
				cur.upload += upd.Upload
				cur.download += upd.Download
				cur.connections += conns
			} else {
				a.deviceDomainMap[ddKey] = &deviceDomainAgg{
					sourceIP:    upd.SourceIP,
					domain:      upd.Domain,
					upload:      upd.Upload,
					download:    upd.Download,
					connections: conns,
				}
			}
		}
		if upd.IP != "" {
			diKey := upd.SourceIP + "\x00" + upd.IP
			if cur, ok := a.deviceIPMap[diKey]; ok {
				cur.upload += upd.Upload
				cur.download += upd.Download
				cur.connections += conns
			} else {
				a.deviceIPMap[diKey] = &deviceIPAgg{
					sourceIP:    upd.SourceIP,
					ip:          upd.IP,
					upload:      upd.Upload,
					download:    upd.Download,
					connections: conns,
				}
			}
		}
	}
}

func (w *Writer) writeTrafficBatchTx(ctx context.Context, instanceID string, updates []TrafficUpdate, commitFn func(commit func() error) error) error {
	now := w.now().UTC()
	timestamp := normalize.FormatCanonicalUTC(now)

	agg, hasNonZero := aggregateTrafficBatch(updates, now)
	if !hasNonZero {
		return nil
	}

	return w.db.WithWriteTxCommit(ctx, func(tx *sql.Tx) error {
		if err := upsertDomainAndIPStatsTx(ctx, tx, instanceID, timestamp, agg); err != nil {
			return err
		}
		if err := upsertProxyAndRuleStatsTx(ctx, tx, instanceID, timestamp, agg); err != nil {
			return err
		}
		if err := upsertTimeBucketAndRuleChainTx(ctx, tx, instanceID, timestamp, agg); err != nil {
			return err
		}
		if err := upsertRuleEntityAndDimStatsTx(ctx, tx, instanceID, timestamp, agg); err != nil {
			return err
		}
		if err := upsertEntityProxyStatsTx(ctx, tx, instanceID, timestamp, agg); err != nil {
			return err
		}
		if err := upsertDeviceStatsTx(ctx, tx, instanceID, timestamp, agg); err != nil {
			return err
		}
		return w.runBeforeCommitHook(tx)
	}, commitFn)
}

func upsertDomainAndIPStatsTx(ctx context.Context, tx *sql.Tx, instanceID, timestamp string, agg *trafficBatchAgg) error {
	// 1. domain_stats
	if len(agg.domainMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO domain_stats (instance_id, domain, ips, total_upload, total_download, total_connections, last_seen, rules, chains)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, domain) DO UPDATE SET
				ips = CASE WHEN domain_stats.ips IS NULL THEN excluded.ips WHEN LENGTH(domain_stats.ips) > 4000 THEN domain_stats.ips WHEN INSTR(',' || domain_stats.ips || ',', ',' || excluded.ips || ',') > 0 THEN domain_stats.ips ELSE domain_stats.ips || ',' || excluded.ips END,
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN domain_stats.last_seen IS NULL OR domain_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > domain_stats.last_seen THEN excluded.last_seen ELSE domain_stats.last_seen END,
				rules = CASE WHEN domain_stats.rules IS NULL THEN excluded.rules WHEN LENGTH(domain_stats.rules) > 4000 THEN domain_stats.rules WHEN INSTR(',' || domain_stats.rules || ',', ',' || excluded.rules || ',') > 0 THEN domain_stats.rules ELSE domain_stats.rules || ',' || excluded.rules END,
				chains = CASE WHEN domain_stats.chains IS NULL THEN excluded.chains WHEN LENGTH(domain_stats.chains) > 4000 THEN domain_stats.chains WHEN INSTR(',' || domain_stats.chains || ',', ',' || excluded.chains || ',') > 0 THEN domain_stats.chains ELSE domain_stats.chains || ',' || excluded.chains END
		`)
		if err != nil {
			return err
		}
		for _, d := range agg.domainMap {
			if _, err := stmt.ExecContext(ctx, instanceID, d.domain, d.ip, d.upload, d.download, d.connections, timestamp, d.rule, d.chain); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	// 2. ip_stats
	if len(agg.ipMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO ip_stats (instance_id, ip, domains, total_upload, total_download, total_connections, last_seen, chains, rules)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, ip) DO UPDATE SET
				domains = CASE WHEN ip_stats.domains IS NULL THEN excluded.domains WHEN LENGTH(ip_stats.domains) > 4000 THEN ip_stats.domains WHEN INSTR(',' || ip_stats.domains || ',', ',' || excluded.domains || ',') > 0 THEN ip_stats.domains ELSE ip_stats.domains || ',' || excluded.domains END,
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN ip_stats.last_seen IS NULL OR ip_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > ip_stats.last_seen THEN excluded.last_seen ELSE ip_stats.last_seen END,
				chains = CASE WHEN ip_stats.chains IS NULL THEN excluded.chains WHEN LENGTH(ip_stats.chains) > 4000 THEN ip_stats.chains WHEN INSTR(',' || ip_stats.chains || ',', ',' || excluded.chains || ',') > 0 THEN ip_stats.chains ELSE ip_stats.chains || ',' || excluded.chains END,
				rules = CASE WHEN ip_stats.rules IS NULL THEN excluded.rules WHEN LENGTH(ip_stats.rules) > 4000 THEN ip_stats.rules WHEN INSTR(',' || ip_stats.rules || ',', ',' || excluded.rules || ',') > 0 THEN ip_stats.rules ELSE ip_stats.rules || ',' || excluded.rules END
		`)
		if err != nil {
			return err
		}
		for _, d := range agg.ipMap {
			if _, err := stmt.ExecContext(ctx, instanceID, d.ip, d.domain, d.upload, d.download, d.connections, timestamp, d.chain, d.rule); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}
	return nil
}

func upsertProxyAndRuleStatsTx(ctx context.Context, tx *sql.Tx, instanceID, timestamp string, agg *trafficBatchAgg) error {
	// 3. proxy_stats
	if len(agg.chainMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO proxy_stats (instance_id, chain, total_upload, total_download, total_connections, last_seen)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, chain) DO UPDATE SET
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN proxy_stats.last_seen IS NULL OR proxy_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > proxy_stats.last_seen THEN excluded.last_seen ELSE proxy_stats.last_seen END
		`)
		if err != nil {
			return err
		}
		for chain, d := range agg.chainMap {
			if _, err := stmt.ExecContext(ctx, instanceID, chain, d.upload, d.download, d.connections, timestamp); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	// 4. rule_stats & rule_proxy_map
	if len(agg.ruleProxyMap) > 0 {
		ruleStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO rule_stats (instance_id, rule, final_proxy, total_upload, total_download, total_connections, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, rule) DO UPDATE SET
				final_proxy = excluded.final_proxy,
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN rule_stats.last_seen IS NULL OR rule_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > rule_stats.last_seen THEN excluded.last_seen ELSE rule_stats.last_seen END
		`)
		if err != nil {
			return err
		}
		mapStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO rule_proxy_map (instance_id, rule, proxy, last_seen)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(instance_id, rule, proxy) DO UPDATE SET
				last_seen = CASE WHEN rule_proxy_map.last_seen IS NULL OR rule_proxy_map.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > rule_proxy_map.last_seen THEN excluded.last_seen ELSE rule_proxy_map.last_seen END
		`)
		if err != nil {
			_ = ruleStmt.Close()
			return err
		}
		for _, d := range agg.ruleProxyMap {
			if _, err := ruleStmt.ExecContext(ctx, instanceID, d.rule, d.proxy, d.upload, d.download, d.connections, timestamp); err != nil {
				_ = ruleStmt.Close()
				_ = mapStmt.Close()
				return err
			}
			if _, err := mapStmt.ExecContext(ctx, instanceID, d.rule, d.proxy, timestamp); err != nil {
				_ = ruleStmt.Close()
				_ = mapStmt.Close()
				return err
			}
		}
		_ = ruleStmt.Close()
		_ = mapStmt.Close()
	}
	return nil
}

func upsertTimeBucketAndRuleChainTx(ctx context.Context, tx *sql.Tx, instanceID, timestamp string, agg *trafficBatchAgg) error {
	// 5. hourly_stats
	if len(agg.hourlyMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO hourly_stats (instance_id, hour, upload, download, connections)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, hour) DO UPDATE SET
				upload = upload + excluded.upload,
				download = download + excluded.download,
				connections = connections + excluded.connections
		`)
		if err != nil {
			return err
		}
		for hour, d := range agg.hourlyMap {
			if _, err := stmt.ExecContext(ctx, instanceID, hour, d.upload, d.download, d.connections); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	// 6. rule_chain_traffic
	if len(agg.ruleChainMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO rule_chain_traffic (instance_id, rule, chain, total_upload, total_download, total_connections, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, rule, chain) DO UPDATE SET
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN rule_chain_traffic.last_seen IS NULL OR rule_chain_traffic.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > rule_chain_traffic.last_seen THEN excluded.last_seen ELSE rule_chain_traffic.last_seen END
		`)
		if err != nil {
			return err
		}
		for _, d := range agg.ruleChainMap {
			if _, err := stmt.ExecContext(ctx, instanceID, d.rule, d.chain, d.upload, d.download, d.connections, timestamp); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	// 7. minute_stats
	if len(agg.minuteMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO minute_stats (instance_id, minute, upload, download, connections)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, minute) DO UPDATE SET
				upload = upload + excluded.upload,
				download = download + excluded.download,
				connections = connections + excluded.connections
		`)
		if err != nil {
			return err
		}
		for minute, d := range agg.minuteMap {
			if _, err := stmt.ExecContext(ctx, instanceID, minute, d.upload, d.download, d.connections); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}
	return nil
}

func upsertRuleEntityAndDimStatsTx(ctx context.Context, tx *sql.Tx, instanceID, timestamp string, agg *trafficBatchAgg) error {
	// 8. rule_domain_traffic
	if len(agg.ruleDomainMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO rule_domain_traffic (instance_id, rule, domain, total_upload, total_download, total_connections, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, rule, domain) DO UPDATE SET
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN rule_domain_traffic.last_seen IS NULL OR rule_domain_traffic.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > rule_domain_traffic.last_seen THEN excluded.last_seen ELSE rule_domain_traffic.last_seen END
		`)
		if err != nil {
			return err
		}
		for _, d := range agg.ruleDomainMap {
			if _, err := stmt.ExecContext(ctx, instanceID, d.rule, d.domain, d.upload, d.download, d.connections, timestamp); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	// 9. rule_ip_traffic
	if len(agg.ruleIPMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO rule_ip_traffic (instance_id, rule, ip, total_upload, total_download, total_connections, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, rule, ip) DO UPDATE SET
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN rule_ip_traffic.last_seen IS NULL OR rule_ip_traffic.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > rule_ip_traffic.last_seen THEN excluded.last_seen ELSE rule_ip_traffic.last_seen END
		`)
		if err != nil {
			return err
		}
		for _, d := range agg.ruleIPMap {
			if _, err := stmt.ExecContext(ctx, instanceID, d.rule, d.ip, d.upload, d.download, d.connections, timestamp); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	// 10. minute_dim_stats
	if len(agg.minuteDimMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO minute_dim_stats (instance_id, minute, domain, ip, source_ip, chain, rule, upload, download, connections)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, minute, domain, ip, source_ip, chain, rule) DO UPDATE SET
				upload = upload + excluded.upload,
				download = download + excluded.download,
				connections = connections + excluded.connections
		`)
		if err != nil {
			return err
		}
		for _, d := range agg.minuteDimMap {
			if _, err := stmt.ExecContext(ctx, instanceID, d.timeKey, d.domain, d.ip, d.sourceIP, d.chain, d.rule, d.upload, d.download, d.connections); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	// 11. hourly_dim_stats
	if len(agg.hourlyDimMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO hourly_dim_stats (instance_id, hour, domain, ip, source_ip, chain, rule, upload, download, connections)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, hour, domain, ip, source_ip, chain, rule) DO UPDATE SET
				upload = upload + excluded.upload,
				download = download + excluded.download,
				connections = connections + excluded.connections
		`)
		if err != nil {
			return err
		}
		for _, d := range agg.hourlyDimMap {
			if _, err := stmt.ExecContext(ctx, instanceID, d.timeKey, d.domain, d.ip, d.sourceIP, d.chain, d.rule, d.upload, d.download, d.connections); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}
	return nil
}

func upsertEntityProxyStatsTx(ctx context.Context, tx *sql.Tx, instanceID, timestamp string, agg *trafficBatchAgg) error {
	// 12. domain_proxy_stats
	if len(agg.domainProxyMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO domain_proxy_stats (instance_id, domain, chain, total_upload, total_download, total_connections, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, domain, chain) DO UPDATE SET
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN domain_proxy_stats.last_seen IS NULL OR domain_proxy_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > domain_proxy_stats.last_seen THEN excluded.last_seen ELSE domain_proxy_stats.last_seen END
		`)
		if err != nil {
			return err
		}
		for _, d := range agg.domainProxyMap {
			if _, err := stmt.ExecContext(ctx, instanceID, d.domain, d.chain, d.upload, d.download, d.connections, timestamp); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	// 13. ip_proxy_stats
	if len(agg.ipProxyMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO ip_proxy_stats (instance_id, ip, chain, total_upload, total_download, total_connections, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, ip, chain) DO UPDATE SET
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN ip_proxy_stats.last_seen IS NULL OR ip_proxy_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > ip_proxy_stats.last_seen THEN excluded.last_seen ELSE ip_proxy_stats.last_seen END
		`)
		if err != nil {
			return err
		}
		domStmt, err := tx.PrepareContext(ctx, `
			UPDATE ip_proxy_stats SET domains = CASE
				WHEN domains IS NULL OR domains = '' THEN ?
				WHEN LENGTH(domains) > 4000 THEN domains
				WHEN INSTR(',' || domains || ',', ',' || ? || ',') > 0 THEN domains
				ELSE domains || ',' || ? END
			WHERE instance_id = ? AND ip = ? AND chain = ?
		`)
		if err != nil {
			_ = stmt.Close()
			return err
		}
		for _, d := range agg.ipProxyMap {
			if _, err := stmt.ExecContext(ctx, instanceID, d.ip, d.chain, d.upload, d.download, d.connections, timestamp); err != nil {
				_ = stmt.Close()
				_ = domStmt.Close()
				return err
			}
			for dom := range d.domains {
				if _, err := domStmt.ExecContext(ctx, dom, dom, dom, instanceID, d.ip, d.chain); err != nil {
					_ = stmt.Close()
					_ = domStmt.Close()
					return err
				}
			}
		}
		_ = stmt.Close()
		_ = domStmt.Close()
	}
	return nil
}

func upsertDeviceStatsTx(ctx context.Context, tx *sql.Tx, instanceID, timestamp string, agg *trafficBatchAgg) error {
	// 14. device_stats / device_domain_stats / device_ip_stats
	if len(agg.deviceMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO device_stats (instance_id, source_ip, total_upload, total_download, total_connections, last_seen)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, source_ip) DO UPDATE SET
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN device_stats.last_seen IS NULL OR device_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > device_stats.last_seen THEN excluded.last_seen ELSE device_stats.last_seen END
		`)
		if err != nil {
			return err
		}
		for srcIP, d := range agg.deviceMap {
			if _, err := stmt.ExecContext(ctx, instanceID, srcIP, d.upload, d.download, d.connections, timestamp); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	if len(agg.deviceDomainMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO device_domain_stats (instance_id, source_ip, domain, total_upload, total_download, total_connections, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, source_ip, domain) DO UPDATE SET
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN device_domain_stats.last_seen IS NULL OR device_domain_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > device_domain_stats.last_seen THEN excluded.last_seen ELSE device_domain_stats.last_seen END
		`)
		if err != nil {
			return err
		}
		for _, d := range agg.deviceDomainMap {
			if _, err := stmt.ExecContext(ctx, instanceID, d.sourceIP, d.domain, d.upload, d.download, d.connections, timestamp); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	if len(agg.deviceIPMap) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO device_ip_stats (instance_id, source_ip, ip, total_upload, total_download, total_connections, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, source_ip, ip) DO UPDATE SET
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN device_ip_stats.last_seen IS NULL OR device_ip_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > device_ip_stats.last_seen THEN excluded.last_seen ELSE device_ip_stats.last_seen END
		`)
		if err != nil {
			return err
		}
		for _, d := range agg.deviceIPMap {
			if _, err := stmt.ExecContext(ctx, instanceID, d.sourceIP, d.ip, d.upload, d.download, d.connections, timestamp); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}
	return nil
}
