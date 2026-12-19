// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/database/repositories/rule.repository.ts
package query

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"

	"github.com/Derrors/ohmynet/internal/traffic/realtime"
)

const defaultRuleChainFlowMaxRows = 2000

// GetRuleStats 查询规则流量排行。
func (r *Repository) GetRuleStats(ctx context.Context, instanceID, start, end string) ([]realtime.RuleStats, error) {
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT rule, MAX(chain), SUM(upload), SUM(download), SUM(connections), MAX(%s)
			FROM %s
			WHERE instance_id = ? AND %s >= ? AND %s <= ?
			GROUP BY rule
			ORDER BY (SUM(upload) + SUM(download)) DESC
		`, spec.TimeCol, spec.Table, spec.TimeCol, spec.TimeCol)
		rows, err := r.readDB().QueryContext(ctx, q, instanceID, spec.StartKey, spec.EndKey)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanRuleStats(rows)
	}

	rows, err := r.readDB().QueryContext(ctx, `
		SELECT rule, final_proxy, total_upload, total_download, total_connections, CAST(last_seen AS TEXT)
		FROM rule_stats
		WHERE instance_id = ?
		ORDER BY (total_upload + total_download) DESC
	`, instanceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRuleStats(rows)
}

func scanRuleStats(rows *sql.Rows) ([]realtime.RuleStats, error) {
	out := make([]realtime.RuleStats, 0)
	for rows.Next() {
		var rs realtime.RuleStats
		var finalProxy sql.NullString
		if err := rows.Scan(&rs.Rule, &finalProxy, &rs.TotalUpload, &rs.TotalDownload, &rs.TotalConnections, &rs.LastSeen); err != nil {
			return nil, err
		}
		rs.FinalProxy = finalProxy.String
		out = append(out, rs)
	}
	return out, rows.Err()
}

// GetRuleProxyMap 查询规则到代理的映射关系。
func (r *Repository) GetRuleProxyMap(ctx context.Context, instanceID string) ([]realtime.RuleProxyMapping, error) {
	rows, err := r.readDB().QueryContext(ctx, `
		SELECT rule, proxy FROM rule_proxy_map
		WHERE instance_id = ?
		ORDER BY rule, proxy
	`, instanceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var order []string
	grouped := make(map[string][]string)
	for rows.Next() {
		var rule, proxy string
		if err := rows.Scan(&rule, &proxy); err != nil {
			return nil, err
		}
		if _, exists := grouped[rule]; !exists {
			order = append(order, rule)
		}
		grouped[rule] = append(grouped[rule], proxy)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]realtime.RuleProxyMapping, 0, len(order))
	for _, rule := range order {
		out = append(out, realtime.RuleProxyMapping{Rule: rule, Proxies: grouped[rule]})
	}
	return out, nil
}

// GetRuleDomains 查询命中指定规则的域名排行。
func (r *Repository) GetRuleDomains(ctx context.Context, instanceID, rule string, limit int, start, end string) ([]realtime.DomainStats, error) {
	limit = parseLimit(limit, 50, 20000)
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT domain, SUM(upload), SUM(download), SUM(connections), MAX(%s),
			       GROUP_CONCAT(DISTINCT ip), GROUP_CONCAT(DISTINCT chain)
			FROM %s
			WHERE instance_id = ? AND %s >= ? AND %s <= ? AND rule = ? AND domain != ''
			GROUP BY domain ORDER BY (SUM(upload) + SUM(download)) DESC LIMIT ?
		`, spec.TimeCol, spec.Table, spec.TimeCol, spec.TimeCol)
		rows, err := r.readDB().QueryContext(ctx, q, instanceID, spec.StartKey, spec.EndKey, rule, limit)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return r.scanRuleDomains(ctx, instanceID, rule, rows)
	}

	rows, err := r.readDB().QueryContext(ctx, `
		SELECT rdt.domain, rdt.total_upload, rdt.total_download, rdt.total_connections, CAST(rdt.last_seen AS TEXT),
		       ds.ips, ds.chains
		FROM rule_domain_traffic rdt
		LEFT JOIN domain_stats ds ON rdt.instance_id = ds.instance_id AND rdt.domain = ds.domain
		WHERE rdt.instance_id = ? AND rdt.rule = ?
		ORDER BY (rdt.total_upload + rdt.total_download) DESC LIMIT ?
	`, instanceID, rule, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return r.scanRuleDomains(ctx, instanceID, rule, rows)
}

func (r *Repository) scanRuleDomains(ctx context.Context, instanceID, rule string, rows *sql.Rows) ([]realtime.DomainStats, error) {
	out := make([]realtime.DomainStats, 0)
	for rows.Next() {
		var d realtime.DomainStats
		var ips, chains sql.NullString
		if err := rows.Scan(&d.Domain, &d.TotalUpload, &d.TotalDownload, &d.TotalConnections, &d.LastSeen, &ips, &chains); err != nil {
			return nil, err
		}
		d.IPs = splitCSV(ips)
		d.Rules = []string{rule}
		d.Chains = splitCSV(chains)
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	needExpand := false
	for i := range out {
		if hasAnyShortChain(out[i].Chains) {
			needExpand = true
			break
		}
	}
	if needExpand {
		if exp := loadRuleChainExpander(ctx, r.readDB(), instanceID); exp != nil {
			rulesArg := []string{rule}
			for i := range out {
				out[i].Chains = exp.expand(out[i].Chains, rulesArg)
			}
		}
	}
	return out, nil
}

// GetRuleIPsWithRawGeo 查询命中指定规则的目标 IP 排行，同时保留原始 4 元组 GeoIP 数组。
func (r *Repository) GetRuleIPsWithRawGeo(ctx context.Context, instanceID, rule string, limit int, start, end string) ([]IPStatsWithRawGeo, error) {
	limit = parseLimit(limit, 50, 20000)
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT m.ip,
			       GROUP_CONCAT(DISTINCT CASE WHEN m.domain != '' THEN m.domain END),
			       SUM(m.upload), SUM(m.download), SUM(m.connections), MAX(m.%s),
			       COALESCE(i.asn, g.asn),
			       %s,
			       GROUP_CONCAT(DISTINCT m.chain)
			FROM %s m
			LEFT JOIN ip_stats i ON m.instance_id = i.instance_id AND m.ip = i.ip
			LEFT JOIN geoip_cache g ON m.ip = g.ip
			WHERE m.instance_id = ? AND m.%s >= ? AND m.%s <= ? AND m.rule = ? AND m.ip != ''
			GROUP BY m.ip ORDER BY (SUM(m.upload) + SUM(m.download)) DESC LIMIT ?
		`, spec.TimeCol, geoIPSelectExpr, spec.Table, spec.TimeCol, spec.TimeCol)
		rows, err := r.readDB().QueryContext(ctx, q, instanceID, spec.StartKey, spec.EndKey, rule, limit)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return r.scanRuleIPs(ctx, instanceID, rule, rows)
	}

	q := fmt.Sprintf(`
		SELECT rit.ip, i.domains, rit.total_upload, rit.total_download, rit.total_connections, CAST(rit.last_seen AS TEXT),
		       COALESCE(i.asn, g.asn),
		       %s,
		       i.chains
		FROM rule_ip_traffic rit
		LEFT JOIN ip_stats i ON rit.instance_id = i.instance_id AND rit.ip = i.ip
		LEFT JOIN geoip_cache g ON rit.ip = g.ip
		WHERE rit.instance_id = ? AND rit.rule = ? AND rit.ip != ''
		ORDER BY (rit.total_upload + rit.total_download) DESC LIMIT ?
	`, geoIPSelectExpr)
	rows, err := r.readDB().QueryContext(ctx, q, instanceID, rule, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return r.scanRuleIPs(ctx, instanceID, rule, rows)
}

func (r *Repository) scanRuleIPs(ctx context.Context, instanceID, rule string, rows *sql.Rows) ([]IPStatsWithRawGeo, error) {
	out := make([]IPStatsWithRawGeo, 0)
	for rows.Next() {
		var item IPStatsWithRawGeo
		var domains, asn, geoRaw, chains sql.NullString
		if err := rows.Scan(&item.IP, &domains, &item.TotalUpload, &item.TotalDownload, &item.TotalConnections, &item.LastSeen, &asn, &geoRaw, &chains); err != nil {
			return nil, err
		}
		item.Domains = splitCSV(domains)
		item.ASN = asn.String
		item.GeoIPArray = ParseGeoIPArrayJSON(geoRaw)
		item.GeoIP = NormalizeGeoIPArray(item.GeoIPArray)
		item.Chains = splitCSV(chains)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	needExpand := false
	for i := range out {
		if hasAnyShortChain(out[i].Chains) {
			needExpand = true
			break
		}
	}
	if needExpand {
		if exp := loadRuleChainExpander(ctx, r.readDB(), instanceID); exp != nil {
			rulesArg := []string{rule}
			for i := range out {
				out[i].Chains = exp.expand(out[i].Chains, rulesArg)
			}
		}
	}
	return out, nil
}

// GetRuleIPs 查询命中指定规则的目标 IP 排行。
func (r *Repository) GetRuleIPs(ctx context.Context, instanceID, rule string, limit int, start, end string) ([]realtime.IPStats, error) {
	rows, err := r.GetRuleIPsWithRawGeo(ctx, instanceID, rule, limit, start, end)
	return stripRawGeo(rows), err
}

// GetRuleDomainProxyStats 查询指定规则下某域名的各代理链流量拆解。
func (r *Repository) GetRuleDomainProxyStats(ctx context.Context, instanceID, rule, domain, start, end string) ([]realtime.ProxyTrafficStats, error) {
	factTable, timeCol := "hourly_dim_stats", "hour"
	conds := []string{"instance_id = ?", "rule = ?", "domain = ?"}
	args := []any{instanceID, rule, domain}
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		factTable, timeCol = spec.Table, spec.TimeCol
		conds = append(conds, timeCol+" >= ?", timeCol+" <= ?")
		args = append(args, spec.StartKey, spec.EndKey)
	}
	q := fmt.Sprintf(`
		SELECT chain, SUM(upload), SUM(download), SUM(connections)
		FROM %s WHERE %s
		GROUP BY chain ORDER BY (SUM(upload) + SUM(download)) DESC
	`, factTable, strings.Join(conds, " AND "))
	rows, err := r.readDB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProxyTrafficStats(rows)
}

// GetRuleDomainIPDetails 查询指定规则下某域名的目标 IP 明细。
func (r *Repository) GetRuleDomainIPDetails(ctx context.Context, instanceID, rule, domain, start, end string, limit int) ([]realtime.IPStats, error) {
	limit = parseLimit(limit, 100, 2000)
	factTable, timeCol := "hourly_dim_stats", "hour"
	conds := []string{"m.instance_id = ?", "m.rule = ?", "m.domain = ?", "m.ip != ''"}
	args := []any{instanceID, rule, domain}
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		factTable, timeCol = spec.Table, spec.TimeCol
		conds = append(conds, "m."+timeCol+" >= ?", "m."+timeCol+" <= ?")
		args = append(args, spec.StartKey, spec.EndKey)
	}
	q := fmt.Sprintf(`
		SELECT m.ip,
		       GROUP_CONCAT(DISTINCT CASE WHEN m.domain != '' THEN m.domain END),
		       SUM(m.upload), SUM(m.download), SUM(m.connections), MAX(m.%s),
		       COALESCE(i.asn, g.asn),
		       %s,
		       GROUP_CONCAT(DISTINCT m.chain),
		       GROUP_CONCAT(DISTINCT m.rule)
		FROM %s m
		LEFT JOIN ip_stats i ON m.instance_id = i.instance_id AND m.ip = i.ip
		LEFT JOIN geoip_cache g ON m.ip = g.ip
		WHERE %s
		GROUP BY m.ip ORDER BY (SUM(m.upload) + SUM(m.download)) DESC LIMIT ?
	`, timeCol, geoIPSelectExpr, factTable, strings.Join(conds, " AND "))
	rows, err := r.readDB().QueryContext(ctx, q, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	withRaw, err := r.scanFullIPsWithRules(ctx, instanceID, rows)
	return stripRawGeo(withRaw), err
}

// GetRuleIPProxyStats 查询指定规则下某目标 IP 的各代理链流量拆解。
func (r *Repository) GetRuleIPProxyStats(ctx context.Context, instanceID, rule, ip, start, end string) ([]realtime.ProxyTrafficStats, error) {
	factTable, timeCol := "hourly_dim_stats", "hour"
	conds := []string{"instance_id = ?", "rule = ?", "ip = ?"}
	args := []any{instanceID, rule, ip}
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		factTable, timeCol = spec.Table, spec.TimeCol
		conds = append(conds, timeCol+" >= ?", timeCol+" <= ?")
		args = append(args, spec.StartKey, spec.EndKey)
	}
	q := fmt.Sprintf(`
		SELECT chain, SUM(upload), SUM(download), SUM(connections)
		FROM %s WHERE %s
		GROUP BY chain ORDER BY (SUM(upload) + SUM(download)) DESC
	`, factTable, strings.Join(conds, " AND "))
	rows, err := r.readDB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProxyTrafficStats(rows)
}

// GetRuleIPDomainDetails 查询指定规则下某目标 IP 的域名明细。
func (r *Repository) GetRuleIPDomainDetails(ctx context.Context, instanceID, rule, ip, start, end string, limit int) ([]realtime.DomainStats, error) {
	limit = parseLimit(limit, 100, 2000)
	factTable, timeCol := "hourly_dim_stats", "hour"
	conds := []string{"instance_id = ?", "rule = ?", "ip = ?", "domain != ''"}
	args := []any{instanceID, rule, ip}
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		factTable, timeCol = spec.Table, spec.TimeCol
		conds = append(conds, timeCol+" >= ?", timeCol+" <= ?")
		args = append(args, spec.StartKey, spec.EndKey)
	}
	q := fmt.Sprintf(`
		SELECT domain, SUM(upload), SUM(download), SUM(connections), MAX(%s),
		       GROUP_CONCAT(DISTINCT ip),
		       GROUP_CONCAT(DISTINCT CASE WHEN rule != '' THEN rule END),
		       GROUP_CONCAT(DISTINCT chain)
		FROM %s WHERE %s
		GROUP BY domain ORDER BY (SUM(upload) + SUM(download)) DESC LIMIT ?
	`, timeCol, factTable, strings.Join(conds, " AND "))
	rows, err := r.readDB().QueryContext(ctx, q, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return r.scanFullDomains(ctx, instanceID, rows)
}

// GetRuleChainFlow 构建单条规则的策略链流向图（节点 + 有向边）。
func (r *Repository) GetRuleChainFlow(ctx context.Context, instanceID, rule, start, end string, realtimeRows []realtime.RuleChainRow) (realtime.RuleChainFlow, error) {
	var rows []realtime.RuleChainRow
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT chain, SUM(upload), SUM(download), SUM(connections)
			FROM %s
			WHERE instance_id = ? AND %s >= ? AND %s <= ? AND rule = ? AND chain != ''
			GROUP BY chain
		`, spec.Table, spec.TimeCol, spec.TimeCol)
		dbRows, err := r.readDB().QueryContext(ctx, q, instanceID, spec.StartKey, spec.EndKey, rule)
		if err != nil {
			return realtime.RuleChainFlow{Nodes: []realtime.RuleChainFlowNode{}, Links: []realtime.RuleChainFlowLink{}}, err
		}
		for dbRows.Next() {
			var rc realtime.RuleChainRow
			rc.Rule = rule
			if err := dbRows.Scan(&rc.Chain, &rc.TotalUpload, &rc.TotalDownload, &rc.TotalConnections); err != nil {
				dbRows.Close()
				return realtime.RuleChainFlow{Nodes: []realtime.RuleChainFlowNode{}, Links: []realtime.RuleChainFlowLink{}}, err
			}
			rows = append(rows, rc)
		}
		dbRows.Close()

		baseline, err := r.loadRuleChainBaseline(ctx, instanceID, rule)
		if err != nil {
			return realtime.RuleChainFlow{Nodes: []realtime.RuleChainFlowNode{}, Links: []realtime.RuleChainFlowLink{}}, err
		}
		rows = remapRangeRowsToFullChains(rows, baseline)
	} else {
		var err error
		rows, err = r.loadRuleChainBaseline(ctx, instanceID, rule)
		if err != nil {
			return realtime.RuleChainFlow{Nodes: []realtime.RuleChainFlowNode{}, Links: []realtime.RuleChainFlowLink{}}, err
		}
	}

	rows = mergeRealtimeRuleChains(rows, realtimeRows, rule)

	type nodeAgg struct {
		name             string
		layer            int
		totalUpload      int64
		totalDownload    int64
		totalConnections int64
	}
	nodeOrder := make([]string, 0)
	nodeMap := make(map[string]*nodeAgg)
	type edgeKey struct{ src, dst string }
	linkSet := make(map[edgeKey]struct{})
	linkOrder := make([]edgeKey, 0)

	for _, row := range rows {
		flowPath := buildRuleFlowPath(rule, row.Chain)
		if len(flowPath) < 2 {
			continue
		}
		for i, name := range flowPath {
			n, exists := nodeMap[name]
			if !exists {
				n = &nodeAgg{name: name, layer: i}
				nodeMap[name] = n
				nodeOrder = append(nodeOrder, name)
			}
			if i > n.layer {
				n.layer = i
			}
			n.totalUpload += row.TotalUpload
			n.totalDownload += row.TotalDownload
			n.totalConnections += row.TotalConnections
		}
		for i := 0; i < len(flowPath)-1; i++ {
			ek := edgeKey{src: flowPath[i], dst: flowPath[i+1]}
			if _, exists := linkSet[ek]; !exists {
				linkSet[ek] = struct{}{}
				linkOrder = append(linkOrder, ek)
			}
		}
	}

	nodes := make([]realtime.RuleChainFlowNode, 0, len(nodeOrder))
	nodeIdx := make(map[string]int, len(nodeOrder))
	maxLayer := 0
	for i, name := range nodeOrder {
		n := nodeMap[name]
		nodeIdx[name] = i
		if n.layer > maxLayer {
			maxLayer = n.layer
		}
		nodes = append(nodes, realtime.RuleChainFlowNode{
			Name:             n.name,
			Layer:            n.layer,
			TotalUpload:      n.totalUpload,
			TotalDownload:    n.totalDownload,
			TotalConnections: n.totalConnections,
		})
	}
	links := make([]realtime.RuleChainFlowLink, 0, len(linkOrder))
	for _, ek := range linkOrder {
		links = append(links, realtime.RuleChainFlowLink{
			Source: nodeIdx[ek.src],
			Target: nodeIdx[ek.dst],
		})
	}
	return realtime.RuleChainFlow{Nodes: nodes, Links: links, MaxLayer: maxLayer}, nil
}

type ruleChainFlowNodeAgg struct {
	name             string
	layer            int
	nodeType         string
	totalUpload      int64
	totalDownload    int64
	totalConnections int64
	rules            map[string]struct{}
}

type ruleChainFlowEdgeKey struct {
	src string
	dst string
}

type ruleChainFlowGraph struct {
	nodeMap       map[string]*ruleChainFlowNodeAgg
	linkRules     map[ruleChainFlowEdgeKey]map[string]struct{}
	rulePathNodes map[string]map[string]struct{}
	rulePathLinks map[string]map[ruleChainFlowEdgeKey]struct{}
	outgoing      map[string]map[string]struct{}
	incoming      map[string]map[string]struct{}
}

// GetAllRuleChainFlows 构建全部规则合并后的统一策略链流向 DAG（含节点分层、类型标注与规则路径索引）。
func (r *Repository) GetAllRuleChainFlows(ctx context.Context, instanceID, start, end string, realtimeRows []realtime.RuleChainRow) (realtime.RuleChainFlowAll, error) {
	empty := realtime.RuleChainFlowAll{
		Nodes:     []realtime.RuleChainFlowNode{},
		Links:     []realtime.RuleChainFlowLink{},
		RulePaths: map[string]realtime.RulePathIndices{},
	}

	rows, err := r.loadAllRuleChainRows(ctx, instanceID, start, end)
	if err != nil {
		return empty, err
	}
	rows = mergeRealtimeRuleChains(rows, realtimeRows, "")

	graph := collectRuleChainFlowGraph(rows)
	return finalizeRuleChainFlowAll(graph), nil
}

func (r *Repository) loadAllRuleChainRows(ctx context.Context, instanceID, start, end string) ([]realtime.RuleChainRow, error) {
	var rows []realtime.RuleChainRow
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT rule, chain, SUM(upload), SUM(download), SUM(connections)
			FROM %s
			WHERE instance_id = ? AND %s >= ? AND %s <= ? AND rule != '' AND chain != ''
			GROUP BY rule, chain
			ORDER BY (SUM(upload) + SUM(download)) DESC
			LIMIT ?
		`, spec.Table, spec.TimeCol, spec.TimeCol)
		dbRows, err := r.readDB().QueryContext(ctx, q, instanceID, spec.StartKey, spec.EndKey, defaultRuleChainFlowMaxRows)
		if err != nil {
			return nil, err
		}
		for dbRows.Next() {
			var rc realtime.RuleChainRow
			if err := dbRows.Scan(&rc.Rule, &rc.Chain, &rc.TotalUpload, &rc.TotalDownload, &rc.TotalConnections); err != nil {
				dbRows.Close()
				return nil, err
			}
			rows = append(rows, rc)
		}
		dbRows.Close()

		baseline, err := r.loadRuleChainBaseline(ctx, instanceID, "")
		if err != nil {
			return nil, err
		}
		return remapRangeRowsToFullChains(rows, baseline), nil
	}

	dbRows, err := r.readDB().QueryContext(ctx, `
		SELECT rule, chain, total_upload, total_download, total_connections
		FROM rule_chain_traffic
		WHERE instance_id = ?
		ORDER BY (total_upload + total_download) DESC
		LIMIT ?
	`, instanceID, defaultRuleChainFlowMaxRows)
	if err != nil {
		return nil, err
	}
	for dbRows.Next() {
		var rc realtime.RuleChainRow
		if err := dbRows.Scan(&rc.Rule, &rc.Chain, &rc.TotalUpload, &rc.TotalDownload, &rc.TotalConnections); err != nil {
			dbRows.Close()
			return nil, err
		}
		rows = append(rows, rc)
	}
	dbRows.Close()
	return rows, nil
}

func collectRuleChainFlowGraph(rows []realtime.RuleChainRow) *ruleChainFlowGraph {
	g := &ruleChainFlowGraph{
		nodeMap:       make(map[string]*ruleChainFlowNodeAgg),
		linkRules:     make(map[ruleChainFlowEdgeKey]map[string]struct{}),
		rulePathNodes: make(map[string]map[string]struct{}),
		rulePathLinks: make(map[string]map[ruleChainFlowEdgeKey]struct{}),
		outgoing:      make(map[string]map[string]struct{}),
		incoming:      make(map[string]map[string]struct{}),
	}

	for _, row := range rows {
		if _, ok := g.rulePathNodes[row.Rule]; !ok {
			g.rulePathNodes[row.Rule] = make(map[string]struct{})
			g.rulePathLinks[row.Rule] = make(map[ruleChainFlowEdgeKey]struct{})
		}
		flowPath := buildRuleFlowPath(row.Rule, row.Chain)
		if len(flowPath) < 2 {
			continue
		}
		for i, name := range flowPath {
			n, exists := g.nodeMap[name]
			if !exists {
				n = &ruleChainFlowNodeAgg{name: name, layer: i, rules: make(map[string]struct{})}
				g.nodeMap[name] = n
			}
			n.totalUpload += row.TotalUpload
			n.totalDownload += row.TotalDownload
			n.totalConnections += row.TotalConnections
			n.rules[row.Rule] = struct{}{}
			if i > n.layer {
				n.layer = i
			}
			g.rulePathNodes[row.Rule][name] = struct{}{}
		}
		for i := 0; i < len(flowPath)-1; i++ {
			src, dst := flowPath[i], flowPath[i+1]
			ek := ruleChainFlowEdgeKey{src: src, dst: dst}
			if _, ok := g.linkRules[ek]; !ok {
				g.linkRules[ek] = make(map[string]struct{})
			}
			g.linkRules[ek][row.Rule] = struct{}{}
			g.rulePathLinks[row.Rule][ek] = struct{}{}
			if _, ok := g.outgoing[src]; !ok {
				g.outgoing[src] = make(map[string]struct{})
			}
			g.outgoing[src][dst] = struct{}{}
			if _, ok := g.incoming[dst]; !ok {
				g.incoming[dst] = make(map[string]struct{})
			}
			g.incoming[dst][src] = struct{}{}
		}
	}
	return g
}

func isBuiltInPolicyNode(name string) bool {
	return name == "DIRECT" || name == "REJECT" || name == "REJECT-TINY"
}

func ruleFlowNodeTypeOrder(t string) int {
	switch t {
	case "rule":
		return 0
	case "group":
		return 1
	default:
		return 2
	}
}

func finalizeRuleChainFlowAll(g *ruleChainFlowGraph) realtime.RuleChainFlowAll {
	computedMaxLayer := 0
	allNodes := make([]*ruleChainFlowNodeAgg, 0, len(g.nodeMap))
	for name, n := range g.nodeMap {
		hasOut := len(g.outgoing[name]) > 0
		hasIn := len(g.incoming[name]) > 0
		switch {
		case !hasIn:
			n.nodeType = "rule"
			n.layer = 0
		case !hasOut && !isBuiltInPolicyNode(name):
			n.nodeType = "proxy"
		default:
			n.nodeType = "group"
		}
		if n.layer > computedMaxLayer {
			computedMaxLayer = n.layer
		}
		allNodes = append(allNodes, n)
	}
	for _, n := range allNodes {
		if n.nodeType == "proxy" {
			n.layer = computedMaxLayer
		}
	}

	sort.Slice(allNodes, func(i, j int) bool {
		if allNodes[i].layer != allNodes[j].layer {
			return allNodes[i].layer < allNodes[j].layer
		}
		ti, tj := ruleFlowNodeTypeOrder(allNodes[i].nodeType), ruleFlowNodeTypeOrder(allNodes[j].nodeType)
		if ti != tj {
			return ti < tj
		}
		return allNodes[i].name < allNodes[j].name
	})

	nodes := make([]realtime.RuleChainFlowNode, 0, len(allNodes))
	nodeIdx := make(map[string]int, len(allNodes))
	maxLayer := 0
	for i, n := range allNodes {
		nodeIdx[n.name] = i
		if n.layer > maxLayer {
			maxLayer = n.layer
		}
		nodes = append(nodes, realtime.RuleChainFlowNode{
			Name:             n.name,
			Layer:            n.layer,
			NodeType:         n.nodeType,
			TotalUpload:      n.totalUpload,
			TotalDownload:    n.totalDownload,
			TotalConnections: n.totalConnections,
			Rules:            mapKeysSorted(n.rules),
		})
	}

	edgeKeys := make([]ruleChainFlowEdgeKey, 0, len(g.linkRules))
	for ek := range g.linkRules {
		edgeKeys = append(edgeKeys, ek)
	}
	sort.Slice(edgeKeys, func(i, j int) bool {
		if edgeKeys[i].src != edgeKeys[j].src {
			return edgeKeys[i].src < edgeKeys[j].src
		}
		return edgeKeys[i].dst < edgeKeys[j].dst
	})

	links := make([]realtime.RuleChainFlowLink, 0, len(edgeKeys))
	linkIdx := make(map[ruleChainFlowEdgeKey]int, len(edgeKeys))
	for _, ek := range edgeKeys {
		si, sok := nodeIdx[ek.src]
		ti, tok := nodeIdx[ek.dst]
		if !sok || !tok {
			continue
		}
		linkIdx[ek] = len(links)
		links = append(links, realtime.RuleChainFlowLink{
			Source: si,
			Target: ti,
			Rules:  mapKeysSorted(g.linkRules[ek]),
		})
	}

	rulePaths := make(map[string]realtime.RulePathIndices, len(g.rulePathNodes))
	for rule, nSet := range g.rulePathNodes {
		nIndices := make([]int, 0, len(nSet))
		for n := range nSet {
			if idx, ok := nodeIdx[n]; ok {
				nIndices = append(nIndices, idx)
			}
		}
		sort.Ints(nIndices)
		lIndices := make([]int, 0, len(g.rulePathLinks[rule]))
		for ek := range g.rulePathLinks[rule] {
			if idx, ok := linkIdx[ek]; ok {
				lIndices = append(lIndices, idx)
			}
		}
		sort.Ints(lIndices)
		rulePaths[rule] = realtime.RulePathIndices{
			NodeIndices: nIndices,
			LinkIndices: lIndices,
		}
	}

	return realtime.RuleChainFlowAll{
		Nodes:     nodes,
		Links:     links,
		RulePaths: rulePaths,
		MaxLayer:  maxLayer,
	}
}

func (r *Repository) loadRuleChainBaseline(ctx context.Context, instanceID, rule string) ([]realtime.RuleChainRow, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if rule != "" {
		rows, err = r.readDB().QueryContext(ctx, `
			SELECT rule, chain, total_upload, total_download, total_connections
			FROM rule_chain_traffic WHERE instance_id = ? AND rule = ?
		`, instanceID, rule)
	} else {
		rows, err = r.readDB().QueryContext(ctx, `
			SELECT rule, chain, total_upload, total_download, total_connections
			FROM rule_chain_traffic WHERE instance_id = ?
		`, instanceID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []realtime.RuleChainRow
	for rows.Next() {
		var rc realtime.RuleChainRow
		if err := rows.Scan(&rc.Rule, &rc.Chain, &rc.TotalUpload, &rc.TotalDownload, &rc.TotalConnections); err != nil {
			return nil, err
		}
		out = append(out, rc)
	}
	return out, rows.Err()
}

func mergeRealtimeRuleChains(base, rtRows []realtime.RuleChainRow, filterRule string) []realtime.RuleChainRow {
	if len(rtRows) == 0 {
		return base
	}
	idxByKey := make(map[string]int, len(base))
	out := make([]realtime.RuleChainRow, len(base))
	copy(out, base)
	for i, row := range out {
		idxByKey[row.Rule+"\x00"+row.Chain] = i
	}
	for _, rt := range rtRows {
		if filterRule != "" && rt.Rule != filterRule {
			continue
		}
		key := rt.Rule + "\x00" + rt.Chain
		if idx, ok := idxByKey[key]; ok {
			out[idx].TotalUpload += rt.TotalUpload
			out[idx].TotalDownload += rt.TotalDownload
			out[idx].TotalConnections += rt.TotalConnections
		} else {
			idxByKey[key] = len(out)
			out = append(out, rt)
		}
	}
	return out
}

func mapKeysSorted(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
