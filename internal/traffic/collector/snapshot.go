// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/collector/gateway.collector.ts
//
// 相对 neko-master 的有意偏差说明：
//   - 计数器回退改为上行与下行各自独立判定：仅某单方向回退时，该方向按新累计值计入、另一方向仍按差值计入，
//     且不将连接重置为新连接（避免未回退方向把全部历史累计字节重复计入形成流量尖峰，并避免多计连接数）；
//     仅当上行与下行同时回退时，才置 counted=false 按新连接重新计数。
package collector

import (
	"cmp"
	"slices"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

type snapshotFrameStats struct {
	hasNewTraffic          bool
	counterResets          int
	baselinedCount         int
	overflowBaselinedCount int
	enteredOverflow        bool
	exitedOverflow         bool
	forgottenInFrame       int
}

type newConnAdmission struct {
	uploadDelta      int64
	downloadDelta    int64
	connDelta        int64
	counted          bool
	activityMS       int64
	counterReset     bool
	baselined        bool
	overflowBaseline bool
}

func (c *Collector) processHubSnapshot(snap mihomo.Snapshot) {
	// 心跳/保活包（Connections 为 nil）既不构成连接缺席，也不推进生产序号或断档判定。
	if snap.Data == nil || snap.Data.Connections == nil {
		return
	}

	streamGap := false
	hasSeqMeta := snap.SessionID > 0 && snap.CompleteSeq > 0
	c.connMu.Lock()
	if hasSeqMeta {
		if c.hasProducerMeta {
			if snap.SessionID != c.lastProducerSession || snap.CompleteSeq != c.lastProducerSeq+1 {
				streamGap = true
			}
		} else if c.snapshotSeq > 0 {
			// 从无生产者序号元数据帧（或重订阅前的旧帧）恢复到有序号帧时，
			// 不能仅凭本地已消费序号视作与上一帧连续，必须推进断档。
			streamGap = true
		}
		c.hasProducerMeta = true
		c.lastProducerSession = snap.SessionID
		c.lastProducerSeq = snap.CompleteSeq
	} else {
		// 订阅流帧未携带与消息原子同行的生产者序号元数据时，无法证实未发生覆盖丢帧，
		// 统一走明确保守断档分支，不依赖另一次原子读 sub.Dropped() 猜测连续性。
		c.hasProducerMeta = false
		c.lastProducerSession = 0
		c.lastProducerSeq = 0
		streamGap = true
	}
	c.connMu.Unlock()

	c.processSnapshot(snap.Data, streamGap)
}

// ProcessSnapshot 处理单次 /connections 快照，计算增量并写入 BatchBuffer 与 RealtimeStore。
func (c *Collector) ProcessSnapshot(data *mihomo.ConnectionsData) {
	c.processSnapshot(data, false)
}

func (c *Collector) processSnapshot(data *mihomo.ConnectionsData, streamGap bool) {
	// 心跳/保活包（例如 {"memory": 1024}，Connections 为 nil）直接忽略，不更新 lastSnapshotAt 且不清理连接。
	if data == nil || data.Connections == nil {
		return
	}

	nowMS := c.clock().UTC().UnixMilli()
	currentIDs := make(map[string]struct{}, len(data.Connections))
	geoBatchByIP := make(map[string]*geoTrafficAgg)
	var frame snapshotFrameStats

	c.connMu.Lock()
	if streamGap {
		c.continuityEpoch++
	}
	c.snapshotSeq++
	c.lastSnapshotAtMS = nowMS
	inOverflowAtFrameStart := c.overflowDegraded
	overflowMaxStart := c.overflowMaxStartMS
	overflowAllHaveStart := c.overflowAllHaveStartMS

	// 1. 线性归类本帧连接：区分已跟踪与新增（同帧重复 ID 仅处理首次），避免遍历期间被后续新连接连锁驱逐。
	existingIndices, newIndices, activeDiffStart := c.classifySnapshotConnectionsLocked(data.Connections, currentIDs)

	// 2. 先清理本帧已正常关闭的连接，将「正常关闭」与「超过上限触发的容量驱逐」严格分离。
	c.removeClosedConnectionsLocked(currentIDs)

	// 3. 优先结算本帧仍存在的已跟踪连接增量并刷新其时间戳，保证老连接绝不在计算增量前被提前驱逐。
	c.settleExistingConnectionsLocked(data.Connections, existingIndices, nowMS, geoBatchByIP, &frame)

	// 4. 批量接入本帧新增连接（不在循环内逐条扫描全表）。
	c.admitNewConnectionsLocked(
		data.Connections,
		newIndices,
		activeDiffStart,
		inOverflowAtFrameStart,
		overflowMaxStart,
		overflowAllHaveStart,
		nowMS,
		geoBatchByIP,
		&frame,
	)

	// 5. 若全帧合并后仍超过硬上限，按确定性次序 (lastSeenMS, lastActivityMS, id) 单次批量裁剪至上限，
	//    并依据本帧是否发生驱逐记忆溢出同步维护有界超限降级状态。
	frame.enteredOverflow, frame.exitedOverflow, frame.forgottenInFrame = c.pruneActiveConnectionsToCapLocked()

	shouldNotify := false
	if frame.hasNewTraffic && c.onTrafficUpdate != nil && nowMS-c.lastBroadcastMS > c.broadcastThrottle.Milliseconds() {
		c.lastBroadcastMS = nowMS
		shouldNotify = true
	}
	c.connMu.Unlock()

	c.finishSnapshotAfterUnlock(frame, nowMS, geoBatchByIP, shouldNotify)
}

func (c *Collector) classifySnapshotConnectionsLocked(
	conns []mihomo.Connection,
	currentIDs map[string]struct{},
) ([]int, []int, map[string]struct{}) {
	// 若已跟踪活动对象与当前样本均具备可信 Start 且不等，说明同一 ID 已被新连接复用，
	// 结算前直接移除旧活动对象并转交既有新连接路径，确保帧末逐出记忆留存本帧新身份与基线。
	existingIndices := make([]int, 0, len(conns))
	newIndices := make([]int, 0)
	var activeDiffStart map[string]struct{}

	for i := range conns {
		id := conns[i].ID
		if id == "" {
			continue
		}
		if _, dup := currentIDs[id]; dup {
			continue
		}
		currentIDs[id] = struct{}{}
		if existing, ok := c.activeConnections[id]; ok {
			if existing.hasStartMS {
				if startMS, hasStartMS := ParseConnectionStartMS(conns[i].Start); hasStartMS && existing.startMS != startMS {
					delete(c.activeConnections, id)
					if activeDiffStart == nil {
						activeDiffStart = make(map[string]struct{})
					}
					activeDiffStart[id] = struct{}{}
					newIndices = append(newIndices, i)
					continue
				}
			}
			existingIndices = append(existingIndices, i)
		} else {
			newIndices = append(newIndices, i)
		}
	}
	return existingIndices, newIndices, activeDiffStart
}

func (c *Collector) removeClosedConnectionsLocked(currentIDs map[string]struct{}) {
	// 与 neko-master 一致：关闭前最后不足 1 秒的增量自然丢失。
	for connID := range c.activeConnections {
		if _, alive := currentIDs[connID]; !alive {
			delete(c.activeConnections, connID)
		}
	}
}

func (c *Collector) settleExistingConnectionsLocked(
	conns []mihomo.Connection,
	existingIndices []int,
	nowMS int64,
	geoBatchByIP map[string]*geoTrafficAgg,
	frame *snapshotFrameStats,
) {
	for _, idx := range existingIndices {
		conn := &conns[idx]
		existing := c.activeConnections[conn.ID]

		// 按上行与下行各自计算增量或处理计数器回退；
		// 仅当两方向同时回退时，才视为连接重置并重新计入连接数。
		upReset := conn.Upload < existing.lastUpload
		downReset := conn.Download < existing.lastDownload
		var uploadDelta, downloadDelta int64
		if upReset {
			uploadDelta = conn.Upload
		} else {
			uploadDelta = conn.Upload - existing.lastUpload
		}
		if downReset {
			downloadDelta = conn.Download
		} else {
			downloadDelta = conn.Download - existing.lastDownload
		}
		if upReset || downReset {
			frame.counterResets++
		}
		if upReset && downReset {
			existing.counted = false
		}

		// 即使空闲也刷新 lastUpload/lastDownload/lastSeenMS；有实际字节增量时同步推进 lastActivityMS。
		existing.lastUpload = conn.Upload
		existing.lastDownload = conn.Download
		existing.lastSeenMS = nowMS

		if uploadDelta > 0 || downloadDelta > 0 {
			existing.lastActivityMS = nowMS
			var connections int64
			if !existing.counted {
				connections = 1
				existing.counted = true
			}
			existing.totalUpload += uploadDelta
			existing.totalDownload += downloadDelta

			existingRule := existing.rule
			if existingRule == "" {
				existingRule = "Match"
			}
			c.recordDelta(
				existing.domain,
				existing.ip,
				existing.sourceIP,
				existing.chains,
				existingRule,
				existing.rulePayload,
				uploadDelta,
				downloadDelta,
				connections,
				nowMS,
			)
			if c.geoLookup != nil && existing.ip != "" {
				addGeoAgg(geoBatchByIP, existing.ip, uploadDelta, downloadDelta, connections)
			}
			frame.hasNewTraffic = true
		}
	}
}

func (c *Collector) admitNewConnectionsLocked(
	conns []mihomo.Connection,
	newIndices []int,
	activeDiffStart map[string]struct{},
	inOverflowAtFrameStart bool,
	overflowMaxStart int64,
	overflowAllHaveStart bool,
	nowMS int64,
	geoBatchByIP map[string]*geoTrafficAgg,
	frame *snapshotFrameStats,
) {
	for _, idx := range newIndices {
		conn := &conns[idx]
		domain := conn.Metadata.Host
		if domain == "" {
			domain = conn.Metadata.SniffHost
		}
		ip := conn.Metadata.DestinationIP
		sourceIP := conn.Metadata.SourceIP
		var chains []string
		if conn.Chains == nil {
			chains = []string{"DIRECT"}
		} else {
			chains = append([]string(nil), conn.Chains...)
		}
		rule := conn.Rule
		if rule == "" {
			rule = "Match"
		}
		rulePayload := conn.RulePayload

		startMS, hasStartMS := ParseConnectionStartMS(conn.Start)
		_, replacedActiveDiffStart := activeDiffStart[conn.ID]
		evictedPrev, wasEvicted := c.consumeCapacityEvictedLocked(conn.ID)
		if replacedActiveDiffStart {
			evictedPrev, wasEvicted = nil, false
		}

		adm := c.evaluateNewConnectionAdmissionLocked(
			conn,
			startMS,
			hasStartMS,
			replacedActiveDiffStart,
			evictedPrev,
			wasEvicted,
			inOverflowAtFrameStart,
			overflowMaxStart,
			overflowAllHaveStart,
			nowMS,
		)
		if adm.counterReset {
			frame.counterResets++
		}
		if adm.baselined {
			frame.baselinedCount++
		}
		if adm.overflowBaseline {
			frame.overflowBaselinedCount++
		}

		c.activeConnections[conn.ID] = &trackedConnection{
			id:             conn.ID,
			domain:         domain,
			ip:             ip,
			chains:         chains,
			rule:           rule,
			rulePayload:    rulePayload,
			lastUpload:     conn.Upload,
			lastDownload:   conn.Download,
			totalUpload:    conn.Upload,
			totalDownload:  conn.Download,
			counted:        adm.counted,
			sourceIP:       sourceIP,
			startMS:        startMS,
			hasStartMS:     hasStartMS,
			lastSeenMS:     nowMS,
			lastActivityMS: adm.activityMS,
		}

		if adm.uploadDelta > 0 || adm.downloadDelta > 0 {
			c.recordDelta(domain, ip, sourceIP, chains, rule, rulePayload, adm.uploadDelta, adm.downloadDelta, adm.connDelta, nowMS)
			if c.geoLookup != nil && ip != "" {
				addGeoAgg(geoBatchByIP, ip, adm.uploadDelta, adm.downloadDelta, adm.connDelta)
			}
			frame.hasNewTraffic = true
		}
	}
}

func (c *Collector) evaluateNewConnectionAdmissionLocked(
	conn *mihomo.Connection,
	startMS int64,
	hasStartMS bool,
	replacedActiveDiffStart bool,
	evictedPrev *evictedBaseline,
	wasEvicted bool,
	inOverflowAtFrameStart bool,
	overflowMaxStart int64,
	overflowAllHaveStart bool,
	nowMS int64,
) newConnAdmission {
	preexisting := IsPreexistingConnection(conn.Start, c.startedAtMS)

	// 判定有界驱逐记忆重入时的连接身份：
	//   - 双方均有启动时间且相等：凭可信启动时间确认同一连接（即使期间发生 Hub 丢帧或重连）；
	//   - 双方均有启动时间但不同：ID 被新连接复用，按常规新连接路径处理；
	//   - 双方均缺启动时间：
	//       * 紧邻上一完整快照且期间无生产端丢帧/重连断档（nil 心跳不中断连续性）：确认同一连接并精确算差；
	//       * 紧邻上一已消费帧但期间发生已知丢帧/重连/重订阅断档：无法证实是否发生过关闭复用，按保守基线建档；
	//       * 期间明确消费过不含该 ID 的完整快照（明示缺席）：确认为全新连接，按初始流量与新连接计费；
	//   - 仅一侧具备启动时间：紧邻下一消费帧时身份不可确认按保守基线建档，明示缺席后按新连接处理。
	nextConsumed := wasEvicted && c.snapshotSeq == evictedPrev.evictedAtSeq+1
	noGap := wasEvicted && c.continuityEpoch == evictedPrev.evictedEpoch
	evictedContinuous := nextConsumed && noGap
	bothHaveStart := wasEvicted && evictedPrev.hasStartMS && hasStartMS
	bothLackStart := wasEvicted && !evictedPrev.hasStartMS && !hasStartMS
	evictedDiffStart := bothHaveStart && evictedPrev.startMS != startMS
	evictedSameConn := wasEvicted && ((bothHaveStart && evictedPrev.startMS == startMS) ||
		(bothLackStart && evictedContinuous))
	evictedAmbiguous := wasEvicted && !evictedSameConn && nextConsumed && !evictedDiffStart

	var adm newConnAdmission
	if evictedSameConn {
		upReset := conn.Upload < evictedPrev.lastUpload
		downReset := conn.Download < evictedPrev.lastDownload
		if upReset {
			adm.uploadDelta = conn.Upload
		} else {
			adm.uploadDelta = conn.Upload - evictedPrev.lastUpload
		}
		if downReset {
			adm.downloadDelta = conn.Download
		} else {
			adm.downloadDelta = conn.Download - evictedPrev.lastDownload
		}
		if upReset || downReset {
			adm.counterReset = true
		}
		adm.counted = evictedPrev.counted
		if upReset && downReset {
			adm.counted = false
		}
		if adm.uploadDelta > 0 || adm.downloadDelta > 0 {
			adm.activityMS = nowMS
			if !adm.counted {
				adm.connDelta = 1
				adm.counted = true
			}
		} else {
			adm.baselined = true
		}
		return adm
	}

	if !preexisting && !evictedAmbiguous && !evictedDiffStart && !replacedActiveDiffStart && inOverflowAtFrameStart {
		// 超限降级期间，仅对确实未知的连接按高水位猜测降级：若已命中驱逐记忆或原活动对象且双方均具备不同可信 Start
		// （evictedDiffStart / replacedActiveDiffStart），则身份已确证为新连接，不再被超限高水位压成未知基线（启动前仍受 preexisting 约束）；
		// 否则仅当所有被遗忘连接均具备合法启动时间且本连接启动时间严格更晚时才确认新连接。
		if !(overflowAllHaveStart && hasStartMS && startMS > overflowMaxStart) {
			adm.overflowBaseline = true
		}
	}
	rebaselined := preexisting || evictedAmbiguous || adm.overflowBaseline
	hasInitialTraffic := !rebaselined && (conn.Upload > 0 || conn.Download > 0)
	if rebaselined {
		adm.baselined = true
	}
	// 仅当本帧实际观测并计入了确认的新增流量时才标记为本帧活跃；
	// 重基线连接（启动前存量、身份不可确认重入或超限降级建基线）无确认增量，不得冒充活跃去挤占真正增长的连接。
	if hasInitialTraffic {
		adm.uploadDelta = conn.Upload
		adm.downloadDelta = conn.Download
		adm.connDelta = 1
		adm.activityMS = nowMS
		adm.counted = true
	} else {
		switch {
		case evictedAmbiguous:
			// 逐出记忆优先于仅凭新样本补出旧 Start 触发的启动前推断，避免无正当理由覆盖已有逐出计数证据；
			// 同时统一覆盖前次未计数、单向归零保持已计数以及双向同时回退开启新计数周期三种边界。
			adm.counted = resolveEvictedAmbiguousCounted(evictedPrev, conn.Upload, conn.Download)
		case preexisting || adm.overflowBaseline:
			// 启动前已产生流量的连接由旧进程计过连接数；超限降级遗忘后无法知晓前次计数状态，有流量时保守置真避免重计。
			adm.counted = conn.Upload > 0 || conn.Download > 0
		default:
			adm.counted = false
		}
	}
	return adm
}

func (c *Collector) finishSnapshotAfterUnlock(frame snapshotFrameStats, nowMS int64, geoBatchByIP map[string]*geoTrafficAgg, shouldNotify bool) {
	if frame.overflowBaselinedCount > 0 {
		c.overflowBaselined.Add(int64(frame.overflowBaselinedCount))
	}
	if frame.enteredOverflow {
		c.logger.Warn("collector entered bounded overflow degradation because evicted connections exceeded eviction memory",
			"instance_id", c.instanceID, "cap", c.maxActiveConnections, "forgotten_in_frame", frame.forgottenInFrame)
	}
	if frame.exitedOverflow {
		c.logger.Info("collector exited bounded overflow degradation after live connections fit within tracking and eviction memory",
			"instance_id", c.instanceID, "cap", c.maxActiveConnections)
	}
	if frame.baselinedCount > 0 {
		c.baselined.Add(int64(frame.baselinedCount))
		c.logger.Info("baselined preexisting connections without counting prior cumulative traffic",
			"instance_id", c.instanceID, "count", frame.baselinedCount)
	}
	if frame.counterResets > 0 {
		c.counterResets.Add(int64(frame.counterResets))
		c.logger.Info("detected traffic counter regressions; counted each regressed direction from its new cumulative value",
			"instance_id", c.instanceID, "count", frame.counterResets)
	}

	if c.geoLookup != nil && len(geoBatchByIP) > 0 {
		c.dispatchGeoLookups(geoBatchByIP, nowMS)
	}

	if c.batchBuffer.Size() >= c.flushMaxBufferSize && !c.inFlushBackoff(nowMS) {
		c.triggerAsyncFlush()
	}

	if shouldNotify {
		c.onTrafficUpdate(c.instanceID)
	}
}

func (c *Collector) pruneActiveConnectionsToCapLocked() (enteredOverflow bool, exitedOverflow bool, forgottenInFrame int) {
	excess := len(c.activeConnections) - c.maxActiveConnections
	if excess <= 0 {
		if c.overflowDegraded {
			c.overflowDegraded = false
			c.overflowMaxStartMS = 0
			c.overflowAllHaveStartMS = false
			c.overflowDegradedActive.Store(false)
			exitedOverflow = true
		}
		return false, exitedOverflow, 0
	}
	type evictCandidate struct {
		id             string
		lastSeenMS     int64
		lastActivityMS int64
		startMS        int64
		hasStartMS     bool
	}
	compareCandidate := func(a, b evictCandidate) int {
		if d := cmp.Compare(a.lastSeenMS, b.lastSeenMS); d != 0 {
			return d
		}
		if d := cmp.Compare(a.lastActivityMS, b.lastActivityMS); d != 0 {
			return d
		}
		return cmp.Compare(a.id, b.id)
	}
	// 单条超限时走零分配 O(N) 线性选择；多条超限时单次 O(N log N) 确定性排序后批量裁剪。
	// 序关系 (lastSeenMS, lastActivityMS, id) 确保保留与驱逐完全不依赖 Go map 遍历顺序或帧内顺序。
	if excess == 1 {
		var victim evictCandidate
		hasVictim := false
		for id, conn := range c.activeConnections {
			cand := evictCandidate{
				id:             id,
				lastSeenMS:     conn.lastSeenMS,
				lastActivityMS: conn.lastActivityMS,
				startMS:        conn.startMS,
				hasStartMS:     conn.hasStartMS,
			}
			if !hasVictim || compareCandidate(cand, victim) < 0 {
				victim = cand
				hasVictim = true
			}
		}
		if hasVictim {
			victimConn := c.activeConnections[victim.id]
			delete(c.activeConnections, victim.id)
			c.recordCapacityEvictedLocked(victimConn)
			c.capacityEvictions.Add(1)
		}
		// 单条驱逐必能完整写入有界驱逐记忆（cap >= 1），本帧所有存活连接均受跟踪或记忆保护。
		if c.overflowDegraded {
			c.overflowDegraded = false
			c.overflowMaxStartMS = 0
			c.overflowAllHaveStartMS = false
			c.overflowDegradedActive.Store(false)
			exitedOverflow = true
		}
		return false, exitedOverflow, 0
	}
	candidates := make([]evictCandidate, 0, len(c.activeConnections))
	for id, conn := range c.activeConnections {
		candidates = append(candidates, evictCandidate{
			id:             id,
			lastSeenMS:     conn.lastSeenMS,
			lastActivityMS: conn.lastActivityMS,
			startMS:        conn.startMS,
			hasStartMS:     conn.hasStartMS,
		})
	}
	slices.SortFunc(candidates, compareCandidate)

	if excess <= c.maxActiveConnections {
		for i := 0; i < excess; i++ {
			evictID := candidates[i].id
			evictConn := c.activeConnections[evictID]
			delete(c.activeConnections, evictID)
			c.recordCapacityEvictedLocked(evictConn)
		}
		c.capacityEvictions.Add(int64(excess))
		if c.overflowDegraded {
			c.overflowDegraded = false
			c.overflowMaxStartMS = 0
			c.overflowAllHaveStartMS = false
			c.overflowDegradedActive.Store(false)
			exitedOverflow = true
		}
		return false, exitedOverflow, 0
	}

	// 本帧驱逐数量超出有界驱逐记忆容量：前 forgotten 条被逐连接无法留存状态，进入超限降级；
	// 仅把能够留存的后 maxActiveConnections 条写入有界记忆，保持记忆结构始终严格有界。
	forgotten := excess - c.maxActiveConnections
	nextAllHaveStart := true
	var nextMaxStartMS int64
	for i := 0; i < forgotten; i++ {
		cand := candidates[i]
		delete(c.activeConnections, cand.id)
		if !cand.hasStartMS {
			nextAllHaveStart = false
		} else if nextAllHaveStart && cand.startMS > nextMaxStartMS {
			nextMaxStartMS = cand.startMS
		}
	}
	for i := forgotten; i < excess; i++ {
		evictID := candidates[i].id
		evictConn := c.activeConnections[evictID]
		delete(c.activeConnections, evictID)
		c.recordCapacityEvictedLocked(evictConn)
	}
	c.capacityEvictions.Add(int64(excess))

	enteredOverflow = !c.overflowDegraded
	c.overflowDegraded = true
	c.overflowMaxStartMS = nextMaxStartMS
	c.overflowAllHaveStartMS = nextAllHaveStart
	c.overflowDegradedActive.Store(true)
	return enteredOverflow, false, forgotten
}

// resolveEvictedAmbiguousCounted 在有界驱逐记忆以「身份不可确认」路径重入并重基线时，
// 按纯状态判定计算重基线后的 counted 标记：
//   - 前次本就未计过连接数（!prev.counted）：保持 false，待后续首个确认增量补计 1 次；
//   - 前次双方向均已计数且本帧双方向均严格回退（upload < prev.lastUpload && download < prev.lastDownload）：
//     视为新的连接计数周期，置 false，待后续首个确认增量计 1 次（不计入当前有歧义帧自身字节）；
//   - 其余情形（含单向归零、仅单向曾有流量而归零、以及未回退/继续增长）：保留前次已计数状态（true），避免重复计连接数。
func resolveEvictedAmbiguousCounted(prev *evictedBaseline, upload, download int64) bool {
	if prev == nil || !prev.counted {
		return false
	}
	if upload < prev.lastUpload && download < prev.lastDownload {
		return false
	}
	return true
}

func (c *Collector) recordCapacityEvictedLocked(conn *trackedConnection) {
	if conn == nil || c.maxActiveConnections <= 0 {
		return
	}
	if existing, ok := c.evictedIDs[conn.id]; ok {
		existing.lastUpload = conn.lastUpload
		existing.lastDownload = conn.lastDownload
		existing.counted = conn.counted
		existing.startMS = conn.startMS
		existing.hasStartMS = conn.hasStartMS
		existing.evictedAtSeq = c.snapshotSeq
		existing.evictedEpoch = c.continuityEpoch
		c.evictedOrder.MoveToBack(existing.elem)
		return
	}
	for c.evictedOrder.Len() >= c.maxActiveConnections {
		front := c.evictedOrder.Front()
		if front == nil {
			break
		}
		drop := c.evictedOrder.Remove(front).(*evictedBaseline)
		delete(c.evictedIDs, drop.id)
	}
	entry := &evictedBaseline{
		id:           conn.id,
		lastUpload:   conn.lastUpload,
		lastDownload: conn.lastDownload,
		counted:      conn.counted,
		startMS:      conn.startMS,
		hasStartMS:   conn.hasStartMS,
		evictedAtSeq: c.snapshotSeq,
		evictedEpoch: c.continuityEpoch,
	}
	entry.elem = c.evictedOrder.PushBack(entry)
	c.evictedIDs[conn.id] = entry
}

func (c *Collector) consumeCapacityEvictedLocked(connID string) (*evictedBaseline, bool) {
	entry, ok := c.evictedIDs[connID]
	if !ok {
		return nil, false
	}
	delete(c.evictedIDs, connID)
	if entry.elem != nil {
		c.evictedOrder.Remove(entry.elem)
		entry.elem = nil
	}
	return entry, true
}

func (c *Collector) recordDelta(
	domain, ip, sourceIP string,
	chains []string,
	rule, rulePayload string,
	upload, download, connections, nowMS int64,
) {
	primaryChain := "DIRECT"
	if len(chains) > 0 && chains[0] != "" {
		primaryChain = chains[0]
	}

	upd := writer.TrafficUpdate{
		Domain:      domain,
		IP:          ip,
		Chain:       primaryChain,
		Chains:      chains,
		Rule:        rule,
		RulePayload: rulePayload,
		Upload:      upload,
		Download:    download,
		Connections: writer.Int64Ptr(connections),
		SourceIP:    sourceIP,
		TimestampMS: nowMS,
	}

	var onAdded func(writer.TrafficUpdate) uint64
	if c.realtime != nil {
		refNow := time.UnixMilli(nowMS).UTC()
		onAdded = func(_ writer.TrafficUpdate) uint64 {
			return c.realtime.RecordTrafficTracked(c.instanceID, realtime.TrafficMeta{
				Domain:      domain,
				IP:          ip,
				SourceIP:    sourceIP,
				Chains:      chains,
				Rule:        rule,
				RulePayload: rulePayload,
				Upload:      upload,
				Download:    download,
			}, connections, nowMS, refNow)
		}
	}
	c.batchBuffer.AddWithHook(c.instanceID, upd, onAdded)
}

func addGeoAgg(m map[string]*geoTrafficAgg, ip string, up, down, conns int64) {
	agg := m[ip]
	if agg == nil {
		agg = &geoTrafficAgg{}
		m[ip] = agg
	}
	agg.upload += up
	agg.download += down
	agg.connections += conns
}
