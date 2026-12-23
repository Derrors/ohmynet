// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/collector/gateway.collector.ts
package collector

import (
	"context"

	"github.com/Derrors/ohmynet/internal/traffic/buffer"
)

func (c *Collector) dispatchGeoLookups(batch map[string]*geoTrafficAgg, nowMS int64) {
	if len(batch) == 0 || c.geoLookup == nil {
		return
	}

	c.geoQueueMu.Lock()
	if c.geoClosed || c.geoCtx.Err() != nil {
		c.geoQueueMu.Unlock()
		return
	}
	if !c.geoWorkersStarted {
		c.geoWorkersStarted = true
		for i := 0; i < c.geoWorkers; i++ {
			c.geoWorkerWG.Add(1)
			go c.runGeoWorker()
		}
	}
	if c.geoPending == nil {
		c.geoPending = make(map[string]*geoPendingJob)
	}

	enqueued := 0
	for ip, agg := range batch {
		if existing, ok := c.geoPending[ip]; ok {
			// 同 IP 仍在等待队列中：直接原地合并流量增量，不额外占槽位。
			existing.upload += agg.upload
			existing.download += agg.download
			existing.connections += agg.connections
			if nowMS > existing.tsMS {
				existing.tsMS = nowMS
			}
			continue
		}
		if len(c.geoPending) >= c.maxGeoPending {
			c.geoDropped.Add(1)
			continue
		}
		c.geoPending[ip] = &geoPendingJob{
			ip:          ip,
			upload:      agg.upload,
			download:    agg.download,
			connections: agg.connections,
			tsMS:        nowMS,
		}
		c.geoOrder = append(c.geoOrder, ip)
		enqueued++
	}
	if len(c.geoPending) > 0 && c.geoDrainCh == nil {
		c.geoDrainCh = make(chan struct{})
	}
	c.geoQueueMu.Unlock()

	wakeN := enqueued
	if wakeN > c.geoWorkers {
		wakeN = c.geoWorkers
	}
	for i := 0; i < wakeN; i++ {
		select {
		case c.geoWake <- struct{}{}:
		default:
			return
		}
	}
}

func (c *Collector) runGeoWorker() {
	defer c.geoWorkerWG.Done()
	for {
		job, ok := c.popGeoJob()
		if !ok {
			select {
			case <-c.geoCtx.Done():
				return
			case <-c.geoWake:
				continue
			}
		}
		c.executeGeoJob(job)
		c.finishGeoJob()
	}
}

func (c *Collector) popGeoJob() (geoPendingJob, bool) {
	c.geoQueueMu.Lock()
	defer c.geoQueueMu.Unlock()

	for len(c.geoOrder) > 0 {
		if c.geoClosed {
			return geoPendingJob{}, false
		}
		ip := c.geoOrder[0]
		c.geoOrder[0] = ""
		c.geoOrder = c.geoOrder[1:]
		if len(c.geoOrder) == 0 {
			c.geoOrder = nil
		} else if cap(c.geoOrder) > 64 && len(c.geoOrder)*2 < cap(c.geoOrder) {
			compacted := make([]string, len(c.geoOrder))
			copy(compacted, c.geoOrder)
			c.geoOrder = compacted
		}
		job := c.geoPending[ip]
		if job == nil {
			continue
		}
		delete(c.geoPending, ip)
		c.geoInFlight++
		return *job, true
	}
	return geoPendingJob{}, false
}

func (c *Collector) executeGeoJob(job geoPendingJob) {
	if c.geoCtx.Err() != nil {
		return
	}
	timeout := c.geoTimeout
	if timeout <= 0 {
		timeout = defaultGeoTimeout
	}
	lookupCtx, cancel := context.WithTimeout(c.geoCtx, timeout)
	loc, err := c.geoLookup.Lookup(lookupCtx, job.ip)
	cancel()
	if err != nil || loc == nil {
		if c.geoCtx.Err() == nil {
			c.geoFailed.Add(1)
		}
		return
	}

	res := buffer.GeoResult{
		IP:          job.ip,
		Geo:         loc,
		Upload:      job.upload,
		Download:    job.download,
		Connections: job.connections,
		TimestampMS: job.tsMS,
	}
	var onAdded func(buffer.GeoResult)
	if c.realtime != nil {
		onAdded = func(g buffer.GeoResult) {
			c.realtime.RecordCountryTraffic(c.instanceID, g.Geo, g.Upload, g.Download, g.Connections, g.TimestampMS)
		}
	}
	c.batchBuffer.AddGeoResultWithHook(res, onAdded)
}

func (c *Collector) finishGeoJob() {
	c.geoQueueMu.Lock()
	c.geoInFlight--
	if len(c.geoPending) == 0 && c.geoInFlight == 0 && c.geoDrainCh != nil {
		close(c.geoDrainCh)
		c.geoDrainCh = nil
	}
	c.geoQueueMu.Unlock()
}
