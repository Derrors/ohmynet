package realtime

import (
	"math"
	"sort"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
)

const (
	defaultMaxMinutes           = 180
	maxDomainEntries            = 50_000
	maxIPEntries                = 50_000
	maxProxyEntries             = 10_000
	maxRuleEntries              = 10_000
	maxRuleChainEntries         = 50_000
	maxCountryEntries           = 512
	maxDeviceSources            = 10_000
	maxDeviceDetailEntries      = 10_000
	maxTotalDeviceDetailEntries = 50_000
	maxNestedSetEntries         = 256
)

type storeLimits struct {
	maxMinuteBuckets       int
	maxDomains             int
	maxIPs                 int
	maxProxies             int
	maxRules               int
	maxRuleChains          int
	maxCountries           int
	maxDeviceSources       int
	maxDeviceDetailEntries int
	maxTotalDeviceDetails  int
	maxNestedSetEntries    int
}

func defaultStoreLimits(maxMinutes int) storeLimits {
	maxMinuteBuckets := maxMinutes + 60
	if maxMinuteBuckets < 240 {
		maxMinuteBuckets = 240
	}
	return storeLimits{
		maxMinuteBuckets:       maxMinuteBuckets,
		maxDomains:             maxDomainEntries,
		maxIPs:                 maxIPEntries,
		maxProxies:             maxProxyEntries,
		maxRules:               maxRuleEntries,
		maxRuleChains:          maxRuleChainEntries,
		maxCountries:           maxCountryEntries,
		maxDeviceSources:       maxDeviceSources,
		maxDeviceDetailEntries: maxDeviceDetailEntries,
		maxTotalDeviceDetails:  maxTotalDeviceDetailEntries,
		maxNestedSetEntries:    maxNestedSetEntries,
	}
}

const refWeightUnknown int64 = -1

// cappedRefSet 维护带数量上限与精确流量权重计数的关联集合。
// 一旦因触及上限丢弃过新键（overflowed=true），此后腾出空位再写入的新键按先到先占记为 refWeightUnknown，
// 防止较早被上限丢弃的增量在后续缓冲驱逐扣减时把仍有未刷盘流量的关联项提前删除；
// 这些 refWeightUnknown 项在下一次刷盘替换 epoch 前不会删除，因此刷盘前可能显示已无实时流量的关联项，
// 并在占满上限后漏掉之后出现的活跃关联项，下一次刷盘成功后自动复位（数值统计仍保持精确）。触顶前已追踪的键仍保持精确计数。
type cappedRefSet struct {
	entries    map[string]int64
	overflowed bool
}

func (c *cappedRefSet) add(key string, weight int64, maxEntries int) {
	if key == "" || weight <= 0 {
		return
	}
	if cur, exists := c.entries[key]; exists {
		if cur >= 0 {
			c.entries[key] = cur + weight
		}
		return
	}
	if maxEntries > 0 && len(c.entries) >= maxEntries {
		c.overflowed = true
		return
	}
	if c.entries == nil {
		c.entries = make(map[string]int64)
	}
	if c.overflowed {
		c.entries[key] = refWeightUnknown
		return
	}
	c.entries[key] = weight
}

func (c *cappedRefSet) sub(key string, weight int64) {
	if key == "" || weight <= 0 || len(c.entries) == 0 {
		return
	}
	cur, exists := c.entries[key]
	if !exists || cur < 0 {
		return
	}
	if cur <= weight {
		delete(c.entries, key)
		return
	}
	c.entries[key] = cur - weight
}

func (c cappedRefSet) has(key string) bool {
	_, ok := c.entries[key]
	return ok
}

// PruneIfNeeded 检查所有维度内存表容量上限，超限时淘汰按总流量排序最低的 25%（分钟桶淘汰最旧键）。
func (s *Store) PruneIfNeeded(instanceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inst := s.byInstance[instanceID]
	if inst == nil {
		return
	}
	s.pruneAllLocked(inst)
}

func (s *Store) pruneAllLocked(inst *instanceDeltas) {
	lim := s.limits
	s.evictFutureSkewBucketsAtCapLocked(inst.trafficEpoch)
	evictOldestMinuteBuckets(inst.minutes, lim.maxMinuteBuckets)
	evictMap(inst.domains, lim.maxDomains, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
	evictMap(inst.ips, lim.maxIPs, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
	evictMap(inst.proxies, lim.maxProxies, func(v *proxyDelta) int64 { return v.totalUpload + v.totalDownload })
	evictMap(inst.devices, lim.maxDeviceSources, func(v *deviceDelta) int64 { return v.totalUpload + v.totalDownload })
	evictMap(inst.rules, lim.maxRules, func(v *ruleDelta) int64 { return v.totalUpload + v.totalDownload })
	evictMap(inst.ruleChains, lim.maxRuleChains, func(v *ruleChainDelta) int64 { return v.totalUpload + v.totalDownload })
	evictMap(inst.countries, lim.maxCountries, func(v *countryDelta) int64 { return v.totalUpload + v.totalDownload })

	evictOuterMap(inst.deviceDomains, lim.maxDeviceSources, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
	for _, sub := range inst.deviceDomains {
		evictMap(sub, lim.maxDeviceDetailEntries, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
	}
	inst.totalDeviceDomains = evictGlobalNestedMap(inst.deviceDomains, lim.maxTotalDeviceDetails, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })

	evictOuterMap(inst.deviceIPs, lim.maxDeviceSources, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
	for _, sub := range inst.deviceIPs {
		evictMap(sub, lim.maxDeviceDetailEntries, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
	}
	inst.totalDeviceIPs = evictGlobalNestedMap(inst.deviceIPs, lim.maxTotalDeviceDetails, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
}

func (s *Store) pruneOldBucketsLocked(epoch *trafficEpoch, highWaterSec int64) {
	if !epoch.hasPrunedWaterMin || highWaterSec > epoch.lastPrunedWaterMin {
		cutoff := normalize.ToMinuteKey(time.Unix(highWaterSec-int64(s.maxMinutes)*60, 0).UTC())
		highKey := normalize.ToMinuteKey(time.Unix(highWaterSec, 0).UTC())
		for k := range epoch.minutes {
			if k < cutoff || k > highKey {
				delete(epoch.minutes, k)
			}
		}
		epoch.lastPrunedWaterMin = highWaterSec
		epoch.hasPrunedWaterMin = true
	}
	s.evictFutureSkewBucketsAtCapLocked(epoch)
	evictOldestMinuteBuckets(epoch.minutes, s.limits.maxMinuteBuckets)
}

// evictFutureSkewBucketsAtCapLocked 仅在分钟桶超限时检查是否残留墙钟之后的未来偏斜桶：
// 若同时存在墙钟以内与墙钟之后的桶（说明发生过小于窗口宽度的时钟回调），优先淘汰未来桶并回调高水位，
// 避免容量裁剪误删当前有效分钟；全量未来合成时间戳测试不含 <= nowKey 的桶，不受影响。
func (s *Store) evictFutureSkewBucketsAtCapLocked(epoch *trafficEpoch) {
	maxEntries := s.limits.maxMinuteBuckets
	if maxEntries <= 0 || len(epoch.minutes) <= maxEntries || !epoch.hasHighWaterMinute {
		return
	}
	nowMin := s.nowLocked().UTC().Truncate(time.Minute).Unix()
	if epoch.highWaterMinute <= nowMin {
		return
	}
	nowKey := normalize.ToMinuteKey(time.Unix(nowMin, 0).UTC())
	hasCurrentOrPast := false
	for k := range epoch.minutes {
		if k <= nowKey {
			hasCurrentOrPast = true
			break
		}
	}
	if !hasCurrentOrPast {
		return
	}
	for k := range epoch.minutes {
		if k > nowKey {
			delete(epoch.minutes, k)
		}
	}
	epoch.highWaterMinute = nowMin
	epoch.lastPrunedWaterMin = nowMin
	epoch.hasPrunedWaterMin = true
	epoch.rollbackGuardActive = true
}

func evictOldestMinuteBuckets(minutes map[string]*minuteBucket, maxEntries int) {
	if maxEntries <= 0 || len(minutes) <= maxEntries {
		return
	}
	keys := make([]string, 0, len(minutes))
	for k := range minutes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	removeCount := len(keys) - maxEntries
	minTrim := int(math.Ceil(float64(len(keys)) * 0.25))
	if minTrim > removeCount {
		removeCount = minTrim
	}
	for i := 0; i < removeCount && i < len(keys); i++ {
		delete(minutes, keys[i])
	}
}

func evictMap[V any](m map[string]V, maxEntries int, weight func(V) int64) int {
	if maxEntries <= 0 || len(m) <= maxEntries {
		return 0
	}
	type kv struct {
		key string
		w   int64
	}
	items := make([]kv, 0, len(m))
	for k, v := range m {
		items = append(items, kv{key: k, w: weight(v)})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].w < items[j].w })
	removeCount := int(math.Ceil(float64(len(items)) * 0.25))
	if excess := len(items) - maxEntries; excess > removeCount {
		removeCount = excess
	}
	removed := 0
	for i := 0; i < removeCount && i < len(items); i++ {
		delete(m, items[i].key)
		removed++
	}
	return removed
}

func evictOuterMap[V any](outer map[string]map[string]V, maxSources int, weight func(V) int64) int {
	if maxSources <= 0 || len(outer) <= maxSources {
		return 0
	}
	type kv struct {
		key string
		w   int64
	}
	items := make([]kv, 0, len(outer))
	for k, sub := range outer {
		var sum int64
		for _, v := range sub {
			sum += weight(v)
		}
		items = append(items, kv{key: k, w: sum})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].w < items[j].w })
	removeCount := int(math.Ceil(float64(len(items)) * 0.25))
	if excess := len(items) - maxSources; excess > removeCount {
		removeCount = excess
	}
	removedItems := 0
	for i := 0; i < removeCount && i < len(items); i++ {
		removedItems += len(outer[items[i].key])
		delete(outer, items[i].key)
	}
	return removedItems
}

// evictGlobalNestedMap 对跨源设备的嵌套明细表施加全局条目数硬上限，避免 maxSources × maxPerSource 乘积撑爆内存。
func evictGlobalNestedMap[V any](outer map[string]map[string]V, maxTotal int, weight func(V) int64) int {
	total := 0
	for _, sub := range outer {
		total += len(sub)
	}
	if maxTotal <= 0 || total <= maxTotal {
		return total
	}
	type itemRef struct {
		outerKey string
		innerKey string
		w        int64
	}
	all := make([]itemRef, 0, total)
	for ok, sub := range outer {
		for ik, v := range sub {
			all = append(all, itemRef{outerKey: ok, innerKey: ik, w: weight(v)})
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].w < all[j].w })
	removeCount := int(math.Ceil(float64(len(all)) * 0.25))
	if excess := len(all) - maxTotal; excess > removeCount {
		removeCount = excess
	}
	for i := 0; i < removeCount && i < len(all); i++ {
		ref := all[i]
		if sub := outer[ref.outerKey]; sub != nil {
			delete(sub, ref.innerKey)
			total--
			if len(sub) == 0 {
				delete(outer, ref.outerKey)
			}
		}
	}
	return total
}
