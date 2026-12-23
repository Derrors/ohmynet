// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/modules/geo/geo.service.ts
package geoip

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

type onlineJob struct {
	ip     string
	result chan *Location
}

type inflightCall struct {
	done chan struct{}
	res  *Location
}

func (s *Service) lookupOnlineSingleflight(ctx context.Context, ip string) *Location {
	// 二次安全防线：发往在线队列前再次确认当前非严格 local 模式，且只放行公网单播 IP。
	if s.Config().Mode == ModeLocal {
		return nil
	}
	if cls, _ := s.classifyIP(ip); cls != IPClassPublic {
		return nil
	}
	if loc := s.getUnknownCache(ip); loc != nil {
		return loc
	}
	if s.isInFailCooldown(ip) {
		return nil
	}

	s.inflightMu.Lock()
	if s.inflightClosed {
		s.inflightMu.Unlock()
		return nil
	}
	call, exists := s.inflight[ip]
	var joinHook func()
	if !exists {
		call = &inflightCall{done: make(chan struct{})}
		s.inflight[ip] = call
		s.workerWG.Add(1)
		go func() {
			defer s.workerWG.Done()
			// 脱离首个调用方的 ctx：首个调用方取消仅退出其自身等待，不得中断同 IP 其他等待者。
			res := s.enqueueOnline(s.currentOnlineContext(), ip)
			call.res = res

			// 必须在 close(call.done) 之前移除 inflight 登记，防止被唤醒的调用方紧随其后再次查询时误命中已结束的旧 call。
			s.inflightMu.Lock()
			if s.inflight[ip] == call {
				delete(s.inflight, ip)
			}
			s.inflightMu.Unlock()
			close(call.done)
		}()
	} else {
		joinHook = s.testOnOnlineJoin
	}
	s.inflightMu.Unlock()
	if joinHook != nil {
		joinHook()
	}

	select {
	case <-call.done:
		return call.res
	case <-ctx.Done():
		return nil
	}
}

func (s *Service) enqueueOnline(ctx context.Context, ip string) *Location {
	resCh := make(chan *Location, 1)

	s.queueMu.Lock()
	if s.closed || s.onlineDisabled {
		s.queueMu.Unlock()
		return nil
	}
	if len(s.queue) >= s.maxQueueSize {
		s.queueMu.Unlock()
		s.logger.Warn("geoip online queue overflow, dropping lookup", "max_queue", s.maxQueueSize)
		return nil
	}
	s.queue = append(s.queue, onlineJob{ip: ip, result: resCh})
	s.queueMu.Unlock()

	select {
	case s.queueSignal <- struct{}{}:
	default:
	}

	select {
	case loc := <-resCh:
		return loc
	case <-ctx.Done():
		return nil
	case <-s.workerCtx.Done():
		return nil
	}
}

func (s *Service) runOnlineWorker() {
	defer s.workerWG.Done()

	var lastReq time.Time
	for {
		job, ok := s.popNextJob()
		if !ok {
			select {
			case <-s.workerCtx.Done():
				return
			case <-s.queueSignal:
				continue
			}
		}

		// 限速：确保两次在线请求间隔不少于 onlineMinInt（默认 100ms）。
		if s.Config().Mode == ModeLocal {
			job.result <- nil
			continue
		}
		if !lastReq.IsZero() && s.onlineMinInt > 0 {
			wait := s.onlineMinInt - s.now().Sub(lastReq)
			if wait > 0 {
				onlineCtx := s.currentOnlineContext()
				timer := time.NewTimer(wait)
				select {
				case <-s.workerCtx.Done():
					timer.Stop()
					job.result <- nil
					return
				case <-onlineCtx.Done():
					timer.Stop()
					job.result <- nil
					continue
				case <-timer.C:
				}
			}
		}

		if s.Config().Mode == ModeLocal {
			job.result <- nil
			continue
		}
		loc := s.fetchOnline(s.currentOnlineContext(), job.ip)
		lastReq = s.now()
		s.maybeCleanupFailedIPs()
		job.result <- loc
	}
}

func (s *Service) popNextJob() (onlineJob, bool) {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	if len(s.queue) == 0 {
		return onlineJob{}, false
	}
	job := s.queue[0]
	s.queue[0] = onlineJob{}
	s.queue = s.queue[1:]
	if len(s.queue) == 0 {
		s.queue = nil
	} else if cap(s.queue) > 32 && len(s.queue)*2 < cap(s.queue) {
		compacted := make([]onlineJob, len(s.queue))
		copy(compacted, s.queue)
		s.queue = compacted
	}
	return job, true
}

func (s *Service) fetchOnline(ctx context.Context, ip string) *Location {
	// 终极安全防线：发起 HTTP 请求前再次核验当前模式非严格 local 且目标为公网单播 IP。
	cfg := s.Config()
	if cfg.Mode == ModeLocal {
		return nil
	}
	if cls, _ := s.classifyIP(ip); cls != IPClassPublic {
		return nil
	}

	lookupURL, err := buildOnlineLookupURL(cfg.OnlineAPIURL, ip)
	if err != nil {
		s.markFailed(ip)
		s.recordOnlineFailure("invalid_url", 0)
		return nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, onlineHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, lookupURL, nil)
	if err != nil {
		s.markFailed(ip)
		s.recordOnlineFailure("build_request", 0)
		return nil
	}
	req.Header.Set("Accept", "application/json")

	parsedLookup, err := url.Parse(lookupURL)
	if err != nil {
		s.markFailed(ip)
		s.recordOnlineFailure("parse_url", 0)
		return nil
	}
	httpClient := s.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:       onlineHTTPTimeout,
		RootCAs:       s.testRootCAs,
		CheckTargetIP: s.targetIPChecker(),
		CheckRedirect: buildSafeCheckRedirect(parsedLookup.Scheme, false),
	})
	resp, err := httpClient.Do(req)
	if err != nil {
		// 若因切到 local 模式或服务关闭被主动取消，不写入失败冷却表也不计入线上失败。
		if s.Config().Mode != ModeLocal && s.workerCtx.Err() == nil {
			s.markFailed(ip)
			s.recordOnlineFailure("request_error", 0)
		}
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.markFailed(ip)
		s.recordOnlineFailure("http_status", resp.StatusCode)
		return nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOnlineRespBytes))
	if err != nil {
		s.markFailed(ip)
		s.recordOnlineFailure("read_body", resp.StatusCode)
		return nil
	}

	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		s.markFailed(ip)
		s.recordOnlineFailure("decode_json", resp.StatusCode)
		return nil
	}

	var loc *Location
	if reserved, _ := payload["reserved"].(bool); reserved {
		loc = ReservedLocation()
	} else {
		loc = &Location{
			Country:       anyToString(payload["country"], "Unknown"),
			CountryName:   anyToString(payload["country_name"], "Unknown"),
			City:          anyToString(payload["city"], ""),
			ASN:           anyToString(payload["asn"], ""),
			ASName:        anyToString(payload["as_name"], ""),
			ASDomain:      anyToString(payload["as_domain"], ""),
			Continent:     anyToString(payload["continent"], "Unknown"),
			ContinentName: anyToString(payload["continent_name"], "Unknown"),
		}
	}

	if isUnknownCountry(loc) {
		// 在线返回 Unknown 写入独立 TTL 负缓存，且绝不清除该 IP 已有的失败冷却记录。
		s.putUnknownCache(ip, loc)
		return loc
	}

	s.saveCaches(ctx, ip, loc)
	return loc
}

func buildOnlineLookupURL(baseURL, ip string) (string, error) {
	safeBase, err := ValidateSafeURL("geoip_online_api_url", baseURL, false)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(safeBase)
	if err != nil {
		return "", fmt.Errorf("invalid geoip online api url")
	}
	q := u.Query()
	q.Set("ip", ip)
	if !q.Has("meituan") {
		q.Set("meituan", "false")
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func anyToString(v any, fallback string) string {
	switch x := v.(type) {
	case string:
		t := strings.TrimSpace(x)
		if t != "" {
			return t
		}
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case int:
		return strconv.Itoa(x)
	}
	return fallback
}

const onlineFailLogInterval = 5 * time.Minute

// recordOnlineFailure 累计在线 GeoIP 查询失败次数并以 5 分钟节流窗口输出脱敏汇总告警（不记录原始 IP）。
func (s *Service) recordOnlineFailure(reason string, statusCode int) {
	total := s.onlineFailCount.Add(1)
	now := s.now()
	s.onlineFailLogMu.Lock()
	shouldLog := s.onlineLastFailLog.IsZero() || now.Sub(s.onlineLastFailLog) >= onlineFailLogInterval
	if shouldLog {
		s.onlineLastFailLog = now
	}
	s.onlineFailLogMu.Unlock()
	if !shouldLog || s.logger == nil {
		return
	}
	if statusCode > 0 {
		s.logger.Warn("geoip online lookup failed",
			"reason", reason,
			"http_status", statusCode,
			"total_failures", total,
		)
		return
	}
	s.logger.Warn("geoip online lookup failed",
		"reason", reason,
		"total_failures", total,
	)
}
