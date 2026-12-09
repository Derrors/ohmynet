// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/shared/utils/backoff.ts
package mihomo

import (
	"math"
	"math/rand/v2"
	"time"
)

// CalculateBackoffDelay 计算带 equal jitter 的指数退避时长：
// capped = min(baseDelay * 2^attempt, maxDelay)
// jitter=true 时返回值落在 [capped/2, capped] 区间内，避免多实例重连惊群效应。
func CalculateBackoffDelay(attempt int, baseDelay, maxDelay time.Duration, jitter bool) time.Duration {
	return calculateBackoffDelayWithRand(attempt, baseDelay, maxDelay, jitter, rand.Float64)
}

func calculateBackoffDelayWithRand(
	attempt int,
	baseDelay, maxDelay time.Duration,
	jitter bool,
	randFloat func() float64,
) time.Duration {
	if baseDelay <= 0 {
		return 0
	}
	if maxDelay < baseDelay {
		maxDelay = baseDelay
	}
	if attempt < 0 {
		attempt = 0
	}

	var capped float64
	if attempt >= 30 {
		capped = float64(maxDelay)
	} else {
		scaled := float64(baseDelay) * math.Pow(2, float64(attempt))
		capped = math.Min(scaled, float64(maxDelay))
	}

	if !jitter {
		return time.Duration(math.Round(capped))
	}
	if randFloat == nil {
		randFloat = rand.Float64
	}
	half := capped / 2.0
	return time.Duration(math.Round(half + randFloat()*half))
}
