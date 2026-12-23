package collector

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/mihomo"
)

type failingGeoLookup struct {
	err error
}

func (f failingGeoLookup) Lookup(ctx context.Context, _ string) (*geoip.Location, error) {
	return nil, f.err
}

func TestCollectorGeoTimeoutExceedsOnlineHTTPTimeoutAndTracksFailures(t *testing.T) {
	t.Parallel()

	// defaultGeoTimeout 必须大于 geoip 单次在线 HTTP 超时（8s），避免正常排队查询被外层提前取消。
	if defaultGeoTimeout <= 8*time.Second {
		t.Fatalf("defaultGeoTimeout (%v) must exceed online HTTP timeout (8s)", defaultGeoTimeout)
	}

	base := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	c := New(Options{
		InstanceID:    "inst-geo-fail",
		GeoLookup:     failingGeoLookup{err: errors.New("upstream 429")},
		FlushInterval: time.Hour,
		Clock:         func() time.Time { return base },
	})
	defer func() {
		_ = c.Stop(context.Background())
	}()

	c.ProcessSnapshot(&mihomo.ConnectionsData{
		Connections: []mihomo.Connection{
			{
				ID:       "conn-1",
				Start:    base.Add(time.Second).Format(time.RFC3339Nano),
				Upload:   1024,
				Download: 0,
				Chains:   []string{"PROXY"},
				Rule:     "PROXY",
				Metadata: mihomo.ConnectionMetadata{
					Host:          "app.example.com",
					DestinationIP: "198.51.100.42",
					SourceIP:      "192.168.1.10",
				},
			},
		},
	})

	waitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.WaitGeo(waitCtx); err != nil {
		t.Fatalf("WaitGeo failed: %v", err)
	}

	if got := c.GeoFailed(); got != 1 {
		t.Fatalf("expected GeoFailed() == 1, got %d", got)
	}
	if st := c.Status(); st.GeoFailed != 1 {
		t.Fatalf("expected Status().GeoFailed == 1, got %+v", st)
	}
}
