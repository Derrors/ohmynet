package geoip

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestOnlineLookupFailureIncrementsCounterAndLogsRateLimitedWithoutIP(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	svc := NewService(ServiceOptions{
		Config: Config{
			Mode:         ModeOnline,
			OnlineAPIURL: srv.URL,
		},
		Logger:            logger,
		Now:               func() time.Time { return now },
		OnlineMinInterval: time.Millisecond,
	})
	svc.testCheckTargetIP = func(netip.Addr) error { return nil }
	svc.testClassifyIP = func(raw string) (IPClass, netip.Addr) {
		addr, _ := netip.ParseAddr(raw)
		return IPClassPublic, addr
	}
	defer svc.Close()

	ctx := context.Background()
	if loc := svc.Lookup(ctx, "198.51.100.11"); loc != nil {
		t.Fatalf("expected nil on 429, got %+v", loc)
	}
	if loc := svc.Lookup(ctx, "198.51.100.12"); loc != nil {
		t.Fatalf("expected nil on 429, got %+v", loc)
	}

	if st := svc.Status(); st.OnlineLookupFailures != 2 {
		t.Fatalf("expected OnlineLookupFailures=2, got %d", st.OnlineLookupFailures)
	}

	logged := logBuf.String()
	if strings.Count(logged, "geoip online lookup failed") != 1 {
		t.Fatalf("expected rate-limited single warn log, got:\n%s", logged)
	}
	if strings.Contains(logged, "198.51.100.11") || strings.Contains(logged, "198.51.100.12") {
		t.Fatalf("failure warn log must not contain raw IP:\n%s", logged)
	}
	if !strings.Contains(logged, `"http_status":429`) {
		t.Fatalf("expected http_status 429 in warn log:\n%s", logged)
	}
}
