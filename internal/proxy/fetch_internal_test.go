package proxy

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/netx"
)

func TestValidateRedirectStrictPrivateAndDowngrade(t *testing.T) {
	resolver := func(_ context.Context, host string, _ int) ([]netip.Addr, error) {
		switch strings.ToLower(host) {
		case "private.example.com":
			return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil
		case "loopback.example.com":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		case "fakeip.example.com":
			return []netip.Addr{netip.MustParseAddr("198.18.0.88")}, nil
		case "public.example.com":
			return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
		default:
			return nil, errors.New("unexpected host")
		}
	}
	f := NewSubscriptionFetcher(netx.NewManager(netx.Config{}), resolver)

	originReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://public.example.com/sub", nil)
	originReq.Header.Set("Authorization", "Bearer top-secret")

	cases := []struct {
		name         string
		nextURL      string
		allowPrivate bool
		wantErr      error
	}{
		{"redirect_to_private_ip", "https://10.0.0.5/sub", false, ErrForbiddenSSRF},
		{"redirect_to_private_dns", "https://private.example.com/sub", false, ErrForbiddenSSRF},
		{"redirect_to_loopback_dns", "https://loopback.example.com/sub", false, ErrForbiddenSSRF},
		{"redirect_to_fakeip_dns", "https://fakeip.example.com/sub", false, ErrForbiddenSSRF},
		{"redirect_to_metadata", "https://169.254.169.254/latest", true, ErrForbiddenSSRF},
		{"redirect_https_to_http", "http://public.example.com/sub", false, ErrHTTPSDowngrade},
		{"redirect_valid_public_https", "https://public.example.com/v2", false, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nextReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, tc.nextURL, nil)
			nextReq.Header.Set("Authorization", "Bearer top-secret")
			err := f.validateRedirect(nextReq, []*http.Request{originReq}, "public.example.com", DefaultUserAgent, tc.allowPrivate)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got %v", tc.wantErr, err)
			}
		})
	}

	// 跨源重定向时剥离敏感认证头。
	crossReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://public.example.com:8443/v2", nil)
	crossReq.Header.Set("Authorization", "Bearer top-secret")
	crossReq.Header.Set("Cookie", "sid=secret")
	if err := f.validateRedirect(crossReq, []*http.Request{originReq}, "public.example.com", DefaultUserAgent, false); err != nil {
		t.Fatalf("cross-origin valid redirect failed: %v", err)
	}
	if crossReq.Header.Get("Authorization") != "" || crossReq.Header.Get("Cookie") != "" {
		t.Fatalf("expected Authorization and Cookie stripped on cross-origin redirect")
	}
}
