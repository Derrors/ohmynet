package runtime_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	mruntime "github.com/Derrors/ohmynet/internal/mihomo/runtime"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/coder/websocket"
)

type reviewResolver struct{ url string }

func (r *reviewResolver) ResolveConnectionConfig(_ context.Context, id string) (*mihomo.ConnectionConfig, error) {
	return &mihomo.ConnectionConfig{InstanceID: id, ControllerURL: r.url, Enabled: true}, nil
}

// 审阅探针：经由真实 LogHub + 生产环境注入的 proxy.RedactStringURLsWithKey（与 server.go 相同接线），
// 检查各类日志行在进入环形缓冲后是否仍残留哨兵 token。
func TestReviewLogHubRedactionBypass(t *testing.T) {
	const tok = "SENTINELTOKEN42"
	lines := map[string]string{
		"https_query":        "pull error: Get \"https://sub.example.com/api?token=" + tok + "\": EOF",
		"upper_https":        "pull error: HTTPS://sub.example.com/api?token=" + tok,
		"userinfo":           "pull error: https://u:" + tok + "@sub.example.com/x",
		"two_urls":           "a https://a.example.com/?k=" + tok + " b https://b.example.com/p/" + tok,
		"single_quoted":      "pull error: 'https://sub.example.com/s?token=" + tok + "'",
		"no_scheme":          "pull error: sub.example.com/api/v1/client/subscribe?token=" + tok,
		"word_prefixed":      "url_https://sub.example.com/s?token=" + tok,
		"space_in_userinfo":  "pull error: https://user:pa ss@sub.example.com/s?token=" + tok,
		"socks5_userinfo":    "dial socks5://user:" + tok + "@198.51.100.1:1080 failed",
		"long_line":          strings.Repeat("x", 200000) + " https://sub.example.com/s?token=" + tok,
		"json_escaped_slash": `body: {"url":"https:\/\/sub.example.com\/s?token=` + tok + `"}`,
	}

	sendCh := make(chan [2]string, len(lines))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		for {
			select {
			case <-r.Context().Done():
				return
			case m := <-sendCh:
				b, _ := json.Marshal(map[string]string{"type": "error", "payload": m[1]})
				if err := c.Write(r.Context(), websocket.MessageText, b); err != nil {
					return
				}
			}
		}
	}))
	defer srv.Close()

	key := proxy.DeriveRedactHMACKey(nil)
	hub := mruntime.NewLogHub(mruntime.LogHubOptions{
		Client:   mruntime.NewClient(netx.NewManager(netx.Config{})),
		Resolver: &reviewResolver{url: srv.URL},
		RedactPayload: func(line string) string {
			return proxy.RedactStringURLsWithKey(key, line)
		},
	})
	defer hub.Close()
	sub, _, err := hub.Subscribe("inst1", "debug")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Unsubscribe()

	names := make([]string, 0, len(lines))
	for n, l := range lines {
		names = append(names, n)
		sendCh <- [2]string{n, l}
	}
	deadline := time.After(5 * time.Second)
	got := 0
	for got < len(lines) {
		select {
		case <-sub.C():
			got++
		case <-deadline:
			t.Fatalf("only received %d/%d lines", got, len(lines))
		}
	}
	for _, ent := range hub.BufferedEntries("inst1") {
		if strings.Contains(ent.Payload, tok) {
			p := ent.Payload
			if len(p) > 160 {
				p = "..." + p[len(p)-160:]
			}
			t.Errorf("token survived redaction in ring buffer: %q", p)
		}
	}
	_ = names
}
