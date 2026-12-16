package bridge

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	mihomoruntime "github.com/Derrors/ohmynet/internal/mihomo/runtime"
	"github.com/Derrors/ohmynet/internal/proxy"
)

func TestTranslateManagedError(t *testing.T) {
	cases := []struct {
		name string
		in   error
		want error
	}{
		{"nil", nil, nil},
		{"external_mod", fmt.Errorf("wrap: %w", managed.ErrConfigModifiedExternally), proxy.ErrExternalModification},
		{"manage_disabled", fmt.Errorf("wrap: %w", managed.ErrManageConfigDisabled), proxy.ErrManageConfigRequired},
		{"verify_failed", fmt.Errorf("wrap: %w", managed.ErrVerifyFailed), proxy.ErrVerifyFailed},
		{"not_found", fmt.Errorf("wrap: %w", managed.ErrNotFound), proxy.ErrNotFound},
		{"conflict", fmt.Errorf("wrap: %w", managed.ErrConflict), proxy.ErrConflict},
		{"invalid_input", fmt.Errorf("wrap: %w", managed.ErrInvalidInput), proxy.ErrInvalidInput},
		{"unsupported_yaml", fmt.Errorf("wrap: %w", managed.ErrUnsupportedYAML), proxy.ErrInvalidInput},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := translateManagedError(tc.in)
			if tc.want == nil {
				if got != nil {
					t.Fatalf("got %v, want nil", got)
				}
				return
			}
			if !errors.Is(got, tc.want) {
				t.Fatalf("translateManagedError(%v) = %v, want errors.Is(_, %v)", tc.in, got, tc.want)
			}
		})
	}
	other := errors.New("unexpected io error")
	if got := translateManagedError(other); !errors.Is(got, other) {
		t.Fatalf("unknown error should pass through unchanged, got %v", got)
	}
}

func TestTranslateRuntimeErrorRedactsTransportAndPreservesStatus(t *testing.T) {
	var logBuf bytes.Buffer
	b := &runtimeConsoleBridge{
		logger: slog.New(slog.NewTextHandler(&logBuf, nil)),
	}

	// 传输层错误携带敏感 controller 地址与 query 时，对外必须返回固定文案，不得透传 URL/凭据。
	rawTransport := errors.New(`Get "http://192.0.2.55:9090/proxies?token=supersecret-token-1234": dial tcp 192.0.2.55:9090: i/o timeout`)
	got := b.translateRuntimeError("get_proxies", "inst1", rawTransport)
	if !errors.Is(got, proxy.ErrUpstream) {
		t.Fatalf("expected ErrUpstream, got %v", got)
	}
	if strings.Contains(got.Error(), "192.0.2.55") || strings.Contains(got.Error(), "supersecret") {
		t.Fatalf("transport error leaked controller details: %v", got)
	}

	// 带状态码的上游错误保留状态码与脱敏消息。
	upErr := &mihomoruntime.UpstreamStatusError{
		StatusCode: 503,
		Message:    "selector not found",
	}
	gotUp := b.translateRuntimeError("select_proxy", "inst1", upErr)
	if !errors.Is(gotUp, proxy.ErrUpstream) || !strings.Contains(gotUp.Error(), "HTTP 503: selector not found") {
		t.Fatalf("unexpected upstream status translation: %v", gotUp)
	}

	// 无消息的上游状态错误仅含状态码。
	upErrNoMsg := &mihomoruntime.UpstreamStatusError{StatusCode: 502}
	gotNoMsg := b.translateRuntimeError("select_proxy", "inst1", upErrNoMsg)
	if !errors.Is(gotNoMsg, proxy.ErrUpstream) || !strings.HasSuffix(gotNoMsg.Error(), "HTTP 502") {
		t.Fatalf("unexpected upstream status without message: %v", gotNoMsg)
	}

	// 参数非法与端点禁止映射为 ErrInvalidInput；实例不存在映射为 ErrNotFound。
	if err := b.translateRuntimeError("op", "inst1", mihomoruntime.ErrEndpointForbidden); !errors.Is(err, proxy.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for ErrEndpointForbidden, got %v", err)
	}
	if err := b.translateRuntimeError("op", "inst1", mihomo.ErrNotFound); !errors.Is(err, proxy.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for mihomo.ErrNotFound, got %v", err)
	}
}

func TestConvertRuntimeTypes(t *testing.T) {
	item := convertRuntimeProxyItem(mihomoruntime.ProxyItem{
		Name:     "Proxy",
		Type:     "Selector",
		Now:      "NodeA",
		All:      []string{"NodeA", "NodeB"},
		Delay:    42,
		Alive:    true,
		UDP:      true,
		Provider: "prov1",
	})
	if item.Name != "Proxy" || item.Now != "NodeA" || len(item.All) != 2 || item.Delay != 42 || !item.Alive || !item.UDP {
		t.Fatalf("unexpected converted proxy item: %+v", item)
	}

	emptySnap := convertMihomoConnectionsSnapshot(nil)
	if emptySnap == nil || len(emptySnap.Connections) != 0 {
		t.Fatalf("nil snapshot should yield empty Connections slice, got %+v", emptySnap)
	}

	ts := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	snap := convertMihomoConnectionsSnapshot(&mihomo.Snapshot{
		InstanceID: "inst1",
		ReceivedAt: ts,
		Data: &mihomo.ConnectionsData{
			DownloadTotal: 100,
			UploadTotal:   50,
			Memory:        2048,
			Connections: []mihomo.Connection{
				{
					ID:          "c1",
					Upload:      10,
					Download:    20,
					Rule:        "MATCH",
					RulePayload: "",
					Metadata: mihomo.ConnectionMetadata{
						Network: "tcp",
						Host:    "example.com",
					},
				},
			},
		},
	})
	if snap.InstanceID != "inst1" || snap.DownloadTotal != 100 || snap.UploadTotal != 50 || len(snap.Connections) != 1 {
		t.Fatalf("unexpected converted snapshot: %+v", snap)
	}
	if snap.Connections[0].Chains == nil || snap.Connections[0].Metadata.Host != "example.com" {
		t.Fatalf("unexpected converted connection item: %+v", snap.Connections[0])
	}
}

type fakeLogSub struct {
	ch      chan mihomoruntime.LogEntry
	unsubed atomic.Int32
}

func (f *fakeLogSub) C() <-chan mihomoruntime.LogEntry { return f.ch }
func (f *fakeLogSub) Unsubscribe()                     { f.unsubed.Add(1) }

func TestConsoleLogSubAdapterForwardsAndUnsubscribesIdempotently(t *testing.T) {
	src := &fakeLogSub{ch: make(chan mihomoruntime.LogEntry, 4)}
	adapter := newConsoleLogSubAdapter(src)

	src.ch <- mihomoruntime.LogEntry{Seq: 1, Time: "2026-12-16T08:00:00Z", Type: "info", Payload: "hello"}
	select {
	case got := <-adapter.C():
		if got.Seq != 1 || got.Type != "info" || got.Payload != "hello" {
			t.Fatalf("unexpected forwarded log entry: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for forwarded log entry")
	}

	adapter.Unsubscribe()
	adapter.Unsubscribe()
	if src.unsubed.Load() != 1 {
		t.Fatalf("expected underlying Unsubscribe called exactly once, got %d", src.unsubed.Load())
	}
	select {
	case _, ok := <-adapter.C():
		if ok {
			t.Fatal("expected adapter channel to close after Unsubscribe")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for adapter channel close")
	}
}
