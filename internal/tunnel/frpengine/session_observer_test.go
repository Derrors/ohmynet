package frpengine

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
)

// sniffOneByteConn 每次 Read 至多返回 1 字节，用于验证半包/分片场景下的登录窥探解析。
type sniffOneByteConn struct{ net.Conn }

func (o sniffOneByteConn) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return o.Conn.Read(p)
}

type sniffOutcomeRecorder struct {
	mu   sync.Mutex
	n    int
	last error
}

func (r *sniffOutcomeRecorder) record(err error) {
	r.mu.Lock()
	r.n++
	r.last = err
	r.mu.Unlock()
}

func (r *sniffOutcomeRecorder) snapshot() (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n, r.last
}

func runSniffConnPair(t *testing.T, proto string, server func(c net.Conn), client func(c net.Conn) error, oneByte bool) (*sniffOutcomeRecorder, *loginSniffConn, error) {
	t.Helper()
	a, b := net.Pipe()
	rec := &sniffOutcomeRecorder{}
	var cc net.Conn = a
	if oneByte {
		cc = sniffOneByteConn{a}
	}
	s := &loginSniffConn{Conn: cc, wireProtocol: proto, onOutcome: rec.record}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		server(b)
		_ = b.Close()
	}()
	err := client(s)
	_ = a.Close()
	<-srvDone
	return rec, s, err
}

func TestLoginSniffConnV1HalfPacketsAndTransparency(t *testing.T) {
	for _, oneByte := range []bool{false, true} {
		trailer := []byte("POST-LOGIN-OPAQUE-BYTES")
		rec, s, err := runSniffConnPair(t, "v1", func(c net.Conn) {
			_ = msg.NewV1ReadWriter(c).WriteMsg(&msg.LoginResp{RunID: "r1"})
			_, _ = c.Write(trailer)
		}, func(c net.Conn) error {
			var resp msg.LoginResp
			if err := msg.NewV1ReadWriter(c).ReadMsgInto(&resp); err != nil {
				return err
			}
			if resp.RunID != "r1" {
				t.Errorf("frp saw wrong RunID %q", resp.RunID)
			}
			got := make([]byte, len(trailer))
			if _, err := io.ReadFull(c, got); err != nil {
				return err
			}
			if !bytes.Equal(got, trailer) {
				t.Errorf("trailer modified: got %q want %q", got, trailer)
			}
			return nil
		}, oneByte)
		if err != nil {
			t.Fatalf("v1 oneByte=%v client error: %v", oneByte, err)
		}
		n, last := rec.snapshot()
		if n != 1 || last != nil {
			t.Fatalf("v1 oneByte=%v expected 1 nil outcome, got n=%d err=%v", oneByte, n, last)
		}
		if len(s.buf) != 0 {
			t.Fatalf("v1 oneByte=%v expected sniff buffer released after handshake, len=%d", oneByte, len(s.buf))
		}
	}
}

func TestLoginSniffConnV2HalfPacketsAndErrors(t *testing.T) {
	cases := []struct {
		name     string
		helloErr string
		loginErr string
		wantErr  string
	}{
		{name: "ok"},
		{name: "server_hello_error", helloErr: "bad hello", wantErr: "bad hello"},
		{name: "login_resp_error", loginErr: "token in login doesn't match", wantErr: "token in login doesn't match"},
	}

	for _, tc := range cases {
		for _, oneByte := range []bool{false, true} {
			rec, s, clientErr := runSniffConnPair(t, wire.ProtocolV2, func(c net.Conn) {
				wc := wire.NewConn(c)
				_ = wc.WriteJSONFrame(wire.FrameTypeServerHello, wire.ServerHello{Error: tc.helloErr})
				if tc.helloErr != "" {
					return
				}
				_ = msg.NewV2ReadWriterWithConn(wc).WriteMsg(&msg.LoginResp{RunID: "r2", Error: tc.loginErr})
				if tc.loginErr == "" {
					_, _ = c.Write([]byte("V2-TRAILER"))
				}
			}, func(c net.Conn) error {
				wc := wire.NewConn(c)
				f, err := wc.ReadFrame()
				if err != nil {
					return err
				}
				var h wire.ServerHello
				if err := wc.UnmarshalFrame(f, &h); err != nil {
					return err
				}
				if h.Error != "" {
					return nil
				}
				var resp msg.LoginResp
				if err := msg.NewV2ReadWriterWithConn(wc).ReadMsgInto(&resp); err != nil {
					return err
				}
				if tc.loginErr == "" {
					buf := make([]byte, len("V2-TRAILER"))
					if _, err := io.ReadFull(c, buf); err != nil {
						return err
					}
					if string(buf) != "V2-TRAILER" {
						t.Errorf("v2 trailer corrupted: %q", string(buf))
					}
				}
				return nil
			}, oneByte)
			if clientErr != nil {
				t.Fatalf("v2 %s oneByte=%v client err: %v", tc.name, oneByte, clientErr)
			}
			n, last := rec.snapshot()
			if n != 1 {
				t.Fatalf("v2 %s oneByte=%v expected 1 outcome, got %d (err=%v)", tc.name, oneByte, n, last)
			}
			if tc.wantErr == "" {
				if last != nil {
					t.Fatalf("v2 %s oneByte=%v expected nil outcome, got %v", tc.name, oneByte, last)
				}
			} else {
				if last == nil || !strings.Contains(last.Error(), tc.wantErr) {
					t.Fatalf("v2 %s oneByte=%v expected error containing %q, got %v", tc.name, oneByte, tc.wantErr, last)
				}
			}
			if len(s.buf) != 0 {
				t.Fatalf("v2 %s oneByte=%v expected sniff buffer released, len=%d", tc.name, oneByte, len(s.buf))
			}
		}
	}
}

func TestLoginSniffConnMalformedLimitsAndFuzz(t *testing.T) {
	v1Neg := append([]byte{msg.TypeLoginResp}, make([]byte, 8)...)
	binary.BigEndian.PutUint64(v1Neg[1:], 1<<63)

	v1Huge := append([]byte{msg.TypeLoginResp}, make([]byte, 8)...)
	binary.BigEndian.PutUint64(v1Huge[1:], 1<<40)

	// frp golib 默认最大 v1 报文长度为 10240；超过 10240 必须立刻失败，不能继续挂起等待导致真实错误退化。
	v1OverGolibLimit := append([]byte{msg.TypeLoginResp}, make([]byte, 8)...)
	binary.BigEndian.PutUint64(v1OverGolibLimit[1:], 10241)

	v1Mid := append([]byte{msg.TypeLoginResp}, make([]byte, 8)...)
	binary.BigEndian.PutUint64(v1Mid[1:], 20000)

	v1Cases := map[string][]byte{
		"v1_neg_len":    v1Neg,
		"v1_huge_len":   v1Huge,
		"v1_over_10240": v1OverGolibLimit,
		"v1_len_20000":  v1Mid,
		"v1_wrong_type": {'x', 0, 0},
	}
	for name, data := range v1Cases {
		rec := &sniffOutcomeRecorder{}
		s := &loginSniffConn{wireProtocol: "v1", onOutcome: rec.record}
		s.consume(data)
		n, last := rec.snapshot()
		if n != 1 || last == nil {
			t.Fatalf("%s: expected immediate error outcome, got n=%d err=%v", name, n, last)
		}
	}

	v2Huge := make([]byte, 8)
	binary.BigEndian.PutUint16(v2Huge[0:2], wire.FrameTypeServerHello)
	binary.BigEndian.PutUint32(v2Huge[4:8], 0xFFFFFFFF)
	rec := &sniffOutcomeRecorder{}
	s := &loginSniffConn{wireProtocol: wire.ProtocolV2, onOutcome: rec.record}
	s.consume(v2Huge)
	if n, last := rec.snapshot(); n != 1 || last == nil {
		t.Fatalf("v2_huge_len: expected immediate error outcome, got n=%d err=%v", n, last)
	}

	v2OverLimit := make([]byte, 8)
	binary.BigEndian.PutUint16(v2OverLimit[0:2], wire.FrameTypeServerHello)
	binary.BigEndian.PutUint32(v2OverLimit[4:8], wire.DefaultMaxFramePayloadSize+1)
	rec = &sniffOutcomeRecorder{}
	s = &loginSniffConn{wireProtocol: wire.ProtocolV2, onOutcome: rec.record}
	s.consume(v2OverLimit)
	if n, last := rec.snapshot(); n != 1 || last == nil {
		t.Fatalf("v2_over_limit: expected immediate error outcome, got n=%d err=%v", n, last)
	}

	// 随机输入压测：绝不 panic，且内部缓存有上界。
	r := rand.New(rand.NewPCG(1, 2))
	maxBuf := 0
	for i := 0; i < 4000; i++ {
		proto := "v1"
		if i%2 == 0 {
			proto = wire.ProtocolV2
		}
		sn := &loginSniffConn{wireProtocol: proto, onOutcome: func(error) {}}
		for j := 0; j < 20 && !sn.done.Load(); j++ {
			chunk := make([]byte, r.IntN(2048))
			for k := range chunk {
				chunk[k] = byte(r.IntN(256))
			}
			if r.IntN(3) == 0 && len(chunk) >= 8 {
				binary.BigEndian.PutUint16(chunk[0:2], uint16(r.IntN(20)))
				binary.BigEndian.PutUint16(chunk[2:4], 0)
				binary.BigEndian.PutUint32(chunk[4:8], uint32(r.IntN(70000)))
			}
			sn.consume(chunk)
			if len(sn.buf) > maxBuf {
				maxBuf = len(sn.buf)
			}
		}
	}
	if maxBuf > wire.DefaultMaxFramePayloadSize*2+4096 {
		t.Fatalf("random fuzz exceeded expected buffer bound: maxBuf=%d", maxBuf)
	}
	_ = time.Second
}
