package zteont

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Derrors/ohmynet/internal/netx"
)

func TestZTEONTSessionFinishedLogLevelDebugOnUnchangedSuccessInfoOnTransitionOrFailure(t *testing.T) {
	var failAuth atomic.Bool
	srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/login.gch":
			_, _ = w.Write([]byte(`<html><body><form action="/login.gch"><input id="Frm_Username" name="Username"/><input id="Frm_Password" name="Password"/><input id="Frm_Logintoken" value="42"/></form></body></html>`))
		case r.Method == http.MethodPost && r.URL.Path == "/login.gch":
			if failAuth.Load() {
				_, _ = w.Write([]byte(`<html><body><form action="/login.gch"><input id="Frm_Password"/></form></body></html>`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_GCH_SID", Path: "/"})
			_, _ = w.Write([]byte(`<html><body><frameset><frame src="/main.gch"/></frameset></body></html>`))
		case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
			switch r.URL.Query().Get("nextpage") {
			case "pon_status_link_info_t.gch":
				_, _ = w.Write(loadFixture(t, "gch_pon_status.html"))
			case "status_dev_info_t.gch":
				_, _ = w.Write(loadFixture(t, "gch_dev_info.html"))
			case "eth_wan_if_t.gch":
				_, _ = w.Write(loadFixture(t, "gch_wan_status.html"))
			default:
				http.NotFound(w, r)
			}
		case r.URL.Path == "/logout.gch":
			_, _ = w.Write([]byte(`ok`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var infoBuf, debugBuf bytes.Buffer
	infoLogger := slog.New(slog.NewTextHandler(&infoBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	debugLogger := slog.New(slog.NewTextHandler(&debugBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	// 1. 常规连续成功（PreviousState="ok" 且固件/登录入口未变）：Info 不输出，Debug 输出。
	adpSteadyInfo, err := NewAdapter(Config{
		NetMgr:               netx.NewManager(netx.Config{}),
		Address:              srv.URL,
		Username:             "user",
		Password:             "sandbox-pass",
		FirmwareFamily:       FirmwareFamilyGCH,
		LoginPath:            "/login.gch",
		PreviousState:        "ok",
		Logger:               infoLogger,
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adpSteadyInfo.ReadSnapshot(context.Background()); err != nil {
		t.Fatalf("steady ReadSnapshot: %v", err)
	}
	if strings.Contains(infoBuf.String(), "zte-ont session finished") {
		t.Fatalf("unchanged successful poll must log at Debug, not Info: %s", infoBuf.String())
	}

	adpSteadyDebug, err := NewAdapter(Config{
		NetMgr:               netx.NewManager(netx.Config{}),
		Address:              srv.URL,
		Username:             "user",
		Password:             "sandbox-pass",
		FirmwareFamily:       FirmwareFamilyGCH,
		LoginPath:            "/login.gch",
		PreviousState:        "ok",
		Logger:               debugLogger,
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adpSteadyDebug.ReadSnapshot(context.Background()); err != nil {
		t.Fatalf("steady debug ReadSnapshot: %v", err)
	}
	if !strings.Contains(debugBuf.String(), "level=DEBUG") || !strings.Contains(debugBuf.String(), "zte-ont session finished") {
		t.Fatalf("expected DEBUG zte-ont session finished log, got: %s", debugBuf.String())
	}

	// 2. 失败会话必须记 Info。
	infoBuf.Reset()
	failAuth.Store(true)
	if _, err := adpSteadyInfo.ReadSnapshot(context.Background()); err == nil {
		t.Fatal("expected auth_failed error")
	}
	if !strings.Contains(infoBuf.String(), "level=INFO") || !strings.Contains(infoBuf.String(), "zte-ont session finished") {
		t.Fatalf("failed session must log at Info, got: %s", infoBuf.String())
	}

	// 3. 从失败恢复为成功（状态变化）必须记 Info，随后再次连续成功又回到 Debug。
	infoBuf.Reset()
	failAuth.Store(false)
	if _, err := adpSteadyInfo.ReadSnapshot(context.Background()); err != nil {
		t.Fatalf("recovery ReadSnapshot: %v", err)
	}
	if !strings.Contains(infoBuf.String(), "level=INFO") || !strings.Contains(infoBuf.String(), "zte-ont session finished") {
		t.Fatalf("state transition (failure -> ok) must log at Info, got: %s", infoBuf.String())
	}

	infoBuf.Reset()
	if _, err := adpSteadyInfo.ReadSnapshot(context.Background()); err != nil {
		t.Fatalf("second steady ReadSnapshot: %v", err)
	}
	if strings.Contains(infoBuf.String(), "zte-ont session finished") {
		t.Fatalf("second consecutive ok poll must drop back to Debug, got: %s", infoBuf.String())
	}
}
