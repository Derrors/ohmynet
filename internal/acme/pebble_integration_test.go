//go:build integration

package acme_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/miekg/dns"
)

// TestPebbleDNS01ZeroLegoDNSQueries 验证 M3a §3.2 / C5 / §7.6：
// 对 Pebble + pebble-challtestsrv 签发 test.example.com 与 *.test.example.com 证书，
// 将本地 127.0.0.1 计数 UDP DNS 服务器注入 lego（dns01.AddRecursiveNameservers），
// 签发成功后断言该计数 DNS 服务器收到的查询数为 0（证明 lego 自身未发起任何未绑定 DNS 查询）。
//
// 运行方式（需先启动 Pebble 与 pebble-challtestsrv，详见 .local/stages/M3a/report.md）：
//
//	PEBBLE_DIR_URL=https://127.0.0.1:14000/dir \
//	PEBBLE_CA_FILE=/path/to/pebble.minica.pem \
//	CHALLTESTSRV_MGMT_URL=http://127.0.0.1:8055 \
//	CHALLTESTSRV_DNS_ADDR=127.0.0.1:8053 \
//	go test -v -tags integration ./internal/acme/...
func TestPebbleDNS01ZeroLegoDNSQueries(t *testing.T) {
	dirURL := strings.TrimSpace(os.Getenv("PEBBLE_DIR_URL"))
	if dirURL == "" {
		dirURL = "https://127.0.0.1:14000/dir"
	}
	caFile := strings.TrimSpace(os.Getenv("PEBBLE_CA_FILE"))
	if caFile == "" {
		t.Skip("PEBBLE_CA_FILE not set; start Pebble + pebble-challtestsrv and pass PEBBLE_CA_FILE to run integration test")
	}
	caBytes, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatalf("read PEBBLE_CA_FILE %q: %v", caFile, err)
	}
	challMgmtURL := strings.TrimSpace(os.Getenv("CHALLTESTSRV_MGMT_URL"))
	if challMgmtURL == "" {
		challMgmtURL = "http://127.0.0.1:8055"
	}
	challDNSAddr := strings.TrimSpace(os.Getenv("CHALLTESTSRV_DNS_ADDR"))
	if challDNSAddr == "" {
		challDNSAddr = "127.0.0.1:8053"
	}

	// 启动 127.0.0.1 计数 UDP DNS 服务，并将其作为 lego 的递归 DNS 服务器注入。
	var legoDNSQueries atomic.Int64
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen counting UDP DNS: %v", err)
	}
	countingAddr := pc.LocalAddr().String()
	countingSrv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			legoDNSQueries.Add(1)
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeServerFailure)
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = countingSrv.ActivateAndServe() }()
	defer func() { _ = countingSrv.Shutdown() }()

	// S3 自检 1：直接向计数 DNS 发一次查询，确认计数器确实能统计到
	probeMsg := new(dns.Msg)
	probeMsg.SetQuestion("selfcheck.example.com.", dns.TypeTXT)
	probeClient := &dns.Client{Net: "udp4", Timeout: 2 * time.Second}
	if _, _, err := probeClient.Exchange(probeMsg, countingAddr); err != nil {
		t.Fatalf("counting DNS self-check failed: %v", err)
	}
	if got := legoDNSQueries.Load(); got != 1 {
		t.Fatalf("counting DNS self-check expected 1 query, got %d", got)
	}
	legoDNSQueries.Store(0)

	// S3 自检 2（反向对照）：打开 CNAME 跟随时，lego 的 GetChallengeInfo 确实会向计数 DNS 发起未绑定查询（计数 > 0）
	if err := dns01.AddRecursiveNameservers([]string{countingAddr})(nil); err != nil {
		t.Fatalf("configure lego recursive nameserver for reverse control: %v", err)
	}
	_ = os.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "false")
	_ = dns01.GetChallengeInfo("test.example.com", "reverse-control-keyauth")
	if ctrlQueries := legoDNSQueries.Load(); ctrlQueries <= 0 {
		t.Fatalf("reverse control expected >0 queries when LEGO_DISABLE_CNAME_SUPPORT=false, got %d", ctrlQueries)
	}
	t.Logf("reverse control verified: CNAME-enabled lego made %d DNS queries to counting DNS", legoDNSQueries.Load())
	_ = os.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	legoDNSQueries.Store(0)

	// 初始化完整 PocketBase + core + netx + fake(challtestsrv) + acme
	dir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: dir})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	defer func() { _ = app.ClearBootstrap() }()
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("migrations: %v", err)
	}

	auditSvc := audit.NewService(app, nil)
	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	masterKey := &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "integration-test"}
	secSvc, err := secret.NewService(app, masterKey, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	recExec := reconcile.NewExecutor(auditSvc)
	netMgr := netx.NewManager(netx.Config{
		Sys:          staticACMETestSysNet{},
		DNSUpstreams: []string{challDNSAddr},
	})
	reg := provider.NewRegistry(provider.RegistryConfig{
		NetMgr:              netMgr,
		EnableFake:          true,
		FakeChalltestsrvURL: challMgmtURL,
	})

	// 创建 fake DNS 服务商记录
	dnsCol, err := app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	if err != nil {
		t.Fatal(err)
	}
	dnsRec := core.NewRecord(dnsCol)
	dnsRec.Set("name", "pebble-challtestsrv")
	dnsRec.Set("type", provider.TypeFake)
	dnsRec.Set("enabled", true)
	if err := app.Save(dnsRec); err != nil {
		t.Fatal(err)
	}

	svc, err := acme.NewService(acme.ServiceConfig{
		App:                      app,
		NetMgr:                   netMgr,
		Secrets:                  secSvc,
		Audit:                    auditSvc,
		Reconciler:               recExec,
		Registry:                 reg,
		DNSProviders:             dbTestDNSProviderReader{app: app},
		IngressHostnames:         dbTestIngressHostnameReader{app: app},
		PropagationTimeout:       30 * time.Second,
		PollingInterval:          300 * time.Millisecond,
		AuthoritativeDNSOverride: challDNSAddr,
		ExtraDNS01Options: []dns01.ChallengeOption{
			dns01.AddRecursiveNameservers([]string{countingAddr}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	acc, err := svc.CreateAccount(ctx, "integration-test", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: dirURL,
		Email:        "pebble-test@example.com",
		CABundle:     string(caBytes),
	})
	if err != nil {
		t.Fatalf("CreateAccount against Pebble failed: %v", err)
	}

	deploy := true
	cert, err := svc.CreateCertificate(ctx, "integration-test", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"test.example.com", "*.test.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsRec.Id,
		KeyType:       acme.KeyTypeEC256,
		DeployIngress: &deploy,
	})
	if err != nil {
		t.Fatalf("CreateCertificate failed: %v", err)
	}

	preview, err := svc.PreviewIssue(ctx, cert.ID)
	if err != nil {
		t.Fatalf("PreviewIssue failed: %v", err)
	}
	rep, err := svc.ApplyIssue(ctx, "integration-test", "127.0.0.1", cert.ID, preview.PlanID)
	if err != nil || rep == nil || !rep.Success {
		t.Fatalf("ApplyIssue against Pebble failed: err=%v rep=%+v", err, rep)
	}

	// 核心断言 C5：计数 DNS 服务收到的查询数必须严格为 0！
	if gotQueries := legoDNSQueries.Load(); gotQueries != 0 {
		t.Fatalf("expected 0 unbound DNS queries to lego recursive nameserver %s, got %d", countingAddr, gotQueries)
	}

	// 验证签发出的证书确实覆盖 test.example.com 与 *.test.example.com
	issued, err := svc.GetCertificate(ctx, cert.ID)
	if err != nil {
		t.Fatal(err)
	}
	if issued.Status != acme.StatusValid || issued.CertPEM == "" || issued.KeyID == "" {
		t.Fatalf("expected valid issued certificate, got %+v", issued)
	}
	block, _ := pem.Decode([]byte(issued.CertPEM))
	if block == nil {
		t.Fatalf("invalid issued cert PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse issued cert: %v", err)
	}
	if err := leaf.VerifyHostname("test.example.com"); err != nil {
		t.Fatalf("cert does not match test.example.com: %v", err)
	}
	if err := leaf.VerifyHostname("sub.test.example.com"); err != nil {
		t.Fatalf("cert does not match *.test.example.com: %v", err)
	}

	// 验证 pending TXT 已清空
	pendingCol, _ := app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
	var remaining []*core.Record
	_ = app.RecordQuery(pendingCol).All(&remaining)
	if len(remaining) != 0 {
		t.Fatalf("expected 0 pending TXT rows after Pebble issue, got %d", len(remaining))
	}
}
