package agentproto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func generateTestCert(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestSPKINormalizationAndPinning(t *testing.T) {
	c1 := generateTestCert(t)
	c2 := generateTestCert(t)

	fp1 := ComputeSPKISHA256(c1)
	if !strings.HasPrefix(fp1, "sha256:") || len(fp1) != len("sha256:")+64 {
		t.Fatalf("unexpected fp format: %q", fp1)
	}

	// 支持无前缀、大写、冒号分隔格式
	rawHex := strings.TrimPrefix(fp1, "sha256:")
	var colonParts []string
	for i := 0; i < len(rawHex); i += 2 {
		colonParts = append(colonParts, strings.ToUpper(rawHex[i:i+2]))
	}
	norm, err := NormalizeSPKISHA256("SHA256:" + strings.Join(colonParts, ":"))
	if err != nil || norm != fp1 {
		t.Fatalf("expected normalized %q, got %q err=%v", fp1, norm, err)
	}

	if _, err := NormalizeSPKISHA256("not-a-hex"); !errors.Is(err, ErrInvalidSPKI) {
		t.Fatalf("expected ErrInvalidSPKI, got %v", err)
	}

	verifier, err := NewSPKIVerifier(fp1)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier([][]byte{c1.Raw}, nil); err != nil {
		t.Fatalf("expected matching cert to pass verifier: %v", err)
	}
	if err := verifier([][]byte{c2.Raw}, nil); !errors.Is(err, ErrSPKIMismatch) {
		t.Fatalf("expected ErrSPKIMismatch for wrong cert, got %v", err)
	}
}

func TestFRPSConfigStrictWhitelistAndDiff(t *testing.T) {
	// 拒绝白名单以外的字段（webServer / kcpBindPort / httpPlugins / bindAddr / tls certFile 等）
	rejectedPayloads := []string{
		`{"config":{"bind_port":7000,"web_server":{"port":7500}}}`,
		`{"config":{"bind_port":7000,"kcp_bind_port":7000}}`,
		`{"config":{"bind_port":7000,"quic_bind_port":7000}}`,
		`{"config":{"bind_port":7000,"http_plugins":[{"name":"evil"}]}}`,
		`{"config":{"bind_port":7000,"enable_prometheus":true}}`,
		`{"config":{"bind_port":7000,"ssh_tunnel_gateway":{"bind_port":2222}}}`,
		`{"config":{"bind_port":7000,"bind_addr":"127.0.0.1"}}`,
		`{"config":{"bind_port":7000,"tls_cert_file":"/etc/shadow"}}`,
	}
	for _, p := range rejectedPayloads {
		var req PutFRPSConfigRequest
		if err := DecodeStrictJSON([]byte(p), &req); err == nil {
			t.Fatalf("expected strict decoder to reject non-whitelist payload: %s", p)
		}
	}

	validPayload := `{"config":{"bind_port":7100,"vhost_http_port":8080,"vhost_https_port":8443,"sub_domain_host":"frp.example.com","max_pool_count":10,"allow_ports":[{"start":16000,"end":16100},{"single":18080}],"max_ports_per_client":20,"log_level":"WARN"}}`
	var req PutFRPSConfigRequest
	if err := DecodeStrictJSON([]byte(validPayload), &req); err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}
	norm, err := NormalizeAndValidateFRPSConfig(req.Config)
	if err != nil {
		t.Fatalf("NormalizeAndValidateFRPSConfig: %v", err)
	}
	if !norm.EffectiveTLSForce() {
		t.Fatalf("expected default tls_force=true when omitted")
	}
	if norm.LogLevel != "warn" {
		t.Fatalf("expected normalized log_level=warn, got %q", norm.LogLevel)
	}

	cur := DefaultFRPSConfig()
	diffs := DiffFRPSConfig(cur, true, norm, "changed")
	foundToken := false
	for _, d := range diffs {
		if d.Field == "auth_token" {
			foundToken = true
			if d.After != "will_replace" {
				t.Fatalf("expected redacted token change indicator, got %+v", d)
			}
		}
	}
	if !foundToken {
		t.Fatalf("expected auth_token diff entry in %+v", diffs)
	}
}
