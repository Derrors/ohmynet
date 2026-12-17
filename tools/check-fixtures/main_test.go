package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestScanContentDetectsNonReservedIPsAndRealMACs(t *testing.T) {
	clean := `
<root>
  <IPAddress>198.51.100.42</IPAddress>
  <IPv6Address>2001:db8::42/64</IPv6Address>
  <LAN>192.168.1.1</LAN>
  <MAC>02:00:00:00:01:01</MAC>
  <UpTime>12:34:56</UpTime>
</root>`
	if v := ScanContent("clean.xml", clean); len(v) != 0 {
		t.Fatalf("expected 0 violations on sanitized fixture, got %+v", v)
	}

	dirty := `
<root>
  <IPAddress>100.64.12.34</IPAddress>
  <PublicIP>1.2.3.4</PublicIP>
  <PrivateOther>10.20.30.40</PrivateOther>
  <IPv6Address>240e:1234:5678::1</IPv6Address>
  <MAC>aa:bb:cc:dd:ee:ff</MAC>
</root>`
	v := ScanContent("dirty.xml", dirty)
	if len(v) != 5 {
		t.Fatalf("expected 5 privacy violations (3 IPv4 + 1 IPv6 + 1 MAC), got %d: %+v", len(v), v)
	}
}

func TestScanGoTestFileAndNonFalsePositives(t *testing.T) {
	// 允许 CLAUDE.md 公共 DNS、UUID 末尾 12 位与多段 OID，但拦截内联 fixture 中的私网/公网 IP 与真实 MAC。
	clean := `
RequestId: 11111111-2222-3333-4444-AA5CC38C5382
DNS: 8.8.8.8, 1.1.1.1, 223.5.5.5
OID: 1.3.6.1.4.1.8072
Mapped: ::ffff:192.168.1.50
DocMAC: 00:00:5e:00:53:01
`
	if v := ScanContent("clean_extra.txt", clean); len(v) != 0 {
		t.Fatalf("expected 0 violations on clean extra shapes, got %+v", v)
	}

	dirtyGo := []byte("package demo_test\nfunc TestX() {\n\tbody := `<root><IP>10.20.30.40</IP><MAC>A4B1C2D3E4F5</MAC></root>`\n\t_ = body\n}\n")
	v, err := ScanGoTestFile("demo_test.go", dirtyGo)
	if err != nil {
		t.Fatalf("ScanGoTestFile: %v", err)
	}
	if len(v) != 2 {
		t.Fatalf("expected 2 violations in inline Go test fixture, got %d: %+v", len(v), v)
	}
}

func TestScanPrivateKeysBlocksPEMAndOpenSSHHeaders(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})

	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal spki: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})

	// 公钥 PEM 必须放行（例如生成的 install.sh 含 Ed25519 公钥）。
	if v := ScanPrivateKeys("install.sh", pubPEM, false); len(v) != 0 {
		t.Fatalf("public key PEM should be allowed, got %+v", v)
	}

	// 非测试文件中的任意 PEM / OpenSSH / RSA / EC 私钥头必须拦截。
	cases := []struct {
		name string
		body []byte
	}{
		{"ed25519-pkcs8", privPEM},
		{"openssh", []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\n")},
		{"rsa", []byte("-----BEGIN RSA PRIVATE KEY-----\nTEST\n-----END RSA PRIVATE KEY-----\n")},
		{"ec", []byte("-----BEGIN EC PRIVATE KEY-----\nTEST\n-----END EC PRIVATE KEY-----\n")},
		{"encrypted", []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nTEST\n-----END ENCRYPTED PRIVATE KEY-----\n")},
	}
	for _, tc := range cases {
		if v := ScanPrivateKeys("secret.pem", tc.body, false); len(v) == 0 {
			t.Fatalf("expected violation for %s in non-test file", tc.name)
		}
	}

	// Go 测试文件中：真实 Ed25519 私钥与强类型私钥头必须拦截；极短脱敏占位串放行。
	if v := ScanPrivateKeys("leak_test.go", privPEM, true); len(v) == 0 {
		t.Fatalf("expected violation for real Ed25519 private key in *_test.go")
	}
	if v := ScanPrivateKeys("ssh_test.go", []byte(`const k = "-----BEGIN OPENSSH PRIVATE KEY-----"`), true); len(v) == 0 {
		t.Fatalf("expected violation for OpenSSH header in *_test.go")
	}
	if v := ScanPrivateKeys("redact_test.go", []byte(`const s = "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----"`), true); len(v) != 0 {
		t.Fatalf("short synthetic redaction sentinel in *_test.go should be allowed, got %+v", v)
	}

	// 端到端 ScanRoots 覆盖临时仓库里的 .pem 文件。
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "release.key"), privPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	v, _, err := ScanRoots([]string{tmp})
	if err != nil {
		t.Fatalf("ScanRoots: %v", err)
	}
	if len(v) != 1 || v[0].Kind != "private-key" {
		t.Fatalf("expected 1 private-key violation from ScanRoots, got %+v", v)
	}
}

func TestCheckFixturesEdgeShapes(t *testing.T) {
	cases := map[string]string{
		"mac_no_separator_upper": "<MACAddress>A4B1C2D3E4F5</MACAddress>",
		"mac_cisco_dotted":       "mac=a4b1.c2d3.e4f5",
		"ipv4_sentence_end":      "WAN address is 10.20.30.40.",
		"ipv4_after_letter":      "<td>IP10.20.30.40</td>",
		"mac_upper_colon":        "MAC: A4:B1:C2:D3:E4:F5",
		"ipv6_upper":             "IPv6: 240E:1234::1",
	}
	for name, line := range cases {
		if v := ScanContent(name, line); len(v) == 0 {
			t.Errorf("%s: not detected: %q", name, line)
		}
	}
}
