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

	// 单字符分隔的相邻 MAC 均须命中（不得因尾边界消费分隔符而漏检第二个）。
	adj := ScanContent("adjacent.txt", "aa:bb:cc:dd:ee:ff、AA-BB-CC-DD-EE-FF")
	if len(adj) != 2 {
		t.Fatalf("expected 2 adjacent MAC violations, got %d: %+v", len(adj), adj)
	}
}

func TestScanTSTestFileStrictFixturesAndSingleLineVectors(t *testing.T) {
	cleanTSX := `
import { describe, expect, it, vi } from "vitest";

describe("diagnostics", () => {
  it("handles mock fixture and single-line protocol vectors", () => {
    const pattern = /foo"bar{baz}/i;
    vi.spyOn(api, "netdiagLatest").mockResolvedValue({
      router: {
        wan_ipv4: "192.168.1.2",
        mac: "00:00:5e:00:53:01",
      },
      tun: {
        route_checks: [
          {
            target: "239.255.255.250", // check-fixtures:ignore (SSDP standard multicast)
          },
        ],
      },
      dns: {
        system_ips: ["198.18.0.12"], // check-fixtures:ignore (mihomo RFC 2544 fake-ip range)
      },
    });
    expect(pattern.test("x")).toBe(false);
    expect(isPlaintextHttpDisallowedByCLI("http://100.64.1.2:8787")).toBe(true);
    expect(isPlaintextHttpDisallowedByCLI("http://192.88.99.1:8787")).toBe(true);
    expect(isPlaintextHttpDisallowedByCLI("http://[fd00::1]:8787")).toBe(false);
    expect(isValidIP("fe80::1%eth0")).toBe(false);
  });
});
`
	if v := ScanTSTestFile("diagnostics-page.test.tsx", []byte(cleanTSX)); len(v) != 0 {
		t.Fatalf("expected 0 violations on clean .test.tsx, got %+v", v)
	}

	dirtyTSX := `
describe("dirty", () => {
  it("blocks non-sanitized fixture values and bad vectors", () => {
    vi.spyOn(api, "netdiagLatest").mockResolvedValue({
      router: {
        wan_ipv4: "192.168.100.2",
        lan_other: "10.20.30.40",
        cgnat_in_fixture: "100.64.1.2",
        mac: "aa:bb:cc:dd:ee:ff",
      },
    });
    expect(fn("192.168.100.2")).toBe(true);
    expect(fn("1.2.3.4")).toBe(true);
    render(<div>192.168.100.3</div>);
  });
});
`
	v := ScanTSTestFile("dirty-page.test.tsx", []byte(dirtyTSX))
	if len(v) != 7 {
		t.Fatalf("expected 7 violations in dirty .test.tsx (4 inline fixture + 2 bad single-line vectors + 1 JSX text), got %d: %+v", len(v), v)
	}
}

func TestScanGeneralTextMarkdownAndJSONPolicies(t *testing.T) {
	// Markdown 文档：放行带 CIDR 前缀长度的保留网段基址与标准组播协议地址，
	// 但严格拦截落入这些网段的具体主机 IP、裸网段地址、非保留公网 IP 与非占位 MAC。
	cleanMD := `# Network Rules
- CGNAT: ` + "`100.64.0.0/10`" + `
- Fake-IP: ` + "`198.18.0.0/15`" + ` and ` + "`fc00::/18`" + `
- 6to4 Relay: ` + "`192.88.99.0/24`" + `
- ULA / Link-Local / Multicast: ` + "`fc00::/7`" + `, ` + "`fe80::/10`" + `, ` + "`ff00::/8`" + `
- SSDP / mDNS: ` + "`239.255.255.250`" + `, ` + "`224.0.0.251`" + `, ` + "`ff02::c`" + `, ` + "`ff05::c`" + `, ` + "`ff02::fb`" + `
- Examples: ` + "`203.0.113.10`" + `, ` + "`2001:db8::10`" + `, ` + "`192.168.1.50`" + `, ` + "`00:00:5e:00:53:01`" + `, ` + "`02:00:00:00:00:01`" + `
`
	if v := ScanGeneralText("docs/guide.md", cleanMD); len(v) != 0 {
		t.Fatalf("expected 0 violations on clean markdown, got %+v", v)
	}

	dirtyMD := `# Leaked Examples
- Specific CGNAT host: 100.64.1.2
- Non-base CIDR with host bits: 100.64.1.2/10
- Bare prefix without mask: 100.64.0.0
- Non-allowed LAN subnet: 192.168.100.2
- Private host: 10.0.0.1
- Public IP: 1.2.3.4
- Non-placeholder MAC: aa:bb:cc:dd:ee:ff
`
	mdV := ScanGeneralText("docs/dirty.md", dirtyMD)
	if len(mdV) != 7 {
		t.Fatalf("expected 7 violations in dirty markdown, got %d: %+v", len(mdV), mdV)
	}

	// i18n JSON 语言包：放行合法示例与标准协议网段/组播，拦截非占位 MAC 与具体主机地址。
	cleanJSON := `{
  "device": {
    "macPlaceholder": "00:00:5e:00:53:01",
    "ipsPlaceholder": "192.168.1.50",
    "cgnatHint": "Carrier-grade NAT (100.64.0.0/10)",
    "mdnsHint": "Query 224.0.0.251 and ff02::fb"
  }
}`
	if v := ScanGeneralText("web/src/i18n/locales/en.json", cleanJSON); len(v) != 0 {
		t.Fatalf("expected 0 violations on clean i18n JSON, got %+v", v)
	}

	dirtyJSON := `{
  "device": {
    "macPlaceholder": "aa:bb:cc:dd:ee:ff",
    "wanExample": "192.168.100.2",
    "cgnatHost": "100.64.1.2"
  }
}`
	jsonV := ScanGeneralText("web/src/i18n/locales/en.json", dirtyJSON)
	if len(jsonV) != 3 {
		t.Fatalf("expected 3 violations in dirty i18n JSON, got %d: %+v", len(jsonV), jsonV)
	}
}

func TestScanGoTestFileSupports6to4AndChecksComments(t *testing.T) {
	cleanGo := []byte("package demo_test\nfunc TestSpecial() {\n\t_ = \"192.88.99.1\"\n\t_ = \"100.64.1.2\"\n}\n")
	if v, err := ScanGoTestFile("special_test.go", cleanGo); err != nil || len(v) != 0 {
		t.Fatalf("expected 0 violations for RFC 7526 6to4 / CGNAT single-line test vectors, got err=%v v=%+v", err, v)
	}

	dirtyCommentGo := []byte("package demo_test\n// leaked real public IP 1.2.3.4 in comment\nfunc TestX() {}\n")
	v, err := ScanGoTestFile("comment_test.go", dirtyCommentGo)
	if err != nil {
		t.Fatalf("ScanGoTestFile: %v", err)
	}
	if len(v) != 1 || v[0].Value != "1.2.3.4" {
		t.Fatalf("expected 1 violation from Go test comment, got %+v", v)
	}
}

func TestScanRootsCoversFullRepoAndSkipsLockfiles(t *testing.T) {
	tmp := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		p := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("docs/bad.md", "Host IP 10.0.0.1 and MAC aa:bb:cc:dd:ee:ff\n")
	mustWrite("web/src/i18n/locales/en.json", `{"macPlaceholder": "aa:bb:cc:dd:ee:ff"}`+"\n")
	mustWrite("web/src/pages/bad.test.tsx", "mockResolvedValue({ router: { wan_ipv4: \"192.168.100.2\" } });\n")
	// 锁文件应被跳过
	mustWrite("go.sum", "example.com/pkg v1.2.3 h1:1.2.3.4\n")
	mustWrite("web/pnpm-lock.yaml", "resolution: { integrity: aa:bb:cc:dd:ee:ff }\n")

	v, checked, err := ScanRoots([]string{tmp})
	if err != nil {
		t.Fatalf("ScanRoots: %v", err)
	}
	if checked != 3 {
		t.Fatalf("expected 3 scanned files (excluding go.sum and pnpm-lock.yaml), got %d", checked)
	}
	if len(v) != 4 {
		t.Fatalf("expected 4 violations across .md/.json/.test.tsx, got %d: %+v", len(v), v)
	}
}
