package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func ScanContent(path, content string) []Violation {
	var rep ScanReport
	emitScanContentWithLimits(path, content, 1, policyStrictFixture, nil, defaultScanLimits, rep.record, nil)
	return rep.Samples
}

func ScanGeneralText(path, content string) []Violation {
	var rep ScanReport
	emitScanContentWithLimits(path, content, 1, policyGeneralText, nil, defaultScanLimits, rep.record, nil)
	return rep.Samples
}

func ScanGoTestFile(path string, src []byte) ([]Violation, error) {
	var rep ScanReport
	if err := emitGoTestFileWithLimits(path, src, defaultScanLimits, rep.record, nil); err != nil {
		return nil, err
	}
	return rep.Samples, nil
}

func ScanTSTestFile(path string, src []byte) []Violation {
	var rep ScanReport
	emitTSTestFileWithLimits(path, src, defaultScanLimits, rep.record, nil)
	return rep.Samples
}

func ScanPrivateKeys(path string, raw []byte, isGoTestFile bool) []Violation {
	var rep ScanReport
	emitPrivateKeysWithStats(path, raw, isGoTestFile, rep.record, nil)
	return rep.Samples
}

func TestScanContentDetectsNonReservedIPsAndRealMACs(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	rep, err := ScanRoots([]string{tmp})
	if err != nil {
		t.Fatalf("ScanRoots: %v", err)
	}
	if rep.TotalViolations != 1 || len(rep.Samples) != 1 || rep.Samples[0].Kind != "private-key" {
		t.Fatalf("expected 1 private-key violation from ScanRoots, got %+v", rep)
	}
}

func TestCheckFixturesEdgeShapes(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
	cleanTSX := `
import { describe, expect, it, vi } from "vitest";

describe("diagnostics", () => {
  it("handles mock fixture with named protocol constants and single-line vectors", () => {
    const pattern = /foo"bar{baz}/i;
    const TEST_SSDP_MULTICAST_V4 = "239.255.255.250";
    const TEST_MIHOMO_FAKE_IP_V4 = "198.18.0.12";
    const TEST_IPV6_SUFFIX = "::1234:5678:9abc:def0"; // check-fixtures:ignore (IPv6 interface suffix)
    vi.spyOn(api, "netdiagLatest").mockResolvedValue({
      router: {
        wan_ipv4: "192.168.1.2",
        mac: "00:00:5e:00:53:01",
      },
      tun: {
        route_checks: [
          {
            target: TEST_SSDP_MULTICAST_V4,
          },
        ],
      },
      dns: {
        system_ips: [TEST_MIHOMO_FAKE_IP_V4],
      },
    });
    expect(TEST_IPV6_SUFFIX).toBeTruthy();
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
  it("blocks non-sanitized fixture values and ignores inline check-fixtures:ignore on strict fixtures", () => {
    vi.spyOn(api, "netdiagLatest").mockResolvedValue({
      router: {
        wan_ipv4: "192.168.100.2",
        lan_other: "10.20.30.40",
        cgnat_in_fixture: "100.64.1.2",
        mac: "aa:bb:cc:dd:ee:ff",
      },
      sneaky: { target: "239.255.255.250", wan: "192.168.100.9" }, // check-fixtures:ignore
    });
    expect(fn("192.168.100.2")).toBe(true);
    expect(fn("1.2.3.4")).toBe(true);
    render(<div>192.168.100.3</div>);
  });
});
`
	v := ScanTSTestFile("dirty-page.test.tsx", []byte(dirtyTSX))
	if len(v) != 9 {
		t.Fatalf("expected 9 violations in dirty .test.tsx (4 fixture + 2 ignored-line fixture fields + 2 bad vectors + 1 JSX text), got %d: %+v", len(v), v)
	}
}

func TestScanGeneralTextMarkdownAndJSONPolicies(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

	// 严格内联 fixture（反引号/JSON/XML/多行）绝不接受整行 check-fixtures:ignore 豁免。
	sneakyGo := []byte("package demo_test\nfunc TestFixtureIgnore() {\n\t_ = `{\"target\":\"239.255.255.250\",\"wan\":\"192.168.100.2\"}` // check-fixtures:ignore\n}\n")
	sv, err := ScanGoTestFile("fixture_ignore_test.go", sneakyGo)
	if err != nil {
		t.Fatalf("ScanGoTestFile: %v", err)
	}
	if len(sv) != 2 {
		t.Fatalf("expected 2 violations (strict Go inline fixture must reject check-fixtures:ignore), got %d: %+v", len(sv), sv)
	}
}

func TestScanRootsCoversFullRepoRetainsLockfileKeyScanAndSkipsGitFile(t *testing.T) {
	t.Parallel()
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

	mustWrite(".git", "gitdir: /tmp/external/10.20.30.40/worktree\n")
	mustWrite("docs/bad.md", "Host IP 10.0.0.1 and MAC aa:bb:cc:dd:ee:ff\n")
	mustWrite("web/src/i18n/locales/en.json", `{"macPlaceholder": "aa:bb:cc:dd:ee:ff"}`+"\n")
	mustWrite("web/src/pages/bad.test.tsx", "mockResolvedValue({ router: { wan_ipv4: \"192.168.100.2\" } });\n")
	// 锁文件跳过 IP/MAC 哈希误报，但仍计入扫描并拦截私钥头。
	mustWrite("go.sum", "example.com/pkg v1.2.3 h1:1.2.3.4\n")
	mustWrite("web/pnpm-lock.yaml", "resolution:\n  integrity: aa:bb:cc:dd:ee:ff\n  leaked: -----BEGIN RSA PRIVATE KEY-----\n")

	rep, err := ScanRoots([]string{tmp})
	if err != nil {
		t.Fatalf("ScanRoots: %v", err)
	}
	if rep.FilesChecked != 5 {
		t.Fatalf("expected 5 scanned files (3 source/doc + 2 lockfiles, excluding .git pointer file), got %d", rep.FilesChecked)
	}
	if rep.TotalViolations != 5 || len(rep.Samples) != 5 {
		t.Fatalf("expected 5 violations (4 IP/MAC + 1 lockfile private-key), got %+v", rep)
	}
	foundLockKey := false
	for _, item := range rep.Samples {
		if strings.HasSuffix(filepath.ToSlash(item.Path), "web/pnpm-lock.yaml") && item.Kind == "private-key" {
			foundLockKey = true
		}
		if filepath.Base(item.Path) == ".git" {
			t.Fatalf(".git worktree pointer file must be skipped, got violation %+v", item)
		}
	}
	if !foundLockKey {
		t.Fatalf("expected private-key violation in web/pnpm-lock.yaml, got %+v", rep.Samples)
	}
}

func TestScanRootsHandlesLongLinesLargeTextSymlinksAndFIFOs(t *testing.T) {
	t.Parallel()
	// 1. 超过 1 MiB 的单行文本之后的违规 IP 必须被完整扫出（不得因 bufio.Scanner 截断静默放行）。
	t.Run("line_over_1MiB", func(t *testing.T) {
		tmp := t.TempDir()
		longLine := strings.Repeat("a", 1200*1024) + "\nwan: 192.168.100.2\n"
		if err := os.WriteFile(filepath.Join(tmp, "long.md"), []byte(longLine), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := ScanRoots([]string{tmp})
		if err != nil {
			t.Fatalf("ScanRoots: %v", err)
		}
		if rep.FilesChecked != 1 || rep.TotalViolations != 1 || len(rep.Samples) != 1 || rep.Samples[0].Value != "192.168.100.2" {
			t.Fatalf("expected 1 violation after >1MiB line, got %+v", rep)
		}
	})

	// 2. 超过 10 MiB 的纯文本文件必须完整扫描（不得按文件大小静默跳过）。
	t.Run("text_file_over_10MiB", func(t *testing.T) {
		tmp := t.TempDir()
		p := filepath.Join(tmp, "large.txt")
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		chunk := strings.Repeat("safe documentation text line without addresses\n", 2048) // ~96 KiB
		for written := 0; written < 11*1024*1024; written += len(chunk) {
			if _, wErr := f.WriteString(chunk); wErr != nil {
				_ = f.Close()
				t.Fatal(wErr)
			}
		}
		if _, wErr := f.WriteString("leaked_wan: 10.20.30.40\n"); wErr != nil {
			_ = f.Close()
			t.Fatal(wErr)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}

		rep, err := ScanRoots([]string{tmp})
		if err != nil {
			t.Fatalf("ScanRoots: %v", err)
		}
		if rep.FilesChecked != 1 || rep.TotalViolations != 1 || len(rep.Samples) != 1 || rep.Samples[0].Value != "10.20.30.40" {
			t.Fatalf("expected 1 violation in >10MiB text file, got %+v", rep)
		}
	})

	// 3. 扫描根内的符号链接绝不跟随，不得打开或泄露根外文件内容。
	t.Run("symlink_not_followed_and_rejected", func(t *testing.T) {
		outside := t.TempDir()
		outsideSecret := filepath.Join(outside, "outside.md")
		if err := os.WriteFile(outsideSecret, []byte("secret_wan: 192.168.100.77\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		scanRoot := t.TempDir()
		linkPath := filepath.Join(scanRoot, "linked.md")
		if err := os.Symlink(outsideSecret, linkPath); err != nil {
			t.Fatal(err)
		}

		rep, err := ScanRoots([]string{scanRoot})
		if err != nil {
			t.Fatalf("ScanRoots: %v", err)
		}
		if rep.FilesChecked != 0 {
			t.Fatalf("symlink must not be opened/counted as scanned text, got checked=%d", rep.FilesChecked)
		}
		if rep.TotalViolations != 1 || len(rep.Samples) != 1 || rep.Samples[0].Kind != "symlink" {
			t.Fatalf("expected exactly 1 symlink violation, got %+v", rep)
		}
		if strings.Contains(rep.Samples[0].String(), "192.168.100.77") {
			t.Fatalf("symlink target content leaked into violation output: %s", rep.Samples[0].String())
		}
	})

	// 4. FIFO 等非普通文件在打开前即拒绝，绝不阻塞读取。
	t.Run("fifo_not_opened_and_rejected", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("FIFO test requires POSIX")
		}
		scanRoot := t.TempDir()
		fifoPath := filepath.Join(scanRoot, "pipe.txt")
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		rep, err := ScanRoots([]string{scanRoot})
		if err != nil {
			t.Fatalf("ScanRoots: %v", err)
		}
		if rep.FilesChecked != 0 || rep.TotalViolations != 1 || len(rep.Samples) != 1 || rep.Samples[0].Kind != "special-file" {
			t.Fatalf("expected 1 special-file violation with checked=0, got %+v", rep)
		}
	})
}

func TestScanRootsBoundedStreamingAndExplicitLimits(t *testing.T) {
	t.Parallel()
	// 1. 注入极小滑动窗口，验证跨块边界的单行 IP/CIDR/MAC/UUID/私钥头既不漏检也不重复上报。
	t.Run("chunk_boundary_straddling_tokens_no_miss_no_dup", func(t *testing.T) {
		smallLim := scanLimits{
			streamChunkBytes:     256,
			streamTailMargin:     64,
			maxStreamFileBytes:   1024 * 1024,
			maxASTFileBytes:      1024 * 1024,
			maxDiagnosticSamples: 50,
		}
		// 构造一条不含换行符的长行，使违规与合法标记均精确跨越 256B / 192B 窗口边界。
		pad := func(n int) string { return strings.Repeat("x", n) }
		singleLine := strings.Join([]string{
			pad(185), " 100.64.12.34 ",
			pad(180), " 100.64.0.0/10 ",
			pad(180), " 11111111-2222-3333-4444-AA5CC38C5382 ",
			pad(180), " aa:bb:cc:dd:ee:ff ",
			pad(180), " -----BEGIN OPENSSH PRIVATE KEY----- ",
			pad(120),
		}, "")

		tmp := t.TempDir()
		if err := os.WriteFile(filepath.Join(tmp, "minified.json"), []byte(singleLine), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := scanRootsWithLimits([]string{tmp}, smallLim)
		if err != nil {
			t.Fatalf("scanRootsWithLimits: %v", err)
		}
		if rep.FilesChecked != 1 {
			t.Fatalf("expected 1 file checked, got %d", rep.FilesChecked)
		}
		if rep.TotalViolations != 3 || len(rep.Samples) != 3 || rep.Truncated {
			t.Fatalf("expected exactly 3 violations (ipv4 + mac + private-key) with zero boundary duplicates/false positives, got %+v", rep)
		}
		kinds := map[string]string{}
		for _, item := range rep.Samples {
			if item.Line != 1 {
				t.Fatalf("expected all single-line violations on line 1, got %+v", item)
			}
			kinds[item.Kind] = item.Value
		}
		if kinds["ipv4"] != "100.64.12.34" || kinds["mac"] != "aa:bb:cc:dd:ee:ff" || kinds["private-key"] == "" {
			t.Fatalf("unexpected violation set: %+v", rep.Samples)
		}
	})

	// 2. 通用文本超出流式扫描文件上限时必须返回显式错误（绝不静默返回 0）。
	t.Run("stream_file_exceeding_limit_returns_explicit_error", func(t *testing.T) {
		tmp := t.TempDir()
		body := strings.Repeat("safe docs text\n", 80) // > 512 bytes
		if err := os.WriteFile(filepath.Join(tmp, "oversized.md"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		lim := scanLimits{
			streamChunkBytes:     256,
			streamTailMargin:     64,
			maxStreamFileBytes:   512,
			maxASTFileBytes:      512,
			maxDiagnosticSamples: 50,
		}
		_, err := scanRootsWithLimits([]string{tmp}, lim)
		if err == nil || !strings.Contains(err.Error(), "exceeds stream scan size limit") {
			t.Fatalf("expected explicit stream scan size limit error, got err=%v", err)
		}
	})

	// 3. Go/TS 测试整文件解析分支超出上限时在读取前/读取中显式失败，绝不无界读入或静默放行。
	t.Run("ast_test_files_exceeding_limit_return_explicit_error", func(t *testing.T) {
		lim := scanLimits{
			streamChunkBytes:     256,
			streamTailMargin:     64,
			maxStreamFileBytes:   4096,
			maxASTFileBytes:      256,
			maxDiagnosticSamples: 50,
		}

		goTmp := t.TempDir()
		goBody := "package demo_test\n// " + strings.Repeat("a", 400) + "\n"
		if err := os.WriteFile(filepath.Join(goTmp, "big_test.go"), []byte(goBody), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := scanRootsWithLimits([]string{goTmp}, lim); err == nil || !strings.Contains(err.Error(), "exceeds whole-file parse size limit") {
			t.Fatalf("expected explicit whole-file parse size limit error for *_test.go, got err=%v", err)
		}

		tsTmp := t.TempDir()
		tsBody := "// " + strings.Repeat("b", 400) + "\nexport const ok = true;\n"
		if err := os.WriteFile(filepath.Join(tsTmp, "big.test.tsx"), []byte(tsBody), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := scanRootsWithLimits([]string{tsTmp}, lim); err == nil || !strings.Contains(err.Error(), "exceeds whole-file parse size limit") {
			t.Fatalf("expected explicit whole-file parse size limit error for *.test.tsx, got err=%v", err)
		}
	})

	// 4. 诊断样本数超限时有界保留短样本、准确统计总数、输出截断提示并保持非 0 退出。
	t.Run("bounded_diagnostic_samples_truncates_with_exact_total_and_nonzero_exit", func(t *testing.T) {
		tmp := t.TempDir()
		f1 := strings.Join([]string{
			"host1: 10.0.0.1",
			"host2: 10.0.0.2",
			"host3: 10.0.0.3",
			"host4: 10.0.0.4",
			"mac1: aa:bb:cc:dd:ee:01",
			"mac2: aa:bb:cc:dd:ee:02",
		}, "\n") + "\n"
		f2 := strings.Join([]string{
			"host5: 10.0.0.5",
			"host6: 10.0.0.6",
			"mac3: aa:bb:cc:dd:ee:03",
			"key: -----BEGIN OPENSSH PRIVATE KEY-----",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(tmp, "a.md"), []byte(f1), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tmp, "b.md"), []byte(f2), 0o600); err != nil {
			t.Fatal(err)
		}
		lim := scanLimits{
			streamChunkBytes:     256,
			streamTailMargin:     64,
			maxStreamFileBytes:   64 * 1024,
			maxASTFileBytes:      64 * 1024,
			maxDiagnosticSamples: 3,
		}
		rep, err := scanRootsWithLimits([]string{tmp}, lim)
		if err != nil {
			t.Fatalf("scanRootsWithLimits: %v", err)
		}
		if rep.FilesChecked != 2 {
			t.Fatalf("expected 2 files checked, got %d", rep.FilesChecked)
		}
		if len(rep.Samples) != 3 || rep.TotalViolations != 10 || !rep.Truncated {
			t.Fatalf("expected 3 retained samples out of 10 total with Truncated=true, got %+v", rep)
		}

		var outBuf, errBuf bytes.Buffer
		exitCode := writeScanResult(&outBuf, &errBuf, rep)
		if exitCode != 1 {
			t.Fatalf("expected non-zero exit code 1 when truncated violations exist, got %d", exitCode)
		}
		errText := errBuf.String()
		if !strings.Contains(errText, "truncated: showing 3 of 10 total privacy violation(s) (sample limit=3)") {
			t.Fatalf("expected clear truncation notice in stderr, got:\n%s", errText)
		}
		if !strings.Contains(errText, "FAIL: 10 privacy violation(s) found across 2 file(s)") {
			t.Fatalf("expected exact total count in FAIL summary, got:\n%s", errText)
		}
	})

	// 5. Go 测试、TS 测试与私钥头三条整文件分支均直接流式写入同一个有界 sink（不预建整文件诊断切片、超限只计数不复制）。
	t.Run("bounded_sink_streams_go_ts_and_private_keys_without_intermediate_buffering", func(t *testing.T) {
		const (
			wantTotal = 12
			sampleCap = 3
		)

		var goLines []string
		goLines = append(goLines, "package sample_test", "func TestMany() {")
		for i := 1; i <= wantTotal; i++ {
			goLines = append(goLines, fmt.Sprintf("\t_ = `10.0.0.%d`", i))
		}
		goLines = append(goLines, "}")
		goSrc := []byte(strings.Join(goLines, "\n") + "\n")

		var tsLines []string
		tsLines = append(tsLines, "export const items = [")
		for i := 1; i <= wantTotal; i++ {
			tsLines = append(tsLines, fmt.Sprintf("  { ip: \"10.0.1.%d\" },", i))
		}
		tsLines = append(tsLines, "];")
		tsSrc := []byte(strings.Join(tsLines, "\n") + "\n")

		var keyTSLines []string
		for i := 1; i <= wantTotal; i++ {
			keyTSLines = append(keyTSLines, fmt.Sprintf("export const k%d = \"-----BEGIN PRIVATE KEY-----\";", i))
		}
		keyTSSrc := []byte(strings.Join(keyTSLines, "\n") + "\n")

		var keyGoLines []string
		keyGoLines = append(keyGoLines, "package keysample_test", "func TestKeys() {")
		for i := 1; i <= wantTotal; i++ {
			keyGoLines = append(keyGoLines, "\t_ = \"-----BEGIN OPENSSH PRIVATE KEY-----\"")
		}
		keyGoLines = append(keyGoLines, "}")
		keyGoSrc := []byte(strings.Join(keyGoLines, "\n") + "\n")

		verifyBoundedPath := func(t *testing.T, filename string, src []byte, wantKind string, directEmit func(emit func(Violation)) error) {
			t.Helper()

			// 1) 直接流式回调验证：每条匹配立即落入有界 sink，样本数全程不超过 sampleCap，达到上限后底层切片不再扩容。
			rep := ScanReport{SampleLimit: sampleCap}
			seenCallbacks := 0
			var capAtLimit int
			var dataPtrAtLimit *Violation
			sink := func(v Violation) {
				seenCallbacks++
				rep.record(v)
				if len(rep.Samples) > sampleCap {
					t.Fatalf("retained samples exceeded cap %d at callback #%d: len=%d", sampleCap, seenCallbacks, len(rep.Samples))
				}
				if seenCallbacks == sampleCap {
					capAtLimit = cap(rep.Samples)
					dataPtrAtLimit = unsafe.SliceData(rep.Samples)
				} else if seenCallbacks > sampleCap {
					if cap(rep.Samples) != capAtLimit || unsafe.SliceData(rep.Samples) != dataPtrAtLimit {
						t.Fatalf("Samples backing storage grew after reaching sample limit at callback #%d", seenCallbacks)
					}
				}
			}
			if err := directEmit(sink); err != nil {
				t.Fatalf("direct emit %s: %v", filename, err)
			}
			if seenCallbacks != wantTotal || rep.TotalViolations != wantTotal || len(rep.Samples) != sampleCap || !rep.Truncated {
				t.Fatalf("direct emit %s: expected callbacks=%d total=%d samples=%d truncated=true, got callbacks=%d rep=%+v",
					filename, wantTotal, wantTotal, sampleCap, seenCallbacks, rep)
			}
			srcBase := uintptr(unsafe.Pointer(unsafe.SliceData(src)))
			srcEnd := srcBase + uintptr(len(src))
			for _, item := range rep.Samples {
				if item.Kind != wantKind {
					t.Fatalf("expected kind %q, got %+v", wantKind, item)
				}
				if len(item.Value) > defaultMaxDiagnosticValueBytes+3 {
					t.Fatalf("retained value exceeded bound: %q", item.Value)
				}
				valPtr := uintptr(unsafe.Pointer(unsafe.StringData(item.Value)))
				if valPtr >= srcBase && valPtr < srcEnd {
					t.Fatalf("retained diagnostic value %q still aliases input buffer", item.Value)
				}
			}

			// 2) 端到端目录扫描与 CLI 输出验证：精确总数、限量样本、截断提示与非零退出码。
			tmp := t.TempDir()
			if err := os.WriteFile(filepath.Join(tmp, filename), src, 0o600); err != nil {
				t.Fatal(err)
			}
			lim := scanLimits{
				streamChunkBytes:     256,
				streamTailMargin:     64,
				maxStreamFileBytes:   64 * 1024,
				maxASTFileBytes:      64 * 1024,
				maxDiagnosticSamples: sampleCap,
			}
			rootRep, err := scanRootsWithLimits([]string{tmp}, lim)
			if err != nil {
				t.Fatalf("scanRootsWithLimits(%s): %v", filename, err)
			}
			if rootRep.FilesChecked != 1 || rootRep.TotalViolations != wantTotal || len(rootRep.Samples) != sampleCap || !rootRep.Truncated {
				t.Fatalf("scanRootsWithLimits(%s): expected files=1 total=%d samples=%d truncated=true, got %+v",
					filename, wantTotal, sampleCap, rootRep)
			}
			var outBuf, errBuf bytes.Buffer
			if code := writeScanResult(&outBuf, &errBuf, rootRep); code != 1 {
				t.Fatalf("expected non-zero exit 1 for %s, got %d", filename, code)
			}
			errText := errBuf.String()
			if !strings.Contains(errText, "truncated: showing 3 of 12 total privacy violation(s) (sample limit=3)") {
				t.Fatalf("missing truncation notice for %s:\n%s", filename, errText)
			}
			if !strings.Contains(errText, "FAIL: 12 privacy violation(s) found across 1 file(s)") {
				t.Fatalf("missing exact total count for %s:\n%s", filename, errText)
			}
		}

		t.Run("go_test_file_12_matches_cap_3", func(t *testing.T) {
			verifyBoundedPath(t, "many_test.go", goSrc, "ipv4", func(emit func(Violation)) error {
				return emitGoTestFileWithLimits("many_test.go", goSrc, defaultScanLimits, emit, nil)
			})
		})
		t.Run("ts_test_file_12_matches_cap_3", func(t *testing.T) {
			verifyBoundedPath(t, "many.test.tsx", tsSrc, "ipv4", func(emit func(Violation)) error {
				emitTSTestFileWithLimits("many.test.tsx", tsSrc, defaultScanLimits, emit, nil)
				return nil
			})
		})
		t.Run("private_keys_payloadless_12_matches_cap_3", func(t *testing.T) {
			verifyBoundedPath(t, "keys.test.tsx", keyTSSrc, "private-key", func(emit func(Violation)) error {
				emitPrivateKeysWithStats("keys.test.tsx", keyTSSrc, false, emit, nil)
				return nil
			})
		})
		t.Run("private_keys_go_test_typed_12_matches_cap_3", func(t *testing.T) {
			verifyBoundedPath(t, "keys_test.go", keyGoSrc, "private-key", func(emit func(Violation)) error {
				emitPrivateKeysWithStats("keys_test.go", keyGoSrc, true, emit, nil)
				return nil
			})
		})
	})

	// 5b. 单条长物理行多匹配：验证 Go AST、TS 与私钥分支按有界窗口逐个产生匹配，且通用私钥头后缀仅单遍线性扫描。
	t.Run("single_line_multi_match_bounded_windows_and_linear_private_key_scan", func(t *testing.T) {
		const (
			wantTotal = 12
			sampleCap = 3
		)
		smallLim := scanLimits{
			streamChunkBytes:     128,
			streamTailMargin:     32,
			maxStreamFileBytes:   64 * 1024,
			maxASTFileBytes:      64 * 1024,
			maxDiagnosticSamples: sampleCap,
		}

		t.Run("go_test_single_long_line_12_matches_bounded_windows", func(t *testing.T) {
			var parts []string
			parts = append(parts, "ok=198.51.100.1")
			for i := 1; i <= wantTotal; i++ {
				parts = append(parts, fmt.Sprintf("entry_%02d_pad_xxxx=10.0.2.%d", i, i))
			}
			singleLine := strings.Join(parts, " | ")
			goSrc := []byte("package oneline_test\nfunc TestOneLine() {\n\t_ = `" + singleLine + "`\n}\n")

			rep := ScanReport{SampleLimit: sampleCap}
			var windowCount, maxWindowLen, firstEmitAtWindow int
			err := emitGoTestFileWithLimits("oneline_test.go", goSrc, smallLim, func(v Violation) {
				if firstEmitAtWindow == 0 {
					firstEmitAtWindow = windowCount
				}
				rep.record(v)
			}, func(wLen int) {
				windowCount++
				if wLen > maxWindowLen {
					maxWindowLen = wLen
				}
			})
			if err != nil {
				t.Fatalf("emitGoTestFileWithLimits: %v", err)
			}
			if rep.TotalViolations != wantTotal || len(rep.Samples) != sampleCap || !rep.Truncated {
				t.Fatalf("expected total=%d samples=%d truncated=true, got %+v", wantTotal, sampleCap, rep)
			}
			if windowCount <= 2 || maxWindowLen > smallLim.streamChunkBytes {
				t.Fatalf("expected multiple bounded windows (<=%d bytes), got count=%d maxWindowLen=%d",
					smallLim.streamChunkBytes, windowCount, maxWindowLen)
			}
			if firstEmitAtWindow <= 0 || firstEmitAtWindow >= windowCount {
				t.Fatalf("expected incremental emission before final window (firstEmitAtWindow=%d, windowCount=%d)",
					firstEmitAtWindow, windowCount)
			}

			tmp := t.TempDir()
			if err := os.WriteFile(filepath.Join(tmp, "oneline_test.go"), goSrc, 0o600); err != nil {
				t.Fatal(err)
			}
			rootRep, err := scanRootsWithLimits([]string{tmp}, smallLim)
			if err != nil {
				t.Fatalf("scanRootsWithLimits: %v", err)
			}
			if rootRep.TotalViolations != wantTotal || len(rootRep.Samples) != sampleCap || !rootRep.Truncated {
				t.Fatalf("root scan mismatch: %+v", rootRep)
			}
			var outBuf, errBuf bytes.Buffer
			if code := writeScanResult(&outBuf, &errBuf, rootRep); code != 1 {
				t.Fatalf("expected exit 1, got %d", code)
			}
			if !strings.Contains(errBuf.String(), "showing 3 of 12 total privacy violation(s)") {
				t.Fatalf("expected truncation summary in stderr, got:\n%s", errBuf.String())
			}
		})

		t.Run("ts_test_single_long_line_12_matches_bounded_windows", func(t *testing.T) {
			var parts []string
			parts = append(parts, "allowed=198.51.100.2,00:00:5e:00:53:01")
			for i := 1; i <= 6; i++ {
				parts = append(parts, fmt.Sprintf("ip_%02d_pad_xxxx=10.0.3.%d", i, i))
			}
			for i := 1; i <= 6; i++ {
				parts = append(parts, fmt.Sprintf("mac_%02d_pad_xxx=aa:bb:cc:dd:ee:%02x", i, i))
			}
			singleLine := strings.Join(parts, " ; ")
			tsSrc := []byte("export const fixture = { raw: \"" + singleLine + "\" };\n")

			rep := ScanReport{SampleLimit: sampleCap}
			var windowCount, maxWindowLen, firstEmitAtWindow int
			emitTSTestFileWithLimits("oneline.test.tsx", tsSrc, smallLim, func(v Violation) {
				if firstEmitAtWindow == 0 {
					firstEmitAtWindow = windowCount
				}
				rep.record(v)
			}, func(wLen int) {
				windowCount++
				if wLen > maxWindowLen {
					maxWindowLen = wLen
				}
			})
			if rep.TotalViolations != wantTotal || len(rep.Samples) != sampleCap || !rep.Truncated {
				t.Fatalf("expected total=%d samples=%d truncated=true, got %+v", wantTotal, sampleCap, rep)
			}
			if windowCount <= 2 || maxWindowLen > smallLim.streamChunkBytes {
				t.Fatalf("expected multiple bounded windows (<=%d bytes), got count=%d maxWindowLen=%d",
					smallLim.streamChunkBytes, windowCount, maxWindowLen)
			}
			if firstEmitAtWindow <= 0 || firstEmitAtWindow >= windowCount {
				t.Fatalf("expected incremental emission before final window (firstEmitAtWindow=%d, windowCount=%d)",
					firstEmitAtWindow, windowCount)
			}

			tmp := t.TempDir()
			if err := os.WriteFile(filepath.Join(tmp, "oneline.test.tsx"), tsSrc, 0o600); err != nil {
				t.Fatal(err)
			}
			rootRep, err := scanRootsWithLimits([]string{tmp}, smallLim)
			if err != nil {
				t.Fatalf("scanRootsWithLimits: %v", err)
			}
			if rootRep.TotalViolations != wantTotal || len(rootRep.Samples) != sampleCap || !rootRep.Truncated {
				t.Fatalf("root scan mismatch: %+v", rootRep)
			}
			var outBuf, errBuf bytes.Buffer
			if code := writeScanResult(&outBuf, &errBuf, rootRep); code != 1 {
				t.Fatalf("expected exit 1, got %d", code)
			}
			if !strings.Contains(errBuf.String(), "showing 3 of 12 total privacy violation(s)") {
				t.Fatalf("expected truncation summary in stderr, got:\n%s", errBuf.String())
			}
		})

		t.Run("private_key_single_line_generic_headers_linear_forward_work", func(t *testing.T) {
			// A) 同一物理行含 12 个通用 BEGIN PRIVATE KEY 占位头 + 4 KiB 共享无害后缀（无 END 标记）：
			//    必须零误报，且整行载荷扫描字节严格 <= len(raw)（单遍前向 O(N)，绝不为每个头重扫 4 KiB 后缀）。
			var benignLine strings.Builder
			benignLine.WriteString("package linear_test\nconst s = `")
			for i := 0; i < wantTotal; i++ {
				benignLine.WriteString("-----BEGIN PRIVATE KEY----- placeholder ")
			}
			benignLine.WriteString(strings.Repeat("note ", 820))
			benignLine.WriteString("`\n")
			benignRaw := []byte(benignLine.String())

			var benignRep ScanReport
			var benignStats privateKeyScanStats
			emitPrivateKeysWithStats("linear_benign_test.go", benignRaw, true, benignRep.record, &benignStats)
			if benignRep.TotalViolations != 0 {
				t.Fatalf("expected 0 violations for placeholder generic headers, got %+v", benignRep)
			}
			if benignStats.headerRegexCalls != wantTotal+1 {
				t.Fatalf("expected %d forward header regex calls (12 hits + 1 terminating nil), got %d",
					wantTotal+1, benignStats.headerRegexCalls)
			}
			if benignStats.payloadBytesScanned > len(benignRaw) {
				t.Fatalf("expected linear forward payload work <= %d bytes, got %d bytes (quadratic suffix rescan)",
					len(benignRaw), benignStats.payloadBytesScanned)
			}

			// B) 同一物理行混排 12 个带真实 PKCS8 Base64 载荷的通用头与 2 个短占位头（*_test.go）：
			//    必须精确命中 12 个（放行 2 个占位）、首条在最多 1 次前瞻后即刻发出、整文件载荷扫描字节 <= len(raw)。
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("generate ed25519 key: %v", err)
			}
			pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
			if err != nil {
				t.Fatalf("marshal pkcs8: %v", err)
			}
			privB64 := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(
				string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})),
				"-----BEGIN PRIVATE KEY-----\n"), "-----END PRIVATE KEY-----\n"))
			privB64 = strings.ReplaceAll(privB64, "\n", "")

			var mixedLine strings.Builder
			mixedLine.WriteString("package linear_real_test\nconst s = `")
			mixedLine.WriteString("-----BEGIN PRIVATE KEY----- TEST -----END PRIVATE KEY----- ")
			for i := 0; i < wantTotal; i++ {
				mixedLine.WriteString("-----BEGIN PRIVATE KEY----- ")
				mixedLine.WriteString(privB64)
				mixedLine.WriteString(" -----END PRIVATE KEY----- ")
			}
			mixedLine.WriteString("-----BEGIN PRIVATE KEY----- REDACTED -----END PRIVATE KEY-----`\n")
			mixedRaw := []byte(mixedLine.String())

			mixedRep := ScanReport{SampleLimit: sampleCap}
			var mixedStats privateKeyScanStats
			var callsAtFirstEmit int
			emitPrivateKeysWithStats("linear_real_test.go", mixedRaw, true, func(v Violation) {
				if callsAtFirstEmit == 0 {
					callsAtFirstEmit = mixedStats.headerRegexCalls
				}
				mixedRep.record(v)
			}, &mixedStats)
			if mixedRep.TotalViolations != wantTotal || len(mixedRep.Samples) != sampleCap || !mixedRep.Truncated {
				t.Fatalf("expected total=%d samples=%d truncated=true, got %+v", wantTotal, sampleCap, mixedRep)
			}
			// 首个占位头消费 2 次 regex（自身+下一个），随后第 1 个真实头在消费第 3 次 regex（下一个前瞻）后立即发射，远小于全部 15 次。
			if callsAtFirstEmit <= 0 || callsAtFirstEmit > 3 {
				t.Fatalf("expected immediate streaming emit after 1-header lookahead (callsAtFirstEmit=%d, totalCalls=%d)",
					callsAtFirstEmit, mixedStats.headerRegexCalls)
			}
			if mixedStats.headerRegexCalls != wantTotal+2+1 {
				t.Fatalf("expected %d forward header regex calls (14 headers + 1 nil), got %d",
					wantTotal+3, mixedStats.headerRegexCalls)
			}
			if mixedStats.payloadBytesScanned > len(mixedRaw) {
				t.Fatalf("expected linear forward payload work <= %d bytes, got %d bytes",
					len(mixedRaw), mixedStats.payloadBytesScanned)
			}

			tmp := t.TempDir()
			if err := os.WriteFile(filepath.Join(tmp, "linear_real_test.go"), mixedRaw, 0o600); err != nil {
				t.Fatal(err)
			}
			rootRep, err := scanRootsWithLimits([]string{tmp}, smallLim)
			if err != nil {
				t.Fatalf("scanRootsWithLimits(linear_real_test.go): %v", err)
			}
			if rootRep.TotalViolations != wantTotal || len(rootRep.Samples) != sampleCap || !rootRep.Truncated {
				t.Fatalf("root scan mismatch for linear_real_test.go: %+v", rootRep)
			}
			var outBuf, errBuf bytes.Buffer
			if code := writeScanResult(&outBuf, &errBuf, rootRep); code != 1 {
				t.Fatalf("expected exit 1, got %d", code)
			}
			if !strings.Contains(errBuf.String(), "showing 3 of 12 total privacy violation(s)") {
				t.Fatalf("expected truncation summary in stderr, got:\n%s", errBuf.String())
			}

			// C) 同一物理行 12 个无载荷私钥头（*.test.tsx 非 Go 测试分支）：零前瞻，第 1 次 regex 命中即刻发射。
			tsKeyRaw := []byte("export const k = \"" + strings.Repeat("-----BEGIN PRIVATE KEY----- ", wantTotal) + "\";\n")
			tsKeyRep := ScanReport{SampleLimit: sampleCap}
			var tsKeyStats privateKeyScanStats
			var tsCallsAtFirstEmit int
			emitPrivateKeysWithStats("oneline_keys.test.tsx", tsKeyRaw, false, func(v Violation) {
				if tsCallsAtFirstEmit == 0 {
					tsCallsAtFirstEmit = tsKeyStats.headerRegexCalls
				}
				tsKeyRep.record(v)
			}, &tsKeyStats)
			if tsKeyRep.TotalViolations != wantTotal || len(tsKeyRep.Samples) != sampleCap || !tsKeyRep.Truncated {
				t.Fatalf("expected total=%d samples=%d truncated=true for TS single-line keys, got %+v", wantTotal, sampleCap, tsKeyRep)
			}
			if tsCallsAtFirstEmit != 1 {
				t.Fatalf("expected zero-lookahead emit on first regex hit (tsCallsAtFirstEmit=%d)", tsCallsAtFirstEmit)
			}
			if tsKeyStats.headerRegexCalls != wantTotal+1 {
				t.Fatalf("expected %d forward regex calls, got %d", wantTotal+1, tsKeyStats.headerRegexCalls)
			}
		})
	})

	// 6. 诊断值独立拷贝且限制长度，短样本不钉住大窗口底层字节数组。
	t.Run("diagnostic_value_cloned_and_bounded", func(t *testing.T) {
		bigWindow := strings.Repeat("x", 64*1024) + "10.20.30.40" + strings.Repeat("y", 1024)
		sub := bigWindow[64*1024 : 64*1024+len("10.20.30.40")]
		cloned := cloneBoundedDiagnosticValue(sub, defaultMaxDiagnosticValueBytes)
		if cloned != "10.20.30.40" {
			t.Fatalf("unexpected cloned value: %q", cloned)
		}
		if unsafe.StringData(cloned) == unsafe.StringData(sub) {
			t.Fatal("cloned diagnostic value still aliases original window backing array")
		}
		longVal := strings.Repeat("A", 300)
		bounded := cloneBoundedDiagnosticValue(longVal, defaultMaxDiagnosticValueBytes)
		if len(bounded) != defaultMaxDiagnosticValueBytes+3 || !strings.HasSuffix(bounded, "...") {
			t.Fatalf("expected bounded value length %d with '...', got len=%d %q", defaultMaxDiagnosticValueBytes+3, len(bounded), bounded)
		}
	})

	// 7. UUID 前缀 O(1) 定长校验：同一行大量 UUID 不触发误报，紧随其后的裸 MAC 精确命中。
	t.Run("uuid_prefix_o1_window_handles_many_uuids_and_bare_mac", func(t *testing.T) {
		if !isUUIDPrefix24("11111111-2222-3333-4444-") {
			t.Fatal("expected valid 24-byte UUID prefix accepted")
		}
		if isUUIDPrefix24("1111111-2222-3333-4444-") || isUUIDPrefix24("11111111_2222-3333-4444-") {
			t.Fatal("expected malformed UUID prefix rejected")
		}
		var b strings.Builder
		for i := 0; i < 200; i++ {
			b.WriteString("11111111-2222-3333-4444-AA5CC38C5382 ")
		}
		b.WriteString("A4B1C2D3E4F5")
		v := ScanContent("uuids.txt", b.String())
		if len(v) != 1 || v[0].Kind != "mac" || v[0].Value != "A4B1C2D3E4F5" {
			t.Fatalf("expected exactly 1 bare MAC violation after 200 UUIDs, got %+v", v)
		}
	})

	// 8. 同一行重复 MAC 按逻辑位置计数：无论落在同一窗口还是跨窗口，总数恒定为 2，且跨重叠边界的单次出现绝不重复计数。
	t.Run("duplicate_mac_count_is_position_based_and_chunk_invariant", func(t *testing.T) {
		smallLim := scanLimits{
			streamChunkBytes:     128,
			streamTailMargin:     32,
			maxStreamFileBytes:   64 * 1024,
			maxASTFileBytes:      64 * 1024,
			maxDiagnosticSamples: 10,
		}
		const dupMAC = "aa:bb:cc:dd:ee:ff"

		for _, spacing := range []int{4, 200} {
			line := dupMAC + strings.Repeat(" ", spacing) + dupMAC
			cases := []struct {
				name     string
				filename string
				body     string
			}{
				{
					name:     fmt.Sprintf("go_test_spacing_%d", spacing),
					filename: "dup_mac_test.go",
					body:     "package dup_test\nfunc TestDup() {\n\t_ = `" + line + "`\n}\n",
				},
				{
					name:     fmt.Sprintf("ts_test_spacing_%d", spacing),
					filename: "dup_mac.test.tsx",
					body:     "export const fixture = { raw: \"" + line + "\" };\n",
				},
				{
					name:     fmt.Sprintf("general_text_spacing_%d", spacing),
					filename: "dup_mac.md",
					body:     line + "\n",
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					tmp := t.TempDir()
					if err := os.WriteFile(filepath.Join(tmp, tc.filename), []byte(tc.body), 0o600); err != nil {
						t.Fatal(err)
					}
					rep, err := scanRootsWithLimits([]string{tmp}, smallLim)
					if err != nil {
						t.Fatalf("scanRootsWithLimits(%s): %v", tc.filename, err)
					}
					if rep.TotalViolations != 2 || len(rep.Samples) != 2 {
						t.Fatalf("%s (spacing=%d): expected exactly 2 position-based MAC violations, got %+v",
							tc.filename, spacing, rep)
					}
					for _, s := range rep.Samples {
						if s.Kind != "mac" || s.Value != dupMAC {
							t.Fatalf("%s: unexpected violation %+v", tc.filename, s)
						}
					}
				})
			}
		}

		// 单个 MAC 跨窗口重叠边界（96 字节发射边界）时只计 1 次，不被两个窗口或 IPv6 规则重复计数。
		straddle := strings.Repeat(" ", 88) + dupMAC + strings.Repeat(" ", 80)
		tmp := t.TempDir()
		if err := os.WriteFile(filepath.Join(tmp, "straddle.md"), []byte(straddle+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := scanRootsWithLimits([]string{tmp}, smallLim)
		if err != nil {
			t.Fatalf("scanRootsWithLimits(straddle.md): %v", err)
		}
		if rep.TotalViolations != 1 || len(rep.Samples) != 1 || rep.Samples[0].Kind != "mac" {
			t.Fatalf("expected exactly 1 MAC violation on straddling token, got %+v", rep)
		}
	})

	// 9. 前向载荷分词保持与 strings.Fields 等价的 Unicode 空白语义（含 ASCII 快路径与 \u00a0/\u2003/\u3000），仅用无敏感合成串。
	t.Run("payload_tokenization_preserves_unicode_whitespace_semantics", func(t *testing.T) {
		// 24 字节全合成 Base64（重复 'x'，解码后 18 字节 >= 16，且自身长度 < 32，专门验证分词后解码分支）。
		synthetic24 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{'x'}, 18))
		// 20 字节全合成重复 'a'（解码后 15 字节 < 16 且长度 < 32，不应触发，但若未按 Unicode 空白拆分则会拼成 >=32 字节误报）。
		short20 := strings.Repeat("a", 20)

		cases := []struct {
			name string
			seg  string
			want bool
		}{
			{name: "ideographic_space_splits_valid_synthetic_token", seg: "x\u3000" + synthetic24, want: true},
			{name: "nbsp_and_em_space_split_valid_synthetic_token", seg: "x\u00a0" + synthetic24 + "\u2003y", want: true},
			{name: "ideographic_space_prevents_merging_short_tokens_over_32", seg: "tag\u3000" + short20 + "\u3000tag", want: false},
			{name: "unicode_spaces_only_placeholders", seg: "TEST\u3000PLACEHOLDER\u00a0ONLY", want: false},
			{name: "escaped_newlines_and_tabs", seg: "\\n" + synthetic24 + "\\t", want: true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var stats privateKeyScanStats
				got := hasRealKeyPayloadInSegment(tc.seg, &stats)
				if got != tc.want {
					t.Fatalf("hasRealKeyPayloadInSegment(%q) = %v, want %v", tc.seg, got, tc.want)
				}
				if stats.payloadBytesScanned != len(tc.seg) {
					t.Fatalf("expected single forward pass of %d bytes, got %d", len(tc.seg), stats.payloadBytesScanned)
				}
			})
		}
	})
}
