package main

import (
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
