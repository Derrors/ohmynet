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
