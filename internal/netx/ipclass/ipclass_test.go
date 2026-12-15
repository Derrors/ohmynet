package ipclass_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/Derrors/ohmynet/internal/netx/ipclass"
)

func TestCheckPublicStrictUnionTable(t *testing.T) {
	t.Parallel()

	denied := []struct {
		name string
		ip   netip.Addr
	}{
		{"invalid", netip.Addr{}},
		{"v4_unspecified", netip.MustParseAddr("0.0.0.0")},
		{"v4_this_net", netip.MustParseAddr("0.1.2.3")},
		{"v4_private_10", netip.MustParseAddr("10.0.0.1")},
		{"v4_cgnat_start", netip.MustParseAddr("100.64.0.1")},
		{"v4_alibaba_meta", netip.MustParseAddr("100.100.100.200")},
		{"v4_cgnat_end", netip.MustParseAddr("100.127.255.254")},
		{"v4_loopback", netip.MustParseAddr("127.0.0.1")},
		{"v4_link_local", netip.MustParseAddr("169.254.1.1")},
		{"v4_cloud_meta", netip.MustParseAddr("169.254.169.254")},
		{"v4_private_172", netip.MustParseAddr("172.16.0.1")},
		{"v4_ietf_192_0_0", netip.MustParseAddr("192.0.0.1")},
		{"v4_doc_test_net_1", netip.MustParseAddr("192.0.2.1")},
		{"v4_6to4_relay", netip.AddrFrom4([4]byte{192, 88, 99, 1})},
		{"v4_private_192_168", netip.MustParseAddr("192.168.1.1")},
		{"v4_fakeip_bench", netip.MustParseAddr("198.18.0.1")},
		{"v4_doc_test_net_2", netip.MustParseAddr("198.51.100.1")},
		{"v4_doc_test_net_3", netip.MustParseAddr("203.0.113.1")},
		{"v4_multicast", netip.MustParseAddr("224.0.0.1")},
		{"v4_reserved", netip.MustParseAddr("240.0.0.1")},
		{"v4_broadcast", netip.MustParseAddr("255.255.255.255")},

		{"v6_unspecified", netip.MustParseAddr("::")},
		{"v6_loopback", netip.MustParseAddr("::1")},
		{"v6_v4compat_private", netip.MustParseAddr("::192.168.1.1")},
		{"v6_v4compat_loopback", netip.MustParseAddr("::127.0.0.1")},
		{"v6_v4mapped_loopback", netip.MustParseAddr("::ffff:127.0.0.1")},
		{"v6_v4mapped_public_default_denied", netip.MustParseAddr("::ffff:8.8.8.8")},
		{"v6_siit_loopback", netip.MustParseAddr("::ffff:0:127.0.0.1")},
		{"v6_siit_public", netip.MustParseAddr("::ffff:0:8.8.8.8")},
		{"v6_discard", netip.MustParseAddr("100::1")},
		{"v6_teredo", netip.MustParseAddr("2001:0:4136:e378:8000:63bf:3fff:fdd2")},
		{"v6_teredo_private", netip.MustParseAddr("2001:0:a00:1::1")},
		{"v6_benchmark", netip.AddrFrom16([16]byte{0x20, 0x01, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})},
		{"v6_orchid", netip.AddrFrom16([16]byte{0x20, 0x01, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})},
		{"v6_orchidv2", netip.AddrFrom16([16]byte{0x20, 0x01, 0x00, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})},
		{"v6_doc_2001_db8", netip.MustParseAddr("2001:db8::1")},
		{"v6_6to4_public", netip.MustParseAddr("2002:0101:0101::1")},
		{"v6_nat64_wkp_loopback", netip.MustParseAddr("64:ff9b::127.0.0.1")},
		{"v6_nat64_wkp_private", netip.MustParseAddr("64:ff9b::10.0.0.1")},
		{"v6_nat64_wkp_cgnat", netip.MustParseAddr("64:ff9b::100.64.0.1")},
		{"v6_nat64_wkp_doc", netip.MustParseAddr("64:ff9b::192.0.2.1")},
		{"v6_nat64_local_96_private", netip.MustParseAddr("64:ff9b:1::192.168.1.1")},
		{"v6_nat64_local_64_bypass_a", netip.MustParseAddr("64:ff9b:1:0:0:7f00:0001:0808")},
		{"v6_nat64_local_64_bypass_b", netip.MustParseAddr("64:ff9b:1:0:0:7f00:0108:0808")},
		{"v6_nat64_local_wholesale_public", netip.MustParseAddr("64:ff9b:1::8.8.8.8")},
		{"v6_ula_fakeip", netip.MustParseAddr("fc00::1")},
		{"v6_ula_fd", netip.MustParseAddr("fd12:3456::1")},
		{"v6_aws_meta", netip.MustParseAddr("fd00:ec2::254")},
		{"v6_link_local", netip.MustParseAddr("fe80::1")},
		{"v6_zoned_global", netip.AddrFrom16([16]byte{0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11}).WithZone("eth0")},
		{"v6_site_local", netip.MustParseAddr("fec0::1")},
		{"v6_multicast", netip.MustParseAddr("ff02::1")},
	}

	for _, tc := range denied {
		t.Run("deny_"+tc.name, func(t *testing.T) {
			err := ipclass.CheckPublic(tc.ip)
			if !errors.Is(err, ipclass.ErrNonPublicIP) {
				t.Fatalf("CheckPublic(%v) = %v, want ErrNonPublicIP", tc.ip, err)
			}
		})
	}

	allowed := []struct {
		name string
		ip   netip.Addr
	}{
		{"v4_1_1_1_1", netip.MustParseAddr("1.1.1.1")},
		{"v4_8_8_8_8", netip.MustParseAddr("8.8.8.8")},
		{"v4_9_9_9_9", netip.MustParseAddr("9.9.9.9")},
		{"v4_223_5_5_5", netip.MustParseAddr("223.5.5.5")},
		{"v4_119_29_29_29", netip.MustParseAddr("119.29.29.29")},
		{"v6_nat64_wkp_public", netip.MustParseAddr("64:ff9b::8.8.8.8")},
		{"v6_public_global", netip.AddrFrom16([16]byte{0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11})},
	}

	for _, tc := range allowed {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			if err := ipclass.CheckPublic(tc.ip); err != nil {
				t.Fatalf("CheckPublic(%v) unexpected err: %v", tc.ip, err)
			}
		})
	}
}

func TestCheckOptionsSemanticsNoRelaxation(t *testing.T) {
	t.Parallel()

	// AllowPrivate 放行 RFC 1918、回环和非 fake-ip/非云元数据 ULA，但绝不放行云元数据、fake-ip、链路本地、CGNAT、过渡网段与 zone。
	privOpts := ipclass.Options{AllowPrivate: true, AllowDocumentation: true}
	for _, ok := range []string{"127.0.0.1", "::1", "10.0.0.1", "172.16.0.5", "192.168.1.1", "fd12:3456::1", "192.0.2.10", "2001:db8::10"} {
		if err := ipclass.Check(netip.MustParseAddr(ok), privOpts); err != nil {
			t.Fatalf("AllowPrivate expected %s allowed, got %v", ok, err)
		}
	}
	for _, bad := range []string{
		"169.254.169.254", "169.254.1.1", "100.100.100.200", "100.64.0.1",
		"fd00:ec2::254", "fc00::1", "198.18.0.1", "fe80::1",
		"0.0.0.0", "224.0.0.1", "255.255.255.255",
		"::ffff:127.0.0.1", "::ffff:0:127.0.0.1", "2001::1", "2002:0101:0101::1",
		"64:ff9b::127.0.0.1", "64:ff9b:1::8.8.8.8", "64:ff9b:1:0:0:7f00:0108:0808",
		"::1%lo", "fe80::1%eth0",
	} {
		if err := ipclass.Check(netip.MustParseAddr(bad), privOpts); err == nil {
			t.Fatalf("AllowPrivate must still reject %s", bad)
		}
	}

	// RejectWellKnownNAT64 整段拒绝 64:ff9b::/96。
	if err := ipclass.Check(netip.MustParseAddr("64:ff9b::8.8.8.8"), ipclass.Options{RejectWellKnownNAT64: true}); err == nil {
		t.Fatal("RejectWellKnownNAT64 must reject 64:ff9b::8.8.8.8")
	}

	// AllowIPv4Mapped 仅解映射公网 IPv4，映射私网/保留地址仍拒绝。
	mappedOpts := ipclass.Options{AllowIPv4Mapped: true}
	if err := ipclass.Check(netip.MustParseAddr("::ffff:1.1.1.1"), mappedOpts); err != nil {
		t.Fatalf("AllowIPv4Mapped expected ::ffff:1.1.1.1 allowed, got %v", err)
	}
	for _, bad := range []string{"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:192.0.2.1", "::ffff:100.64.0.1", "::ffff:198.18.0.1"} {
		if err := ipclass.Check(netip.MustParseAddr(bad), mappedOpts); err == nil {
			t.Fatalf("AllowIPv4Mapped must reject %s", bad)
		}
	}
}
