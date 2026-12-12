package oui_test

import (
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/device/oui"
)

func TestOUILookupAndRandomizedMACSkip(t *testing.T) {
	if n := oui.EntryCount(); n < 40000 {
		t.Fatalf("expected >= 40000 IEEE OUI entries loaded, got %d", n)
	}

	// RFC 7042 文档 MAC 00:00:5E 属于 IANA（IEEE MA-L 公开注册表内）
	vendor := oui.Lookup("00:00:5e:00:53:01")
	if !strings.Contains(strings.ToUpper(vendor), "ICANN") && !strings.Contains(strings.ToUpper(vendor), "IANA") {
		t.Fatalf("expected ICANN/IANA vendor for 00:00:5e, got %q", vendor)
	}
	// 支持横杠与无分隔格式
	if v2 := oui.Lookup("00-00-5E-00-53-FF"); v2 != vendor {
		t.Fatalf("expected consistent lookup across MAC formats, got %q vs %q", v2, vendor)
	}

	// D4：随机 MAC（首字节 bit 1 == 1，例如 02:00:5e:...、06:...、da:...）绝不查询 OUI
	for _, randMAC := range []string{
		"02:00:5e:00:53:01",
		"06:00:00:11:22:33",
		"da:a1:19:00:00:01",
		"fe:ed:fa:ce:be:ef",
		"01:00:5e:00:00:01", // 组播
		"ff:ff:ff:ff:ff:ff", // 广播
		"invalid-mac",
	} {
		if got := oui.Lookup(randMAC); got != "" {
			t.Errorf("D4 violation: expected empty OUI for randomized/invalid MAC %q, got %q", randMAC, got)
		}
	}
}
