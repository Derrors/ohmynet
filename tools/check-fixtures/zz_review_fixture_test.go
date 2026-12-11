package main

import "testing"

// 审阅探针：常见真实形态应被拦截。
func TestReviewCheckFixturesMissedShapes(t *testing.T) {
	cases := map[string]string{
		"mac_no_separator_upper": "<MACAddress>A4B1C2D3E4F5</MACAddress>",
		"mac_cisco_dotted":       "mac=a4b1.c2d3.e4f5",
		"ipv4_sentence_end":      "WAN address is 10.20.30.40.",
		"ipv4_after_letter":      "<td>IP10.20.30.40</td>",
		"mac_upper_colon":        "MAC: A4:B1:C2:D3:E4:F5", // 对照组：应命中
		"ipv6_upper":             "IPv6: 240E:1234::1",     // 对照组：应命中
	}
	for name, line := range cases {
		if v := ScanContent(name, line); len(v) == 0 {
			t.Errorf("%s: not detected: %q", name, line)
		}
	}
}
