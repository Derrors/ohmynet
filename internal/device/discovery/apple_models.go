package discovery

import (
	"strings"

	"github.com/Derrors/ohmynet/internal/core/redact"
)

// appleModelTable maps common Apple hardware model identifiers (from mDNS
// _device-info._tcp `model=` and _companion-link._tcp `rpMd=` / _raop._tcp `am=`)
// to concise human-readable model names.
var appleModelTable = map[string]string{
	// MacBook Pro (Apple Silicon & late Intel)
	"mac16,1":        `MacBook Pro 14" (M4)`,
	"mac16,5":        `MacBook Pro 16" (M4 Pro/Max)`,
	"mac16,6":        `MacBook Pro 14" (M4 Pro/Max)`,
	"mac16,7":        `MacBook Pro 16" (M4 Pro/Max)`,
	"mac16,8":        `MacBook Pro 14" (M4 Pro/Max)`,
	"mac15,3":        `MacBook Pro 14" (M3)`,
	"mac15,6":        `MacBook Pro 14" (M3 Pro)`,
	"mac15,7":        `MacBook Pro 16" (M3 Pro)`,
	"mac15,8":        `MacBook Pro 14" (M3 Max)`,
	"mac15,9":        `MacBook Pro 16" (M3 Max)`,
	"mac15,10":       `MacBook Pro 14" (M3 Max)`,
	"mac15,11":       `MacBook Pro 16" (M3 Max)`,
	"mac14,5":        `MacBook Pro 14" (M2 Max)`,
	"mac14,6":        `MacBook Pro 16" (M2 Max)`,
	"mac14,7":        `MacBook Pro 13" (M2)`,
	"mac14,9":        `MacBook Pro 14" (M2 Pro)`,
	"mac14,10":       `MacBook Pro 16" (M2 Pro)`,
	"macbookpro18,1": `MacBook Pro 16" (M1 Pro)`,
	"macbookpro18,2": `MacBook Pro 16" (M1 Max)`,
	"macbookpro18,3": `MacBook Pro 14" (M1 Pro)`,
	"macbookpro18,4": `MacBook Pro 14" (M1 Max)`,
	"macbookpro17,1": `MacBook Pro 13" (M1)`,
	"macbookpro16,1": `MacBook Pro 16" (2019)`,
	"macbookpro16,2": `MacBook Pro 13" (2020)`,
	"macbookpro16,3": `MacBook Pro 13" (2020)`,
	"macbookpro16,4": `MacBook Pro 16" (2019)`,

	// MacBook Air
	"mac16,12":       `MacBook Air 13" (M4)`,
	"mac16,13":       `MacBook Air 15" (M4)`,
	"mac15,12":       `MacBook Air 13" (M3)`,
	"mac15,13":       `MacBook Air 15" (M3)`,
	"mac14,2":        `MacBook Air 13" (M2)`,
	"mac14,15":       `MacBook Air 15" (M2)`,
	"macbookair10,1": `MacBook Air (M1)`,
	"macbookair9,1":  `MacBook Air (2020)`,

	// Mac mini / iMac / Mac Studio / Mac Pro
	"mac16,10":   "Mac mini (M4)",
	"mac16,11":   "Mac mini (M4 Pro)",
	"mac14,3":    "Mac mini (M2)",
	"mac14,12":   "Mac mini (M2 Pro)",
	"macmini9,1": "Mac mini (M1)",
	"mac16,2":    `iMac 24" (M4)`,
	"mac16,3":    `iMac 24" (M4)`,
	"mac15,4":    `iMac 24" (M3)`,
	"mac15,5":    `iMac 24" (M3)`,
	"imac21,1":   `iMac 24" (M1)`,
	"imac21,2":   `iMac 24" (M1)`,
	"mac16,9":    "Mac Studio (M4 Max)",
	"mac15,14":   "Mac Studio (M3 Ultra)",
	"mac14,13":   "Mac Studio (M2 Max)",
	"mac14,14":   "Mac Studio (M2 Ultra)",
	"mac13,1":    "Mac Studio (M1 Max)",
	"mac13,2":    "Mac Studio (M1 Ultra)",
	"mac14,8":    "Mac Pro (M2 Ultra)",

	// iPhone
	"iphone18,1": "iPhone 17 Pro",
	"iphone18,2": "iPhone 17 Pro Max",
	"iphone18,3": "iPhone 17",
	"iphone18,4": "iPhone Air",
	"iphone17,1": "iPhone 16 Pro",
	"iphone17,2": "iPhone 16 Pro Max",
	"iphone17,3": "iPhone 16",
	"iphone17,4": "iPhone 16 Plus",
	"iphone17,5": "iPhone 16e",
	"iphone16,1": "iPhone 15 Pro",
	"iphone16,2": "iPhone 15 Pro Max",
	"iphone15,4": "iPhone 15",
	"iphone15,5": "iPhone 15 Plus",
	"iphone15,2": "iPhone 14 Pro",
	"iphone15,3": "iPhone 14 Pro Max",
	"iphone14,7": "iPhone 14",
	"iphone14,8": "iPhone 14 Plus",
	"iphone14,6": "iPhone SE (3rd gen)",
	"iphone14,2": "iPhone 13 Pro",
	"iphone14,3": "iPhone 13 Pro Max",
	"iphone14,4": "iPhone 13 mini",
	"iphone14,5": "iPhone 13",
	"iphone13,1": "iPhone 12 mini",
	"iphone13,2": "iPhone 12",
	"iphone13,3": "iPhone 12 Pro",
	"iphone13,4": "iPhone 12 Pro Max",
	"iphone12,1": "iPhone 11",
	"iphone12,3": "iPhone 11 Pro",
	"iphone12,5": "iPhone 11 Pro Max",
	"iphone12,8": "iPhone SE (2nd gen)",

	// iPad
	"ipad16,3":  "iPad Pro 11\" (M4)",
	"ipad16,4":  "iPad Pro 11\" (M4)",
	"ipad16,5":  "iPad Pro 13\" (M4)",
	"ipad16,6":  "iPad Pro 13\" (M4)",
	"ipad16,1":  "iPad mini (A17 Pro)",
	"ipad16,2":  "iPad mini (A17 Pro)",
	"ipad15,3":  "iPad Air 11\" (M3)",
	"ipad15,4":  "iPad Air 11\" (M3)",
	"ipad15,5":  "iPad Air 13\" (M3)",
	"ipad15,6":  "iPad Air 13\" (M3)",
	"ipad15,7":  "iPad (A16)",
	"ipad15,8":  "iPad (A16)",
	"ipad14,8":  "iPad Air 11\" (M2)",
	"ipad14,9":  "iPad Air 11\" (M2)",
	"ipad14,10": "iPad Air 13\" (M2)",
	"ipad14,11": "iPad Air 13\" (M2)",
	"ipad14,3":  "iPad Pro 11\" (M2)",
	"ipad14,4":  "iPad Pro 11\" (M2)",
	"ipad14,5":  "iPad Pro 12.9\" (M2)",
	"ipad14,6":  "iPad Pro 12.9\" (M2)",
	"ipad14,1":  "iPad mini (6th gen)",
	"ipad14,2":  "iPad mini (6th gen)",
	"ipad13,18": "iPad (10th gen)",
	"ipad13,19": "iPad (10th gen)",
	"ipad13,16": "iPad Air (5th gen)",
	"ipad13,17": "iPad Air (5th gen)",
	"ipad13,4":  "iPad Pro 11\" (M1)",
	"ipad13,5":  "iPad Pro 11\" (M1)",
	"ipad13,6":  "iPad Pro 11\" (M1)",
	"ipad13,7":  "iPad Pro 11\" (M1)",
	"ipad13,8":  "iPad Pro 12.9\" (M1)",
	"ipad13,9":  "iPad Pro 12.9\" (M1)",
	"ipad13,10": "iPad Pro 12.9\" (M1)",
	"ipad13,11": "iPad Pro 12.9\" (M1)",
	"ipad13,1":  "iPad Air (4th gen)",
	"ipad13,2":  "iPad Air (4th gen)",
	"ipad12,1":  "iPad (9th gen)",
	"ipad12,2":  "iPad (9th gen)",
	"ipad11,6":  "iPad (8th gen)",
	"ipad11,7":  "iPad (8th gen)",

	// Apple TV & HomePod
	"appletv14,1":       "Apple TV 4K (3rd gen)",
	"appletv11,1":       "Apple TV 4K (2nd gen)",
	"appletv6,2":        "Apple TV 4K (1st gen)",
	"appletv5,3":        "Apple TV HD",
	"audioaccessory6,1": "HomePod (2nd gen)",
	"audioaccessory5,1": "HomePod mini",
	"audioaccessory1,1": "HomePod (1st gen)",
	"audioaccessory1,2": "HomePod (1st gen)",
}

// FormatFriendlyModel 将已知 Apple 硬件型号标识（如 Mac15,6 / iPhone16,2 / iPad14,8）
// 映射为易读型号名；未命中映射表时返回清洗后的原始型号字符串。
func FormatFriendlyModel(raw string) string {
	clean := redact.SanitizeDisplayString(raw, 128)
	if clean == "" {
		return ""
	}
	if friendly, ok := appleModelTable[strings.ToLower(clean)]; ok {
		return friendly
	}
	return clean
}

// InferManufacturerFromModel 对明确的 Apple 硬件型号标识推断厂商 "Apple"（用于随机 MAC 跳过 OUI 时的厂商补充）。
func InferManufacturerFromModel(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "" {
		return ""
	}
	if _, ok := appleModelTable[lower]; ok {
		return "Apple"
	}
	for _, pfx := range []string{
		"macbookpro", "macbookair", "macmini", "macstudio", "macpro", "imac",
		"iphone", "ipad", "appletv", "audioaccessory", "watch",
	} {
		if strings.HasPrefix(lower, pfx) && strings.Contains(lower, ",") {
			return "Apple"
		}
	}
	if strings.HasPrefix(lower, "mac") && strings.Contains(lower, ",") {
		// e.g. Mac17,1
		rest := lower[3:]
		if len(rest) >= 3 && rest[0] >= '0' && rest[0] <= '9' {
			return "Apple"
		}
	}
	return ""
}
