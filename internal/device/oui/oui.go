// Package oui 提供基于 IEEE 官方公开注册表（MA-L/MA-M/MA-S）的本地离线 MAC 厂商查询。
// 数据通过 tools/gen-oui 离线生成并内嵌为 gzip TSV，不包含任何 GPL 数据（非 Wireshark manuf）。
package oui

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/hex"
	"strings"
	"sync"
)

//go:embed oui_data.tsv.gz
var embeddedOUIGz []byte

var (
	loadOnce sync.Once
	ouiTable map[string]string
)

func loadTable() map[string]string {
	loadOnce.Do(func() {
		tbl := make(map[string]string, DataTotalCount)
		gr, err := gzip.NewReader(bytes.NewReader(embeddedOUIGz))
		if err != nil {
			ouiTable = tbl
			return
		}
		defer func() { _ = gr.Close() }()

		sc := bufio.NewScanner(gr)
		// 容忍极长厂商名称行
		sc.Buffer(make([]byte, 0, 16*1024), 256*1024)
		for sc.Scan() {
			line := sc.Text()
			pfx, vendor, ok := strings.Cut(line, "\t")
			if !ok || pfx == "" || vendor == "" {
				continue
			}
			tbl[pfx] = vendor
		}
		ouiTable = tbl
	})
	return ouiTable
}

// Lookup 根据 MAC 地址查询 IEEE OUI 厂商名称。
// 按 M5 D4 规则：本地管理随机 MAC（首字节 bit 1 == 1）以及组播/非法 MAC 一律不查表，直接返回空串。
// 匹配顺序为最长前缀优先：MA-S（36 位 / 9 hex）→ MA-M（28 位 / 7 hex）→ MA-L（24 位 / 6 hex）。
func Lookup(rawMAC string) string {
	hexOnly := strings.ToUpper(strings.NewReplacer(":", "", "-", "", ".", "").Replace(strings.TrimSpace(rawMAC)))
	if len(hexOnly) != 12 {
		return ""
	}
	b, err := hex.DecodeString(hexOnly[0:2])
	if err != nil || len(b) != 1 {
		return ""
	}
	// D4：bit 1 (0x02) 为本地管理随机 MAC，bit 0 (0x01) 为组播/广播 MAC，均跳过查询。
	if b[0]&0x02 != 0 || b[0]&0x01 != 0 {
		return ""
	}
	for i := 2; i < 12; i++ {
		c := hexOnly[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
			return ""
		}
	}

	tbl := loadTable()
	if v, ok := tbl[hexOnly[0:9]]; ok {
		return v
	}
	if v, ok := tbl[hexOnly[0:7]]; ok {
		return v
	}
	if v, ok := tbl[hexOnly[0:6]]; ok {
		return v
	}
	return ""
}

// EntryCount 返回已加载的内嵌 OUI 条目数（供测试与报告核验）。
func EntryCount() int {
	return len(loadTable())
}
