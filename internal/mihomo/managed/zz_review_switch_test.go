package managed_test

import (
	"testing"

	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/proxy"
)

// 回归测试（M2 / A5 #1）：用户规则里已有同值的非托管 DOMAIN,x,DIRECT 时，
// proxy 编译器输出与 M3a 编辑器输出完全一致，full <-> off 互切零 diff。
func TestZZReviewSwitchWithUnmanagedDuplicate(t *testing.T) {
	entries := []managed.Entry{{Kind: managed.KindRuleDirect, Value: "nas.example.com", OwnedBy: "exposure:e1", Enabled: true}}
	// 1. off 模式下 M3a 的结果：重复项被过滤，不加托管行
	offCfg := "rules:\n  - DOMAIN,nas.example.com,DIRECT\n  - MATCH,DIRECT\n"
	offRes, err := managed.EditConfig([]byte(offCfg), entries)
	if err != nil {
		t.Fatal(err)
	}
	if len(offRes.Changes) != 0 {
		t.Fatalf("expected off-mode M3a changes=0, got %d", len(offRes.Changes))
	}

	// 2. full 模式下调用真实 proxy.Compile + ReplaceTopLevelSections：同样过滤与非托管重复的托管条目并告警
	compiled, err := proxy.Compile(proxy.CompileInput{
		ManagedDirectRules: []proxy.ManagedDirectRule{
			{Value: "nas.example.com", OwnedBy: "exposure:e1"},
		},
		Rules: []proxy.CompileRuleInput{
			{ID: "r1", Order: 1, Raw: "DOMAIN,nas.example.com,DIRECT", Enabled: true},
			{ID: "r2", Order: 2, Raw: "MATCH,DIRECT", Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("proxy.Compile failed: %v", err)
	}
	hasDupWarn := false
	for _, w := range compiled.Warnings {
		if w.Code == "unmanaged_duplicate_skipped" {
			hasDupWarn = true
		}
	}
	if !hasDupWarn {
		t.Errorf("expected unmanaged_duplicate_skipped compile warning, got: %+v", compiled.Warnings)
	}
	fullReplaced, err := managed.ReplaceTopLevelSections([]byte(offCfg), compiled.Sections, compiled.SectionPresent)
	if err != nil {
		t.Fatalf("ReplaceTopLevelSections failed: %v", err)
	}
	fullCfg := string(fullReplaced.NewBytes)

	// 3. full -> off：把 full 模式输出喂回 M3a EditConfig，必须零变更、逐字节一致！
	back, err := managed.EditConfig([]byte(fullCfg), entries)
	if err != nil {
		t.Fatal(err)
	}
	if string(offRes.NewBytes) != fullCfg || string(back.NewBytes) != fullCfg || len(back.Changes) != 0 {
		t.Errorf("full<->off not zero-diff when user rules already contain DOMAIN,x,DIRECT:\noff =%q\nfull=%q\nback=%q (changes=%d)",
			offRes.NewBytes, fullCfg, back.NewBytes, len(back.Changes))
	}
}
