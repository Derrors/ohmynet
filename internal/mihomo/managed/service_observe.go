package managed

import (
	"context"
	"strings"
)

// ObserveInstance 读取配置文件并与数据库中的托管条目对比，识别三类漂移：
// missing_in_file（标记被删除或尚未应用）、modified_externally（条目被外部修改）、orphan_in_file（外部残留）。
func (s *Service) ObserveInstance(_ context.Context, instanceID string) (*ObserveReport, error) {
	inst, err := s.findInstanceRecord(instanceID)
	if err != nil {
		return nil, err
	}
	rep := &ObserveReport{
		InstanceID:   inst.Id,
		InstanceName: inst.GetString("name"),
		ConfigPath:   strings.TrimSpace(inst.GetString("config_path")),
		ManageConfig: inst.GetBool("manage_config"),
		FileEntries:  []ManagedItem{},
		Drifts:       []DriftItem{},
		InSync:       true,
	}

	dbEntries, err := s.listEntriesByInstance(inst.Id)
	if err != nil {
		return nil, err
	}
	if rep.ConfigPath == "" {
		rep.Error = "config_path is not configured for this instance"
		rep.InSync = len(dbEntries) == 0
		return rep, nil
	}
	raw, _, err := readRegularConfigFile(rep.ConfigPath)
	if err != nil {
		rep.Error = err.Error()
		rep.InSync = false
		return rep, nil
	}

	inspected, err := InspectConfig(raw)
	if err != nil {
		rep.Error = err.Error()
		rep.InSync = false
		return rep, nil
	}

	rep.FileSHA256 = inspected.SHA256
	if inspected.ManagedItems != nil {
		rep.FileEntries = inspected.ManagedItems
	}
	rep.Warnings = inspected.Warnings

	// 构建 DB 期望集合（仅 enabled=true）与文件托管集合对比
	dbEnabled := make(map[entryKey]Entry)
	for _, e := range dbEntries {
		if e.Enabled {
			dbEnabled[entryKey{e.Kind, e.Value}] = e
		}
	}

	fileMatched := make(map[entryKey]bool)
	for _, fm := range rep.FileEntries {
		k := entryKey{fm.Kind, fm.Value}
		dbItem, exists := dbEnabled[k]
		if !exists {
			// 检查是否同 kind/域名但被外部修改了内容（例如 DOMAIN,foo.com,PROXY # ohmynet:managed）
			if matchedDB, ok := findModifiedMatch(fm, dbEnabled); ok {
				fileMatched[entryKey{matchedDB.Kind, matchedDB.Value}] = true
				rep.Drifts = append(rep.Drifts, DriftItem{
					Type:     "modified_externally",
					Section:  fm.Section,
					Kind:     fm.Kind,
					Value:    matchedDB.Value,
					Rendered: fm.Rendered,
					OwnedBy:  fm.OwnedBy,
					Code:     DriftCodeModifiedExternally,
					Params: map[string]any{
						"actual":   fm.Rendered,
						"expected": RenderEntryValue(matchedDB.Kind, matchedDB.Value),
					},
				})
				continue
			}
			rep.Drifts = append(rep.Drifts, DriftItem{
				Type:     "orphan_in_file",
				Section:  fm.Section,
				Kind:     fm.Kind,
				Value:    fm.Value,
				Rendered: fm.Rendered,
				OwnedBy:  fm.OwnedBy,
				Code:     DriftCodeOrphanInFile,
				Params: map[string]any{
					"rendered": fm.Rendered,
				},
			})
			continue
		}

		fileMatched[k] = true
		expectedRendered := RenderEntryValue(dbItem.Kind, dbItem.Value)
		if fm.OwnedBy != dbItem.OwnedBy || !strings.EqualFold(fm.Rendered, expectedRendered) {
			rep.Drifts = append(rep.Drifts, DriftItem{
				Type:     "modified_externally",
				Section:  fm.Section,
				Kind:     fm.Kind,
				Value:    dbItem.Value,
				Rendered: fm.Rendered,
				OwnedBy:  fm.OwnedBy,
				Code:     DriftCodeModifiedExternally,
				Params: map[string]any{
					"actual":   fm.Rendered,
					"expected": expectedRendered,
				},
			})
		}
	}

	// 检查 DB 中有但文件中缺失（标记被删或尚未应用）
	for _, e := range dbEntries {
		if !e.Enabled {
			continue
		}
		k := entryKey{e.Kind, e.Value}
		if fileMatched[k] {
			continue
		}
		rendered := RenderEntryValue(e.Kind, e.Value)
		rep.Drifts = append(rep.Drifts, DriftItem{
			Type:     "missing_in_file",
			Section:  SectionForKind(e.Kind),
			Kind:     e.Kind,
			Value:    e.Value,
			Rendered: rendered,
			OwnedBy:  e.OwnedBy,
			Code:     DriftCodeMissingInFile,
			Params: map[string]any{
				"rendered": rendered,
			},
		})
	}

	rep.InSync = len(rep.Drifts) == 0
	return rep, nil
}

type entryKey struct {
	kind  string
	value string
}

func findModifiedMatch(fm ManagedItem, dbEnabled map[entryKey]Entry) (Entry, bool) {
	if fm.Kind != KindRuleDirect {
		return Entry{}, false
	}
	parts := strings.Split(fm.Rendered, ",")
	if len(parts) < 2 {
		return Entry{}, false
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parts[1]), "."))
	if e, ok := dbEnabled[entryKey{KindRuleDirect, domain}]; ok {
		return e, true
	}
	return Entry{}, false
}
