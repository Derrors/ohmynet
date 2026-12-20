package main

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// LicenseRecord 表示一条第三方组件许可证记录。
type LicenseRecord struct {
	Ecosystem string
	Name      string
	Version   string
	License   string
	Note      string
}

type goListModule struct {
	Path    string        `json:"Path"`
	Version string        `json:"Version"`
	Dir     string        `json:"Dir"`
	Replace *goListModule `json:"Replace"`
}

type pnpmLicenseItem struct {
	Name     string   `json:"name"`
	Versions []string `json:"versions"`
	License  string   `json:"license"`
}

// GenerateThirdPartyLicenses 依据已构建的 Go 二进制（debug/buildinfo）与前端生产依赖树（pnpm licenses）
// 生成完整的 THIRD_PARTY_LICENSES 清单（含 Go 标准库与非 npm 静态资源）。
// 任何无法识别许可证的依赖都会直接返回错误并中止发布物构建。
func GenerateThirdPartyLicenses(repoRoot, binaryPath string) ([]byte, error) {
	goRecs, goVersion, err := collectGoLicenses(repoRoot, binaryPath)
	if err != nil {
		return nil, err
	}
	webRecs, err := collectWebProdLicenses(filepath.Join(repoRoot, "web"))
	if err != nil {
		return nil, err
	}
	assetRecs, err := collectStaticAssetLicenses(repoRoot)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	buf.WriteString("# Third-Party Licenses for ohmynet\n\n")
	buf.WriteString("This file lists third-party software and bundled static assets included in ohmynet\n")
	buf.WriteString("distribution archives (Go standard library/runtime, compiled Go modules, bundled\n")
	buf.WriteString("Web UI production dependencies, and non-npm static assets).\n")
	buf.WriteString("For full upstream copyright notices, also see the accompanying NOTICE file.\n")
	buf.WriteString("Note: GeoIP MMDB databases are downloaded at runtime if enabled by the user and are\n")
	buf.WriteString("not distributed inside ohmynet release archives.\n\n")

	writeSection := func(title string, recs []LicenseRecord) {
		fmt.Fprintf(&buf, "## %s (%d)\n\n", title, len(recs))
		for _, r := range recs {
			if r.Note != "" {
				fmt.Fprintf(&buf, "- %s %s | %s (%s)\n", r.Name, r.Version, r.License, r.Note)
			} else {
				fmt.Fprintf(&buf, "- %s %s | %s\n", r.Name, r.Version, r.License)
			}
		}
		buf.WriteByte('\n')
	}

	stdRecs := []LicenseRecord{
		{
			Ecosystem: "go-stdlib",
			Name:      "Go standard library and runtime",
			Version:   goVersion,
			License:   "BSD-3-Clause",
			Note:      "https://go.dev/LICENSE",
		},
	}
	writeSection("Go Standard Library & Runtime", stdRecs)
	writeSection("Go Modules", goRecs)
	writeSection("Web UI Production Dependencies (bundled in embedded dist)", webRecs)
	writeSection("Bundled Non-npm Static Assets & Ported Attributions", assetRecs)

	return buf.Bytes(), nil
}

func collectGoLicenses(repoRoot, binaryPath string) ([]LicenseRecord, string, error) {
	bi, err := buildinfo.ReadFile(binaryPath)
	if err != nil {
		return nil, "", fmt.Errorf("read Go buildinfo from %q: %w", binaryPath, err)
	}

	cmd := exec.Command("go", "list", "-m", "-json", "all")
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		return nil, "", fmt.Errorf("run go list -m -json all: %w", err)
	}

	modDirs := make(map[string]string)
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var m goListModule
		if err := dec.Decode(&m); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, "", fmt.Errorf("decode go list output: %w", err)
		}
		dir := m.Dir
		if m.Replace != nil && m.Replace.Dir != "" {
			dir = m.Replace.Dir
		}
		if m.Path != "" && dir != "" {
			modDirs[m.Path] = dir
		}
	}

	var (
		recs     []LicenseRecord
		unknowns []string
	)
	for _, dep := range bi.Deps {
		if dep == nil || dep.Path == "" {
			continue
		}
		effPath := dep.Path
		effVer := dep.Version
		if dep.Replace != nil {
			effPath = dep.Replace.Path
			effVer = dep.Replace.Version
		}
		dir := modDirs[dep.Path]
		if dir == "" {
			dir = modDirs[effPath]
		}
		if dir == "" {
			unknowns = append(unknowns, fmt.Sprintf("%s@%s (module dir not found)", dep.Path, effVer))
			continue
		}
		lic, err := detectLicenseInDir(dir)
		if err != nil {
			unknowns = append(unknowns, fmt.Sprintf("%s@%s (%v)", dep.Path, effVer, err))
			continue
		}
		recs = append(recs, LicenseRecord{
			Ecosystem: "go",
			Name:      dep.Path,
			Version:   effVer,
			License:   lic,
		})
	}

	if len(unknowns) > 0 {
		sort.Strings(unknowns)
		return nil, "", fmt.Errorf("unrecognized license for %d Go module(s):\n  %s", len(unknowns), strings.Join(unknowns, "\n  "))
	}

	sort.Slice(recs, func(i, j int) bool {
		if recs[i].Name != recs[j].Name {
			return recs[i].Name < recs[j].Name
		}
		return recs[i].Version < recs[j].Version
	})
	return recs, bi.GoVersion, nil
}

func collectWebProdLicenses(webDir string) ([]LicenseRecord, error) {
	cmd := exec.Command("pnpm", "licenses", "list", "--prod", "--json")
	cmd.Dir = webDir
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("run pnpm licenses list --prod --json: %w", err)
	}

	var byLicense map[string][]pnpmLicenseItem
	if err := json.Unmarshal(out, &byLicense); err != nil {
		return nil, fmt.Errorf("parse pnpm licenses json: %w", err)
	}

	var (
		recs     []LicenseRecord
		unknowns []string
	)
	seen := make(map[string]struct{})
	for licKey, items := range byLicense {
		for _, it := range items {
			lic := strings.TrimSpace(it.License)
			if lic == "" {
				lic = strings.TrimSpace(licKey)
			}
			low := strings.ToLower(lic)
			if lic == "" || low == "unknown" || low == "none" || low == "unlicensed" {
				unknowns = append(unknowns, fmt.Sprintf("%s@%s (license=%q)", it.Name, strings.Join(it.Versions, ","), lic))
				continue
			}
			vers := append([]string(nil), it.Versions...)
			sort.Strings(vers)
			if len(vers) == 0 {
				vers = []string{"unknown"}
			}
			for _, v := range vers {
				dedupKey := it.Name + "\x00" + v + "\x00" + lic
				if _, dup := seen[dedupKey]; dup {
					continue
				}
				seen[dedupKey] = struct{}{}
				recs = append(recs, LicenseRecord{
					Ecosystem: "npm",
					Name:      it.Name,
					Version:   v,
					License:   lic,
				})
			}
		}
	}

	if len(unknowns) > 0 {
		sort.Strings(unknowns)
		return nil, fmt.Errorf("unrecognized license for %d frontend production package(s):\n  %s", len(unknowns), strings.Join(unknowns, "\n  "))
	}

	sort.Slice(recs, func(i, j int) bool {
		if recs[i].Name != recs[j].Name {
			return recs[i].Name < recs[j].Name
		}
		if recs[i].Version != recs[j].Version {
			return recs[i].Version < recs[j].Version
		}
		return recs[i].License < recs[j].License
	})
	return recs, nil
}

func collectStaticAssetLicenses(repoRoot string) ([]LicenseRecord, error) {
	// 检查 web/public 下的静态资源，确保所有非项目自研资源均有明确许可说明。
	topoPath := filepath.Join(repoRoot, "web", "public", "topojson", "countries-110m.json")
	if _, err := os.Stat(topoPath); err != nil {
		return nil, fmt.Errorf("expected bundled map asset %q: %w", topoPath, err)
	}

	// 检查 web/public 下是否出现未登记的新非自研资源，防止遗漏许可。
	knownPublic := map[string]bool{
		"apple-touch-icon.png":         true,
		"favicon.ico":                  true,
		"favicon.svg":                  true,
		"theme-init.js":                true,
		"topojson/countries-110m.json": true,
	}
	publicDir := filepath.Join(repoRoot, "web", "public")
	var unlisted []string
	err := filepath.WalkDir(publicDir, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return wErr
		}
		rel, rErr := filepath.Rel(publicDir, p)
		if rErr != nil {
			return rErr
		}
		rel = filepath.ToSlash(rel)
		if !knownPublic[rel] {
			unlisted = append(unlisted, rel)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan web/public assets: %w", err)
	}
	if len(unlisted) > 0 {
		sort.Strings(unlisted)
		return nil, fmt.Errorf("unregistered static asset(s) under web/public without license entry: %s", strings.Join(unlisted, ", "))
	}

	return []LicenseRecord{
		{
			Ecosystem: "asset",
			Name:      "web/public/topojson/countries-110m.json (world-atlas + Natural Earth)",
			Version:   "1:110m",
			License:   "ISC AND Public-Domain",
			Note:      "see NOTICE (world-atlas / Natural Earth)",
		},
		{
			Ecosystem: "ported",
			Name:      "foru17/neko-master (ported UI tokens, components, and traffic analytics)",
			Version:   "a45e01de4f78",
			License:   "MIT",
			Note:      "see NOTICE",
		},
		{
			Ecosystem: "ported",
			Name:      "serenader2014/neko-cube (adapted proxy subscription parser/dedup)",
			Version:   "1f1b2ba73446",
			License:   "MIT",
			Note:      "see NOTICE",
		},
	}, nil
}

func detectLicenseInDir(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("read dir: %w", err)
	}
	var primary, fallback []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		up := strings.ToUpper(e.Name())
		switch {
		case strings.HasPrefix(up, "LICENSE"), strings.HasPrefix(up, "LICENCE"), strings.HasPrefix(up, "COPYING"), strings.HasPrefix(up, "UNLICENSE"):
			primary = append(primary, e.Name())
		case strings.HasPrefix(up, "NOTICE"), strings.HasPrefix(up, "README"):
			fallback = append(fallback, e.Name())
		}
	}
	sort.Strings(primary)
	sort.Strings(fallback)

	candidates := append(primary, fallback...)
	if len(candidates) == 0 {
		return "", errors.New("no license file found")
	}

	for _, name := range candidates {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		if id := ClassifyLicenseText(string(raw)); id != "" {
			return id, nil
		}
	}
	return "", fmt.Errorf("unable to classify license from %v", candidates)
}

// ClassifyLicenseText 根据常见开源许可证全文特征识别标准 SPDX 标识符；无法识别时返回空字符串（fail-closed）。
func ClassifyLicenseText(text string) string {
	low := strings.ToLower(text)
	// 规范空白以防折行影响匹配
	norm := strings.Join(strings.Fields(low), " ")

	switch {
	case strings.Contains(norm, "apache license") && strings.Contains(norm, "version 2.0"):
		return "Apache-2.0"
	case strings.Contains(norm, "mozilla public license") && strings.Contains(norm, "version 2.0"):
		return "MPL-2.0"
	case strings.Contains(norm, "permission is hereby granted, free of charge, to any person obtaining a copy"):
		return "MIT"
	case strings.Contains(norm, "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee"),
		strings.Contains(norm, "permission to use, copy, modify, and distribute this software for any purpose with or without fee"):
		return "ISC"
	case strings.Contains(norm, "redistribution and use in source and binary forms") &&
		(strings.Contains(norm, "neither the name of") || strings.Contains(norm, "neither the names of")):
		return "BSD-3-Clause"
	case strings.Contains(norm, "redistribution and use in source and binary forms") &&
		strings.Contains(norm, "redistributions in binary form must reproduce"):
		return "BSD-2-Clause"
	case strings.Contains(norm, "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted") &&
		!strings.Contains(norm, "the above copyright notice"):
		return "0BSD"
	case strings.Contains(norm, "this is free and unencumbered software released into the public domain"):
		return "Unlicense"
	case strings.Contains(norm, "cc0 1.0 universal"):
		return "CC0-1.0"
	default:
		return ""
	}
}
