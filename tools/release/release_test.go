package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/update"
)

func TestClassifyLicenseText(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"apache2", "Apache License\nVersion 2.0, January 2004", "Apache-2.0"},
		{"mit", "Permission is hereby granted, free of charge, to any person obtaining a copy of this software", "MIT"},
		{"isc-and-or", "Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted", "ISC"},
		{"isc-and", "Permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby granted", "ISC"},
		{"bsd3", "Redistribution and use in source and binary forms, with or without modification... Neither the name of Google Inc.", "BSD-3-Clause"},
		{"bsd2", "Redistribution and use in source and binary forms... Redistributions in binary form must reproduce the above copyright", "BSD-2-Clause"},
		{"mpl2", "Mozilla Public License Version 2.0", "MPL-2.0"},
		{"unlicense", "This is free and unencumbered software released into the public domain.", "Unlicense"},
		{"unknown", "Proprietary Custom License v99 - All Rights Reserved", ""},
	}
	for _, tc := range cases {
		if got := ClassifyLicenseText(tc.text); got != tc.want {
			t.Errorf("%s: ClassifyLicenseText = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestWriteDeterministicTarGzIsBitIdentical(t *testing.T) {
	tmp := t.TempDir()
	modTime := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	entries := []ArchiveEntry{
		{Name: "NOTICE", Content: []byte("notice-body\n"), Mode: 0o644},
		{Name: "ohmynet", Content: []byte("#!/bin/sh\necho hi\n"), Mode: 0o755},
		{Name: "LICENSE", Content: []byte("apache-2.0\n"), Mode: 0o644},
	}

	p1 := filepath.Join(tmp, "a.tar.gz")
	p2 := filepath.Join(tmp, "b.tar.gz")
	s1, err := WriteDeterministicTarGz(p1, entries, modTime)
	if err != nil {
		t.Fatal(err)
	}
	// 打乱顺序再写一次，结果仍须逐字节完全相同
	s2, err := WriteDeterministicTarGz(p2, []ArchiveEntry{entries[2], entries[0], entries[1]}, modTime)
	if err != nil {
		t.Fatal(err)
	}
	if s1 != s2 {
		t.Fatalf("size mismatch: %d vs %d", s1, s2)
	}
	h1, err := update.SHA256File(p1)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := update.SHA256File(p2)
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Fatalf("archive not reproducible: %s != %s", h1, h2)
	}
}

func TestRenderInstallerScriptValidPOSIXAndEmbedsUnits(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	pub1, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	svc, updSvc, updTmr, err := LoadSystemdUnits(repoRoot)
	if err != nil {
		t.Fatalf("LoadSystemdUnits: %v", err)
	}
	rendered, err := RenderInstallerScript(InstallerTemplateConfig{
		Publisher:      update.DefaultPublisher,
		PublicKeys:     []ed25519.PublicKey{pub1, pub2},
		ServiceUnit:    svc,
		UpdateSvcUnit:  updSvc,
		UpdateTmrUnit:  updTmr,
		DefaultVersion: "v0.0.0-test",
	})
	if err != nil {
		t.Fatalf("RenderInstallerScript: %v", err)
	}
	if strings.Contains(rendered, "__OHMYNET_") {
		t.Fatalf("rendered install.sh still contains unresolved placeholders")
	}
	if !strings.Contains(rendered, "CAP_NET_BIND_SERVICE") || !strings.Contains(rendered, "ProtectSystem=strict") {
		t.Fatalf("rendered install.sh missing embedded systemd hardening directives")
	}
	if !strings.Contains(rendered, "sudo cat") || !strings.Contains(rendered, "setup.token") {
		t.Fatalf("rendered install.sh missing setup.token read hint")
	}
	if strings.Contains(rendered, "---KEY---") != true {
		t.Fatalf("expected multi-key separator in rendered install.sh")
	}

	tmpScript := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(tmpScript, []byte(rendered), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/bin/sh", "-n", tmpScript).CombinedOutput(); err != nil {
		t.Fatalf("/bin/sh -n failed on generated install.sh: %v\n%s", err, string(out))
	}
	if dashBin, err := exec.LookPath("dash"); err == nil {
		if out, err := exec.Command(dashBin, "-n", tmpScript).CombinedOutput(); err != nil {
			t.Fatalf("dash -n failed on generated install.sh: %v\n%s", err, string(out))
		}
	}
}

func TestDetectLicenseInDirFailsClosedOnUnknown(t *testing.T) {
	dir := t.TempDir()
	if _, err := detectLicenseInDir(dir); err == nil {
		t.Fatal("expected error when no license file exists")
	}
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("Super Secret Proprietary License\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := detectLicenseInDir(dir); err == nil {
		t.Fatal("expected fail-closed error on unrecognized license text")
	}
}

func TestCollectStaticAssetLicensesMatchesRepo(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	recs, err := collectStaticAssetLicenses(repoRoot)
	if err != nil {
		t.Fatalf("collectStaticAssetLicenses failed for repo web/public: %v", err)
	}
	if len(recs) == 0 {
		t.Fatal("expected non-empty static asset license records")
	}
}
