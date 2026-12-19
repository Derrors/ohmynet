// Command release 构建可复现的双平台 ohmynet 签名发布物（tar.gz、Ed25519 签名清单、独立 install.sh、SHA256SUMS 与第三方许可证清单）。
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/update"
	"github.com/Derrors/ohmynet/internal/core/version"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "release: %v\n", err)
		os.Exit(1)
	}
}

type releaseOptions struct {
	version          string
	keyFile          string
	outDir           string
	extraPubKeysCSV  string
	publisher        string
	targetsCSV       string
	commit           string
	buildTime        string
	minSupportedFrom string
	repoRoot         string
	skipWebBuild     bool
	withAgent        bool
}

func run(args []string) error {
	var opts releaseOptions
	fs := flag.NewFlagSet("release", flag.ContinueOnError)
	fs.StringVar(&opts.version, "version", "", "release semver tag with leading v (e.g. v0.1.0, required)")
	fs.StringVar(&opts.keyFile, "key", "", "path to Ed25519 private key file (required; never commit private keys)")
	fs.StringVar(&opts.outDir, "out", "", "output directory for release artifacts (required)")
	fs.StringVar(&opts.extraPubKeysCSV, "pubkeys", "", "optional extra comma-separated 64-hex Ed25519 public keys for rotation")
	fs.StringVar(&opts.publisher, "publisher", update.DefaultPublisher, "publisher owner/repo identifier")
	fs.StringVar(&opts.targetsCSV, "targets", "linux_amd64,linux_arm64", "comma-separated target platforms")
	fs.StringVar(&opts.commit, "commit", "", "git commit hash (default: git rev-parse --short HEAD)")
	fs.StringVar(&opts.buildTime, "build-time", "", "deterministic RFC3339 build timestamp (default: HEAD commit timestamp)")
	fs.StringVar(&opts.minSupportedFrom, "min-supported-from", "", "optional minimum version required to upgrade to this release")
	fs.StringVar(&opts.repoRoot, "repo-root", ".", "repository root directory")
	fs.BoolVar(&opts.skipWebBuild, "skip-web-build", false, "skip rebuilding web/dist and reuse internal/webui/dist")
	fs.BoolVar(&opts.withAgent, "with-agent", true, "also build and sign ohmynet-agent tarballs and manifests (default true)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	return BuildRelease(opts)
}

type releaseBuildContext struct {
	opts         releaseOptions
	repoRoot     string
	outDir       string
	stageDir     string
	privKey      ed25519.PrivateKey
	pubKeys      []ed25519.PublicKey
	pubKeysCSV   string
	ldflags      string
	buildTime    time.Time
	buildTimeStr string
}

// BuildRelease 执行完整的双平台发布物构建、许可证收集、Ed25519 签名、install.sh 生成与 SHA256SUMS 汇总。
func BuildRelease(opts releaseOptions) error {
	rc, targets, err := prepareReleaseBuildContext(opts)
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(rc.stageDir) }()

	var (
		thirdPartyLicenses []byte
		checksumTargets    []string
	)

	// 2. 逐平台交叉编译、生成第三方许可证清单、打包 tar.gz、写清单并 Ed25519 签名
	for _, target := range targets {
		parts := strings.SplitN(target, "_", 2)
		goos, goarch := parts[0], parts[1]

		mainFiles, err := buildMainReleaseTarget(rc, target, goos, goarch, &thirdPartyLicenses)
		if err != nil {
			return err
		}
		checksumTargets = append(checksumTargets, mainFiles...)

		if rc.opts.withAgent {
			agentFiles, err := buildAgentReleaseTarget(rc, target, goos, goarch)
			if err != nil {
				return err
			}
			checksumTargets = append(checksumTargets, agentFiles...)
		}
	}

	// 3-4. 生成绑定发布者、公钥与 systemd 单元的独立 install.sh，并汇总 SHA256SUMS
	if err := writeInstallerAndChecksums(rc, checksumTargets); err != nil {
		return err
	}

	fmt.Printf("Built signed release %s (%s) in %s\n", rc.opts.version, strings.Join(targets, ", "), rc.outDir)
	fmt.Printf("Pinned public key(s): %s\n", rc.pubKeysCSV)
	return nil
}

func prepareReleaseBuildContext(opts releaseOptions) (*releaseBuildContext, []string, error) {
	opts.version = strings.TrimSpace(opts.version)
	if !update.IsValidReleaseVersion(opts.version) {
		return nil, nil, fmt.Errorf("--version %q must be a valid v-prefixed semver (e.g. v0.1.0)", opts.version)
	}
	if strings.TrimSpace(opts.keyFile) == "" {
		return nil, nil, fmt.Errorf("--key is required")
	}
	if strings.TrimSpace(opts.outDir) == "" {
		return nil, nil, fmt.Errorf("--out is required")
	}
	if opts.minSupportedFrom != "" && !update.IsValidReleaseVersion(opts.minSupportedFrom) {
		return nil, nil, fmt.Errorf("--min-supported-from %q must be valid v-prefixed semver", opts.minSupportedFrom)
	}

	repoRoot, err := filepath.Abs(opts.repoRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve repo root: %w", err)
	}
	outDir, err := filepath.Abs(opts.outDir)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve out dir: %w", err)
	}

	privKey, err := update.ParsePrivateKeyFile(opts.keyFile)
	if err != nil {
		return nil, nil, err
	}
	derivedPub := privKey.Public().(ed25519.PublicKey)

	pubKeys, pubKeysCSV, err := combinePublicKeys(derivedPub, opts.extraPubKeysCSV)
	if err != nil {
		return nil, nil, err
	}

	targets, err := parseTargets(opts.targetsCSV)
	if err != nil {
		return nil, nil, err
	}

	commit := strings.TrimSpace(opts.commit)
	if commit == "" {
		commit, err = gitShortCommit(repoRoot)
		if err != nil {
			return nil, nil, err
		}
	}
	buildTime, err := resolveBuildTime(repoRoot, opts.buildTime)
	if err != nil {
		return nil, nil, err
	}
	buildTimeStr := buildTime.UTC().Format(time.RFC3339)

	// 1. 构建并同步前端产物到 internal/webui/dist（除非显式跳过）
	if !opts.skipWebBuild {
		if err := buildAndSyncWebUI(repoRoot); err != nil {
			return nil, nil, err
		}
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, nil, fmt.Errorf("create output directory: %w", err)
	}

	stageDir, err := os.MkdirTemp("", "ohmynet-release-stage-*")
	if err != nil {
		return nil, nil, fmt.Errorf("create temp staging dir: %w", err)
	}

	ldflags := fmt.Sprintf(
		"-s -w -X %s.Version=%s -X %s.Commit=%s -X %s.BuildTime=%s -X %s.UpdatePublisher=%s -X %s.UpdatePublicKeys=%s",
		"github.com/Derrors/ohmynet/internal/core/version", opts.version,
		"github.com/Derrors/ohmynet/internal/core/version", commit,
		"github.com/Derrors/ohmynet/internal/core/version", buildTimeStr,
		"github.com/Derrors/ohmynet/internal/core/version", opts.publisher,
		"github.com/Derrors/ohmynet/internal/core/version", pubKeysCSV,
	)

	return &releaseBuildContext{
		opts:         opts,
		repoRoot:     repoRoot,
		outDir:       outDir,
		stageDir:     stageDir,
		privKey:      privKey,
		pubKeys:      pubKeys,
		pubKeysCSV:   pubKeysCSV,
		ldflags:      ldflags,
		buildTime:    buildTime,
		buildTimeStr: buildTimeStr,
	}, targets, nil
}

func buildMainReleaseTarget(rc *releaseBuildContext, target, goos, goarch string, thirdPartyLicenses *[]byte) ([]string, error) {
	binPath := filepath.Join(rc.stageDir, "ohmynet-"+target)
	if err := buildGoBinary(rc.repoRoot, "./cmd/ohmynet", binPath, goos, goarch, rc.ldflags); err != nil {
		return nil, fmt.Errorf("build ohmynet for %s: %w", target, err)
	}

	// 基于真实编译后的二进制生成第三方许可证清单（仅需收集一次；各 Linux 架构 Go 模块一致）。
	if len(*thirdPartyLicenses) == 0 {
		licenses, err := GenerateThirdPartyLicenses(rc.repoRoot, binPath)
		if err != nil {
			return nil, fmt.Errorf("generate THIRD_PARTY_LICENSES: %w", err)
		}
		*thirdPartyLicenses = licenses
	}

	assetName := update.AssetFilename(rc.opts.version, target)
	archivePath := filepath.Join(rc.outDir, assetName)
	entries := []ArchiveEntry{
		{Name: "ohmynet", SourcePath: binPath, Mode: 0o755},
		{Name: "LICENSE", SourcePath: filepath.Join(rc.repoRoot, "LICENSE"), Mode: 0o644},
		{Name: "NOTICE", SourcePath: filepath.Join(rc.repoRoot, "NOTICE"), Mode: 0o644},
		{Name: "THIRD_PARTY_LICENSES", Content: *thirdPartyLicenses, Mode: 0o644},
	}
	size, err := WriteDeterministicTarGz(archivePath, entries, rc.buildTime)
	if err != nil {
		return nil, fmt.Errorf("package %s: %w", assetName, err)
	}
	if size > update.MaxArchiveSizeBytes {
		return nil, fmt.Errorf("archive %s size %d exceeds limit %d", assetName, size, update.MaxArchiveSizeBytes)
	}
	shaHex, err := update.SHA256File(archivePath)
	if err != nil {
		return nil, fmt.Errorf("sha256 %s: %w", assetName, err)
	}

	manifest := update.Manifest{
		Schema:           update.ManifestSchemaVersion,
		Publisher:        rc.opts.publisher,
		Version:          rc.opts.version,
		Target:           target,
		Asset:            assetName,
		Size:             size,
		SHA256:           shaHex,
		CreatedAt:        rc.buildTimeStr,
		TrafficDBSchema:  update.CurrentTrafficDBSchema,
		PBMigration:      update.CurrentPBMigration,
		MinSupportedFrom: rc.opts.minSupportedFrom,
	}
	rawManifest, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal manifest: %w", err)
	}
	rawManifest = append(rawManifest, '\n')

	sig := update.SignManifestRaw(rc.privKey, rawManifest)
	// 签发后立即用目标公钥自验，杜绝任何不一致
	if _, err := update.VerifyManifestRaw(rawManifest, sig, rc.pubKeys, rc.opts.publisher, target, rc.opts.version); err != nil {
		return nil, fmt.Errorf("self-verify manifest for %s: %w", target, err)
	}

	manName := update.ManifestFilename(target)
	sigName := update.ManifestSigFilename(target)
	if err := os.WriteFile(filepath.Join(rc.outDir, manName), rawManifest, 0o644); err != nil {
		return nil, fmt.Errorf("write %s: %w", manName, err)
	}
	if err := os.WriteFile(filepath.Join(rc.outDir, sigName), sig, 0o644); err != nil {
		return nil, fmt.Errorf("write %s: %w", sigName, err)
	}
	return []string{assetName, manName, sigName}, nil
}

func buildAgentReleaseTarget(rc *releaseBuildContext, target, goos, goarch string) ([]string, error) {
	agentBin := filepath.Join(rc.stageDir, "ohmynet-agent-"+target)
	if err := buildGoBinary(rc.repoRoot, "./cmd/ohmynet-agent", agentBin, goos, goarch, rc.ldflags); err != nil {
		return nil, fmt.Errorf("build ohmynet-agent for %s: %w", target, err)
	}
	agentAsset := update.AgentAssetFilename(rc.opts.version, target)
	agentArchive := filepath.Join(rc.outDir, agentAsset)
	agentSize, err := WriteDeterministicTarGz(agentArchive, []ArchiveEntry{
		{Name: "ohmynet-agent", SourcePath: agentBin, Mode: 0o755},
		{Name: "LICENSE", SourcePath: filepath.Join(rc.repoRoot, "LICENSE"), Mode: 0o644},
		{Name: "NOTICE", SourcePath: filepath.Join(rc.repoRoot, "NOTICE"), Mode: 0o644},
	}, rc.buildTime)
	if err != nil {
		return nil, fmt.Errorf("package %s: %w", agentAsset, err)
	}
	agentSHA, err := update.SHA256File(agentArchive)
	if err != nil {
		return nil, fmt.Errorf("sha256 %s: %w", agentAsset, err)
	}
	agentManifest := update.Manifest{
		Schema:    update.ManifestSchemaVersion,
		Publisher: rc.opts.publisher,
		Version:   rc.opts.version,
		Target:    target,
		Asset:     agentAsset,
		Size:      agentSize,
		SHA256:    agentSHA,
		CreatedAt: rc.buildTimeStr,
	}
	rawAgentManifest, err := json.MarshalIndent(agentManifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal agent manifest: %w", err)
	}
	rawAgentManifest = append(rawAgentManifest, '\n')
	agentSig := update.SignManifestRaw(rc.privKey, rawAgentManifest)
	if _, err := update.VerifyAgentManifestRaw(rawAgentManifest, agentSig, rc.pubKeys, rc.opts.publisher, target, rc.opts.version); err != nil {
		return nil, fmt.Errorf("self-verify agent manifest for %s: %w", target, err)
	}
	agentManName := update.AgentManifestFilename(target)
	agentSigName := update.AgentManifestSigFilename(target)
	if err := os.WriteFile(filepath.Join(rc.outDir, agentManName), rawAgentManifest, 0o644); err != nil {
		return nil, fmt.Errorf("write %s: %w", agentManName, err)
	}
	if err := os.WriteFile(filepath.Join(rc.outDir, agentSigName), agentSig, 0o644); err != nil {
		return nil, fmt.Errorf("write %s: %w", agentSigName, err)
	}
	return []string{agentAsset, agentManName, agentSigName}, nil
}

func writeInstallerAndChecksums(rc *releaseBuildContext, checksumTargets []string) error {
	svcUnit, updSvcUnit, updTmrUnit, err := LoadSystemdUnits(rc.repoRoot)
	if err != nil {
		return err
	}
	installerSrc, err := RenderInstallerScript(InstallerTemplateConfig{
		Publisher:      rc.opts.publisher,
		PublicKeys:     rc.pubKeys,
		ServiceUnit:    svcUnit,
		UpdateSvcUnit:  updSvcUnit,
		UpdateTmrUnit:  updTmrUnit,
		DefaultVersion: rc.opts.version,
	})
	if err != nil {
		return fmt.Errorf("render install.sh: %w", err)
	}
	installerPath := filepath.Join(rc.outDir, "install.sh")
	if err := os.WriteFile(installerPath, []byte(installerSrc), 0o755); err != nil {
		return fmt.Errorf("write install.sh: %w", err)
	}
	checksumTargets = append(checksumTargets, "install.sh")

	sort.Strings(checksumTargets)
	var sums strings.Builder
	for _, name := range checksumTargets {
		h, err := update.SHA256File(filepath.Join(rc.outDir, name))
		if err != nil {
			return fmt.Errorf("checksum %s: %w", name, err)
		}
		fmt.Fprintf(&sums, "%s  %s\n", h, name)
	}
	if err := os.WriteFile(filepath.Join(rc.outDir, "SHA256SUMS"), []byte(sums.String()), 0o644); err != nil {
		return fmt.Errorf("write SHA256SUMS: %w", err)
	}
	return nil
}

func combinePublicKeys(derived ed25519.PublicKey, extraCSV string) ([]ed25519.PublicKey, string, error) {
	derivedHex := hex.EncodeToString(derived)
	allCSV := derivedHex
	if strings.TrimSpace(extraCSV) != "" {
		allCSV = derivedHex + "," + extraCSV
	}
	keys, err := version.ParsePublicKeysHex(allCSV)
	if err != nil {
		return nil, "", err
	}
	hexList := make([]string, 0, len(keys))
	for _, k := range keys {
		hexList = append(hexList, hex.EncodeToString(k))
	}
	return keys, strings.Join(hexList, ","), nil
}

func parseTargets(csv string) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	for _, raw := range strings.Split(csv, ",") {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if !update.IsSupportedTarget(t) {
			return nil, fmt.Errorf("unsupported target %q (supported: linux_amd64, linux_arm64)", t)
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one target is required")
	}
	return out, nil
}

func gitShortCommit(repoRoot string) (string, error) {
	cmd := exec.Command("git", "rev-parse", "--short", "HEAD")
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("determine git commit: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func resolveBuildTime(repoRoot, explicit string) (time.Time, error) {
	if strings.TrimSpace(explicit) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(explicit))
		if err != nil {
			return time.Time{}, fmt.Errorf("invalid --build-time %q: %w", explicit, err)
		}
		return t.UTC(), nil
	}
	cmd := exec.Command("git", "show", "-s", "--format=%cI", "HEAD")
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		return time.Time{}, fmt.Errorf("determine HEAD commit timestamp: %w", err)
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(out)))
	if err != nil {
		return time.Time{}, fmt.Errorf("parse HEAD commit timestamp: %w", err)
	}
	return t.UTC(), nil
}

func buildAndSyncWebUI(repoRoot string) error {
	webDir := filepath.Join(repoRoot, "web")
	cmd := exec.Command("pnpm", "build")
	cmd.Dir = webDir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("pnpm build: %w", err)
	}

	embedDir := filepath.Join(repoRoot, "internal", "webui", "dist")
	if err := os.RemoveAll(embedDir); err != nil {
		return fmt.Errorf("clean embedded webui dist: %w", err)
	}
	if err := copyDirRecursive(filepath.Join(webDir, "dist"), embedDir); err != nil {
		return fmt.Errorf("sync web/dist to internal/webui/dist: %w", err)
	}
	if err := os.WriteFile(filepath.Join(embedDir, ".gitkeep"), nil, 0o644); err != nil {
		return err
	}
	return nil
}

func copyDirRecursive(srcDir, dstDir string) error {
	return filepath.WalkDir(srcDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(dstDir, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		return copyFileContent(path, dst, 0o644)
	})
}

func buildGoBinary(repoRoot, pkg, outPath, goos, goarch, ldflags string) error {
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", ldflags, "-o", outPath, pkg)
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(),
		"CGO_ENABLED=0",
		"GOOS="+goos,
		"GOARCH="+goarch,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build %s (%s/%s): %w\n%s", pkg, goos, goarch, err, string(out))
	}
	return nil
}
