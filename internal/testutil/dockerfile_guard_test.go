package testutil_test

import (
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestDockerfileGoBuildContextGuard 离线校验生产镜像（Dockerfile 与 Dockerfile.agent）
// 的 Go 构建阶段完整拷贝了 go.mod、go.sum 与目标二进制的全部传递内部依赖包，
// 且这些路径未被 .dockerignore 误排除，防止新增内部包依赖后导致多架构镜像构建失败。
func TestDockerfileGoBuildContextGuard(t *testing.T) {
	root := findRepoRoot(t)

	cases := []struct {
		name          string
		dockerfileRel string
		targetPkgDir  string
	}{
		{
			name:          "ohmynet_agent",
			dockerfileRel: "Dockerfile.agent",
			targetPkgDir:  "cmd/ohmynet-agent",
		},
		{
			name:          "ohmynet_server",
			dockerfileRel: "Dockerfile",
			targetPkgDir:  "cmd/ohmynet",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if errs := checkDockerfileGoBuildContext(root, tc.dockerfileRel, tc.targetPkgDir); len(errs) > 0 {
				t.Fatalf("%s build context missing required Go dependencies:\n%s", tc.dockerfileRel, strings.Join(errs, "\n"))
			}
		})
	}
}

type dockerCopyInstruction struct {
	Line     int
	From     string
	Sources  []string
	Dest     string
	Workdir  string
	RawInstr string
}

type dockerArgInstruction struct {
	Line int
	Name string
}

type dockerStage struct {
	Index           int
	BuildLine       int
	ModDownloadLine int
	Args            []dockerArgInstruction
	Copies          []dockerCopyInstruction
	HasGoBuild      bool
}

func checkDockerfileGoBuildContext(repoRoot, dockerfileRel, targetPkgDir string) []string {
	modulePath, err := readGoModulePath(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		return []string{err.Error()}
	}
	requiredDirs, err := collectTransitiveInternalPackages(repoRoot, modulePath, targetPkgDir)
	if err != nil {
		return []string{err.Error()}
	}

	rawDockerfile, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(dockerfileRel)))
	if err != nil {
		return []string{fmt.Sprintf("read %s: %v", dockerfileRel, err)}
	}

	var dockerignoreRules []string
	if rawIgnore, igErr := os.ReadFile(filepath.Join(repoRoot, ".dockerignore")); igErr == nil {
		dockerignoreRules = parseDockerignoreRules(string(rawIgnore))
	} else if !os.IsNotExist(igErr) {
		return []string{fmt.Sprintf("read .dockerignore: %v", igErr)}
	}

	return verifyDockerfileContentAgainstDeps(dockerfileRel, string(rawDockerfile), targetPkgDir, requiredDirs, dockerignoreRules)
}

func verifyDockerfileContentAgainstDeps(
	dockerfileName string,
	dockerfileContent string,
	targetPkgDir string,
	requiredDirs []string,
	dockerignoreRules []string,
) []string {
	stages, parseErrs := parseDockerfileStages(dockerfileContent, targetPkgDir)
	if len(parseErrs) > 0 {
		return parseErrs
	}

	var builder *dockerStage
	for i := range stages {
		if stages[i].HasGoBuild {
			builder = &stages[i]
			break
		}
	}
	if builder == nil {
		return []string{fmt.Sprintf("%s: no stage contains a go build command for ./%s", dockerfileName, targetPkgDir)}
	}

	var errs []string
	for _, metaFile := range []string{"go.mod", "go.sum"} {
		if !isFileCopiedBeforeBuild(builder.Copies, builder.BuildLine, metaFile) {
			errs = append(errs, fmt.Sprintf("%s: builder stage must COPY %s from build context before go build (line %d)", dockerfileName, metaFile, builder.BuildLine))
		}
		if isIgnoredByDockerignore(metaFile, dockerignoreRules) {
			errs = append(errs, fmt.Sprintf(".dockerignore: excludes required module file %s", metaFile))
		}
	}

	for _, reqDir := range requiredDirs {
		if !isDirCopiedBeforeBuild(builder.Copies, builder.BuildLine, reqDir) {
			errs = append(errs, fmt.Sprintf("%s: missing build-context COPY covering internal package %q before go build (line %d)", dockerfileName, reqDir, builder.BuildLine))
		}
		if isIgnoredByDockerignore(reqDir, dockerignoreRules) {
			errs = append(errs, fmt.Sprintf(".dockerignore: excludes required internal package %q", reqDir))
		}
	}

	// 防止 TARGETOS/TARGETARCH/VERSION/COMMIT/BUILD_TIME 等易变 ARG 出现在 go mod download 之前导致多架构层缓存击穿。
	if builder.ModDownloadLine > 0 {
		for _, arg := range builder.Args {
			if arg.Line < builder.ModDownloadLine && isVolatileBuildArg(arg.Name) {
				errs = append(errs, fmt.Sprintf("%s: volatile ARG %s (line %d) must appear after go mod download (line %d) to preserve BuildKit layer cache", dockerfileName, arg.Name, arg.Line, builder.ModDownloadLine))
			}
		}
	}

	sort.Strings(errs)
	return errs
}

func isVolatileBuildArg(name string) bool {
	switch name {
	case "TARGETOS", "TARGETARCH", "VERSION", "COMMIT", "BUILD_TIME", "UPDATE_PUBLISHER":
		return true
	default:
		return false
	}
}

func readGoModulePath(goModPath string) (string, error) {
	raw, err := os.ReadFile(goModPath)
	if err != nil {
		return "", fmt.Errorf("read go.mod: %w", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "module ") {
			mod := strings.TrimSpace(strings.TrimPrefix(trimmed, "module "))
			if idx := strings.Index(mod, "//"); idx >= 0 {
				mod = strings.TrimSpace(mod[:idx])
			}
			mod = strings.Trim(mod, `"`)
			if mod != "" {
				return mod, nil
			}
		}
	}
	return "", fmt.Errorf("%s: missing module directive", goModPath)
}

// collectTransitiveInternalPackages 基于 Go AST 离线递归收集目标入口包的全部同模块非测试内部包目录，
// 覆盖所有构建标签对应的源文件，不依赖外部网络或 go 命令缓存。
func collectTransitiveInternalPackages(repoRoot, modulePath, startDir string) ([]string, error) {
	startDir = cleanRepoRelPath(startDir)
	visited := make(map[string]bool)
	queue := []string{startDir}
	fset := token.NewFileSet()

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if visited[cur] {
			continue
		}
		visited[cur] = true

		absDir := filepath.Join(repoRoot, filepath.FromSlash(cur))
		entries, err := os.ReadDir(absDir)
		if err != nil {
			return nil, fmt.Errorf("read package dir %s: %w", cur, err)
		}

		goFiles := 0
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			goFiles++
			f, pErr := parser.ParseFile(fset, filepath.Join(absDir, name), nil, parser.ImportsOnly)
			if pErr != nil {
				return nil, fmt.Errorf("parse %s/%s: %w", cur, name, pErr)
			}
			for _, imp := range f.Imports {
				impPath := strings.Trim(imp.Path.Value, `"`)
				if impPath == modulePath {
					if !visited["."] {
						queue = append(queue, ".")
					}
					continue
				}
				prefix := modulePath + "/"
				if !strings.HasPrefix(impPath, prefix) {
					continue
				}
				subDir := cleanRepoRelPath(strings.TrimPrefix(impPath, prefix))
				if subDir != "" && !visited[subDir] {
					queue = append(queue, subDir)
				}
			}
		}
		if goFiles == 0 {
			return nil, fmt.Errorf("package dir %s contains no non-test .go files", cur)
		}
	}

	dirs := make([]string, 0, len(visited))
	for d := range visited {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	return dirs, nil
}

type logicalDockerLine struct {
	StartLine int
	Text      string
}

func parseLogicalDockerfileLines(content string) []logicalDockerLine {
	rawLines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var out []logicalDockerLine
	var buf strings.Builder
	startLine := 0

	for i, raw := range rawLines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(raw)
		if buf.Len() == 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			startLine = lineNum
		} else {
			// Dockerfile 允许在续行中间穿插注释行。
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
		}

		if strings.HasSuffix(trimmed, `\`) {
			piece := strings.TrimRight(trimmed, `\`)
			if buf.Len() > 0 {
				buf.WriteByte(' ')
			}
			buf.WriteString(strings.TrimSpace(piece))
			continue
		}

		if buf.Len() > 0 {
			buf.WriteByte(' ')
		}
		buf.WriteString(trimmed)
		out = append(out, logicalDockerLine{
			StartLine: startLine,
			Text:      strings.TrimSpace(buf.String()),
		})
		buf.Reset()
		startLine = 0
	}

	if buf.Len() > 0 {
		out = append(out, logicalDockerLine{
			StartLine: startLine,
			Text:      strings.TrimSpace(buf.String()),
		})
	}
	return out
}

func parseDockerfileStages(content, targetPkgDir string) ([]dockerStage, []string) {
	lines := parseLogicalDockerfileLines(content)
	var stages []dockerStage
	var errs []string
	curWorkdir := "/"
	targetArg := "./" + cleanRepoRelPath(targetPkgDir)

	for _, dl := range lines {
		fields := strings.Fields(dl.Text)
		if len(fields) == 0 {
			continue
		}
		kw := strings.ToUpper(fields[0])
		rest := strings.TrimSpace(dl.Text[len(fields[0]):])

		switch kw {
		case "FROM":
			stages = append(stages, dockerStage{Index: len(stages)})
			curWorkdir = "/"
		case "WORKDIR":
			if len(stages) == 0 {
				continue
			}
			wd := strings.Trim(strings.TrimSpace(rest), `"'`)
			if strings.HasPrefix(wd, "/") {
				curWorkdir = path.Clean(wd)
			} else {
				curWorkdir = path.Clean(path.Join(curWorkdir, wd))
			}
		case "COPY":
			if len(stages) == 0 {
				continue
			}
			ci, pErr := parseCopyInstruction(dl.StartLine, rest, curWorkdir)
			if pErr != nil {
				errs = append(errs, fmt.Sprintf("line %d: %v", dl.StartLine, pErr))
				continue
			}
			stages[len(stages)-1].Copies = append(stages[len(stages)-1].Copies, ci)
		case "ARG":
			if len(stages) == 0 {
				continue
			}
			for _, tok := range strings.Fields(rest) {
				name := tok
				if eq := strings.IndexByte(name, '='); eq >= 0 {
					name = name[:eq]
				}
				if name != "" {
					stages[len(stages)-1].Args = append(stages[len(stages)-1].Args, dockerArgInstruction{
						Line: dl.StartLine,
						Name: name,
					})
				}
			}
		case "RUN":
			if len(stages) == 0 {
				continue
			}
			st := &stages[len(stages)-1]
			if strings.Contains(rest, "go mod download") && st.ModDownloadLine == 0 {
				st.ModDownloadLine = dl.StartLine
			}
			if isGoBuildCommandForTarget(rest, targetArg) {
				if !st.HasGoBuild {
					st.HasGoBuild = true
					st.BuildLine = dl.StartLine
				}
			}
		}
	}
	return stages, errs
}

func isGoBuildCommandForTarget(runBody, targetArg string) bool {
	if !strings.Contains(runBody, "go build") {
		return false
	}
	for _, tok := range strings.Fields(runBody) {
		cleaned := strings.Trim(tok, `"'();&|`)
		if cleaned == targetArg || cleaned == strings.TrimPrefix(targetArg, "./") {
			return true
		}
	}
	return false
}

func parseCopyInstruction(line int, rest, workdir string) (dockerCopyInstruction, error) {
	ci := dockerCopyInstruction{
		Line:     line,
		Workdir:  workdir,
		RawInstr: rest,
	}

	remaining := strings.TrimSpace(rest)
	for strings.HasPrefix(remaining, "--") {
		sp := strings.IndexAny(remaining, " \t")
		if sp < 0 {
			return ci, fmt.Errorf("malformed COPY flags: %q", rest)
		}
		flag := remaining[:sp]
		if strings.HasPrefix(flag, "--from=") {
			ci.From = strings.TrimPrefix(flag, "--from=")
		}
		remaining = strings.TrimSpace(remaining[sp:])
	}

	var args []string
	if strings.HasPrefix(remaining, "[") {
		if err := json.Unmarshal([]byte(remaining), &args); err != nil {
			return ci, fmt.Errorf("invalid JSON COPY instruction: %w", err)
		}
	} else {
		args = strings.Fields(remaining)
	}
	if len(args) < 2 {
		return ci, fmt.Errorf("COPY requires at least source and destination: %q", rest)
	}
	ci.Sources = args[:len(args)-1]
	ci.Dest = args[len(args)-1]
	return ci, nil
}

func cleanRepoRelPath(p string) string {
	cleaned := path.Clean(strings.TrimSpace(p))
	cleaned = strings.TrimPrefix(cleaned, "./")
	if cleaned == "" {
		return "."
	}
	return cleaned
}

func resolveCopyDestRelToWorkdir(dest, workdir string) (string, bool) {
	d := strings.TrimSpace(dest)
	if d == "" {
		return "", false
	}
	if strings.HasPrefix(d, "/") {
		cd := path.Clean(d)
		cw := path.Clean(workdir)
		if cd == cw {
			return ".", true
		}
		prefix := cw
		if !strings.HasSuffix(prefix, "/") {
			prefix += "/"
		}
		if strings.HasPrefix(cd, prefix) {
			return cleanRepoRelPath(strings.TrimPrefix(cd, prefix)), true
		}
		return "", false
	}
	return cleanRepoRelPath(d), true
}

func isFileCopiedBeforeBuild(copies []dockerCopyInstruction, buildLine int, fileName string) bool {
	fileName = cleanRepoRelPath(fileName)
	for _, ci := range copies {
		if ci.Line >= buildLine || ci.From != "" {
			continue
		}
		dstRel, ok := resolveCopyDestRelToWorkdir(ci.Dest, ci.Workdir)
		if !ok {
			continue
		}
		for _, rawSrc := range ci.Sources {
			src := cleanRepoRelPath(rawSrc)
			switch {
			case src == "." && dstRel == ".":
				return true
			case src == fileName && (dstRel == "." || dstRel == fileName):
				return true
			}
		}
	}
	return false
}

func isDirCopiedBeforeBuild(copies []dockerCopyInstruction, buildLine int, reqDir string) bool {
	reqDir = cleanRepoRelPath(reqDir)
	for _, ci := range copies {
		if ci.Line >= buildLine || ci.From != "" {
			continue
		}
		dstRel, ok := resolveCopyDestRelToWorkdir(ci.Dest, ci.Workdir)
		if !ok {
			continue
		}
		for _, rawSrc := range ci.Sources {
			src := cleanRepoRelPath(rawSrc)
			if src == "." {
				if dstRel == "." {
					return true
				}
				continue
			}
			// Docker COPY 目录语义拷贝的是目录内部内容；仅当目的路径与源路径保持一致时，
			// 源目录（及其子包）才会原位落入模块根目录的对应包路径。
			if dstRel != src {
				continue
			}
			if reqDir == src || strings.HasPrefix(reqDir, src+"/") {
				return true
			}
		}
	}
	return false
}

func parseDockerignoreRules(content string) []string {
	var rules []string
	for _, raw := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rules = append(rules, line)
	}
	return rules
}

// isIgnoredByDockerignore 按 Docker .dockerignore 规则顺序求值，检查给定路径或其任意父目录是否被忽略。
func isIgnoredByDockerignore(relPath string, rules []string) bool {
	relPath = cleanRepoRelPath(relPath)
	parts := strings.Split(relPath, "/")
	for i := 1; i <= len(parts); i++ {
		prefix := strings.Join(parts[:i], "/")
		ignored := false
		for _, rule := range rules {
			negated := false
			pat := rule
			if strings.HasPrefix(pat, "!") {
				negated = true
				pat = strings.TrimSpace(pat[1:])
			}
			pat = strings.TrimPrefix(pat, "/")
			pat = strings.TrimSuffix(pat, "/")
			if pat == "" {
				continue
			}
			if dockerignorePatternMatches(pat, prefix) {
				ignored = !negated
			}
		}
		if ignored {
			return true
		}
	}
	return false
}

func dockerignorePatternMatches(pattern, relPath string) bool {
	if pattern == relPath {
		return true
	}
	if ok, err := path.Match(pattern, relPath); err == nil && ok {
		return true
	}
	if !strings.Contains(pattern, "/") {
		if ok, err := path.Match(pattern, path.Base(relPath)); err == nil && ok {
			return true
		}
	}
	return false
}

// TestDockerfileGoBuildContextGuardCases 在隔离合成样本上验证正例不误报与各类构建上下文遗漏均被拦截。
func TestDockerfileGoBuildContextGuardCases(t *testing.T) {
	deps := []string{
		"cmd/ohmynet-agent",
		"internal/agentd",
		"internal/agentproto",
		"internal/core/version",
		"internal/netx/ipclass",
	}

	t.Run("exact_and_parent_and_json_and_abs_workdir_copies_pass", func(t *testing.T) {
		validFiles := []struct {
			name    string
			content string
		}{
			{
				name: "exact_copies_and_buildkit_cache_mounts",
				content: `
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd/ohmynet-agent ./cmd/ohmynet-agent
COPY internal/agentd ./internal/agentd
COPY internal/agentproto ./internal/agentproto
COPY internal/core/version ./internal/core/version
COPY --chown=1000:1000 internal/netx/ipclass ./internal/netx/ipclass
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build \
    -o /out/ohmynet-agent ./cmd/ohmynet-agent
FROM alpine:3.24
COPY --from=builder /out/ohmynet-agent /usr/local/bin/ohmynet-agent
`,
			},
			{
				name: "parent_dir_copy",
				content: `
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum /src/
COPY cmd/ ./cmd/
COPY internal/ /src/internal/
RUN go build ./cmd/ohmynet-agent
`,
			},
			{
				name: "root_copy_and_json_form",
				content: `
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY [".", "."]
RUN go build ./cmd/ohmynet-agent
`,
			},
		}

		for _, tc := range validFiles {
			t.Run(tc.name, func(t *testing.T) {
				if errs := verifyDockerfileContentAgainstDeps("Dockerfile.agent", tc.content, "cmd/ohmynet-agent", deps, []string{".git", "internal/webui/dist/*"}); len(errs) > 0 {
					t.Fatalf("expected valid Dockerfile to pass, got: %v", errs)
				}
			})
		}
	})

	t.Run("missing_internal_netx_ipclass_is_rejected", func(t *testing.T) {
		missing := `
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/ohmynet-agent ./cmd/ohmynet-agent
COPY internal/agentd ./internal/agentd
COPY internal/agentproto ./internal/agentproto
COPY internal/core/version ./internal/core/version
RUN CGO_ENABLED=0 go build -o /out/ohmynet-agent ./cmd/ohmynet-agent
`
		errs := verifyDockerfileContentAgainstDeps("Dockerfile.agent", missing, "cmd/ohmynet-agent", deps, nil)
		joined := strings.Join(errs, "\n")
		if len(errs) == 0 || !strings.Contains(joined, "internal/netx/ipclass") {
			t.Fatalf("expected missing internal/netx/ipclass violation, got: %v", errs)
		}
	})

	t.Run("flattened_dest_dir_is_rejected", func(t *testing.T) {
		flattened := `
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/ohmynet-agent ./cmd/ohmynet-agent
COPY internal/agentd ./internal/agentd
COPY internal/agentproto ./internal/agentproto
COPY internal/core/version ./internal/core/version
COPY internal/netx/ipclass ./
RUN go build ./cmd/ohmynet-agent
`
		errs := verifyDockerfileContentAgainstDeps("Dockerfile.agent", flattened, "cmd/ohmynet-agent", deps, nil)
		if len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "internal/netx/ipclass") {
			t.Fatalf("expected flattened COPY destination to be rejected, got: %v", errs)
		}
	})

	t.Run("copy_after_build_or_from_other_stage_or_missing_gomod_is_rejected", func(t *testing.T) {
		afterBuild := `
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd/ohmynet-agent ./cmd/ohmynet-agent
COPY internal/agentd ./internal/agentd
COPY internal/agentproto ./internal/agentproto
COPY --from=other internal/core/version ./internal/core/version
RUN go build ./cmd/ohmynet-agent
COPY internal/netx/ipclass ./internal/netx/ipclass
`
		errs := verifyDockerfileContentAgainstDeps("Dockerfile.agent", afterBuild, "cmd/ohmynet-agent", deps, nil)
		joined := strings.Join(errs, "\n")
		for _, want := range []string{"go.sum", "internal/core/version", "internal/netx/ipclass"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected violation mentioning %q, got: %v", want, errs)
			}
		}
	})

	t.Run("dockerignore_excluding_dep_is_rejected", func(t *testing.T) {
		valid := `
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY . .
RUN go build ./cmd/ohmynet-agent
`
		errs := verifyDockerfileContentAgainstDeps("Dockerfile.agent", valid, "cmd/ohmynet-agent", deps, []string{"internal/netx"})
		if len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "internal/netx/ipclass") {
			t.Fatalf("expected .dockerignore exclusion to be rejected, got: %v", errs)
		}
	})

	t.Run("volatile_arg_before_go_mod_download_is_rejected", func(t *testing.T) {
		badOrder := `
FROM golang:1.27-alpine AS builder
WORKDIR /src
ARG TARGETARCH
ARG COMMIT=unknown
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build ./cmd/ohmynet-agent
`
		errs := verifyDockerfileContentAgainstDeps("Dockerfile.agent", badOrder, "cmd/ohmynet-agent", deps, nil)
		joined := strings.Join(errs, "\n")
		for _, want := range []string{"TARGETARCH", "COMMIT", "go mod download"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected volatile ARG cache-order violation mentioning %q, got: %v", want, errs)
			}
		}
	})
}
