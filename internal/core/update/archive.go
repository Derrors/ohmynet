package update

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ErrUnsafeArchiveEntry 表示 tar 归档包含绝对路径、目录穿越、符号链接或其他非法条目。
var ErrUnsafeArchiveEntry = errors.New("unsafe archive entry")

// SafeExtractTarGz 在总解压字节数上限内安全解包 tar.gz 归档：
//   - 在读取 tar 头之前用 LimitReader 限制解压后的总字节数，防 gzip/tar 炸弹；
//   - 拒绝绝对路径、.. 路径穿越、符号链接、硬链接、设备节点、FIFO 与重复文件；
//   - 仅允许常规文件与目录，且目标路径严格落在 destDir 内部。
func SafeExtractTarGz(archivePath, destDir string, maxInflated int64) ([]string, error) {
	if maxInflated <= 0 {
		maxInflated = MaxInflatedArchiveBytes
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return nil, fmt.Errorf("resolve extract dir: %w", err)
	}
	if err := os.MkdirAll(absDest, 0o700); err != nil {
		return nil, fmt.Errorf("create extract dir: %w", err)
	}

	f, err := os.Open(archivePath)
	if err != nil {
		return nil, fmt.Errorf("open archive: %w", err)
	}
	defer func() { _ = f.Close() }()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gz.Close() }()

	// 在进入 tar.Reader 前限制解压流总字节（+1 用于精确检测超限）。
	limited := &io.LimitedReader{R: gz, N: maxInflated + 1}
	tr := tar.NewReader(limited)

	seen := make(map[string]struct{})
	var extracted []string

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if limited.N == 0 {
				return nil, fmt.Errorf("%w: inflated archive exceeds %d bytes", ErrSizeLimitExceeded, maxInflated)
			}
			return nil, fmt.Errorf("read tar header: %w", err)
		}
		if limited.N == 0 {
			return nil, fmt.Errorf("%w: inflated archive exceeds %d bytes", ErrSizeLimitExceeded, maxInflated)
		}

		cleanRel, err := sanitizeTarEntryName(hdr.Name)
		if err != nil {
			return nil, err
		}
		if cleanRel == "." {
			continue
		}

		if hdr.Size < 0 || hdr.Size > maxInflated {
			return nil, fmt.Errorf("%w: entry %q size %d out of bounds", ErrSizeLimitExceeded, hdr.Name, hdr.Size)
		}

		targetPath := filepath.Join(absDest, filepath.FromSlash(cleanRel))
		if !isPathWithinDir(targetPath, absDest) {
			return nil, fmt.Errorf("%w: path escapes target directory: %q", ErrUnsafeArchiveEntry, hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, 0o755); err != nil {
				return nil, fmt.Errorf("mkdir %q: %w", cleanRel, err)
			}
		case tar.TypeReg, tar.TypeRegA:
			if _, dup := seen[cleanRel]; dup {
				return nil, fmt.Errorf("%w: duplicate entry %q", ErrUnsafeArchiveEntry, cleanRel)
			}
			seen[cleanRel] = struct{}{}

			if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
				return nil, fmt.Errorf("mkdir parent for %q: %w", cleanRel, err)
			}
			mode := os.FileMode(0o644)
			if hdr.Mode&0o111 != 0 {
				mode = 0o755
			}
			outFile, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
			if err != nil {
				return nil, fmt.Errorf("create %q: %w", cleanRel, err)
			}
			written, copyErr := io.Copy(outFile, tr)
			syncErr := outFile.Sync()
			closeErr := outFile.Close()
			if copyErr != nil {
				return nil, fmt.Errorf("extract %q: %w", cleanRel, copyErr)
			}
			if limited.N == 0 {
				return nil, fmt.Errorf("%w: inflated archive exceeds %d bytes", ErrSizeLimitExceeded, maxInflated)
			}
			if written != hdr.Size {
				return nil, fmt.Errorf("extract %q: short write (%d != %d)", cleanRel, written, hdr.Size)
			}
			if syncErr != nil {
				return nil, fmt.Errorf("sync %q: %w", cleanRel, syncErr)
			}
			if closeErr != nil {
				return nil, fmt.Errorf("close %q: %w", cleanRel, closeErr)
			}
			extracted = append(extracted, cleanRel)
		default:
			return nil, fmt.Errorf("%w: unsupported tar entry type %q for %q (symlinks/hardlinks/devices are forbidden)", ErrUnsafeArchiveEntry, string(hdr.Typeflag), hdr.Name)
		}
	}

	// 读取残余字节以检测尾部的超大填充数据
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return nil, fmt.Errorf("drain gzip stream: %w", err)
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("%w: inflated archive exceeds %d bytes", ErrSizeLimitExceeded, maxInflated)
	}

	return extracted, nil
}

func sanitizeTarEntryName(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("%w: empty or NUL entry name", ErrUnsafeArchiveEntry)
	}
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: backslash in entry name %q", ErrUnsafeArchiveEntry, raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("%w: absolute path %q", ErrUnsafeArchiveEntry, raw)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path traversal %q", ErrUnsafeArchiveEntry, raw)
		}
	}
	cleaned := path.Clean(raw)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: unsafe cleaned path %q", ErrUnsafeArchiveEntry, raw)
	}
	return cleaned, nil
}

func isPathWithinDir(target, baseDir string) bool {
	rel, err := filepath.Rel(baseDir, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
