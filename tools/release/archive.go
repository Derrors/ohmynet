package main

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// ArchiveEntry 表示要写入发布 tar.gz 的单个规范文件条目。
type ArchiveEntry struct {
	Name       string
	SourcePath string
	Content    []byte // 若非 nil，直接写入 Content 而非读取 SourcePath
	Mode       int64
}

// WriteDeterministicTarGz 生成可复现的 tar.gz 归档：
//   - 按文件名字典序排序；
//   - 统一 Uid/Gid=0、Uname/Gname=""、ModTime=fixedModTime；
//   - gzip 头清零 ModTime 与 Name，确保相同输入产生逐字节一致的归档 SHA-256（M8 C1）。
func WriteDeterministicTarGz(dstPath string, entries []ArchiveEntry, fixedModTime time.Time) (int64, error) {
	sorted := append([]ArchiveEntry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return 0, fmt.Errorf("create output dir: %w", err)
	}
	tmpPath := dstPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, fmt.Errorf("create temp archive %q: %w", tmpPath, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	gw, err := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err != nil {
		_ = f.Close()
		return 0, fmt.Errorf("new gzip writer: %w", err)
	}
	gw.ModTime = time.Time{}
	gw.Name = ""
	gw.OS = 255 // unknown OS for cross-platform determinism

	tw := tar.NewWriter(gw)
	modUTC := fixedModTime.UTC().Truncate(time.Second)

	for _, e := range sorted {
		var data []byte
		if e.Content != nil {
			data = e.Content
		} else {
			var rErr error
			data, rErr = os.ReadFile(e.SourcePath)
			if rErr != nil {
				_ = tw.Close()
				_ = gw.Close()
				_ = f.Close()
				return 0, fmt.Errorf("read entry %q (%s): %w", e.Name, e.SourcePath, rErr)
			}
		}
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     e.Name,
			Mode:     e.Mode,
			Size:     int64(len(data)),
			ModTime:  modUTC,
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			_ = f.Close()
			return 0, fmt.Errorf("write tar header %q: %w", e.Name, err)
		}
		if _, err := tw.Write(data); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			_ = f.Close()
			return 0, fmt.Errorf("write tar body %q: %w", e.Name, err)
		}
	}

	if err := tw.Close(); err != nil {
		_ = gw.Close()
		_ = f.Close()
		return 0, fmt.Errorf("close tar writer: %w", err)
	}
	if err := gw.Close(); err != nil {
		_ = f.Close()
		return 0, fmt.Errorf("close gzip writer: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return 0, fmt.Errorf("sync archive: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return 0, fmt.Errorf("stat archive: %w", err)
	}
	if err := f.Close(); err != nil {
		return 0, fmt.Errorf("close archive: %w", err)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return 0, fmt.Errorf("rename archive: %w", err)
	}
	cleanup = false
	return fi.Size(), nil
}

func copyFileContent(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	syncErr := out.Sync()
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
