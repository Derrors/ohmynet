// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/application/frpc/logs.go
//   - internal/application/frpc/service.go (StreamLog)
package frpengine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/fatedier/frp/pkg/util/log"
	"github.com/fatedier/frp/pkg/util/xlog"
	golog "github.com/fatedier/golib/log"
)

// AllServers 表示选择全部 frpc 服务器汇总日志视图的哨兵 ID。
const AllServers = "all"

const (
	serverLogPrefixName       = "ohmynet"
	replayEndFrame            = "event: replay-end\ndata:\n\n"
	maxLineReaderPartialBytes = 64 * 1024
	maxTailLogLines           = 2000
)

// ErrLogNotFound 表示尚无可用的 frpc 日志文件。
var ErrLogNotFound = errors.New("no frpc log file yet")

// SharedLogPath 返回指定数据目录下的 frpc 共享日志路径。
func SharedLogPath(dataDir string) string {
	return filepath.Join(dataDir, "frpc", "frpc.log")
}

func serverLogTag(serverID string) string {
	return "[" + serverLogPrefixName + ":" + serverID + "] "
}

// newServerLogger 为指定 serverID 创建带 [ohmynet:<id>] 前缀的 frp xlog，隔离多实例日志。
func newServerLogger(serverID string) *xlog.Logger {
	return xlog.New().AddPrefix(xlog.LogPrefix{
		Name:     serverLogPrefixName,
		Value:    serverLogPrefixName + ":" + serverID,
		Priority: 1,
	})
}

// globalLogDispatcher 全局仅向 frp/pkg/util/log.Logger 注册一次（彻底消除多 Engine 并发测试时的包全局变量数据竞争），
// 并按 serverID 将带 [ohmynet:<id>] 标签的日志路由到对应 Engine 的日志文件，同时在落盘前执行活跃凭据兜底脱敏。
type engineLogSink struct {
	path      string
	writer    *golog.RotateFileWriter
	threshold atomic.Int32

	mu        sync.RWMutex
	serverIDs map[string]struct{}
	secrets   map[string]map[string]struct{} // serverID -> set of secret strings
	closed    bool
}

func newEngineLogSink(path, levelStr string, maxDays int) *engineLogSink {
	if maxDays <= 0 {
		maxDays = 3
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	w := golog.NewRotateFileWriter(golog.RotateFileConfig{
		FileName: path,
		Mode:     golog.RotateFileModeDaily,
		MaxDays:  maxDays,
	})
	w.Init()
	s := &engineLogSink{
		path:      path,
		writer:    w,
		serverIDs: make(map[string]struct{}),
		secrets:   make(map[string]map[string]struct{}),
	}
	s.threshold.Store(int32(parseLevel(levelStr)))
	return s
}

func (s *engineLogSink) lowerThreshold(levelStr string) {
	lv := int32(parseLevel(levelStr))
	for {
		cur := s.threshold.Load()
		if lv >= cur {
			return
		}
		if s.threshold.CompareAndSwap(cur, lv) {
			return
		}
	}
}

func (s *engineLogSink) registerServer(serverID string, secrets []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serverIDs[serverID] = struct{}{}
	set := make(map[string]struct{}, len(secrets))
	for _, sec := range secrets {
		if len(sec) >= 4 {
			set[sec] = struct{}{}
		}
	}
	s.secrets[serverID] = set
}

func (s *engineLogSink) unregisterServer(serverID string) {
	s.mu.Lock()
	delete(s.serverIDs, serverID)
	delete(s.secrets, serverID)
	s.mu.Unlock()
}

func (s *engineLogSink) scrubLine(p []byte) []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.secrets) == 0 {
		return p
	}
	out := p
	for _, set := range s.secrets {
		for sec := range set {
			if bytes.Contains(out, []byte(sec)) {
				out = bytes.ReplaceAll(out, []byte(sec), []byte(RedactedValue))
			}
		}
	}
	return out
}

func (s *engineLogSink) writeLine(p []byte, level golog.Level) {
	if int32(level) < s.threshold.Load() {
		return
	}
	clean := s.scrubLine(p)
	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()
	if closed {
		return
	}
	_, _ = s.writer.Write(clean)
}

func (s *engineLogSink) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	s.writer.Close()
}

type globalLogRouter struct {
	initOnce sync.Once
	mu       sync.RWMutex
	sinks    map[*engineLogSink]struct{}
	byServer map[string]*engineLogSink
}

var logRouter = &globalLogRouter{
	sinks:    make(map[*engineLogSink]struct{}),
	byServer: make(map[string]*engineLogSink),
}

func (r *globalLogRouter) ensureInstalled() {
	r.initOnce.Do(func() {
		log.Logger = log.Logger.WithOptions(
			golog.WithOutput(r),
			golog.WithLevel(golog.TraceLevel),
		)
	})
}

func (r *globalLogRouter) registerSink(sink *engineLogSink) {
	r.ensureInstalled()
	r.mu.Lock()
	r.sinks[sink] = struct{}{}
	r.mu.Unlock()
}

func (r *globalLogRouter) bindServer(serverID string, sink *engineLogSink, secrets []string) {
	sink.registerServer(serverID, secrets)
	r.mu.Lock()
	r.byServer[serverID] = sink
	r.mu.Unlock()
}

func (r *globalLogRouter) unbindServer(serverID string, sink *engineLogSink) {
	if sink != nil {
		sink.unregisterServer(serverID)
	}
	r.mu.Lock()
	if cur, ok := r.byServer[serverID]; ok && (sink == nil || cur == sink) {
		delete(r.byServer, serverID)
	}
	r.mu.Unlock()
}

func (r *globalLogRouter) unregisterSink(sink *engineLogSink) {
	r.mu.Lock()
	delete(r.sinks, sink)
	for id, s := range r.byServer {
		if s == sink {
			delete(r.byServer, id)
		}
	}
	r.mu.Unlock()
	sink.close()
}

func extractServerIDFromLogBytes(p []byte) string {
	prefix := []byte("[" + serverLogPrefixName + ":")
	start := bytes.Index(p, prefix)
	if start < 0 {
		return ""
	}
	rest := p[start+len(prefix):]
	end := bytes.IndexByte(rest, ']')
	if end <= 0 {
		return ""
	}
	return string(rest[:end])
}

func (r *globalLogRouter) Write(p []byte) (int, error) {
	return r.WriteLog(p, golog.InfoLevel, time.Now())
}

// WriteLog 实现 golib/log.Writer，将全局 frp 日志按标签路由到对应 Engine 的日志文件并脱敏。
func (r *globalLogRouter) WriteLog(p []byte, level golog.Level, _ time.Time) (int, error) {
	serverID := extractServerIDFromLogBytes(p)
	r.mu.RLock()
	if serverID != "" {
		if sink := r.byServer[serverID]; sink != nil {
			r.mu.RUnlock()
			sink.writeLine(p, level)
			return len(p), nil
		}
	}
	// 无 serverID 标签的全局日志仅在只有单一活跃 sink 时写入，避免多测试隔离目录互串。
	if len(r.sinks) == 1 {
		for sink := range r.sinks {
			r.mu.RUnlock()
			sink.writeLine(p, level)
			return len(p), nil
		}
	}
	r.mu.RUnlock()
	return len(p), nil
}

func parseLevel(s string) golog.Level {
	level, err := golog.ParseLevel(strings.TrimSpace(s))
	if err != nil {
		return golog.InfoLevel
	}
	return level
}

var levelTags = map[string]golog.Level{
	"[T]": golog.TraceLevel,
	"[D]": golog.DebugLevel,
	"[I]": golog.InfoLevel,
	"[W]": golog.WarnLevel,
	"[E]": golog.ErrorLevel,
}

type lineFilter struct {
	tag      string
	minLevel golog.Level
	names    map[string]string
}

func newLineFilter(serverID, levelStr string) lineFilter {
	return lineFilter{tag: serverLogTag(serverID), minLevel: parseLevel(levelStr)}
}

func newAllFilter(names map[string]string) lineFilter {
	return lineFilter{minLevel: golog.TraceLevel, names: names}
}

func (f lineFilter) apply(line string) (string, bool) {
	if f.names != nil {
		start := strings.Index(line, "["+serverLogPrefixName+":")
		if start < 0 {
			return line, true
		}
		end := strings.Index(line[start:], "] ")
		if end < 0 {
			return line, true
		}
		id := line[start+len(serverLogPrefixName)+2 : start+end]
		name := f.names[id]
		if name == "" {
			name = id
		}
		return line[:start] + "[" + name + "] " + line[start+end+2:], true
	}
	idx := strings.Index(line, f.tag)
	if idx < 0 {
		return "", false
	}
	if fields := strings.SplitN(line, " ", 4); len(fields) >= 3 {
		if level, ok := levelTags[fields[2]]; ok && level < f.minLevel {
			return "", false
		}
	}
	return line[:idx] + line[idx+len(f.tag):], true
}

func tailMatching(file *os.File, n int, maxBytes int64, match func(string) (string, bool)) []string {
	fi, err := file.Stat()
	if err != nil || fi.Size() == 0 {
		return nil
	}

	const chunkSize = 64 * 1024
	end := fi.Size()
	pos := end
	var buf []byte
	var out []string

	for pos > 0 && end-pos < maxBytes && len(out) < n {
		size := int64(chunkSize)
		if size > pos {
			size = pos
		}
		pos -= size
		chunk := make([]byte, size)
		if _, err := file.ReadAt(chunk, pos); err != nil && err != io.EOF {
			break
		}
		buf = append(chunk, buf...)

		cut := 0
		if pos > 0 {
			i := bytes.IndexByte(buf, '\n')
			if i < 0 {
				continue
			}
			cut = i + 1
		}
		lines := strings.Split(strings.TrimRight(string(buf[cut:]), "\n"), "\n")
		var matched []string
		for _, line := range lines {
			if s, ok := match(line); ok {
				matched = append(matched, s)
			}
		}
		out = append(matched, out...)
		buf = buf[:cut]
	}

	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}

type lineReader struct {
	partial []byte
}

func (r *lineReader) feed(data []byte) []string {
	r.partial = append(r.partial, data...)
	last := bytes.LastIndexByte(r.partial, '\n')
	if last < 0 {
		// 限制无换行超长日志行的内存缓存上限，避免异常输入导致 SSE 读缓冲无界增长。
		if len(r.partial) > maxLineReaderPartialBytes {
			line := string(r.partial[:maxLineReaderPartialBytes])
			r.partial = nil
			return []string{line}
		}
		return nil
	}
	complete := string(r.partial[:last])
	tail := r.partial[last+1:]
	if len(tail) > maxLineReaderPartialBytes {
		tail = tail[:maxLineReaderPartialBytes]
	}
	r.partial = append([]byte(nil), tail...)
	return strings.Split(complete, "\n")
}

func (r *lineReader) reset() {
	r.partial = nil
}

// TailLogs 返回指定服务器（或 AllServers）的最近 maxLines 行日志（供非 SSE 快捷读取）。
func (e *Engine) TailLogs(serverID, minLevel string, serverNames map[string]string, maxLines int) ([]string, error) {
	if maxLines <= 0 {
		maxLines = 50
	}
	if maxLines > maxTailLogLines {
		maxLines = maxTailLogLines
	}
	filter, err := buildLogFilter(serverID, minLevel, serverNames)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(SharedLogPath(e.dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	lines := tailMatching(file, maxLines, 4<<20, filter.apply)
	if lines == nil {
		return []string{}, nil
	}
	return lines, nil
}

// SetSSEHeartbeatInterval 配置 SSE 日志流注释心跳间隔（<=0 时使用 streamguard 默认值 25s）。
func (e *Engine) SetSSEHeartbeatInterval(d time.Duration) {
	if d <= 0 {
		e.sseHeartbeatNS.Store(0)
		return
	}
	e.sseHeartbeatNS.Store(int64(d))
}

func (e *Engine) sseHeartbeatInterval() time.Duration {
	if ns := e.sseHeartbeatNS.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return streamguard.DefaultSSEHeartbeatInterval
}

// StreamLog 通过 SSE 流式推送指定服务器（或 AllServers）的 frpc 日志。
// 先回放最近 50 行并发送 replay-end 事件，之后每 500ms 增量追踪新日志与文件轮转，
// 并定期发送 SSE 注释心跳保活直至 ctx 取消或对端写入失败。
func (e *Engine) StreamLog(
	serverID string,
	minLevel string,
	serverNames map[string]string,
	ctx context.Context,
	w http.ResponseWriter,
	flusher http.Flusher,
) error {
	filter, err := buildLogFilter(serverID, minLevel, serverNames)
	if err != nil {
		return err
	}

	logPath := SharedLogPath(e.dataDir)
	file, err := os.Open(logPath)
	if errors.Is(err, os.ErrNotExist) {
		return ErrLogNotFound
	}
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()

	initialLines := tailMatching(file, 50, 4<<20, filter.apply)
	for _, line := range initialLines {
		if _, wErr := fmt.Fprintf(w, "data: %s\n\n", line); wErr != nil {
			return wErr
		}
	}
	if _, wErr := fmt.Fprint(w, replayEndFrame); wErr != nil {
		return wErr
	}
	if wErr := streamguard.FlushSSE(w, flusher); wErr != nil {
		return wErr
	}

	offset, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		return nil
	}

	var reader lineReader
	buf := make([]byte, 64*1024)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	heartbeatTicker := time.NewTicker(e.sseHeartbeatInterval())
	defer heartbeatTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-heartbeatTicker.C:
			if wErr := streamguard.WriteSSEHeartbeat(w, flusher); wErr != nil {
				return wErr
			}
		case <-ticker.C:
			fi, err := os.Stat(logPath)
			if err != nil {
				continue
			}
			if fi.Size() < offset {
				newFile, err := os.Open(logPath)
				if err != nil {
					continue
				}
				_ = file.Close()
				file = newFile
				offset = 0
				reader.reset()
			}
			hasData := false
			for {
				n, readErr := file.ReadAt(buf, offset)
				offset += int64(n)
				for _, line := range reader.feed(buf[:n]) {
					if s, ok := filter.apply(line); ok {
						if _, wErr := fmt.Fprintf(w, "data: %s\n\n", s); wErr != nil {
							return wErr
						}
						hasData = true
					}
				}
				if readErr != nil || n < len(buf) {
					break
				}
			}
			if hasData {
				if wErr := streamguard.FlushSSE(w, flusher); wErr != nil {
					return wErr
				}
			}
		}
	}
}

func buildLogFilter(serverID, minLevel string, serverNames map[string]string) (lineFilter, error) {
	if serverID == AllServers {
		names := serverNames
		if names == nil {
			names = map[string]string{}
		}
		return newAllFilter(names), nil
	}
	if !validEntityID.MatchString(serverID) {
		return lineFilter{}, errors.New("invalid server id")
	}
	if minLevel == "" {
		minLevel = "info"
	}
	return newLineFilter(serverID, minLevel), nil
}
