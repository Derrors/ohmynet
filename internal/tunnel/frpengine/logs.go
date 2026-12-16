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
	writer    io.WriteCloser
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

func (s *engineLogSink) scrubLineLocked(p []byte) []byte {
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
	// 在同一写锁内完成关闭检查、凭据脱敏与底层写入，与 close() 严格互斥，防止关闭后重开文件句柄。
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	clean := s.scrubLineLocked(p)
	_, _ = s.writer.Write(clean)
}

func (s *engineLogSink) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	_ = s.writer.Close()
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

// LogEntry 描述带稳定文件偏移标识的单条 frpc 日志（用于 SSE id: 精确去重）。
type LogEntry struct {
	ID   string `json:"id"`
	Line string `json:"line"`
}

func tailMatchingEntries(file *os.File, n int, maxBytes int64, match func(string) (string, bool)) ([]LogEntry, int64, string) {
	fi, err := file.Stat()
	if err != nil || fi.Size() == 0 {
		return nil, 0, logFileIdentity(fi)
	}
	fileID := logFileIdentity(fi)

	const chunkSize = 64 * 1024
	end := fi.Size()
	pos := end
	var buf []byte
	var out []LogEntry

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
		seg := buf[cut:]
		segStart := pos + int64(cut)
		var matched []LogEntry
		for off := 0; off < len(seg); {
			nl := bytes.IndexByte(seg[off:], '\n')
			var rawLine []byte
			var lineEnd int64
			if nl >= 0 {
				rawLine = seg[off : off+nl]
				lineEnd = segStart + int64(off+nl+1)
				off += nl + 1
			} else {
				rawLine = seg[off:]
				lineEnd = segStart + int64(len(seg))
				off = len(seg)
			}
			if len(rawLine) == 0 && nl < 0 {
				break
			}
			if s, ok := match(string(rawLine)); ok {
				matched = append(matched, LogEntry{
					ID:   fmt.Sprintf("%s:%d", fileID, lineEnd),
					Line: s,
				})
			}
		}
		out = append(matched, out...)
		buf = buf[:cut]
	}

	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out, end, fileID
}

type offsetLine struct {
	endOffset int64
	text      string
}

type lineReader struct {
	partial      []byte
	partialStart int64
	hasStart     bool
}

func (r *lineReader) feedWithOffsets(data []byte, dataStart int64) []offsetLine {
	if len(data) == 0 {
		return nil
	}
	if !r.hasStart {
		r.partialStart = dataStart
		r.hasStart = true
	}
	r.partial = append(r.partial, data...)

	var out []offsetLine
	consumed := 0
	for {
		nl := bytes.IndexByte(r.partial[consumed:], '\n')
		if nl < 0 {
			break
		}
		lineBytes := r.partial[consumed : consumed+nl]
		endOff := r.partialStart + int64(consumed+nl+1)
		out = append(out, offsetLine{
			endOffset: endOff,
			text:      string(lineBytes),
		})
		consumed += nl + 1
	}
	if consumed > 0 {
		rem := r.partial[consumed:]
		r.partialStart += int64(consumed)
		if len(rem) == 0 {
			r.partial = nil
			r.hasStart = false
		} else {
			if len(rem) > maxLineReaderPartialBytes {
				rem = rem[:maxLineReaderPartialBytes]
			}
			r.partial = append([]byte(nil), rem...)
		}
		return out
	}

	// 限制无换行超长日志行的内存缓存上限，避免异常输入导致 SSE 读缓冲无界增长。
	if len(r.partial) > maxLineReaderPartialBytes {
		line := string(r.partial[:maxLineReaderPartialBytes])
		endOff := r.partialStart + int64(maxLineReaderPartialBytes)
		r.partial = nil
		r.hasStart = false
		return []offsetLine{{endOffset: endOff, text: line}}
	}
	return nil
}

func (r *lineReader) reset() {
	r.partial = nil
	r.partialStart = 0
	r.hasStart = false
}

// TailLogEntries 返回指定服务器（或 AllServers）的最近 maxLines 条带偏移标识的日志记录。
func (e *Engine) TailLogEntries(serverID, minLevel string, serverNames map[string]string, maxLines int) ([]LogEntry, error) {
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
		return []LogEntry{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	entries, _, _ := tailMatchingEntries(file, maxLines, 4<<20, filter.apply)
	if entries == nil {
		return []LogEntry{}, nil
	}
	return entries, nil
}

// TailLogs 返回指定服务器（或 AllServers）的最近 maxLines 行日志（供非 SSE 快捷读取）。
func (e *Engine) TailLogs(serverID, minLevel string, serverNames map[string]string, maxLines int) ([]string, error) {
	entries, err := e.TailLogEntries(serverID, minLevel, serverNames, maxLines)
	if err != nil {
		return nil, err
	}
	lines := make([]string, len(entries))
	for i, ent := range entries {
		lines[i] = ent.Line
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
// 每条日志帧均携带基于文件标识与结束字节偏移的 id:，先回放最近 50 行并发送 replay-end 事件，
// 之后每 500ms 增量追踪新日志与文件轮转，并定期发送 SSE 注释心跳保活直至 ctx 取消或对端写入失败。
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

	initialEntries, offset, curFileID := tailMatchingEntries(file, 50, 4<<20, filter.apply)
	for _, ent := range initialEntries {
		if _, wErr := fmt.Fprintf(w, "id: %s\ndata: %s\n\n", ent.ID, ent.Line); wErr != nil {
			return wErr
		}
	}
	if _, wErr := fmt.Fprint(w, replayEndFrame); wErr != nil {
		return wErr
	}
	if wErr := streamguard.FlushSSE(w, flusher); wErr != nil {
		return wErr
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
			newFileID := logFileIdentity(fi)
			if fi.Size() < offset || (curFileID != "" && newFileID != curFileID) {
				newFile, err := os.Open(logPath)
				if err != nil {
					continue
				}
				_ = file.Close()
				file = newFile
				if newFi, sErr := file.Stat(); sErr == nil {
					curFileID = logFileIdentity(newFi)
				} else {
					curFileID = newFileID
				}
				offset = 0
				reader.reset()
			}
			hasData := false
			for {
				readStart := offset
				n, readErr := file.ReadAt(buf, readStart)
				offset += int64(n)
				for _, ol := range reader.feedWithOffsets(buf[:n], readStart) {
					if s, ok := filter.apply(ol.text); ok {
						if _, wErr := fmt.Fprintf(w, "id: %s:%d\ndata: %s\n\n", curFileID, ol.endOffset, s); wErr != nil {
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
