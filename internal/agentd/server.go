package agentd

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"

	frpversion "github.com/fatedier/frp/pkg/util/version"
)

const (
	defaultAuthFailLimitPerMin = 20
	defaultProbeLimitPerMin    = 6 // §4.1：每个 token 每分钟最多 6 次探测请求
	defaultHandlerTimeout      = 15 * time.Second
)

// ServerConfig 配置 ohmynet-agent HTTPS 服务。
type ServerConfig struct {
	DataDir             string
	ListenAddr          string
	FRPSBindAddr        string
	Version             string
	AllowPrivateTargets bool
	Logger              *slog.Logger
	Now                 func() time.Time
	AuthFailLimitPerMin int
	ProbeLimitPerMin    int
	OwnIPsFn            func() []netip.Addr
	HasFamilyFn         func(ipv6 bool) bool
}

// Server 为 ohmynet-agent 的完整运行实例（HTTPS TLS 1.3 API + 内嵌 frps + 入站探测）。
type Server struct {
	cfg       ServerConfig
	store     *StateStore
	frps      *FRPSManager
	prober    *Prober
	logger    *slog.Logger
	now       func() time.Time
	startedAt time.Time

	authFailLimiter *slidingWindowLimiter
	probeLimiter    *slidingWindowLimiter

	httpServer *http.Server
	listener   net.Listener
	mu         sync.Mutex
	closed     bool

	initialPairCode string
}

// NewServer 初始化状态存储、内嵌 frps 管理器、探测器与 HTTPS TLS 1.3 路由器。
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if strings.TrimSpace(cfg.Version) == "" {
		cfg.Version = "dev"
	}
	if strings.TrimSpace(cfg.FRPSBindAddr) == "" {
		cfg.FRPSBindAddr = "0.0.0.0"
	}
	if cfg.AuthFailLimitPerMin <= 0 {
		cfg.AuthFailLimitPerMin = defaultAuthFailLimitPerMin
	}
	if cfg.ProbeLimitPerMin <= 0 {
		cfg.ProbeLimitPerMin = defaultProbeLimitPerMin
	}

	store, initialCode, err := OpenStateStore(cfg.DataDir, cfg.Now)
	if err != nil {
		return nil, err
	}
	if initialCode != "" {
		RegisterLogScrubSecret(initialCode)
	}

	frpsMgr := NewFRPSManager(store, cfg.FRPSBindAddr, cfg.Logger)
	prober := NewProber(ProberConfig{
		AllowPrivateTargets: cfg.AllowPrivateTargets,
		FRPS:                frpsMgr,
		Logger:              cfg.Logger,
		OwnIPsFn:            cfg.OwnIPsFn,
		HasFamilyFn:         cfg.HasFamilyFn,
	})

	s := &Server{
		cfg:             cfg,
		store:           store,
		frps:            frpsMgr,
		prober:          prober,
		logger:          cfg.Logger,
		now:             cfg.Now,
		startedAt:       cfg.Now().UTC(),
		authFailLimiter: newSlidingWindowLimiter(cfg.AuthFailLimitPerMin, time.Minute, cfg.Now),
		probeLimiter:    newSlidingWindowLimiter(cfg.ProbeLimitPerMin, time.Minute, cfg.Now),
		initialPairCode: initialCode,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST "+agentproto.PathPair, s.handlePair)
	mux.HandleFunc("GET "+agentproto.PathInfo, s.requireAuth(s.handleInfo))
	mux.HandleFunc("GET "+agentproto.PathFRPSConfig, s.requireAuth(s.handleGetFRPSConfig))
	mux.HandleFunc("PUT "+agentproto.PathFRPSConfig, s.requireAuth(s.handlePutFRPSConfig))
	mux.HandleFunc("GET "+agentproto.PathFRPSStatus, s.requireAuth(s.handleFRPSStatus))
	mux.HandleFunc("POST "+agentproto.PathProbe, s.requireAuth(s.handleProbe))
	mux.HandleFunc("POST "+agentproto.PathTokenRotate, s.requireAuth(s.handleTokenRotate))
	mux.HandleFunc("POST "+agentproto.PathTokenConfirm, s.handleTokenConfirm)
	mux.HandleFunc("POST "+agentproto.PathTokenRevoke, s.requireAuth(s.handleTokenRevoke))

	s.httpServer = &http.Server{
		Handler:           s.wrapCommon(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13, // §2.1：强制 TLS 1.3，不提供明文 HTTP
			Certificates: []tls.Certificate{store.APITLSCertificate()},
		},
	}
	return s, nil
}

// InitialPairCode 返回首次初始化生成的一次性配对码（若从已有状态文件启动则为空）。
func (s *Server) InitialPairCode() string {
	return s.initialPairCode
}

// Store 返回状态存储（供测试与诊断使用）。
func (s *Server) Store() *StateStore {
	return s.store
}

// FRPS 返回内嵌 frps 管理器。
func (s *Server) FRPS() *FRPSManager {
	return s.frps
}

// SPKIFingerprint 返回本 agent 的 SPKI SHA-256 公钥指纹。
func (s *Server) SPKIFingerprint() string {
	return s.store.SPKIFingerprint()
}

// Addr 返回实际监听地址（Start 后有效）。
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// Start 启动内嵌 frps（若已有配置）与仅 HTTPS TLS 1.3 的监听服务（非阻塞，后台运行）。
func (s *Server) Start() error {
	if s.cfg.AllowPrivateTargets {
		s.logger.Warn("SECURITY WARNING: --allow-private-probe-targets is ENABLED; for isolated test environments ONLY!")
	}
	if err := s.frps.StartIfConfigured(); err != nil {
		s.logger.Error("failed to start embedded frps from saved config", "error", ScrubLogText(err.Error()))
	}

	addr := strings.TrimSpace(s.cfg.ListenAddr)
	if addr == "" {
		addr = "0.0.0.0:9443"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.frps.Stop()
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	tlsLn := tls.NewListener(ln, s.httpServer.TLSConfig)

	s.mu.Lock()
	s.listener = tlsLn
	s.mu.Unlock()

	go func() {
		if err := s.httpServer.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("agent HTTPS server exited", "error", ScrubLogText(err.Error()))
		}
	}()
	return nil
}

// Close 优雅关闭 HTTPS 服务与内嵌 frps。
func (s *Server) Close(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	var err error
	if s.httpServer != nil {
		err = s.httpServer.Shutdown(ctx)
	}
	s.frps.Stop()
	return err
}

func (s *Server) wrapCommon(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, agentproto.MaxRequestBodyBytes)
		ctx, cancel := context.WithTimeout(r.Context(), defaultHandlerTimeout)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) requireAuth(next func(w http.ResponseWriter, r *http.Request, clientID string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		srcIP := clientIPFromRemoteAddr(r.RemoteAddr)
		if !s.authFailLimiter.PeekAllowed(srcIP) {
			writeJSON(w, http.StatusTooManyRequests, agentproto.ErrorResponse{
				Code:    "rate_limited",
				Message: "too many authentication failures",
			})
			return
		}
		tok := extractBearerToken(r.Header.Get("Authorization"))
		if tok != "" {
			RegisterLogScrubSecret(tok)
		}
		clientID, err := s.store.AuthenticateActive(tok)
		if err != nil {
			s.authFailLimiter.Record(srcIP)
			s.logger.Warn("agent auth failed", "remote_ip", srcIP, "path", r.URL.Path)
			writeJSON(w, http.StatusUnauthorized, agentproto.ErrorResponse{
				Code:    "unauthorized",
				Message: "invalid or missing bearer token",
			})
			return
		}
		next(w, r, clientID)
	}
}

func (s *Server) handlePair(w http.ResponseWriter, r *http.Request) {
	srcIP := clientIPFromRemoteAddr(r.RemoteAddr)
	if !s.authFailLimiter.PeekAllowed(srcIP) {
		writeJSON(w, http.StatusTooManyRequests, agentproto.ErrorResponse{
			Code:    "rate_limited",
			Message: "too many pairing attempts",
		})
		return
	}
	body, err := readStrictBody(r)
	if err != nil {
		writeBodyReadError(w, err)
		return
	}
	var req agentproto.PairRequest
	if err := agentproto.DecodeStrictJSON(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, agentproto.ErrorResponse{
			Code:    "invalid_request",
			Message: "invalid pairing request payload",
		})
		return
	}
	if req.PairCode != "" {
		RegisterLogScrubSecret(req.PairCode)
	}

	clientID, tok, err := s.store.Pair(req.PairCode, req.ClientName)
	if err != nil {
		s.authFailLimiter.Record(srcIP)
		s.logger.Warn("agent pairing rejected", "remote_ip", srcIP)
		writeJSON(w, http.StatusUnauthorized, agentproto.ErrorResponse{
			Code:    "invalid_pair_code",
			Message: ErrInvalidPairCode.Error(),
		})
		return
	}
	RegisterLogScrubSecret(tok)
	s.logger.Info("agent paired new control plane client", "client_id", clientID, "remote_ip", srcIP)
	writeJSON(w, http.StatusOK, agentproto.PairResponse{
		Token:     tok,
		ClientID:  clientID,
		AgentInfo: s.buildInfo(),
	})
}

func (s *Server) handleInfo(w http.ResponseWriter, _ *http.Request, _ string) {
	writeJSON(w, http.StatusOK, s.buildInfo())
}

func (s *Server) buildInfo() agentproto.InfoResponse {
	uptime := int64(s.now().UTC().Sub(s.startedAt).Seconds())
	if uptime < 0 {
		uptime = 0
	}
	return agentproto.InfoResponse{
		Version:                  s.cfg.Version,
		FRPVersion:               frpversion.Full(),
		UptimeSeconds:            uptime,
		SPKISHA256:               s.store.SPKIFingerprint(),
		FRPSCACertPEM:            s.store.FRPSCACertPEM(),
		FRPSServerName:           agentproto.FRPSInternalServerName,
		FRPSBindAddr:             s.frps.BindAddr(),
		PublicIPs:                s.prober.PublicIPs(),
		Capabilities:             []string{"frps_config", "frps_status", "probe_tcp", "probe_tls", "probe_nonce", "probe_frps_port", "token_rotate_v1"},
		AllowPrivateProbeTargets: s.cfg.AllowPrivateTargets,
	}
}

func (s *Server) handleGetFRPSConfig(w http.ResponseWriter, _ *http.Request, _ string) {
	configured, ver, cfg, token := s.store.SnapshotFRPS()
	w.Header().Set("ETag", `"`+ver+`"`)
	writeJSON(w, http.StatusOK, agentproto.GetFRPSConfigResponse{
		Version:      ver,
		Configured:   configured,
		Config:       cfg,
		AuthTokenSet: strings.TrimSpace(token) != "",
	})
}

func (s *Server) handlePutFRPSConfig(w http.ResponseWriter, r *http.Request, clientID string) {
	ifMatch := strings.Trim(strings.TrimSpace(r.Header.Get("If-Match")), `"`)
	if ifMatch == "" {
		writeJSON(w, http.StatusPreconditionRequired, agentproto.ErrorResponse{
			Code:    "missing_if_match",
			Message: "If-Match version header is required",
		})
		return
	}

	body, err := readStrictBody(r)
	if err != nil {
		writeBodyReadError(w, err)
		return
	}
	var req agentproto.PutFRPSConfigRequest
	if err := agentproto.DecodeStrictJSON(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, agentproto.ErrorResponse{
			Code:    "invalid_frps_config",
			Message: "frps config contains unknown or invalid fields",
		})
		return
	}
	if req.AuthToken != nil && *req.AuthToken != "" {
		RegisterLogScrubSecret(*req.AuthToken)
	}

	newVer, status, err := s.frps.ApplyConfig(ifMatch, req.Config, req.AuthToken)
	if err != nil {
		switch {
		case errors.Is(err, ErrVersionConflict):
			writeJSON(w, http.StatusPreconditionFailed, agentproto.ErrorResponse{
				Code:    "version_conflict",
				Message: "frps config version mismatch; refresh preview and retry",
			})
		case errors.Is(err, agentproto.ErrInvalidFRPSConfig):
			writeJSON(w, http.StatusBadRequest, agentproto.ErrorResponse{
				Code:    "invalid_frps_config",
				Message: ScrubLogText(err.Error()),
			})
		default:
			writeJSON(w, http.StatusInternalServerError, agentproto.ErrorResponse{
				Code:    "frps_apply_failed",
				Message: ScrubLogText(err.Error()),
			})
		}
		return
	}

	_, _, savedCfg, savedTok := s.store.SnapshotFRPS()
	s.logger.Info("applied new frps config", "client_id", clientID, "version", newVer, "bind_port", savedCfg.BindPort)
	w.Header().Set("ETag", `"`+newVer+`"`)
	writeJSON(w, http.StatusOK, agentproto.PutFRPSConfigResponse{
		Version:      newVer,
		Config:       savedCfg,
		AuthTokenSet: strings.TrimSpace(savedTok) != "",
		Status:       status,
	})
}

func (s *Server) handleFRPSStatus(w http.ResponseWriter, _ *http.Request, _ string) {
	writeJSON(w, http.StatusOK, s.frps.Status())
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request, clientID string) {
	if !s.probeLimiter.Allow(clientID) {
		writeJSON(w, http.StatusTooManyRequests, agentproto.ErrorResponse{
			Code:    "probe_rate_limited",
			Message: "probe rate limit exceeded (max 6 requests per minute)",
		})
		return
	}
	body, err := readStrictBody(r)
	if err != nil {
		writeBodyReadError(w, err)
		return
	}
	var req agentproto.ProbeRequest
	if err := agentproto.DecodeStrictJSON(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, agentproto.ErrorResponse{
			Code:    "invalid_probe_request",
			Message: "invalid probe request payload",
		})
		return
	}
	resp, err := s.prober.Probe(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, agentproto.ErrorResponse{
			Code:    "invalid_probe_request",
			Message: err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTokenRotate(w http.ResponseWriter, _ *http.Request, clientID string) {
	newTok, exp, err := s.store.RotateToken(clientID)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, agentproto.ErrorResponse{
			Code:    "unauthorized",
			Message: "failed to rotate token",
		})
		return
	}
	RegisterLogScrubSecret(newTok)
	s.logger.Info("issued pending rotated token", "client_id", clientID, "expires_at", exp.Format(time.RFC3339))
	writeJSON(w, http.StatusOK, agentproto.TokenRotateResponse{
		Token:     newTok,
		ExpiresAt: exp.Format(time.RFC3339),
	})
}

// handleTokenConfirm 必须使用待确认的新 token 进行 Bearer 认证（Q4 #3）。
func (s *Server) handleTokenConfirm(w http.ResponseWriter, r *http.Request) {
	srcIP := clientIPFromRemoteAddr(r.RemoteAddr)
	if !s.authFailLimiter.PeekAllowed(srcIP) {
		writeJSON(w, http.StatusTooManyRequests, agentproto.ErrorResponse{
			Code:    "rate_limited",
			Message: "too many authentication failures",
		})
		return
	}
	tok := extractBearerToken(r.Header.Get("Authorization"))
	if tok != "" {
		RegisterLogScrubSecret(tok)
	}
	clientID, err := s.store.ConfirmToken(tok)
	if err != nil {
		s.authFailLimiter.Record(srcIP)
		s.logger.Warn("agent token confirm failed", "remote_ip", srcIP)
		writeJSON(w, http.StatusUnauthorized, agentproto.ErrorResponse{
			Code:    "invalid_pending_token",
			Message: ErrInvalidPendingToken.Error(),
		})
		return
	}
	s.logger.Info("confirmed rotated token; previous token revoked", "client_id", clientID)
	writeJSON(w, http.StatusOK, agentproto.TokenConfirmResponse{Confirmed: true})
}

func (s *Server) handleTokenRevoke(w http.ResponseWriter, _ *http.Request, clientID string) {
	if err := s.store.RevokeClient(clientID); err != nil {
		writeJSON(w, http.StatusUnauthorized, agentproto.ErrorResponse{
			Code:    "unauthorized",
			Message: "failed to revoke token",
		})
		return
	}
	s.logger.Info("revoked paired client token", "client_id", clientID)
	writeJSON(w, http.StatusOK, agentproto.TokenRevokeResponse{Revoked: true})
}

func readStrictBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, errors.New("empty body")
	}
	return io.ReadAll(r.Body)
}

func writeBodyReadError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeJSON(w, http.StatusRequestEntityTooLarge, agentproto.ErrorResponse{
			Code:    "payload_too_large",
			Message: "request body exceeds 64 KiB limit",
		})
		return
	}
	writeJSON(w, http.StatusBadRequest, agentproto.ErrorResponse{
		Code:    "invalid_request",
		Message: "failed to read request body",
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func extractBearerToken(header string) string {
	h := strings.TrimSpace(header)
	if len(h) < 7 || !strings.EqualFold(h[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(h[7:])
}

func clientIPFromRemoteAddr(remote string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remote))
	if err != nil {
		return strings.TrimSpace(remote)
	}
	return host
}

type slidingWindowLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	now    func() time.Time
	events map[string][]time.Time
}

func newSlidingWindowLimiter(limit int, window time.Duration, now func() time.Time) *slidingWindowLimiter {
	if now == nil {
		now = time.Now
	}
	return &slidingWindowLimiter{
		limit:  limit,
		window: window,
		now:    now,
		events: make(map[string][]time.Time),
	}
}

func (l *slidingWindowLimiter) pruneLocked(key string, cutoff time.Time) []time.Time {
	ts := l.events[key]
	keep := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(l.events, key)
		return nil
	}
	l.events[key] = keep
	return keep
}

func (l *slidingWindowLimiter) PeekAllowed(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := l.now().Add(-l.window)
	keep := l.pruneLocked(key, cutoff)
	return len(keep) < l.limit
}

func (l *slidingWindowLimiter) Record(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	keep := l.pruneLocked(key, now.Add(-l.window))
	l.events[key] = append(keep, now)
}

func (l *slidingWindowLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	keep := l.pruneLocked(key, now.Add(-l.window))
	if len(keep) >= l.limit {
		return false
	}
	l.events[key] = append(keep, now)
	return true
}
