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
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"

	frpversion "github.com/fatedier/frp/pkg/util/version"
)

const (
	defaultAuthFailLimitPerMin = 20
	defaultAuthFailMaxKeys     = 4096 // 认证失败限速表上限
	defaultProbeLimitPerMin    = 6    // 每个 token 每分钟最多 6 次探测请求
	defaultHandlerTimeout      = 15 * time.Second
)

// ServerConfig 配置 ohmynet-agent HTTPS 服务。
type ServerConfig struct {
	DataDir             string
	ListenAddr          string
	FRPSBindAddr        string
	Version             string
	AllowPrivateTargets bool
	SelfAddrs           []netip.Addr // 通过 --self-addr 声明的宿主机自身地址
	InContainerFn       func() bool  // 检测是否运行在容器内（可测试注入）
	MaxProbeConcurrency int          // 并发探测上限（默认 8）
	Logger              *slog.Logger
	Now                 func() time.Time
	AuthFailLimitPerMin int
	AuthFailMaxKeys     int
	ProbeLimitPerMin    int
	OwnIPsFn            func() []netip.Addr  // 可注入本机地址枚举函数（为空时枚举宿主网卡，测试应注入静态实现）
	HasFamilyFn         func(ipv6 bool) bool // 可注入出网地址族探测函数（为空时枚举宿主网卡，测试应注入静态实现）
	Store               *StateStore          // 可选：复用外部已打开的 StateStore；为空时按 DataDir 自动打开
	FRPS                *FRPSManager         // 可选：复用外部创建的 FRPSManager；为空时自动创建
}

// Server 为 ohmynet-agent 的完整运行实例（HTTPS TLS 1.3 API + 内嵌 frps + 入站探测）。
type Server struct {
	cfg           ServerConfig
	store         *StateStore
	frps          *FRPSManager
	prober        *Prober
	logger        *slog.Logger
	now           func() time.Time
	inContainerFn func() bool
	startedAt     time.Time

	authFailLimiter *slidingWindowLimiter
	probeLimiter    *slidingWindowLimiter

	httpServer *http.Server
	listener   net.Listener
	mu         sync.Mutex
	closed     bool

	initialPairCode string

	// 仅追踪本进程签发/确认过的客户端凭据，换发或吊销后及时移出擦除列表。
	scrubTrackMu         sync.Mutex
	activeTokenByClient  map[string]string
	pendingTokenByClient map[string]string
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
	if cfg.AuthFailMaxKeys <= 0 {
		cfg.AuthFailMaxKeys = defaultAuthFailMaxKeys
	}
	if cfg.ProbeLimitPerMin <= 0 {
		cfg.ProbeLimitPerMin = defaultProbeLimitPerMin
	}
	inContainerFn := cfg.InContainerFn
	if inContainerFn == nil {
		inContainerFn = defaultInContainer
	}

	var store *StateStore
	var initialCode string
	frpsMgr := cfg.FRPS
	if frpsMgr != nil {
		if frpsMgr.store == nil {
			return nil, errors.New("agentd: ServerConfig.FRPS has nil StateStore")
		}
		if cfg.Store != nil && cfg.Store != frpsMgr.store {
			return nil, errors.New("agentd: ServerConfig.Store and ServerConfig.FRPS must share the same StateStore")
		}
		store = frpsMgr.store
	} else if cfg.Store != nil {
		store = cfg.Store
		frpsMgr = NewFRPSManager(store, cfg.FRPSBindAddr, cfg.Logger)
	} else {
		var err error
		store, initialCode, err = OpenStateStore(cfg.DataDir, cfg.Now)
		if err != nil {
			return nil, err
		}
		if initialCode != "" {
			RegisterLogScrubSecret(initialCode)
		}
		frpsMgr = NewFRPSManager(store, cfg.FRPSBindAddr, cfg.Logger)
	}
	prober := NewProber(ProberConfig{
		AllowPrivateTargets: cfg.AllowPrivateTargets,
		FRPS:                frpsMgr,
		Logger:              cfg.Logger,
		SelfAddrs:           cfg.SelfAddrs,
		MaxConcurrency:      cfg.MaxProbeConcurrency,
		OwnIPsFn:            cfg.OwnIPsFn,
		HasFamilyFn:         cfg.HasFamilyFn,
	})

	s := &Server{
		cfg:                  cfg,
		store:                store,
		frps:                 frpsMgr,
		prober:               prober,
		logger:               cfg.Logger,
		now:                  cfg.Now,
		inContainerFn:        inContainerFn,
		startedAt:            cfg.Now().UTC(),
		authFailLimiter:      newSlidingWindowLimiter(cfg.AuthFailLimitPerMin, time.Minute, cfg.AuthFailMaxKeys, cfg.Now),
		probeLimiter:         newSlidingWindowLimiter(cfg.ProbeLimitPerMin, time.Minute, defaultAuthFailMaxKeys, cfg.Now),
		initialPairCode:      initialCode,
		activeTokenByClient:  make(map[string]string),
		pendingTokenByClient: make(map[string]string),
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
			MinVersion:   tls.VersionTLS13, // 强制 TLS 1.3，不提供明文 HTTP
			Certificates: []tls.Certificate{store.APITLSCertificate()},
		},
	}
	return s, nil
}

// InitialPairCode 返回首次初始化生成的一次性配对码（若从已有状态文件启动则为空）。
func (s *Server) InitialPairCode() string {
	return s.initialPairCode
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

// InContainer 返回 agent 当前是否运行在容器环境中。
func (s *Server) InContainer() bool {
	return s.inContainerFn()
}

// SelfAddrConfigured 返回是否通过 --self-addr 配置了自身地址。
func (s *Server) SelfAddrConfigured() bool {
	return len(s.cfg.SelfAddrs) > 0
}

// Start 启动内嵌 frps（若已有配置）与仅 HTTPS TLS 1.3 的监听服务（非阻塞，后台运行）。
func (s *Server) Start() error {
	if s.cfg.AllowPrivateTargets {
		s.logger.Warn("SECURITY WARNING: --allow-private-probe-targets is ENABLED; for isolated test environments ONLY!")
	}
	if s.inContainerFn() && len(s.cfg.SelfAddrs) == 0 {
		s.logger.Warn("SECURITY WARNING: running inside a container without --self-addr; host public IPs cannot be excluded from probe targets. Pass --self-addr <VPS_PUBLIC_IP>.")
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
		if err != nil {
			_ = s.httpServer.Close()
		}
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
		// 先校验 token；持有有效 token 的请求不受认证失败限速影响（避免共享 NAT/docker-proxy 下被攻击者连带锁死）。
		// 绝不在校验前把未认证请求头加入 logScrubWords。
		tok := extractBearerToken(r.Header.Get("Authorization"))
		clientID, err := s.store.AuthenticateActive(tok)
		if err != nil {
			srcIP := clientIPFromRemoteAddr(r.RemoteAddr)
			rateKey := rateLimitIPKey(srcIP)
			if !s.authFailLimiter.Allow(rateKey) {
				writeJSON(w, http.StatusTooManyRequests, agentproto.ErrorResponse{
					Code:    "rate_limited",
					Message: "too many authentication failures",
				})
				return
			}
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
	rateKey := rateLimitIPKey(srcIP)
	// 先按来源 IP（IPv6 按 /64）检查限流再校验配对码，超限直接返回 429 且不消耗或校验配对码。
	if !s.authFailLimiter.Allow(rateKey) {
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
	// 绝不在校验前登记请求提交的 pair_code；只有 agent 自己签发的 token 才进入擦除列表。
	clientID, tok, err := s.store.Pair(req.PairCode, req.ClientName)
	if err != nil {
		s.logger.Warn("agent pairing rejected", "remote_ip", srcIP)
		writeJSON(w, http.StatusUnauthorized, agentproto.ErrorResponse{
			Code:    "invalid_pair_code",
			Message: ErrInvalidPairCode.Error(),
		})
		return
	}
	// 配对成功归还本次预占的失败限流槽位，避免合法配对占用错误限额。
	s.authFailLimiter.RefundLast(rateKey)
	// 配对成功：作废初始配对码擦除条目并登记新签发的长期 token。
	s.scrubTrackMu.Lock()
	if s.initialPairCode != "" {
		UnregisterLogScrubSecret(s.initialPairCode)
		s.initialPairCode = ""
	}
	s.activeTokenByClient[clientID] = tok
	RegisterLogScrubSecret(tok)
	s.scrubTrackMu.Unlock()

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
		SelfAddrConfigured:       len(s.cfg.SelfAddrs) > 0,
		InContainer:              s.inContainerFn(),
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
			s.logger.Error("failed to apply frps config", "client_id", clientID, "error", ScrubLogText(err.Error()))
			writeJSON(w, http.StatusInternalServerError, agentproto.ErrorResponse{
				Code:    "frps_apply_failed",
				Message: "failed to apply frps configuration",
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
		if errors.Is(err, ErrUnauthorized) {
			writeJSON(w, http.StatusUnauthorized, agentproto.ErrorResponse{
				Code:    "unauthorized",
				Message: "failed to rotate token",
			})
			return
		}
		s.logger.Error("failed to persist rotated token", "client_id", clientID, "error", ScrubLogText(err.Error()))
		writeJSON(w, http.StatusInternalServerError, agentproto.ErrorResponse{
			Code:    "internal_error",
			Message: "failed to persist rotated token",
		})
		return
	}
	s.scrubTrackMu.Lock()
	if oldPend := s.pendingTokenByClient[clientID]; oldPend != "" && oldPend != newTok {
		UnregisterLogScrubSecret(oldPend)
	}
	s.pendingTokenByClient[clientID] = newTok
	RegisterLogScrubSecret(newTok)
	s.scrubTrackMu.Unlock()

	s.logger.Info("issued pending rotated token", "client_id", clientID, "expires_at", exp.Format(time.RFC3339))
	writeJSON(w, http.StatusOK, agentproto.TokenRotateResponse{
		Token:     newTok,
		ExpiresAt: exp.Format(time.RFC3339),
	})
}

// handleTokenConfirm 必须使用待确认的新 token 进行 Bearer 认证。
func (s *Server) handleTokenConfirm(w http.ResponseWriter, r *http.Request) {
	// 先校验 pending token，不在校验前登记擦除列表，也不让失败限速误伤有效待确认 token。
	tok := extractBearerToken(r.Header.Get("Authorization"))
	clientID, err := s.store.ConfirmToken(tok)
	if err != nil {
		if errors.Is(err, ErrInvalidPendingToken) {
			srcIP := clientIPFromRemoteAddr(r.RemoteAddr)
			rateKey := rateLimitIPKey(srcIP)
			if !s.authFailLimiter.Allow(rateKey) {
				writeJSON(w, http.StatusTooManyRequests, agentproto.ErrorResponse{
					Code:    "rate_limited",
					Message: "too many authentication failures",
				})
				return
			}
			s.logger.Warn("agent token confirm failed", "remote_ip", srcIP)
			writeJSON(w, http.StatusUnauthorized, agentproto.ErrorResponse{
				Code:    "invalid_pending_token",
				Message: ErrInvalidPendingToken.Error(),
			})
			return
		}
		// 写盘失败等内部错误返回 500，绝不映射为 invalid_pending_token，防止控制面误删待确认密钥。
		s.logger.Error("agent token confirm internal error", "error", ScrubLogText(err.Error()))
		writeJSON(w, http.StatusInternalServerError, agentproto.ErrorResponse{
			Code:    "internal_error",
			Message: "failed to persist token confirmation",
		})
		return
	}

	// 确认成功后移除旧活跃 token 并保留新活跃 token。
	s.scrubTrackMu.Lock()
	if oldActive := s.activeTokenByClient[clientID]; oldActive != "" && oldActive != tok {
		UnregisterLogScrubSecret(oldActive)
	}
	delete(s.pendingTokenByClient, clientID)
	s.activeTokenByClient[clientID] = tok
	RegisterLogScrubSecret(tok)
	s.scrubTrackMu.Unlock()

	s.logger.Info("confirmed rotated token; previous token revoked", "client_id", clientID)
	writeJSON(w, http.StatusOK, agentproto.TokenConfirmResponse{Confirmed: true})
}

func (s *Server) handleTokenRevoke(w http.ResponseWriter, _ *http.Request, clientID string) {
	if err := s.store.RevokeClient(clientID); err != nil {
		if errors.Is(err, ErrUnauthorized) {
			writeJSON(w, http.StatusUnauthorized, agentproto.ErrorResponse{
				Code:    "unauthorized",
				Message: "failed to revoke token",
			})
			return
		}
		s.logger.Error("failed to persist token revocation", "client_id", clientID, "error", ScrubLogText(err.Error()))
		writeJSON(w, http.StatusInternalServerError, agentproto.ErrorResponse{
			Code:    "internal_error",
			Message: "failed to persist token revocation",
		})
		return
	}
	// 吊销后从擦除列表中移除该客户端的活跃与待确认 token。
	s.scrubTrackMu.Lock()
	if oldActive := s.activeTokenByClient[clientID]; oldActive != "" {
		UnregisterLogScrubSecret(oldActive)
		delete(s.activeTokenByClient, clientID)
	}
	if oldPend := s.pendingTokenByClient[clientID]; oldPend != "" {
		UnregisterLogScrubSecret(oldPend)
		delete(s.pendingTokenByClient, clientID)
	}
	s.scrubTrackMu.Unlock()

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

// rateLimitIPKey 对来源 IP 归一化：IPv6 按 /64 前缀聚合，防止通过切换子网内地址绕过限速或撑爆内存。
func rateLimitIPKey(rawIP string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return strings.TrimSpace(rawIP)
	}
	clean := addr.Unmap().WithZone("")
	if clean.Is6() {
		return netip.PrefixFrom(clean, 64).Masked().String()
	}
	return clean.String()
}

// defaultInContainer 检测进程是否运行在容器环境中。
func defaultInContainer() bool {
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	raw, err := os.ReadFile("/proc/1/cgroup")
	if err != nil {
		return false
	}
	lower := strings.ToLower(string(raw))
	for _, kw := range []string{"docker", "containerd", "kubepods", "podman", "lxc"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

type slidingWindowLimiter struct {
	mu        sync.Mutex
	limit     int
	window    time.Duration
	maxKeys   int
	now       func() time.Time
	lastSweep time.Time
	events    map[string][]time.Time
}

func newSlidingWindowLimiter(limit int, window time.Duration, maxKeys int, now func() time.Time) *slidingWindowLimiter {
	if now == nil {
		now = time.Now
	}
	if maxKeys <= 0 {
		maxKeys = defaultAuthFailMaxKeys
	}
	return &slidingWindowLimiter{
		limit:     limit,
		window:    window,
		maxKeys:   maxKeys,
		now:       now,
		lastSweep: now(),
		events:    make(map[string][]time.Time),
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

// sweepLocked 定期清理全部已过期键；若仍超过 maxKeys 上限，则淘汰最久未活跃的键。
func (l *slidingWindowLimiter) sweepLocked(now time.Time, cutoff time.Time, needRoomFor string) {
	if now.Sub(l.lastSweep) >= l.window || len(l.events) >= l.maxKeys {
		for k := range l.events {
			l.pruneLocked(k, cutoff)
		}
		l.lastSweep = now
	}
	if _, exists := l.events[needRoomFor]; exists {
		return
	}
	for len(l.events) >= l.maxKeys {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, ts := range l.events {
			if len(ts) == 0 {
				oldestKey = k
				break
			}
			last := ts[len(ts)-1]
			if first || last.Before(oldestTime) {
				first = false
				oldestKey = k
				oldestTime = last
			}
		}
		if oldestKey == "" {
			break
		}
		delete(l.events, oldestKey)
	}
}

func (l *slidingWindowLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cutoff := now.Add(-l.window)
	l.sweepLocked(now, cutoff, key)
	keep := l.pruneLocked(key, cutoff)
	if len(keep) >= l.limit {
		return false
	}
	l.events[key] = append(keep, now)
	return true
}

func (l *slidingWindowLimiter) RefundLast(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ts := l.events[key]
	if len(ts) == 0 {
		return
	}
	if len(ts) == 1 {
		delete(l.events, key)
		return
	}
	l.events[key] = ts[:len(ts)-1]
}
