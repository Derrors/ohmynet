// Package agentd 实现运行在 VPS 端的独立 ohmynet-agent 守护进程（零 PocketBase 依赖）：
// - 单文件原子持久化状态（0600，目录 0700）与跨进程文件锁；
// - TLS 1.3 + SPKI 自签身份证书 + 独立的 frps ECDSA P-256 自签 CA/服务端证书（Q1）；
// - 一次性配对码（≥128 位随机、15 分钟有效、连续失败 5 次作废）与两阶段 token 换发/吊销（Q4）；
// - 内嵌 frps v0.71.1 生命周期管理、自动回滚、日志凭据擦除与 mem 统计 + 工厂代次端口表（Q2）；
// - 入站可达性探测（tcp / tls / nonce / frps_port）与防扫描/SSRF 目标过滤与限速（§4.1）。
package agentd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
)

const (
	StateFileName     = "state.json"
	stateLockFileName = ".state.lock"
	frpsCertFileName  = "frps-tls.crt"
	frpsKeyFileName   = "frps-tls.key"

	PairCodeTTL          = 15 * time.Minute
	PairCodeMaxFailures  = 5
	PendingTokenTTL      = 10 * time.Minute // Q4 #3
	certValidityDuration = 10 * 365 * 24 * time.Hour
)

var (
	// ErrCorruptState 表示状态文件损坏或校验失败，拒绝启动且绝不静默重置（§2.2）。
	ErrCorruptState = errors.New("agent state file is corrupt")
	// ErrInvalidPairCode 为配对码错误、过期、已用或达上限时的统一错误（§3 #3）。
	ErrInvalidPairCode = errors.New("invalid or expired pairing code")
	// ErrUnauthorized 表示缺少或无效的 bearer token。
	ErrUnauthorized = errors.New("unauthorized")
	// ErrInvalidPendingToken 表示待确认 token 无效或已超时。
	ErrInvalidPendingToken = errors.New("pending token is invalid or expired")
	// ErrVersionConflict 表示 PUT /v1/frps/config 的 If-Match 版本冲突。
	ErrVersionConflict = errors.New("frps config version mismatch")
)

// PairCodeState 持久化当前配对码的 SHA-256 哈希、过期时间与失败次数。
type PairCodeState struct {
	HashSHA256     string    `json:"hash_sha256,omitempty"`
	ExpiresAt      time.Time `json:"expires_at,omitempty"`
	FailedAttempts int       `json:"failed_attempts,omitempty"`
	Used           bool      `json:"used,omitempty"`
}

// PairedClient 持久化单个已配对控制端的 token 哈希与可选待确认新 token 哈希（Q4 #3）。
type PairedClient struct {
	ID               string    `json:"id"`
	Name             string    `json:"name,omitempty"`
	TokenHash        string    `json:"token_hash"`
	PendingTokenHash string    `json:"pending_token_hash,omitempty"`
	PendingExpiresAt time.Time `json:"pending_expires_at,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	RotatedAt        time.Time `json:"rotated_at,omitempty"`
}

// PersistedState 为单文件原子持久化的完整 agent 状态（0600）。
type PersistedState struct {
	SchemaVersion  int                   `json:"schema_version"`
	APITLSCertPEM  string                `json:"api_tls_cert_pem"`
	APITLSKeyPEM   string                `json:"api_tls_key_pem"`
	FRPSTLSCA      string                `json:"frps_tls_cert_pem"`
	FRPSTLSKey     string                `json:"frps_tls_key_pem"`
	PairCode       PairCodeState         `json:"pair_code"`
	Clients        []PairedClient        `json:"clients"`
	FRPSConfigured bool                  `json:"frps_configured"`
	FRPSVersion    uint64                `json:"frps_version"`
	FRPSConfig     agentproto.FRPSConfig `json:"frps_config"`
	FRPSAuthToken  string                `json:"frps_auth_token,omitempty"`
}

// StateStore 管理 agent 状态文件的加载、跨进程 flock 同步与原子写入。
type StateStore struct {
	dataDir string
	now     func() time.Time

	mu             sync.Mutex
	state          PersistedState
	apiCert        tls.Certificate
	spkiFP         string
	inMemPairFails map[string]int // S6: 写盘失败时仍在内存中保留当前配对码的失败计数
}

func clonePersistedState(st PersistedState) PersistedState {
	out := st
	if len(st.Clients) > 0 {
		out.Clients = append([]PairedClient(nil), st.Clients...)
	}
	if len(st.FRPSConfig.AllowPorts) > 0 {
		out.FRPSConfig.AllowPorts = append([]agentproto.PortRange(nil), st.FRPSConfig.AllowPorts...)
	}
	if st.FRPSConfig.TLSForce != nil {
		v := *st.FRPSConfig.TLSForce
		out.FRPSConfig.TLSForce = &v
	}
	return out
}

// OpenStateStore 打开或初始化数据目录（0700）与状态文件（0600）。
// 若状态文件已存在但损坏，直接返回 ErrCorruptState 拒绝启动（绝不静默重置）。
// 返回值 initialPairCode 仅在首次初始化生成新状态时非空。
func OpenStateStore(dataDir string, nowFn func() time.Time) (*StateStore, string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, "", errors.New("agent data directory is required")
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, "", fmt.Errorf("create data dir: %w", err)
	}
	_ = os.Chmod(dataDir, 0o700)

	store := &StateStore{
		dataDir:        dataDir,
		now:            nowFn,
		inMemPairFails: make(map[string]int),
	}

	var initialCode string
	err := store.withFileLock(func() error {
		statePath := filepath.Join(dataDir, StateFileName)
		raw, readErr := os.ReadFile(statePath)
		if readErr != nil {
			if !errors.Is(readErr, os.ErrNotExist) {
				return fmt.Errorf("read state file: %w", readErr)
			}
			// 首次启动：生成两套完全隔离的 ECDSA P-256 密钥与证书，以及首个一次性配对码。
			apiCertPEM, apiKeyPEM, err := generateSelfSignedECDSACert("ohmynet-agent", nil, false, nowFn())
			if err != nil {
				return fmt.Errorf("generate agent API TLS keypair: %w", err)
			}
			frpsCertPEM, frpsKeyPEM, err := generateSelfSignedECDSACert("ohmynet-frps-ca", []string{agentproto.FRPSInternalServerName}, true, nowFn())
			if err != nil {
				return fmt.Errorf("generate frps TLS keypair: %w", err)
			}
			code, codeHash, err := generatePairCode()
			if err != nil {
				return fmt.Errorf("generate initial pair code: %w", err)
			}
			initialCode = code
			st := PersistedState{
				SchemaVersion: 1,
				APITLSCertPEM: apiCertPEM,
				APITLSKeyPEM:  apiKeyPEM,
				FRPSTLSCA:     frpsCertPEM,
				FRPSTLSKey:    frpsKeyPEM,
				PairCode: PairCodeState{
					HashSHA256: codeHash,
					ExpiresAt:  nowFn().UTC().Add(PairCodeTTL),
				},
				Clients:    []PairedClient{},
				FRPSConfig: agentproto.DefaultFRPSConfig(),
			}
			if err := store.loadAndVerifyTLS(&st); err != nil {
				return err
			}
			if err := store.writeFRPSCertFilesLocked(&st); err != nil {
				return err
			}
			if err := atomicWriteFile(statePath, st); err != nil {
				return err
			}
			store.state = st
			return nil
		}

		// 状态文件已存在：严格解析校验，损坏时立即失败。
		st, err := parseAndValidateState(raw)
		if err != nil {
			return err
		}
		if err := store.loadAndVerifyTLS(&st); err != nil {
			return fmt.Errorf("%w: %v", ErrCorruptState, err)
		}
		if err := store.writeFRPSCertFilesLocked(&st); err != nil {
			return err
		}
		store.state = st
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return store, initialCode, nil
}

// GenerateNewPairCode 在已有状态文件上生成新的一次性配对码（旧码立即作废），供 `ohmynet-agent pair-code` 子命令调用。
func GenerateNewPairCode(dataDir string, nowFn func() time.Time) (spkiFP string, pairCode string, expiresAt time.Time, err error) {
	store, _, err := OpenStateStore(dataDir, nowFn)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return store.IssuePairCode()
}

// IssuePairCode 原子刷新一次性配对码（旧码立即作废）。
func (s *StateStore) IssuePairCode() (spkiFP string, pairCode string, expiresAt time.Time, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	err = s.withFileLock(func() error {
		if err := s.reloadFromDiskLocked(); err != nil {
			return err
		}
		code, codeHash, genErr := generatePairCode()
		if genErr != nil {
			return genErr
		}
		prev := clonePersistedState(s.state)
		exp := s.now().UTC().Add(PairCodeTTL)
		s.state.PairCode = PairCodeState{
			HashSHA256:     codeHash,
			ExpiresAt:      exp,
			FailedAttempts: 0,
			Used:           false,
		}
		if err := atomicWriteFile(s.statePath(), s.state); err != nil {
			s.state = prev
			return err
		}
		s.inMemPairFails = make(map[string]int)
		spkiFP = s.spkiFP
		pairCode = code
		expiresAt = exp
		return nil
	})
	return
}

// SPKIFingerprint 返回 agent API 证书的规范 SPKI SHA-256 指纹。
func (s *StateStore) SPKIFingerprint() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.spkiFP
}

// APITLSCertificate 返回 agent HTTPS 服务端使用的 tls.Certificate。
func (s *StateStore) APITLSCertificate() tls.Certificate {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.apiCert
}

// FRPSCACertPEM 返回专供内嵌 frps 使用的公开自签 CA/服务端证书 PEM（只含 CERTIFICATE 块，Q1 #2）。
func (s *StateStore) FRPSCACertPEM() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.FRPSTLSCA
}

// FRPSTLSPaths 返回落盘于数据目录的 frps TLS 证书与私钥路径（0600）。
func (s *StateStore) FRPSTLSPaths() (certPath, keyPath string) {
	return filepath.Join(s.dataDir, frpsCertFileName), filepath.Join(s.dataDir, frpsKeyFileName)
}

// SnapshotFRPS 返回当前持久化的 frps 配置、是否已配置、版本号与 token。
func (s *StateStore) SnapshotFRPS() (configured bool, version string, cfg agentproto.FRPSConfig, token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.FRPSConfigured, strconv.FormatUint(s.state.FRPSVersion, 10), s.state.FRPSConfig, s.state.FRPSAuthToken
}

// Pair 使用一次性配对码换取 32 字节长期随机 token（§3 #1-#3）。
// 无论配对码错误、过期、已用或已达 5 次上限，均返回统一错误 ErrInvalidPairCode。
func (s *StateStore) Pair(rawCode, clientName string) (clientID string, rawToken string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	err = s.withFileLock(func() error {
		// 重新加载磁盘状态，确保运行中通过 `ohmynet-agent pair-code` 生成的新配对码立即生效。
		if err := s.reloadFromDiskLocked(); err != nil {
			return err
		}
		pc := &s.state.PairCode
		now := s.now().UTC()
		if pc.HashSHA256 == "" || pc.Used || pc.FailedAttempts >= PairCodeMaxFailures || now.After(pc.ExpiresAt) {
			return ErrInvalidPairCode
		}
		origHash := pc.HashSHA256
		recordFailure := func() error {
			pc.FailedAttempts++
			if s.inMemPairFails == nil {
				s.inMemPairFails = make(map[string]int)
			}
			s.inMemPairFails[origHash] = pc.FailedAttempts
			if pc.FailedAttempts >= PairCodeMaxFailures {
				pc.Used = true
				pc.HashSHA256 = ""
			}
			_ = atomicWriteFile(s.statePath(), s.state)
			return ErrInvalidPairCode
		}
		norm := normalizePairCode(rawCode)
		if norm == "" {
			return recordFailure()
		}
		gotHash := hashSecretHex(norm)
		if subtle.ConstantTimeCompare([]byte(pc.HashSHA256), []byte(gotHash)) != 1 {
			return recordFailure()
		}

		// 配对码校验成功：立即一次性作废，生成 32 字节随机 token 并只保存 SHA-256 哈希。
		tok, tokHash, genErr := generateBearerToken()
		if genErr != nil {
			return genErr
		}
		cid, cidErr := randomHex(8)
		if cidErr != nil {
			return cidErr
		}
		prev := clonePersistedState(s.state)
		pc.Used = true
		pc.HashSHA256 = ""
		pc.FailedAttempts = 0

		s.state.Clients = append(s.state.Clients, PairedClient{
			ID:        cid,
			Name:      strings.TrimSpace(clientName),
			TokenHash: tokHash,
			CreatedAt: now,
		})
		if err := atomicWriteFile(s.statePath(), s.state); err != nil {
			s.state = prev
			return err
		}
		delete(s.inMemPairFails, origHash)
		clientID = cid
		rawToken = tok
		return nil
	})
	return
}

// AuthenticateActive 校验活跃 bearer token（常量时间哈希比对），返回匹配的 clientID。
func (s *StateStore) AuthenticateActive(rawToken string) (string, error) {
	trimmed := strings.TrimSpace(rawToken)
	if trimmed == "" {
		return "", ErrUnauthorized
	}
	wantHash := hashSecretHex(trimmed)

	s.mu.Lock()
	defer s.mu.Unlock()
	matchedID := ""
	for _, c := range s.state.Clients {
		if c.TokenHash != "" && subtle.ConstantTimeCompare([]byte(c.TokenHash), []byte(wantHash)) == 1 {
			matchedID = c.ID
		}
	}
	if matchedID == "" {
		return "", ErrUnauthorized
	}
	return matchedID, nil
}

// RotateToken 为指定客户端生成一个待确认的新 token（Q4 #3：同时仅允许一个、10 分钟有效，旧 token 仍有效）。
func (s *StateStore) RotateToken(clientID string) (newToken string, expiresAt time.Time, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	err = s.withFileLock(func() error {
		if err := s.reloadFromDiskLocked(); err != nil {
			return err
		}
		idx := -1
		for i := range s.state.Clients {
			if s.state.Clients[i].ID == clientID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return ErrUnauthorized
		}
		tok, tokHash, genErr := generateBearerToken()
		if genErr != nil {
			return genErr
		}
		prev := clonePersistedState(s.state)
		exp := s.now().UTC().Add(PendingTokenTTL)
		s.state.Clients[idx].PendingTokenHash = tokHash
		s.state.Clients[idx].PendingExpiresAt = exp
		if err := atomicWriteFile(s.statePath(), s.state); err != nil {
			s.state = prev
			return err
		}
		newToken = tok
		expiresAt = exp
		return nil
	})
	return
}

// ConfirmToken 使用待确认的新 token 认证并提交生效（Q4 #3）：
// 必须用 pending token 调用；若已超时或无效则拒绝；成功后旧 token 立即作废。
func (s *StateStore) ConfirmToken(rawPendingToken string) (string, error) {
	trimmed := strings.TrimSpace(rawPendingToken)
	if trimmed == "" {
		return "", ErrInvalidPendingToken
	}
	wantHash := hashSecretHex(trimmed)

	s.mu.Lock()
	defer s.mu.Unlock()

	var confirmedClientID string
	err := s.withFileLock(func() error {
		if err := s.reloadFromDiskLocked(); err != nil {
			return err
		}
		now := s.now().UTC()
		idx := -1
		for i := range s.state.Clients {
			ph := s.state.Clients[i].PendingTokenHash
			if ph != "" && subtle.ConstantTimeCompare([]byte(ph), []byte(wantHash)) == 1 {
				idx = i
			}
		}
		if idx < 0 {
			// 幂等确认：若 confirm 已在 agent 侧提交但响应丢包，ohmynet 重试 confirm 时若无新的 pending 且当前活跃 token 正是本次轮换后的 token，则视为确认成功。
			for i := range s.state.Clients {
				c := s.state.Clients[i]
				if c.PendingTokenHash == "" && !c.RotatedAt.IsZero() && c.TokenHash != "" &&
					subtle.ConstantTimeCompare([]byte(c.TokenHash), []byte(wantHash)) == 1 {
					confirmedClientID = c.ID
					return nil
				}
			}
			return ErrInvalidPendingToken
		}
		if s.state.Clients[idx].PendingExpiresAt.IsZero() || now.After(s.state.Clients[idx].PendingExpiresAt) {
			prev := clonePersistedState(s.state)
			s.state.Clients[idx].PendingTokenHash = ""
			s.state.Clients[idx].PendingExpiresAt = time.Time{}
			if err := atomicWriteFile(s.statePath(), s.state); err != nil {
				s.state = prev
			}
			return ErrInvalidPendingToken
		}
		prev := clonePersistedState(s.state)
		s.state.Clients[idx].TokenHash = s.state.Clients[idx].PendingTokenHash
		s.state.Clients[idx].PendingTokenHash = ""
		s.state.Clients[idx].PendingExpiresAt = time.Time{}
		s.state.Clients[idx].RotatedAt = now
		if err := atomicWriteFile(s.statePath(), s.state); err != nil {
			// M7: 写盘失败时必须恢复内存状态，避免内存已切换但磁盘未提交。
			s.state = prev
			return err
		}
		confirmedClientID = s.state.Clients[idx].ID
		return nil
	})
	if err != nil {
		return "", err
	}
	return confirmedClientID, nil
}

// RevokeClient 仅吊销调用方自身的客户端记录（Q4 #3：不能吊销其他客户端）。
func (s *StateStore) RevokeClient(clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.withFileLock(func() error {
		if err := s.reloadFromDiskLocked(); err != nil {
			return err
		}
		filtered := make([]PairedClient, 0, len(s.state.Clients))
		found := false
		for _, c := range s.state.Clients {
			if c.ID == clientID {
				found = true
				continue
			}
			filtered = append(filtered, c)
		}
		if !found {
			return ErrUnauthorized
		}
		prev := clonePersistedState(s.state)
		s.state.Clients = filtered
		if err := atomicWriteFile(s.statePath(), s.state); err != nil {
			s.state = prev
			return err
		}
		return nil
	})
}

// SaveFRPSConfig 原子保存新的 frps 配置与递增版本号（需在 If-Match 校验与 frps 启动成功后调用）。
func (s *StateStore) SaveFRPSConfig(expectedVersion string, cfg agentproto.FRPSConfig, token string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var newVer string
	err := s.withFileLock(func() error {
		if err := s.reloadFromDiskLocked(); err != nil {
			return err
		}
		curVer := strconv.FormatUint(s.state.FRPSVersion, 10)
		if expectedVersion != "" && expectedVersion != curVer {
			return ErrVersionConflict
		}
		prev := clonePersistedState(s.state)
		s.state.FRPSConfigured = true
		s.state.FRPSVersion++
		s.state.FRPSConfig = cfg
		s.state.FRPSAuthToken = token
		if err := atomicWriteFile(s.statePath(), s.state); err != nil {
			s.state = prev
			return err
		}
		newVer = strconv.FormatUint(s.state.FRPSVersion, 10)
		return nil
	})
	return newVer, err
}

// RotateFRPSCACertForTest 仅用于测试验证 Q1 #4「agent 证书变化」场景，重新签发独立的 frps 证书并持久化。
func (s *StateStore) RotateFRPSCACertForTest() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var newPEM string
	err := s.withFileLock(func() error {
		if err := s.reloadFromDiskLocked(); err != nil {
			return err
		}
		certPEM, keyPEM, err := generateSelfSignedECDSACert("ohmynet-frps-ca", []string{agentproto.FRPSInternalServerName}, true, s.now())
		if err != nil {
			return err
		}
		s.state.FRPSTLSCA = certPEM
		s.state.FRPSTLSKey = keyPEM
		if err := s.writeFRPSCertFilesLocked(&s.state); err != nil {
			return err
		}
		if err := atomicWriteFile(s.statePath(), s.state); err != nil {
			return err
		}
		newPEM = certPEM
		return nil
	})
	return newPEM, err
}

func (s *StateStore) statePath() string {
	return filepath.Join(s.dataDir, StateFileName)
}

func (s *StateStore) reloadFromDiskLocked() error {
	raw, err := os.ReadFile(s.statePath())
	if err != nil {
		return fmt.Errorf("reload state file: %w", err)
	}
	st, err := parseAndValidateState(raw)
	if err != nil {
		return err
	}
	// S6: 合并内存中的配对失败高水位，避免磁盘暂时只读导致失败计数回退。
	if h := st.PairCode.HashSHA256; h != "" && s.inMemPairFails != nil {
		if memFails := s.inMemPairFails[h]; memFails > st.PairCode.FailedAttempts {
			st.PairCode.FailedAttempts = memFails
			if st.PairCode.FailedAttempts >= PairCodeMaxFailures {
				st.PairCode.Used = true
				st.PairCode.HashSHA256 = ""
			}
		}
		// 清理与当前配对码无关的历史键，防止无界增长。
		if len(s.inMemPairFails) > 4 {
			keep := s.inMemPairFails[h]
			s.inMemPairFails = map[string]int{h: keep}
		}
	}
	s.state = st
	return nil
}

func (s *StateStore) withFileLock(fn func() error) error {
	lockPath := filepath.Join(s.dataDir, stateLockFileName)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open state lock: %w", err)
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("acquire state lock: %w", err)
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}

func (s *StateStore) loadAndVerifyTLS(st *PersistedState) error {
	cert, err := tls.X509KeyPair([]byte(st.APITLSCertPEM), []byte(st.APITLSKeyPEM))
	if err != nil {
		return fmt.Errorf("invalid API TLS keypair: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse API leaf certificate: %w", err)
	}
	if _, err := tls.X509KeyPair([]byte(st.FRPSTLSCA), []byte(st.FRPSTLSKey)); err != nil {
		return fmt.Errorf("invalid frps TLS keypair: %w", err)
	}
	s.apiCert = cert
	s.spkiFP = agentproto.ComputeSPKISHA256(leaf)
	return nil
}

func (s *StateStore) writeFRPSCertFilesLocked(st *PersistedState) error {
	certPath, keyPath := s.FRPSTLSPaths()
	if err := atomicWriteBytes(certPath, []byte(st.FRPSTLSCA)); err != nil {
		return fmt.Errorf("write frps cert file: %w", err)
	}
	if err := atomicWriteBytes(keyPath, []byte(st.FRPSTLSKey)); err != nil {
		return fmt.Errorf("write frps key file: %w", err)
	}
	return nil
}

func parseAndValidateState(raw []byte) (PersistedState, error) {
	var st PersistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return PersistedState{}, fmt.Errorf("%w: invalid JSON: %v", ErrCorruptState, err)
	}
	if st.SchemaVersion != 1 {
		return PersistedState{}, fmt.Errorf("%w: unsupported schema_version %d", ErrCorruptState, st.SchemaVersion)
	}
	if strings.TrimSpace(st.APITLSCertPEM) == "" || strings.TrimSpace(st.APITLSKeyPEM) == "" {
		return PersistedState{}, fmt.Errorf("%w: missing API TLS certificate or key", ErrCorruptState)
	}
	if strings.TrimSpace(st.FRPSTLSCA) == "" || strings.TrimSpace(st.FRPSTLSKey) == "" {
		return PersistedState{}, fmt.Errorf("%w: missing frps TLS certificate or key", ErrCorruptState)
	}
	return st, nil
}

func atomicWriteFile(target string, st PersistedState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	raw = append(raw, '\n')
	return atomicWriteBytes(target, raw)
}

func atomicWriteBytes(target string, data []byte) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	cleanup = false
	_ = os.Chmod(target, 0o600)
	// S6: rename 后 fsync 父目录，保证崩溃时目录项持久化。
	if dirF, dErr := os.Open(dir); dErr == nil {
		_ = dirF.Sync()
		_ = dirF.Close()
	}
	return nil
}

func generateSelfSignedECDSACert(cn string, dnsNames []string, isCA bool, now time.Time) (certPEM, keyPEM string, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", err
	}
	if serial.Sign() == 0 {
		serial = big.NewInt(1)
	}
	keyUsage := x509.KeyUsageDigitalSignature
	if isCA {
		keyUsage |= x509.KeyUsageCertSign
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.UTC().Add(-time.Hour),
		NotAfter:              now.UTC().Add(certValidityDuration),
		KeyUsage:              keyUsage,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		DNSNames:              dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(cPEM), string(kPEM), nil
}

// generatePairCode 生成 ≥128 位随机一次性配对码（160 位 / 20 字节 -> 32 位 base32，按 4 字符分组展示）。
func generatePairCode() (displayCode string, hashHex string, err error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	raw := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)
	groups := make([]string, 0, len(raw)/4)
	for i := 0; i < len(raw); i += 4 {
		end := i + 4
		if end > len(raw) {
			end = len(raw)
		}
		groups = append(groups, raw[i:end])
	}
	display := strings.Join(groups, "-")
	return display, hashSecretHex(raw), nil
}

func normalizePairCode(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(raw)) {
		if r == '-' || r == ' ' || r == '\t' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func generateBearerToken() (rawToken string, hashHex string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	tok := hex.EncodeToString(buf)
	return tok, hashSecretHex(tok), nil
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func hashSecretHex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
