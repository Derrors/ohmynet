package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	defaultAgentHTTPTimeout = 10 * time.Second
	maxAgentResponseBytes   = 256 << 10 // 256 KiB
)

// Client 封装通过 netx 绑定物理网卡 + TLS 1.3 SPKI 公钥固定访问 ohmynet-agent 的客户端（D5）。
type Client struct {
	netMgr        *netx.Manager
	resolveHostFn func(ctx context.Context, host string) ([]netip.Addr, error)
}

// NewClient 创建 agent HTTP 客户端包装器。
func NewClient(netMgr *netx.Manager) *Client {
	return &Client{netMgr: netMgr}
}

// SetResolveHostFunc 注入自定义主机解析函数，透传给底层 netx.HTTPClientOptions.ResolveHost，
// 使配对、轮询、下发配置与吊销令牌等全部 HTTP 请求在测试中完全隔离、不触发真实 DNS 查询。
func (c *Client) SetResolveHostFunc(fn func(ctx context.Context, host string) ([]netip.Addr, error)) {
	if c == nil {
		return
	}
	c.resolveHostFn = fn
}

// newPinnedHTTPClient 为 internal/agent 包内唯一构造 *http.Client 的入口（由 AST 守卫强制，D5）：
// 全部出站均经 netx.Manager.NewHTTPClient（自建 DNS 拒绝 fake-ip + 绑定物理源地址 + 禁用代理），
// 并在 TLS 1.3 握手阶段执行 SPKI SHA-256 固定校验（指纹不符时立即断连，绝不发送配对码或 token）。
func (c *Client) newPinnedHTTPClient(spkiSHA256 string, timeout time.Duration) (*http.Client, error) {
	if c == nil || c.netMgr == nil {
		return nil, errors.New("agent client requires netx manager")
	}
	verifier, err := agentproto.NewSPKIVerifier(spkiSHA256)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = defaultAgentHTTPTimeout
	}
	var resolveHost func(ctx context.Context, host string, family int) ([]netip.Addr, error)
	if c.resolveHostFn != nil {
		fn := c.resolveHostFn
		resolveHost = func(ctx context.Context, host string, _ int) ([]netip.Addr, error) {
			if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
				return []netip.Addr{ip.Unmap()}, nil
			}
			return fn(ctx, host)
		}
	}
	return c.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:               timeout,
		DisableRedirect:       true,
		TLSMinVersion:         tls.VersionTLS13,
		InsecureSkipVerify:    true, // 仅与 VerifyPeerCertificate SPKI 固定配对使用（§3 #2）
		VerifyPeerCertificate: verifier,
		ResolveHost:           resolveHost,
	}), nil
}

// ValidateAgentURL 校验并规范化 agent 地址（仅允许 https://host:port，不允许路径/查询/userinfo）。
func ValidateAgentURL(raw string) (normalized string, host string, err error) {
	u, parseErr := url.Parse(strings.TrimSpace(raw))
	if parseErr != nil {
		return "", "", fmt.Errorf("%w: invalid agent url", ErrInvalidInput)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", "", fmt.Errorf("%w: agent url must use https://", ErrInvalidInput)
	}
	if u.User != nil {
		return "", "", fmt.Errorf("%w: agent url must not contain userinfo", ErrInvalidInput)
	}
	if u.Hostname() == "" || u.Port() == "" {
		return "", "", fmt.Errorf("%w: agent url must include host and port (https://host:port)", ErrInvalidInput)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", "", fmt.Errorf("%w: agent url must not include path, query, or fragment", ErrInvalidInput)
	}
	return "https://" + u.Host, u.Hostname(), nil
}

func (c *Client) Pair(ctx context.Context, baseURL, spki, pairCode, clientName string) (*agentproto.PairResponse, error) {
	var out agentproto.PairResponse
	err := c.doJSON(ctx, http.MethodPost, baseURL, spki, agentproto.PathPair, "", "", agentproto.PairRequest{
		PairCode:   pairCode,
		ClientName: clientName,
	}, &out, 10*time.Second)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetInfo(ctx context.Context, baseURL, spki, token string) (*agentproto.InfoResponse, error) {
	var out agentproto.InfoResponse
	err := c.doJSON(ctx, http.MethodGet, baseURL, spki, agentproto.PathInfo, token, "", nil, &out, 8*time.Second)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetFRPSConfig(ctx context.Context, baseURL, spki, token string) (*agentproto.GetFRPSConfigResponse, error) {
	var out agentproto.GetFRPSConfigResponse
	err := c.doJSON(ctx, http.MethodGet, baseURL, spki, agentproto.PathFRPSConfig, token, "", nil, &out, 8*time.Second)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) PutFRPSConfig(ctx context.Context, baseURL, spki, token, ifMatch string, req agentproto.PutFRPSConfigRequest) (*agentproto.PutFRPSConfigResponse, error) {
	var out agentproto.PutFRPSConfigResponse
	err := c.doJSON(ctx, http.MethodPut, baseURL, spki, agentproto.PathFRPSConfig, token, ifMatch, req, &out, 15*time.Second)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetFRPSStatus(ctx context.Context, baseURL, spki, token string) (*agentproto.FRPSStatusResponse, error) {
	var out agentproto.FRPSStatusResponse
	err := c.doJSON(ctx, http.MethodGet, baseURL, spki, agentproto.PathFRPSStatus, token, "", nil, &out, 8*time.Second)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Probe(ctx context.Context, baseURL, spki, token string, req agentproto.ProbeRequest) (*agentproto.ProbeResponse, error) {
	var out agentproto.ProbeResponse
	err := c.doJSON(ctx, http.MethodPost, baseURL, spki, agentproto.PathProbe, token, "", req, &out, 20*time.Second)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) RotateToken(ctx context.Context, baseURL, spki, token string) (*agentproto.TokenRotateResponse, error) {
	var out agentproto.TokenRotateResponse
	err := c.doJSON(ctx, http.MethodPost, baseURL, spki, agentproto.PathTokenRotate, token, "", nil, &out, 8*time.Second)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ConfirmToken(ctx context.Context, baseURL, spki, pendingToken string) error {
	var out agentproto.TokenConfirmResponse
	err := c.doJSON(ctx, http.MethodPost, baseURL, spki, agentproto.PathTokenConfirm, pendingToken, "", nil, &out, 8*time.Second)
	if err != nil {
		if errors.Is(err, ErrAuthFailed) {
			return fmt.Errorf("%w: %v", ErrPendingTokenInvalid, err)
		}
		return err
	}
	return nil
}

func (c *Client) RevokeToken(ctx context.Context, baseURL, spki, token string) error {
	var out agentproto.TokenRevokeResponse
	return c.doJSON(ctx, http.MethodPost, baseURL, spki, agentproto.PathTokenRevoke, token, "", nil, &out, 8*time.Second)
}

func (c *Client) doJSON(
	ctx context.Context,
	method string,
	baseURL string,
	spki string,
	path string,
	bearerToken string,
	ifMatch string,
	reqBody any,
	respDst any,
	timeout time.Duration,
) error {
	hc, err := c.newPinnedHTTPClient(spki, timeout)
	if err != nil {
		return err
	}
	defer hc.CloseIdleConnections()

	var bodyReader io.Reader
	if reqBody != nil {
		raw, mErr := json.Marshal(reqBody)
		if mErr != nil {
			return fmt.Errorf("encode agent request: %w", mErr)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(baseURL, "/")+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build agent request: %w", err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", `"`+strings.Trim(ifMatch, `"`)+`"`)
	}

	resp, err := hc.Do(req)
	if err != nil {
		if errors.Is(err, agentproto.ErrSPKIMismatch) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer func() { _ = resp.Body.Close() }()

	rawResp, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAgentResponseBytes))
	if readErr != nil {
		return fmt.Errorf("%w: read agent response: %v", ErrUnreachable, readErr)
	}

	if resp.StatusCode >= 400 {
		var errBody agentproto.ErrorResponse
		_ = json.Unmarshal(rawResp, &errBody)
		msg := strings.TrimSpace(errBody.Message)
		if msg == "" {
			msg = fmt.Sprintf("agent returned HTTP %d", resp.StatusCode)
		}
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			if errBody.Code == "invalid_pending_token" {
				return fmt.Errorf("%w: %s", ErrPendingTokenInvalid, msg)
			}
			return fmt.Errorf("%w: %s", ErrAuthFailed, msg)
		case http.StatusPreconditionFailed:
			return fmt.Errorf("%w: %s", ErrVersionConflict, msg)
		case http.StatusBadRequest:
			return fmt.Errorf("%w: %s", ErrInvalidInput, msg)
		default:
			return fmt.Errorf("agent API error (%d %s): %s", resp.StatusCode, errBody.Code, msg)
		}
	}

	if respDst != nil && len(rawResp) > 0 {
		if err := json.Unmarshal(rawResp, respDst); err != nil {
			return fmt.Errorf("decode agent response: %w", err)
		}
	}
	return nil
}
