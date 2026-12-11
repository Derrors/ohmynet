package provider

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultAliyunDNSBaseURL 为阿里云云解析 DNS OpenAPI 官方入口。
	// 签名规范（OpenAPI V3 ACS3-HMAC-SHA256）：
	//   https://www.alibabacloud.com/help/en/sdk/product-overview/v3-request-structure-and-signature
	// 云解析 DNS API 文档（版本 2015-01-09）：
	//   https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-overview
	DefaultAliyunDNSBaseURL = "https://alidns.aliyuncs.com"

	// AliyunDNSAPIVersion 为阿里云云解析 DNS API 版本号。
	AliyunDNSAPIVersion = "2015-01-09"
	// AliyunSignatureAlgorithm 为阿里云 OpenAPI V3 签名算法标识。
	AliyunSignatureAlgorithm = "ACS3-HMAC-SHA256"

	maxAliyunBodyBytes = 1024 * 1024
)

// AliyunConfig 配置阿里云 DNS OpenAPI V3 客户端。
type AliyunConfig struct {
	BaseURL    string
	Credential string
	HTTPClient *http.Client
	Now        func() time.Time
	Nonce      func() string
}

// AliyunProvider 使用阿里云 OpenAPI V3（ACS3-HMAC-SHA256）实现云解析 DNS 记录管理。
type AliyunProvider struct {
	baseURL         string
	hostHeader      string
	accessKeyID     string
	accessKeySecret string
	client          *http.Client
	now             func() time.Time
	nonce           func() string
}

type aliyunCredentialJSON struct {
	AccessKeyID     string `json:"access_key_id"`
	AccessKeySecret string `json:"access_key_secret"`
}

func parseAliyunCredential(raw string) (string, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", fmt.Errorf("%w: aliyun credential is empty", ErrInvalidCredential)
	}
	if strings.HasPrefix(trimmed, "{") {
		var parsed aliyunCredentialJSON
		if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
			return "", "", fmt.Errorf("%w: invalid aliyun credential JSON", ErrInvalidCredential)
		}
		ak := strings.TrimSpace(parsed.AccessKeyID)
		sk := strings.TrimSpace(parsed.AccessKeySecret)
		if ak == "" || sk == "" {
			return "", "", fmt.Errorf("%w: aliyun credential requires access_key_id and access_key_secret", ErrInvalidCredential)
		}
		return ak, sk, nil
	}
	if ak, sk, ok := strings.Cut(trimmed, ":"); ok {
		ak = strings.TrimSpace(ak)
		sk = strings.TrimSpace(sk)
		if ak != "" && sk != "" {
			return ak, sk, nil
		}
	}
	return "", "", fmt.Errorf("%w: aliyun credential must be JSON {\"access_key_id\",\"access_key_secret\"} or id:secret", ErrInvalidCredential)
}

// NewAliyun 创建阿里云 DNS 服务商客户端。
func NewAliyun(cfg AliyunConfig) (*AliyunProvider, error) {
	ak, sk, err := parseAliyunCredential(cfg.Credential)
	if err != nil {
		return nil, err
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultAliyunDNSBaseURL
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid aliyun base URL %q", baseURL)
	}
	if cfg.HTTPClient == nil {
		return nil, fmt.Errorf("aliyun provider requires a netx http client")
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	nonceFn := cfg.Nonce
	if nonceFn == nil {
		nonceFn = randomAliyunNonce
	}
	return &AliyunProvider{
		baseURL:         baseURL,
		hostHeader:      u.Host,
		accessKeyID:     ak,
		accessKeySecret: sk,
		client:          cfg.HTTPClient,
		now:             nowFn,
		nonce:           nonceFn,
	}, nil
}

// Type 返回服务商类型标识 "aliyun"。
func (p *AliyunProvider) Type() string {
	return TypeAliyun
}

// AliyunV3SignInput 表示阿里云 OpenAPI V3 签名计算的显式输入（用于已知答案单元测试）。
type AliyunV3SignInput struct {
	Method          string
	CanonicalURI    string
	Host            string
	Action          string
	Version         string
	Date            string // UTC yyyy-MM-ddTHH:mm:ssZ
	Nonce           string
	QueryParams     map[string]string
	Body            []byte
	ContentType     string
	AccessKeyID     string
	AccessKeySecret string
}

// AliyunV3SignResult 表示 V3 签名中间产物与最终 Authorization 头。
type AliyunV3SignResult struct {
	CanonicalQuery   string
	CanonicalRequest string
	HashedPayload    string
	StringToSign     string
	SignedHeaders    string
	Signature        string
	Authorization    string
}

// SignAliyunV3 严格按照阿里云官方文档《V3 请求结构及签名机制》（ACS3-HMAC-SHA256）计算请求签名。
// 参考：https://www.alibabacloud.com/help/en/sdk/product-overview/v3-request-structure-and-signature
func SignAliyunV3(in AliyunV3SignInput) AliyunV3SignResult {
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodPost
	}
	uri := in.CanonicalURI
	if uri == "" {
		uri = "/"
	}

	payloadSum := sha256.Sum256(in.Body)
	hashedPayload := hex.EncodeToString(payloadSum[:])

	canonicalQuery := buildAliyunCanonicalQuery(in.QueryParams)

	headers := map[string]string{
		"host":                  strings.TrimSpace(in.Host),
		"x-acs-action":          strings.TrimSpace(in.Action),
		"x-acs-content-sha256":  hashedPayload,
		"x-acs-date":            strings.TrimSpace(in.Date),
		"x-acs-signature-nonce": strings.TrimSpace(in.Nonce),
		"x-acs-version":         strings.TrimSpace(in.Version),
	}
	if ct := strings.TrimSpace(in.ContentType); ct != "" {
		headers["content-type"] = ct
	}

	headerKeys := make([]string, 0, len(headers))
	for k := range headers {
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)

	var canonicalHeadersBuf strings.Builder
	for _, k := range headerKeys {
		canonicalHeadersBuf.WriteString(k)
		canonicalHeadersBuf.WriteByte(':')
		canonicalHeadersBuf.WriteString(headers[k])
		canonicalHeadersBuf.WriteByte('\n')
	}
	signedHeaders := strings.Join(headerKeys, ";")

	canonicalRequest := method + "\n" +
		uri + "\n" +
		canonicalQuery + "\n" +
		canonicalHeadersBuf.String() + "\n" +
		signedHeaders + "\n" +
		hashedPayload

	crSum := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := AliyunSignatureAlgorithm + "\n" + hex.EncodeToString(crSum[:])

	mac := hmac.New(sha256.New, []byte(in.AccessKeySecret))
	_, _ = mac.Write([]byte(stringToSign))
	sig := hex.EncodeToString(mac.Sum(nil))

	authHeader := fmt.Sprintf("%s Credential=%s,SignedHeaders=%s,Signature=%s",
		AliyunSignatureAlgorithm,
		in.AccessKeyID,
		signedHeaders,
		sig,
	)

	return AliyunV3SignResult{
		CanonicalQuery:   canonicalQuery,
		CanonicalRequest: canonicalRequest,
		HashedPayload:    hashedPayload,
		StringToSign:     stringToSign,
		SignedHeaders:    signedHeaders,
		Signature:        sig,
		Authorization:    authHeader,
	}
}

// aliyunPercentEncode 实现阿里云 V3 文档要求的 RFC 3986 百分号编码（空格为 %20，* 为 %2A，~ 保持为 ~）。
func aliyunPercentEncode(s string) string {
	encoded := url.QueryEscape(s)
	replacer := strings.NewReplacer("+", "%20", "*", "%2A", "%7E", "~")
	return replacer.Replace(encoded)
}

func buildAliyunCanonicalQuery(params map[string]string) string {
	if len(params) == 0 {
		return ""
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, aliyunPercentEncode(k)+"="+aliyunPercentEncode(params[k]))
	}
	return strings.Join(parts, "&")
}

type aliyunErrorResp struct {
	RequestID string `json:"RequestId"`
	Code      string `json:"Code"`
	Message   string `json:"Message"`
}

type aliyunRecordItem struct {
	RecordID   string `json:"RecordId"`
	DomainName string `json:"DomainName"`
	RR         string `json:"RR"`
	Type       string `json:"Type"`
	Value      string `json:"Value"`
	TTL        int    `json:"TTL"`
	Status     string `json:"Status"`
}

type aliyunDescribeSubDomainResp struct {
	RequestID     string `json:"RequestId"`
	TotalCount    int    `json:"TotalCount"`
	PageNumber    int    `json:"PageNumber"`
	PageSize      int    `json:"PageSize"`
	DomainRecords struct {
		Record []aliyunRecordItem `json:"Record"`
	} `json:"DomainRecords"`
}

type aliyunRecordIDResp struct {
	RequestID string `json:"RequestId"`
	RecordID  string `json:"RecordId"`
}

// ValidateCredential 调用 DescribeDomains（PageSize=1）验证阿里云 AccessKey 凭据有效性。
func (p *AliyunProvider) ValidateCredential(ctx context.Context) error {
	var resp struct {
		RequestID  string `json:"RequestId"`
		TotalCount int    `json:"TotalCount"`
	}
	err := p.doAction(ctx, "DescribeDomains", map[string]string{
		"PageNumber": "1",
		"PageSize":   "1",
	}, &resp)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidCredential, err)
	}
	return nil
}

// ListZones 调用 DescribeDomains 列出当前阿里云账号下托管的全部域名 Zone（分页查询，M3d A1）。
func (p *AliyunProvider) ListZones(ctx context.Context) ([]string, error) {
	type domainItem struct {
		DomainName string `json:"DomainName"`
	}
	type describeDomainsResp struct {
		RequestID  string `json:"RequestId"`
		TotalCount int    `json:"TotalCount"`
		PageNumber int    `json:"PageNumber"`
		PageSize   int    `json:"PageSize"`
		Domains    struct {
			Domain []domainItem `json:"Domain"`
		} `json:"Domains"`
	}

	seen := make(map[string]struct{})
	out := make([]string, 0, 8)
	for page := 1; page <= 20; page++ {
		var resp describeDomainsResp
		if err := p.doAction(ctx, "DescribeDomains", map[string]string{
			"PageNumber": strconv.Itoa(page),
			"PageSize":   "100",
		}, &resp); err != nil {
			return nil, err
		}
		for _, d := range resp.Domains.Domain {
			name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.DomainName), "."))
			if name == "" {
				continue
			}
			if _, ok := seen[name]; !ok {
				seen[name] = struct{}{}
				out = append(out, name)
			}
		}
		if len(resp.Domains.Domain) == 0 || page*100 >= resp.TotalCount {
			break
		}
	}
	return out, nil
}

// List 调用 DescribeSubDomainRecords 查询子域名解析记录（支持分页）。
func (p *AliyunProvider) List(ctx context.Context, zone, name, recordType string) ([]Record, error) {
	normZone, fqdn, _, err := NormalizeZoneAndName(zone, name)
	if err != nil {
		return nil, err
	}

	out := make([]Record, 0, 4)
	for page := 1; page <= 50; page++ {
		params := map[string]string{
			"SubDomain":  fqdn,
			"DomainName": normZone,
			"PageNumber": strconv.Itoa(page),
			"PageSize":   "100",
		}
		if recordType != "" {
			params["Type"] = strings.ToUpper(strings.TrimSpace(recordType))
		}

		var resp aliyunDescribeSubDomainResp
		if err := p.doAction(ctx, "DescribeSubDomainRecords", params, &resp); err != nil {
			return nil, err
		}
		for _, item := range resp.DomainRecords.Record {
			_, itemFQDN, _, normErr := NormalizeZoneAndName(normZone, item.RR)
			if normErr != nil {
				itemFQDN = fqdn
			}
			out = append(out, Record{
				ID:    item.RecordID,
				Zone:  normZone,
				Name:  itemFQDN,
				Type:  strings.ToUpper(item.Type),
				Value: item.Value,
				TTL:   item.TTL,
			})
		}
		if len(resp.DomainRecords.Record) == 0 || len(out) >= resp.TotalCount {
			break
		}
	}
	return out, nil
}

// Upsert 调用 UpdateDomainRecord（存在 RecordId 时）或 AddDomainRecord（新建时）。
func (p *AliyunProvider) Upsert(ctx context.Context, rec Record) (Record, error) {
	normZone, fqdn, rr, err := NormalizeZoneAndName(rec.Zone, rec.Name)
	if err != nil {
		return Record{}, err
	}
	ttl := rec.TTL
	if ttl < 600 {
		ttl = 600 // 阿里云免费版最低 TTL 为 600 秒（M8）
	}
	recType := strings.ToUpper(strings.TrimSpace(rec.Type))
	val := strings.TrimSpace(rec.Value)

	var resp aliyunRecordIDResp
	if rec.ID != "" {
		err = p.doAction(ctx, "UpdateDomainRecord", map[string]string{
			"RecordId": rec.ID,
			"RR":       rr,
			"Type":     recType,
			"Value":    val,
			"TTL":      strconv.Itoa(ttl),
		}, &resp)
	} else {
		err = p.doAction(ctx, "AddDomainRecord", map[string]string{
			"DomainName": normZone,
			"RR":         rr,
			"Type":       recType,
			"Value":      val,
			"TTL":        strconv.Itoa(ttl),
		}, &resp)
	}
	if err != nil {
		return Record{}, err
	}
	id := resp.RecordID
	if id == "" {
		id = rec.ID
	}
	return Record{
		ID:    id,
		Zone:  normZone,
		Name:  fqdn,
		Type:  recType,
		Value: val,
		TTL:   ttl,
	}, nil
}

// Delete 调用 DeleteDomainRecord 删除指定解析记录（幂等：不存在时视为成功）。
func (p *AliyunProvider) Delete(ctx context.Context, rec Record) error {
	recordID := strings.TrimSpace(rec.ID)
	if recordID == "" {
		existing, err := p.List(ctx, rec.Zone, rec.Name, rec.Type)
		if err != nil {
			return err
		}
		if len(existing) == 0 {
			return nil
		}
		recordID = existing[0].ID
	}
	var resp aliyunRecordIDResp
	err := p.doAction(ctx, "DeleteDomainRecord", map[string]string{
		"RecordId": recordID,
	}, &resp)
	if err != nil {
		if strings.Contains(err.Error(), "DomainRecordNotBelongToUser") || strings.Contains(strings.ToLower(err.Error()), "not exist") {
			return nil
		}
		return err
	}
	return nil
}

// AddTXT 新增一条阿里云 TXT 记录（严格调用 AddDomainRecord，不覆盖同名已有 TXT 记录）。
func (p *AliyunProvider) AddTXT(ctx context.Context, zone, fqdn, value string, ttl int) error {
	normZone, _, rr, err := NormalizeZoneAndName(zone, fqdn)
	if err != nil {
		return err
	}
	val := NormalizeTXTValue(value)
	if val == "" {
		return fmt.Errorf("aliyun AddTXT: value is required")
	}
	if ttl < 600 {
		ttl = 600 // 阿里云免费版最低 TTL 为 600 秒（M8）
	}
	var resp aliyunRecordIDResp
	err = p.doAction(ctx, "AddDomainRecord", map[string]string{
		"DomainName": normZone,
		"RR":         rr,
		"Type":       "TXT",
		"Value":      val,
		"TTL":        strconv.Itoa(ttl),
	}, &resp)
	if err != nil {
		if strings.Contains(err.Error(), "DomainRecordDuplicate") {
			return nil
		}
		return err
	}
	return nil
}

// RemoveTXT 仅删除阿里云上与指定 value 完全匹配的 TXT 记录，保留同域名下的其他 TXT 记录。
func (p *AliyunProvider) RemoveTXT(ctx context.Context, zone, fqdn, value string) error {
	normZone, normFQDN, _, err := NormalizeZoneAndName(zone, fqdn)
	if err != nil {
		return err
	}
	want := NormalizeTXTValue(value)
	if want == "" {
		return nil
	}
	existing, err := p.List(ctx, normZone, normFQDN, "TXT")
	if err != nil {
		return err
	}
	for _, rec := range existing {
		if NormalizeTXTValue(rec.Value) != want {
			continue
		}
		var resp aliyunRecordIDResp
		if err := p.doAction(ctx, "DeleteDomainRecord", map[string]string{
			"RecordId": rec.ID,
		}, &resp); err != nil {
			if strings.Contains(err.Error(), "DomainRecordNotBelongToUser") || strings.Contains(strings.ToLower(err.Error()), "not exist") {
				continue
			}
			return err
		}
	}
	return nil
}

func (p *AliyunProvider) doAction(ctx context.Context, action string, params map[string]string, out any) error {
	dateStr := p.now().UTC().Format("2006-01-02T15:04:05Z")
	nonceStr := p.nonce()

	signed := SignAliyunV3(AliyunV3SignInput{
		Method:          http.MethodPost,
		CanonicalURI:    "/",
		Host:            p.hostHeader,
		Action:          action,
		Version:         AliyunDNSAPIVersion,
		Date:            dateStr,
		Nonce:           nonceStr,
		QueryParams:     params,
		Body:            nil,
		AccessKeyID:     p.accessKeyID,
		AccessKeySecret: p.accessKeySecret,
	})

	reqURL := p.baseURL + "/"
	if signed.CanonicalQuery != "" {
		reqURL += "?" + signed.CanonicalQuery
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, nil)
	if err != nil {
		return err
	}
	req.Host = p.hostHeader
	req.Header.Set("x-acs-action", action)
	req.Header.Set("x-acs-version", AliyunDNSAPIVersion)
	req.Header.Set("x-acs-date", dateStr)
	req.Header.Set("x-acs-signature-nonce", nonceStr)
	req.Header.Set("x-acs-content-sha256", signed.HashedPayload)
	req.Header.Set("Authorization", signed.Authorization)
	req.Header.Set("Accept", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("aliyun dns %s failed: %s", action, scrubSecrets(err.Error(), p.accessKeyID, p.accessKeySecret))
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAliyunBodyBytes+1))
	_ = resp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("read aliyun dns %s response: %w", action, readErr)
	}
	if len(body) > maxAliyunBodyBytes {
		return fmt.Errorf("aliyun dns %s response exceeds 1MB limit", action)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr aliyunErrorResp
		if json.Unmarshal(body, &apiErr) == nil && apiErr.Code != "" {
			return fmt.Errorf("aliyun dns api error [%s]: %s", apiErr.Code, scrubSecrets(apiErr.Message, p.accessKeyID, p.accessKeySecret))
		}
		return fmt.Errorf("aliyun dns %s HTTP %d", action, resp.StatusCode)
	}

	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("decode aliyun dns %s response: %w", action, err)
		}
	}
	return nil
}

func randomAliyunNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
