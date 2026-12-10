package secret

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/crypto/bcrypt"
)

// BasicAuthCredential 是 kind=basic_auth 密钥解密后的持久化结构：只存用户名和 bcrypt 哈希，永不存明文密码。
type BasicAuthCredential struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
}

type basicAuthInputJSON struct {
	Username     string `json:"username"`
	User         string `json:"user"`
	Password     string `json:"password"`
	PasswordHash string `json:"password_hash"`
}

var (
	dummyBcryptOnce sync.Once
	dummyBcryptHash []byte
)

func getDummyBcryptHash() []byte {
	dummyBcryptOnce.Do(func() {
		h, err := bcrypt.GenerateFromPassword([]byte("ohmynet-dummy-timing-pad"), bcrypt.DefaultCost)
		if err != nil {
			panic(fmt.Sprintf("generate dummy bcrypt hash: %v", err))
		}
		dummyBcryptHash = h
	})
	return dummyBcryptHash
}

// PrepareBasicAuthValue 将用户提交的 basic_auth 凭据规范化为仅包含 username 与 bcrypt password_hash 的 JSON。
// 支持三种输入形式：
//  1. JSON: {"username": "alice", "password": "secret"}（自动做 bcrypt 哈希）
//  2. JSON: {"username": "alice", "password_hash": "$2a$10$..."}（校验合法 bcrypt 哈希后保留）
//  3. 冒号分隔: "alice:secret"（自动做 bcrypt 哈希）
func PrepareBasicAuthValue(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: basic_auth credential is required", ErrInvalidInput)
	}

	var username, password, hash string
	if strings.HasPrefix(trimmed, "{") {
		var in basicAuthInputJSON
		if err := json.Unmarshal([]byte(trimmed), &in); err != nil {
			return "", fmt.Errorf("%w: invalid basic_auth JSON", ErrInvalidInput)
		}
		username = strings.TrimSpace(in.Username)
		if username == "" {
			username = strings.TrimSpace(in.User)
		}
		password = in.Password
		hash = strings.TrimSpace(in.PasswordHash)
	} else if u, p, ok := strings.Cut(raw, ":"); ok {
		username = strings.TrimSpace(u)
		password = p
	} else {
		return "", fmt.Errorf("%w: basic_auth value must be JSON {\"username\",\"password\"} or username:password", ErrInvalidInput)
	}

	if username == "" {
		return "", fmt.Errorf("%w: basic_auth username is required", ErrInvalidInput)
	}
	if strings.ContainsAny(username, ":\r\n") {
		return "", fmt.Errorf("%w: basic_auth username must not contain ':' or newlines", ErrInvalidInput)
	}

	if hash != "" {
		if _, err := bcrypt.Cost([]byte(hash)); err != nil {
			return "", fmt.Errorf("%w: invalid bcrypt password_hash", ErrInvalidInput)
		}
	} else {
		if password == "" {
			return "", fmt.Errorf("%w: basic_auth password is required", ErrInvalidInput)
		}
		if len(password) > 72 {
			return "", fmt.Errorf("%w: basic_auth password exceeds bcrypt 72-byte limit", ErrInvalidInput)
		}
		generated, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return "", fmt.Errorf("hash basic_auth password: %w", err)
		}
		hash = string(generated)
	}

	out, err := json.Marshal(BasicAuthCredential{
		Username:     username,
		PasswordHash: hash,
	})
	if err != nil {
		return "", fmt.Errorf("encode basic_auth credential: %w", err)
	}
	return string(out), nil
}

// VerifyBasicAuth 使用常量时间比较用户名并校验 bcrypt 密码哈希。
// 当用户名不匹配时仍执行一次 dummy bcrypt 校验以防止时序侧信道泄露用户名是否存在。
func VerifyBasicAuth(storedJSON, username, password string) bool {
	var cred BasicAuthCredential
	if err := json.Unmarshal([]byte(storedJSON), &cred); err != nil || cred.Username == "" || cred.PasswordHash == "" {
		_ = bcrypt.CompareHashAndPassword(getDummyBcryptHash(), []byte(password))
		return false
	}

	userOK := subtle.ConstantTimeCompare([]byte(username), []byte(cred.Username)) == 1
	targetHash := []byte(cred.PasswordHash)
	if !userOK {
		targetHash = getDummyBcryptHash()
	}
	passOK := bcrypt.CompareHashAndPassword(targetHash, []byte(password)) == nil
	return userOK && passOK
}
