// Package settings 提供基于 PocketBase 内部 _params 表的类型化持久化配置读写封装。
// 业务模块只能通过本包访问全局配置项，不直接执行 _params 表的 SQL，以维持模块边界。
package settings

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	// KeyPrefix 强制统一的配置键前缀，避免与 PocketBase 内置参数键冲突。
	KeyPrefix = "ohmynet."
	// maxKeyLength 配置键最大允许长度。
	maxKeyLength = 128
)

var (
	// ErrInvalidKey 表示配置键为空、缺少 ohmynet. 前缀或包含非法字符。
	ErrInvalidKey = errors.New("invalid setting key: must start with \"ohmynet.\" and use [a-zA-Z0-9._-]")
)

// ValidateKey 校验配置键是否符合 ohmynet. 前缀及安全字符约定。
func ValidateKey(key string) error {
	if !strings.HasPrefix(key, KeyPrefix) {
		return ErrInvalidKey
	}
	suffix := strings.TrimPrefix(key, KeyPrefix)
	if suffix == "" || len(key) > maxKeyLength {
		return ErrInvalidKey
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		valid := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-'
		if !valid {
			return ErrInvalidKey
		}
	}
	return nil
}

// Get 读取指定键的 JSON 配置并反序列化为类型 T。
// 当键不存在时返回零值、found=false、err=nil。
func Get[T any](app core.App, key string) (T, bool, error) {
	var zero T
	if app == nil {
		return zero, false, errors.New("settings app is nil")
	}
	if err := ValidateKey(key); err != nil {
		return zero, false, err
	}

	var raw string
	err := app.DB().
		Select("value").
		From("_params").
		Where(dbx.HashExp{"id": key}).
		Row(&raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return zero, false, nil
		}
		return zero, false, fmt.Errorf("read setting %q: %w", key, err)
	}

	var out T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return zero, false, fmt.Errorf("decode setting %q: %w", key, err)
	}
	return out, true, nil
}

// Set 将类型 T 序列化为 JSON 并原子写入（插入或更新）指定配置键。
func Set[T any](app core.App, key string, value T) error {
	if app == nil {
		return errors.New("settings app is nil")
	}
	if err := ValidateKey(key); err != nil {
		return err
	}

	payload, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode setting %q: %w", key, err)
	}

	nowStr := time.Now().UTC().Format("2006-01-02 15:04:05.000Z")
	_, err = app.DB().NewQuery(`
		INSERT INTO {{_params}} ([[id]], [[value]], [[created]], [[updated]])
		VALUES ({:id}, {:value}, {:created}, {:updated})
		ON CONFLICT([[id]]) DO UPDATE SET
			[[value]] = excluded.[[value]],
			[[updated]] = excluded.[[updated]]
	`).Bind(dbx.Params{
		"id":      key,
		"value":   string(payload),
		"created": nowStr,
		"updated": nowStr,
	}).Execute()
	if err != nil {
		return fmt.Errorf("save setting %q: %w", key, err)
	}
	return nil
}

// Delete 删除指定配置键；若键不存在则静默成功。
func Delete(app core.App, key string) error {
	if app == nil {
		return errors.New("settings app is nil")
	}
	if err := ValidateKey(key); err != nil {
		return err
	}
	_, err := app.DB().Delete("_params", dbx.HashExp{"id": key}).Execute()
	if err != nil {
		return fmt.Errorf("delete setting %q: %w", key, err)
	}
	return nil
}
