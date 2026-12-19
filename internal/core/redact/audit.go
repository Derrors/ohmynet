package redact

import (
	"bytes"
	"encoding"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"reflect"
	"strconv"
	"strings"
)

// NormalizeJSONValue 将任意 Go 值（含嵌套结构体、带类型切片与映射）通过 JSON 编解码归一为通用 JSON 值树，
// 保留数字原始字面量（json.Number），供递归脱敏与裁剪统一遍历。
func NormalizeJSONValue(v any) (any, bool) {
	if v == nil {
		return nil, true
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var normalized any
	if err := dec.Decode(&normalized); err != nil {
		return nil, false
	}
	return normalized, true
}

var auditSensitiveValueKeys = map[string]struct{}{
	"password":        {},
	"passwd":          {},
	"secret":          {},
	"token":           {},
	"api_key":         {},
	"access_token":    {},
	"refresh_token":   {},
	"auth_token":      {},
	"plaintext_token": {},
	"private_key":     {},
	"tls_client_key":  {},
	"authorization":   {},
	"cookie":          {},
	"credential":      {},
	"credentials":     {},
	"basic_auth":      {},
	"ciphertext":      {},
	"master_key":      {},
	"license_key":     {},
}

func isAuditSensitiveValueKey(k string) bool {
	_, ok := auditSensitiveValueKeys[strings.ToLower(strings.TrimSpace(k))]
	return ok
}

const maxAuditRedactDepth = 32

const unserializableAuditPlaceholder = "[unserializable]"

type auditVisitKey struct {
	ptr uintptr
	typ reflect.Type
}

var (
	jsonMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	textMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
	rawMessageType    = reflect.TypeOf(json.RawMessage(nil))
	lockMethodType    = reflect.TypeOf((*interface{ Lock() })(nil)).Elem()
)

// typeContainsNoCopyOrLocker 递归检查类型按值复制时是否会复制 sync.Locker（含 sync.Mutex / sync.RWMutex）
// 或遵循 noCopy 约定的字段（含未导出字段），避免为调用指针接收者 Marshaler 复制已加锁的互斥锁导致永久死锁。
func typeContainsNoCopyOrLocker(t reflect.Type) bool {
	return typeContainsNoCopyOrLockerSeen(t, make(map[reflect.Type]bool))
}

func typeContainsNoCopyOrLockerSeen(t reflect.Type, seen map[reflect.Type]bool) bool {
	if t == nil || seen[t] {
		return false
	}
	seen[t] = true
	if t.Implements(lockMethodType) {
		return true
	}
	if t.Kind() != reflect.Pointer && reflect.PointerTo(t).Implements(lockMethodType) {
		return true
	}
	switch t.Kind() {
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			if typeContainsNoCopyOrLockerSeen(t.Field(i).Type, seen) {
				return true
			}
		}
	case reflect.Array:
		return typeContainsNoCopyOrLockerSeen(t.Elem(), seen)
	}
	return false
}

// AuditDetailWithKey 先在顶层做一次 JSON 归一（覆盖嵌套 map/slice 与任意结构体），
// 再递归对字符串值执行统一脱敏（URL 凭据与查询参数、PEM、token 等）并对敏感键下的标量值遮蔽。
// 当部分字段无法 JSON 序列化（如 NaN/Inf、chan、func、循环引用）或包含不可取址的指针接收者 Marshaler 时，
// 改为单趟逐键反射遍历，按 encoding/json 优先级遵守 json.Marshaler / json.RawMessage / encoding.TextMarshaler
// （对不可取址但指针类型实现了 Marshaler 的值复制一份可取址副本调用；若类型含 sync.Locker 或 noCopy 字段则不复制并直接输出占位符），
// 按当前递归路径检测循环引用；
// 若自定义 Marshaler 内部发生 panic，统一 recover 并返回占位符与 audit_detail_unserializable 标记，避免击穿后台协程。
func AuditDetailWithKey(key []byte, detail map[string]any) (res map[string]any) {
	if len(detail) == 0 {
		return map[string]any{}
	}
	defer func() {
		if recover() != nil {
			res = map[string]any{
				"audit_detail_unserializable": true,
				"detail":                      unserializableAuditPlaceholder,
			}
		}
	}()
	if !hasNonAddressablePtrMarshaler(detail) {
		if norm, ok := NormalizeJSONValue(detail); ok {
			sanitized := redactAuditValue(key, norm, false)
			if m, ok := sanitized.(map[string]any); ok && m != nil {
				return m
			}
			return map[string]any{}
		}
	}
	visiting := make(map[auditVisitKey]struct{})
	if rv := reflect.ValueOf(detail); rv.Kind() == reflect.Map && !rv.IsNil() {
		vk := auditVisitKey{ptr: rv.Pointer(), typ: rv.Type()}
		visiting[vk] = struct{}{}
		defer delete(visiting, vk)
	}
	out := make(map[string]any, len(detail))
	for k, v := range detail {
		out[k] = normalizeAndRedactAuditValue(key, reflect.ValueOf(v), isAuditSensitiveValueKey(k), 1, visiting)
	}
	return out
}

func hasNonAddressablePtrMarshaler(detail map[string]any) bool {
	visiting := make(map[auditVisitKey]struct{})
	clean := make(map[auditVisitKey]struct{})
	if rv := reflect.ValueOf(detail); rv.Kind() == reflect.Map && !rv.IsNil() {
		vk := auditVisitKey{ptr: rv.Pointer(), typ: rv.Type()}
		visiting[vk] = struct{}{}
		defer delete(visiting, vk)
	}
	for _, v := range detail {
		if scanNonAddressablePtrMarshaler(reflect.ValueOf(v), 1, visiting, clean) {
			return true
		}
	}
	return false
}

func scanNonAddressablePtrMarshaler(rv reflect.Value, depth int, visiting, clean map[auditVisitKey]struct{}) bool {
	if !rv.IsValid() {
		return false
	}
	if depth >= maxAuditRedactDepth {
		return true
	}
	for rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return false
		}
		rv = rv.Elem()
	}
	t := rv.Type()
	if t == rawMessageType || t.Implements(jsonMarshalerType) || t.Implements(textMarshalerType) {
		return false
	}
	if !rv.CanAddr() && (reflect.PointerTo(t).Implements(jsonMarshalerType) || reflect.PointerTo(t).Implements(textMarshalerType)) {
		return true
	}
	switch rv.Kind() {
	case reflect.Pointer:
		if rv.IsNil() {
			return false
		}
		vk := auditVisitKey{ptr: rv.Pointer(), typ: t}
		if _, ok := clean[vk]; ok {
			return false
		}
		if _, seen := visiting[vk]; seen {
			return true
		}
		visiting[vk] = struct{}{}
		defer delete(visiting, vk)
		if scanNonAddressablePtrMarshaler(rv.Elem(), depth+1, visiting, clean) {
			return true
		}
		clean[vk] = struct{}{}
	case reflect.Map:
		if rv.IsNil() {
			return false
		}
		vk := auditVisitKey{ptr: rv.Pointer(), typ: t}
		if _, ok := clean[vk]; ok {
			return false
		}
		if _, seen := visiting[vk]; seen {
			return true
		}
		visiting[vk] = struct{}{}
		defer delete(visiting, vk)
		iter := rv.MapRange()
		for iter.Next() {
			if scanNonAddressablePtrMarshaler(iter.Value(), depth+1, visiting, clean) {
				return true
			}
		}
		clean[vk] = struct{}{}
	case reflect.Slice:
		if rv.IsNil() || rv.Len() == 0 || t.Elem().Kind() == reflect.Uint8 {
			return false
		}
		vk := auditVisitKey{ptr: rv.Pointer(), typ: t}
		if _, ok := clean[vk]; ok {
			return false
		}
		if _, seen := visiting[vk]; seen {
			return true
		}
		visiting[vk] = struct{}{}
		defer delete(visiting, vk)
		for i := 0; i < rv.Len(); i++ {
			if scanNonAddressablePtrMarshaler(rv.Index(i), depth+1, visiting, clean) {
				return true
			}
		}
		clean[vk] = struct{}{}
	case reflect.Array:
		for i := 0; i < rv.Len(); i++ {
			if scanNonAddressablePtrMarshaler(rv.Index(i), depth+1, visiting, clean) {
				return true
			}
		}
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			sf := t.Field(i)
			if !sf.IsExported() {
				continue
			}
			if _, skip := auditStructFieldName(sf); skip {
				continue
			}
			if scanNonAddressablePtrMarshaler(rv.Field(i), depth+1, visiting, clean) {
				return true
			}
		}
	}
	return false
}

func decodeAndRedactJSONBytes(key []byte, raw []byte, forceRedact bool) any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return unserializableAuditPlaceholder
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return unserializableAuditPlaceholder
	}
	return redactAuditValue(key, decoded, forceRedact)
}

func tryAuditCustomMarshaler(key []byte, rv reflect.Value, forceRedact bool) (any, bool) {
	// 显式处理 json.RawMessage：按 JSON 解码后再脱敏，非法 JSON 一律输出占位符，绝不做 base64。
	if rv.Type() == rawMessageType {
		if rv.IsNil() {
			return nil, true
		}
		return decodeAndRedactJSONBytes(key, rv.Bytes(), forceRedact), true
	}

	// 按 encoding/json 优先级并更严格脱敏：先 json.Marshaler，再 encoding.TextMarshaler；
	// 即使值不可取址，只要其指针类型实现了 Marshaler，也复制一份可取址副本调用，防止字段明文泄漏。
	if rv.CanInterface() {
		if rv.Type().Implements(jsonMarshalerType) {
			jm := rv.Interface().(json.Marshaler)
			b, err := jm.MarshalJSON()
			if err != nil {
				return unserializableAuditPlaceholder, true
			}
			return decodeAndRedactJSONBytes(key, b, forceRedact), true
		}
		if reflect.PointerTo(rv.Type()).Implements(jsonMarshalerType) {
			var ptr reflect.Value
			if rv.CanAddr() {
				ptr = rv.Addr()
			} else {
				if typeContainsNoCopyOrLocker(rv.Type()) {
					return unserializableAuditPlaceholder, true
				}
				ptr = reflect.New(rv.Type())
				ptr.Elem().Set(rv)
			}
			jm := ptr.Interface().(json.Marshaler)
			b, err := jm.MarshalJSON()
			if err != nil {
				return unserializableAuditPlaceholder, true
			}
			return decodeAndRedactJSONBytes(key, b, forceRedact), true
		}
		if rv.Type().Implements(textMarshalerType) {
			tm := rv.Interface().(encoding.TextMarshaler)
			b, err := tm.MarshalText()
			if err != nil {
				return unserializableAuditPlaceholder, true
			}
			return redactAuditValue(key, string(b), forceRedact), true
		}
		if reflect.PointerTo(rv.Type()).Implements(textMarshalerType) {
			var ptr reflect.Value
			if rv.CanAddr() {
				ptr = rv.Addr()
			} else {
				if typeContainsNoCopyOrLocker(rv.Type()) {
					return unserializableAuditPlaceholder, true
				}
				ptr = reflect.New(rv.Type())
				ptr.Elem().Set(rv)
			}
			tm := ptr.Interface().(encoding.TextMarshaler)
			b, err := tm.MarshalText()
			if err != nil {
				return unserializableAuditPlaceholder, true
			}
			return redactAuditValue(key, string(b), forceRedact), true
		}
	}
	return nil, false
}

func normalizeAndRedactAuditValue(key []byte, rv reflect.Value, forceRedact bool, depth int, visiting map[auditVisitKey]struct{}) any {
	if !rv.IsValid() {
		return nil
	}
	if depth >= maxAuditRedactDepth {
		return unserializableAuditPlaceholder
	}
	for rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return nil
		}
		rv = rv.Elem()
	}

	switch rv.Kind() {
	case reflect.Pointer:
		if rv.IsNil() {
			return nil
		}
		vk := auditVisitKey{ptr: rv.Pointer(), typ: rv.Type()}
		if _, seen := visiting[vk]; seen {
			return unserializableAuditPlaceholder
		}
		visiting[vk] = struct{}{}
		defer delete(visiting, vk)
		if res, handled := tryAuditCustomMarshaler(key, rv, forceRedact); handled {
			return res
		}
		return normalizeAndRedactAuditValue(key, rv.Elem(), forceRedact, depth+1, visiting)

	case reflect.Map:
		if !rv.IsNil() {
			vk := auditVisitKey{ptr: rv.Pointer(), typ: rv.Type()}
			if _, seen := visiting[vk]; seen {
				return unserializableAuditPlaceholder
			}
			visiting[vk] = struct{}{}
			defer delete(visiting, vk)
		}
		if res, handled := tryAuditCustomMarshaler(key, rv, forceRedact); handled {
			return res
		}
		if rv.IsNil() {
			return nil
		}

		out := make(map[string]any, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			kStr, ok := auditMapKeyString(iter.Key())
			if !ok {
				return unserializableAuditPlaceholder
			}
			childForce := forceRedact || isAuditSensitiveValueKey(kStr)
			out[kStr] = normalizeAndRedactAuditValue(key, iter.Value(), childForce, depth+1, visiting)
		}
		return out

	case reflect.Slice:
		if !rv.IsNil() && rv.Len() > 0 && rv.Type().Elem().Kind() != reflect.Uint8 {
			vk := auditVisitKey{ptr: rv.Pointer(), typ: rv.Type()}
			if _, seen := visiting[vk]; seen {
				return unserializableAuditPlaceholder
			}
			visiting[vk] = struct{}{}
			defer delete(visiting, vk)
		}
		if res, handled := tryAuditCustomMarshaler(key, rv, forceRedact); handled {
			return res
		}
		if rv.IsNil() {
			return nil
		}
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			return redactAuditValue(key, base64.StdEncoding.EncodeToString(rv.Bytes()), forceRedact)
		}
		out := make([]any, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			out[i] = normalizeAndRedactAuditValue(key, rv.Index(i), forceRedact, depth+1, visiting)
		}
		return out
	}

	if res, handled := tryAuditCustomMarshaler(key, rv, forceRedact); handled {
		return res
	}

	switch rv.Kind() {
	case reflect.Array:
		out := make([]any, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			out[i] = normalizeAndRedactAuditValue(key, rv.Index(i), forceRedact, depth+1, visiting)
		}
		return out

	case reflect.String:
		return redactAuditValue(key, rv.String(), forceRedact)

	case reflect.Bool:
		return redactAuditValue(key, rv.Bool(), forceRedact)

	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return redactAuditValue(key, rv.Int(), forceRedact)

	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return redactAuditValue(key, rv.Uint(), forceRedact)

	case reflect.Float32, reflect.Float64:
		f := rv.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return unserializableAuditPlaceholder
		}
		return redactAuditValue(key, f, forceRedact)

	case reflect.Struct:
		rt := rv.Type()
		out := make(map[string]any, rt.NumField())
		for i := 0; i < rt.NumField(); i++ {
			sf := rt.Field(i)
			if !sf.IsExported() {
				continue
			}
			name, skip := auditStructFieldName(sf)
			if skip {
				continue
			}
			childForce := forceRedact || isAuditSensitiveValueKey(name)
			out[name] = normalizeAndRedactAuditValue(key, rv.Field(i), childForce, depth+1, visiting)
		}
		return out

	default:
		return unserializableAuditPlaceholder
	}
}

func auditMapKeyString(kv reflect.Value) (string, bool) {
	switch kv.Kind() {
	case reflect.String:
		return kv.String(), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(kv.Int(), 10), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return strconv.FormatUint(kv.Uint(), 10), true
	default:
		if tm, ok := kv.Interface().(encoding.TextMarshaler); ok {
			b, err := tm.MarshalText()
			if err != nil {
				return "", false
			}
			return string(b), true
		}
		return "", false
	}
}

func auditStructFieldName(sf reflect.StructField) (string, bool) {
	tag := sf.Tag.Get("json")
	if tag == "-" {
		return "", true
	}
	if tag != "" {
		if idx := strings.IndexByte(tag, ','); idx >= 0 {
			tag = tag[:idx]
		}
		if tag != "" {
			return tag, false
		}
	}
	return sf.Name, false
}

func redactAuditValue(key []byte, v any, forceRedact bool) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			childForce := forceRedact || isAuditSensitiveValueKey(k)
			out[k] = redactAuditValue(key, val, childForce)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactAuditValue(key, item, forceRedact)
		}
		return out
	case string:
		if x == "" {
			return ""
		}
		if forceRedact {
			if strings.HasPrefix(x, "«redacted:") && strings.HasSuffix(x, "»") {
				return x
			}
			return TokenWithKey(key, x)
		}
		return TextWithKey(key, x)
	default:
		if forceRedact && v != nil {
			return TokenWithKey(key, fmt.Sprint(v))
		}
		return v
	}
}
