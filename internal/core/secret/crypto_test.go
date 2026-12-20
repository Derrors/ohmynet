package secret_test

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/secret"
)

func TestSealAndOpenRecordDomainIsolationAndLegacyCompatibility(t *testing.T) {
	t.Parallel()
	mk := &secret.MasterKey{Bytes: bytes.Repeat([]byte{0x42}, 32), Version: 1}

	// 以下三组样本由旧版 SealRecord(mk, "<domain>:<id>", plaintext) 生成，
	// 断言引入强类型 RecordDomain 后 AAD 字节完全一致，存量密文无需迁移即可解密。
	goldenCases := []struct {
		name     string
		domain   secret.RecordDomain
		recordID string
		ct       string
		nonce    string
		want     string
	}{
		{
			name:     "snapshot",
			domain:   secret.SnapshotDomain(),
			recordID: "rec-snap-001",
			ct:       "IHaVOetkia3ndCSmyv2HoQZfU2na+p3GQZhepQZns0x/6B0=",
			nonce:    "6bQcdSTAIwuwiCSN",
			want:     "snapshot-payload-v1",
		},
		{
			name:     "proxy_snapshot",
			domain:   secret.ProxySnapshotDomain(),
			recordID: "rec-psnap-001",
			ct:       "HTtqZDJhYPVi6i1C4rmbqdhNGmm+jBtGEd4rvMHH52yp+aNxjUv4jX8=",
			nonce:    "bZvkcLtS6roTIY/k",
			want:     "proxy-snapshot-payload-v1",
		},
		{
			name:     "proxy_manual_node",
			domain:   secret.ProxyManualNodeDomain(),
			recordID: "rec-node-001",
			ct:       "KUBA4fS1tSaZOecHkwNt4HJllwYiyi+77EpDUwel9uA+",
			nonce:    "INgFScVK3BF5fVyT",
			want:     `{"name":"node-a"}`,
		},
	}

	allDomains := []secret.RecordDomain{
		secret.SnapshotDomain(),
		secret.ProxySnapshotDomain(),
		secret.ProxyManualNodeDomain(),
	}

	for _, tc := range goldenCases {
		t.Run("legacy_"+tc.name, func(t *testing.T) {
			got, err := secret.OpenRecord(mk, tc.domain, tc.recordID, tc.ct, tc.nonce)
			if err != nil {
				t.Fatalf("OpenRecord(%s): %v", tc.name, err)
			}
			if got != tc.want {
				t.Fatalf("OpenRecord(%s) = %q, want %q", tc.name, got, tc.want)
			}
			for _, other := range allDomains {
				if other == tc.domain {
					continue
				}
				if _, err := secret.OpenRecord(mk, other, tc.recordID, tc.ct, tc.nonce); !errors.Is(err, secret.ErrDecryptFailed) {
					t.Fatalf("expected cross-domain OpenRecord(%s -> %+v) to fail with ErrDecryptFailed, got %v", tc.name, other, err)
				}
			}
			if _, err := secret.OpenRecord(mk, secret.RecordDomain{}, tc.recordID, tc.ct, tc.nonce); !errors.Is(err, secret.ErrDecryptFailed) {
				t.Fatalf("expected zero RecordDomain OpenRecord to fail with ErrDecryptFailed, got %v", err)
			}
		})
	}

	t.Run("roundtrip_and_zero_domain_rejected", func(t *testing.T) {
		if _, _, _, err := secret.SealRecord(mk, secret.RecordDomain{}, "rec-1", "payload"); err == nil {
			t.Fatal("expected SealRecord with zero RecordDomain to fail")
		}
		ct, nonce, ver, err := secret.SealRecord(mk, secret.SnapshotDomain(), "rec-roundtrip", "secret-body")
		if err != nil {
			t.Fatalf("SealRecord: %v", err)
		}
		if ver != 1 {
			t.Fatalf("expected key version 1, got %d", ver)
		}
		plain, err := secret.OpenRecord(mk, secret.SnapshotDomain(), "rec-roundtrip", ct, nonce)
		if err != nil || plain != "secret-body" {
			t.Fatalf("OpenRecord roundtrip: plain=%q err=%v", plain, err)
		}
		if _, err := secret.OpenRecord(mk, secret.ProxyManualNodeDomain(), "rec-roundtrip", ct, nonce); !errors.Is(err, secret.ErrDecryptFailed) {
			t.Fatalf("expected cross-domain OpenRecord to fail with ErrDecryptFailed, got %v", err)
		}
		if _, err := secret.OpenRecord(mk, secret.SnapshotDomain(), "rec-other", ct, nonce); !errors.Is(err, secret.ErrDecryptFailed) {
			t.Fatalf("expected wrong recordID OpenRecord to fail with ErrDecryptFailed, got %v", err)
		}
	})
}

func TestNoExportedWritableRecordDomainVariables(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	var files []*ast.File

	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		files = append(files, file)
		return nil
	})
	if err != nil {
		t.Fatalf("walk secret package: %v", err)
	}
	violations := checkRecordDomainExportGuard(fset, files...)
	if len(violations) > 0 {
		t.Fatalf("found forbidden exported domain declarations:\n%s", strings.Join(violations, "\n"))
	}
}

func TestRecordDomainExportGuardCatchesBypassPatterns(t *testing.T) {
	t.Parallel()
	const srcA = `package secret

var ExportedDomain = SnapshotDomain()
var hiddenCustom = RecordDomain{}
func MutableDomain() *RecordDomain { return nil }
func MutableDomains() []*RecordDomain { return nil }
func MutableDomainMap() map[string]*RecordDomain { return nil }

type DomainHolder struct {
	D *RecordDomain
}

func LeakViaStructField() DomainHolder { return DomainHolder{D: &recordDomainSnapshot} }
func LeakViaAny() any { return &recordDomainProxySnapshot }
func LeakViaCallback(fn func(*RecordDomain)) { fn(&recordDomainProxyManualNode) }
func SafeDomain() RecordDomain { return RecordDomain{} }
`
	const srcB = `package secret

func LeakCrossFileCustomDomainVar() any { return &hiddenCustom }
`
	fset := token.NewFileSet()
	fileA, err := parser.ParseFile(fset, "bad_a.go", srcA, 0)
	if err != nil {
		t.Fatalf("parse snippet A: %v", err)
	}
	fileB, err := parser.ParseFile(fset, "bad_b.go", srcB, 0)
	if err != nil {
		t.Fatalf("parse snippet B: %v", err)
	}
	got := checkRecordDomainExportGuard(fset, fileA, fileB)
	if len(got) != 8 {
		t.Fatalf("expected 8 violations (1 exported var + 3 pointer-returning funcs + 3 &recordDomain* + 1 cross-file &hiddenCustom), got %d:\n%s", len(got), strings.Join(got, "\n"))
	}
}

func checkRecordDomainExportGuard(fset *token.FileSet, files ...*ast.File) []string {
	var violations []string
	domainVarNames := make(map[string]bool)

	// 第一遍在全包范围内收集所有 RecordDomain 包级变量名，并拒绝任何导出的可写域变量。
	for _, file := range files {
		for _, decl := range file.Decls {
			d, ok := decl.(*ast.GenDecl)
			if !ok || d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				typeMentionsDomain := exprMentionsRecordDomain(vs.Type)
				for idx, name := range vs.Names {
					rhsMentionsDomain := idx < len(vs.Values) && exprMentionsRecordDomain(vs.Values[idx])
					isDomainVar := typeMentionsDomain || rhsMentionsDomain || strings.Contains(name.Name, "Domain") || strings.HasPrefix(name.Name, "recordDomain")
					if isDomainVar {
						domainVarNames[name.Name] = true
					}
					if !name.IsExported() {
						continue
					}
					if isDomainVar {
						pos := fset.Position(name.Pos())
						violations = append(violations, pos.String()+": exported writable domain var "+name.Name+" is forbidden; expose a read-only accessor function instead")
					}
				}
			}
		}
	}

	// 第二遍在全包范围内校验导出函数返回值及对任意包级 domain 变量（含跨文件）的取地址操作。
	for _, file := range files {
		for _, decl := range file.Decls {
			d, ok := decl.(*ast.FuncDecl)
			if !ok || d.Name == nil || !d.Name.IsExported() || d.Type == nil || d.Type.Results == nil {
				continue
			}
			for _, field := range d.Type.Results.List {
				if typeReturnsRecordDomainPointer(field.Type) {
					pos := fset.Position(d.Name.Pos())
					violations = append(violations, pos.String()+": exported func "+d.Name.Name+" returns a pointer to RecordDomain; return RecordDomain by value instead")
					break
				}
			}
		}

		// 禁止非测试代码对包级 domain 变量取地址，阻断经由结构体字段、any 或回调参数间接泄出可变指针。
		ast.Inspect(file, func(n ast.Node) bool {
			u, ok := n.(*ast.UnaryExpr)
			if !ok || u.Op != token.AND {
				return true
			}
			target := u.X
			for {
				if p, ok := target.(*ast.ParenExpr); ok {
					target = p.X
					continue
				}
				break
			}
			if id, ok := target.(*ast.Ident); ok && (domainVarNames[id.Name] || strings.HasPrefix(id.Name, "recordDomain")) {
				pos := fset.Position(u.Pos())
				violations = append(violations, pos.String()+": taking address of package-level domain var "+id.Name+" is forbidden")
			}
			return true
		})
	}

	return violations
}

func typeReturnsRecordDomainPointer(expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		if star, ok := n.(*ast.StarExpr); ok && exprMentionsRecordDomain(star.X) {
			found = true
			return false
		}
		return true
	})
	return found
}

func exprMentionsRecordDomain(expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		if id, ok := n.(*ast.Ident); ok {
			if id.Name == "RecordDomain" || strings.Contains(id.Name, "Domain") || strings.HasPrefix(id.Name, "recordDomain") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}
