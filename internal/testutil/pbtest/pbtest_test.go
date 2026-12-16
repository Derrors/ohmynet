package pbtest_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"golang.org/x/crypto/bcrypt"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
)

// TestProductionAuthCollectionPasswordCostUnchanged 证明生产迁移路径的 bcrypt cost 未被任何测试提速改动降低，
// 同时验证仅测试模板库使用 bcrypt.MinCost。
func TestProductionAuthCollectionPasswordCostUnchanged(t *testing.T) {
	t.Parallel()

	// 1. 生产路径（直接 Bootstrap + RunAllMigrations，不经 pbtest）必须保持默认高强度 cost（>= bcrypt.DefaultCost）。
	prodApp := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := prodApp.Bootstrap(); err != nil {
		t.Fatalf("bootstrap prod app: %v", err)
	}
	t.Cleanup(func() { _ = prodApp.ClearBootstrap() })
	if err := prodApp.RunAllMigrations(); err != nil {
		t.Fatalf("run production migrations: %v", err)
	}

	authCols, err := prodApp.FindAllCollections(core.CollectionTypeAuth)
	if err != nil {
		t.Fatalf("find prod auth collections: %v", err)
	}
	if len(authCols) == 0 {
		t.Fatal("expected at least one auth collection")
	}
	for _, col := range authCols {
		pwField, ok := col.Fields.GetByName(core.FieldNamePassword).(*core.PasswordField)
		if !ok || pwField == nil {
			t.Fatalf("auth collection %s missing password field", col.Name)
		}
		if pwField.Cost != 0 && pwField.Cost < bcrypt.DefaultCost {
			t.Fatalf("production auth collection %s password cost lowered to %d (want 0 or >= %d)", col.Name, pwField.Cost, bcrypt.DefaultCost)
		}
	}

	usersCol, err := prodApp.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatalf("find users collection: %v", err)
	}
	prodRec := core.NewRecord(usersCol)
	prodRec.Set("email", "prod-cost@example.com")
	prodRec.Set("password", "ProdStrongPass123!")
	prodRec.Set("role", "admin")
	if err := prodApp.Save(prodRec); err != nil {
		t.Fatalf("save prod user: %v", err)
	}
	prodHash := prodRec.GetString("password:hash")
	prodCost, err := bcrypt.Cost([]byte(prodHash))
	if err != nil {
		t.Fatalf("parse prod bcrypt hash cost: %v", err)
	}
	if prodCost < bcrypt.DefaultCost {
		t.Fatalf("production password hash cost = %d, want >= %d", prodCost, bcrypt.DefaultCost)
	}

	// 2. 测试模板库（pbtest.NewApp）仅对测试使用 bcrypt.MinCost，且已包含完整迁移集合。
	testApp := pbtest.NewApp(t)
	testUsersCol, err := testApp.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatalf("find test users collection: %v", err)
	}
	testRec := core.NewRecord(testUsersCol)
	testRec.Set("email", "test-cost@example.com")
	testRec.Set("password", "TestStrongPass123!")
	testRec.Set("role", "admin")
	if err := testApp.Save(testRec); err != nil {
		t.Fatalf("save test user: %v", err)
	}
	testCost, err := bcrypt.Cost([]byte(testRec.GetString("password:hash")))
	if err != nil {
		t.Fatalf("parse test bcrypt hash cost: %v", err)
	}
	if testCost != bcrypt.MinCost {
		t.Fatalf("pbtest password hash cost = %d, want %d", testCost, bcrypt.MinCost)
	}
}

// TestPBTestNotImportedByProductionCode 通过 AST 守卫确保全仓任何非测试生产源码都不会导入 internal/testutil/pbtest。
func TestPBTestNotImportedByProductionCode(t *testing.T) {
	t.Parallel()

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to locate test file")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", ".."))
	fset := token.NewFileSet()

	for _, root := range []string{"cmd", "internal", "migrations"} {
		base := filepath.Join(repoRoot, root)
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if d.Name() == "testutil" || d.Name() == "node_modules" || d.Name() == "dist" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, imp := range f.Imports {
				p, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					continue
				}
				if strings.HasPrefix(p, "github.com/Derrors/ohmynet/internal/testutil") {
					rel, _ := filepath.Rel(repoRoot, path)
					t.Errorf("production file %s must not import test-only helper %q", rel, p)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
}
