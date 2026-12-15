// Package pbtest 仅为单元测试提供预迁移的 PocketBase 模板库复用与测试期低成本 bcrypt，
// 严禁任何非测试生产代码导入本包。
package pbtest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"golang.org/x/crypto/bcrypt"

	_ "github.com/Derrors/ohmynet/migrations"
)

var (
	templateOnce  sync.Once
	templateFiles map[string][]byte
	templateErr   error
)

func initTemplate() {
	templateOnce.Do(func() {
		tplDir, err := os.MkdirTemp("", "ohmynet-pbtest-template-*")
		if err != nil {
			templateErr = fmt.Errorf("create pbtest template dir: %w", err)
			return
		}
		defer func() { _ = os.RemoveAll(tplDir) }()

		app := core.NewBaseApp(core.BaseAppConfig{DataDir: tplDir})
		if err := app.Bootstrap(); err != nil {
			templateErr = fmt.Errorf("bootstrap pbtest template app: %w", err)
			return
		}
		if err := app.RunAllMigrations(); err != nil {
			_ = app.ClearBootstrap()
			templateErr = fmt.Errorf("run migrations on pbtest template app: %w", err)
			return
		}

		// 仅在测试模板库的认证集合中将 bcrypt cost 调低至 bcrypt.MinCost，
		// 生产代码路径不引入任何开关或降级逻辑。
		authCols, err := app.FindAllCollections(core.CollectionTypeAuth)
		if err != nil {
			_ = app.ClearBootstrap()
			templateErr = fmt.Errorf("list auth collections for pbtest template: %w", err)
			return
		}
		for _, col := range authCols {
			if pwField, ok := col.Fields.GetByName(core.FieldNamePassword).(*core.PasswordField); ok && pwField != nil {
				pwField.Cost = bcrypt.MinCost
				if err := app.Save(col); err != nil {
					_ = app.ClearBootstrap()
					templateErr = fmt.Errorf("save test bcrypt cost on %s: %w", col.Name, err)
					return
				}
			}
		}

		if _, err := app.DB().NewQuery("PRAGMA wal_checkpoint(TRUNCATE)").Execute(); err != nil {
			_ = app.ClearBootstrap()
			templateErr = fmt.Errorf("checkpoint template data.db: %w", err)
			return
		}
		if app.AuxDB() != nil {
			if _, err := app.AuxDB().NewQuery("PRAGMA wal_checkpoint(TRUNCATE)").Execute(); err != nil {
				_ = app.ClearBootstrap()
				templateErr = fmt.Errorf("checkpoint template auxiliary.db: %w", err)
				return
			}
		}
		if err := app.ClearBootstrap(); err != nil {
			templateErr = fmt.Errorf("close pbtest template app: %w", err)
			return
		}

		entries, err := os.ReadDir(tplDir)
		if err != nil {
			templateErr = fmt.Errorf("read pbtest template dir: %w", err)
			return
		}
		files := make(map[string][]byte, len(entries))
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			if strings.HasSuffix(name, "-wal") || strings.HasSuffix(name, "-shm") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(tplDir, name))
			if err != nil {
				templateErr = fmt.Errorf("read template file %s: %w", name, err)
				return
			}
			files[name] = raw
		}
		if _, ok := files["data.db"]; !ok {
			templateErr = fmt.Errorf("pbtest template missing data.db")
			return
		}
		templateFiles = files
	})
}

// NewApp 在独立临时目录中拷贝预迁移模板库并完成 Bootstrap（自动注册 ClearBootstrap 清理）。
func NewApp(tb testing.TB) *core.BaseApp {
	tb.Helper()
	return NewAppAt(tb, tb.TempDir())
}

// NewAppAt 在指定目录中拷贝预迁移模板库并完成 Bootstrap（自动注册 ClearBootstrap 清理）。
func NewAppAt(tb testing.TB, dataDir string) *core.BaseApp {
	tb.Helper()
	initTemplate()
	if templateErr != nil {
		tb.Fatalf("pbtest template init failed: %v", templateErr)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		tb.Fatalf("pbtest mkdir %s: %v", dataDir, err)
	}
	for name, raw := range templateFiles {
		dst := filepath.Join(dataDir, name)
		if err := os.WriteFile(dst, raw, 0o600); err != nil {
			tb.Fatalf("pbtest copy %s: %v", name, err)
		}
	}
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: dataDir})
	if err := app.Bootstrap(); err != nil {
		tb.Fatalf("pbtest bootstrap: %v", err)
	}
	tb.Cleanup(func() { _ = app.ClearBootstrap() })
	return app
}
