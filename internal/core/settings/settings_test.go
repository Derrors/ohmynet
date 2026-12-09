package settings_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/settings"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

type sampleConfig struct {
	Interval int      `json:"interval"`
	Servers  []string `json:"servers"`
	Enabled  bool     `json:"enabled"`
}

func newTestApp(t *testing.T) core.App {
	t.Helper()
	app := core.NewBaseApp(core.BaseAppConfig{
		DataDir: filepath.Join(t.TempDir(), "pb_data"),
	})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap app: %v", err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}
	t.Cleanup(func() {
		_ = app.ResetBootstrapState()
	})
	return app
}

func TestSettingsGetSetDelete(t *testing.T) {
	app := newTestApp(t)

	const key = "ohmynet.test.sample"
	got, found, err := settings.Get[sampleConfig](app, key)
	if err != nil {
		t.Fatalf("get missing key: %v", err)
	}
	if found {
		t.Fatalf("expected missing key found=false, got %+v", got)
	}

	want1 := sampleConfig{
		Interval: 30,
		Servers:  []string{"192.0.2.53:53"},
		Enabled:  true,
	}
	if err := settings.Set(app, key, want1); err != nil {
		t.Fatalf("set initial value: %v", err)
	}

	got, found, err = settings.Get[sampleConfig](app, key)
	if err != nil || !found {
		t.Fatalf("get saved key: found=%v err=%v", found, err)
	}
	if got.Interval != want1.Interval || !got.Enabled || len(got.Servers) != 1 || got.Servers[0] != "192.0.2.53:53" {
		t.Fatalf("unexpected value: %+v", got)
	}

	want2 := sampleConfig{
		Interval: 15,
		Servers:  []string{"192.0.2.53:53", "198.51.100.53:53"},
		Enabled:  false,
	}
	if err := settings.Set(app, key, want2); err != nil {
		t.Fatalf("update existing key: %v", err)
	}
	got, found, err = settings.Get[sampleConfig](app, key)
	if err != nil || !found || got.Interval != 15 || got.Enabled || len(got.Servers) != 2 {
		t.Fatalf("unexpected updated value: found=%v err=%v val=%+v", found, err, got)
	}

	if err := settings.Delete(app, key); err != nil {
		t.Fatalf("delete key: %v", err)
	}
	_, found, err = settings.Get[sampleConfig](app, key)
	if err != nil || found {
		t.Fatalf("expected deleted key absent, found=%v err=%v", found, err)
	}
}

func TestSettingsRejectsInvalidKeys(t *testing.T) {
	app := newTestApp(t)

	badKeys := []string{
		"",
		"netdiag.settings",
		"ohmynet.",
		"ohmynet.bad key",
		"ohmynet.bad/key",
		"ohmynet.bad;drop",
	}
	for _, k := range badKeys {
		if _, _, err := settings.Get[sampleConfig](app, k); !errors.Is(err, settings.ErrInvalidKey) {
			t.Errorf("Get(%q): expected ErrInvalidKey, got %v", k, err)
		}
		if err := settings.Set(app, k, sampleConfig{}); !errors.Is(err, settings.ErrInvalidKey) {
			t.Errorf("Set(%q): expected ErrInvalidKey, got %v", k, err)
		}
		if err := settings.Delete(app, k); !errors.Is(err, settings.ErrInvalidKey) {
			t.Errorf("Delete(%q): expected ErrInvalidKey, got %v", k, err)
		}
	}
}
