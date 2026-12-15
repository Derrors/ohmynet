package update

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
)

func TestValidateSnapshotID(t *testing.T) {
	invalid := []string{
		"",
		".",
		"..",
		"../escape",
		"foo..bar",
		"a/b",
		"a\\b",
		"bad space",
	}
	for _, id := range invalid {
		if err := validateSnapshotID(id); err == nil {
			t.Errorf("expected validateSnapshotID(%q) to fail, got nil", id)
		}
	}

	valid := []string{
		"20261216T000000Z-v1.0.0",
		"snap_01+rc.1",
		"v1.2.3",
	}
	for _, id := range valid {
		if err := validateSnapshotID(id); err != nil {
			t.Errorf("expected validateSnapshotID(%q) to succeed, got %v", id, err)
		}
	}
}

type failingAuditRecorder struct {
	err error
}

func (f failingAuditRecorder) Record(context.Context, audit.Event) error {
	return f.err
}

func TestDrainPendingAuditsRedactsWarnLogError(t *testing.T) {
	dataDir := t.TempDir()
	if err := appendPendingAudits(dataDir, []PendingAudit{{
		Time:        time.Now().UTC(),
		FromVersion: "v0.1.0",
		ToVersion:   "v0.2.0",
		Result:      "ok",
		Source:      "manual",
	}}); err != nil {
		t.Fatalf("appendPendingAudits: %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	rec := failingAuditRecorder{
		err: errors.New("audit write failed: https://admin:TOP_SECRET_PW@example.com/hook?token=LEAKED_TOKEN_99"),
	}
	if n := DrainPendingAudits(context.Background(), dataDir, rec, logger); n != 0 {
		t.Fatalf("expected 0 written events, got %d", n)
	}

	out := logBuf.String()
	if !strings.Contains(out, "level=WARN") {
		t.Fatalf("expected WARN log entry, got: %s", out)
	}
	for _, secretText := range []string{"TOP_SECRET_PW", "LEAKED_TOKEN_99"} {
		if strings.Contains(out, secretText) {
			t.Fatalf("WARN log must redact %q, got: %s", secretText, out)
		}
	}
}
