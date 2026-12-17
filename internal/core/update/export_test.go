package update

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/datalock"
)

// RecoverRestoreJournal 仅供包内测试获取数据目录独占锁并调用 RecoverRestoreJournalLocked。
func RecoverRestoreJournal(dataDir string, logger *slog.Logger) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	release, err := datalock.Acquire(dataDir)
	if err != nil {
		return err
	}
	defer release()
	return RecoverRestoreJournalLocked(dataDir, logger)
}

// CreateSnapshot 仅供包内测试获取数据目录独占锁并调用 CreateSnapshotLocked。
func CreateSnapshot(ctx context.Context, dataDir, fromVersion string, now time.Time, freeSpaceFn func(string) (uint64, error), protectedIDs ...string) (*SnapshotMeta, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("data directory is empty")
	}
	release, err := datalock.Acquire(dataDir)
	if err != nil {
		return nil, err
	}
	defer release()
	return CreateSnapshotLocked(ctx, dataDir, fromVersion, now, freeSpaceFn, protectedIDs...)
}

// RestoreSnapshot 仅供包内测试获取数据目录独占锁并调用 restoreSnapshotLocked。
func RestoreSnapshot(dataDir, snapshotID string) error {
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("data directory is empty")
	}
	release, err := datalock.Acquire(dataDir)
	if err != nil {
		return err
	}
	defer release()
	_, err = restoreSnapshotLocked(dataDir, snapshotID)
	return err
}
