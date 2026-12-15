package update

import "testing"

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
