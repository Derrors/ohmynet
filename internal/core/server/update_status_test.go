package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/update"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestSystemUpdateStatusReadOnlyEndpointAndAuditDrain(t *testing.T) {
	t.Parallel()
	app, svcs, mux := setupServerTestEnv(t)

	// 1. Write sample update-status.json and update-audit-pending.json in DataRootDir
	if err := update.WriteStatusFile(svcs.DataRootDir, update.StatusFile{
		CheckedAt:       "2026-12-13T04:00:00Z",
		CurrentVersion:  "v0.1.0",
		LatestVersion:   "v0.2.0",
		UpdateAvailable: true,
		LastApplyAt:     "2026-12-12T03:00:00Z",
		LastApplyFrom:   "v0.0.9",
		LastApplyTo:     "v0.1.0",
		LastApplyResult: update.ApplyResultOK,
		LastSnapshotID:  "v0.0.9-20261212T030000Z",
	}); err != nil {
		t.Fatalf("write update-status.json: %v", err)
	}
	if err := update.AppendPendingAudit(svcs.DataRootDir, update.PendingAudit{
		Time:        time.Date(2026, 12, 12, 3, 0, 0, 0, time.UTC),
		FromVersion: "v0.0.9",
		ToVersion:   "v0.1.0",
		Result:      update.ApplyResultOK,
		SnapshotID:  "v0.0.9-20261212T030000Z",
		Source:      "online",
	}); err != nil {
		t.Fatalf("append pending audit: %v", err)
	}

	// 2. Unauthenticated -> 401
	recUnauth := httptest.NewRecorder()
	mux.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "/api/system/update-status", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d (%s)", recUnauth.Code, recUnauth.Body.String())
	}

	// 3. Create admin and viewer users and issue auth tokens
	usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatalf("find users collection: %v", err)
	}
	createToken := func(email, role string) string {
		rec := core.NewRecord(usersCol)
		rec.SetEmail(email)
		rec.SetPassword("StrongPass123!")
		rec.Set("role", role)
		if err := app.Save(rec); err != nil {
			t.Fatalf("create %s user: %v", role, err)
		}
		tok, err := rec.NewAuthToken()
		if err != nil {
			t.Fatalf("issue token for %s: %v", role, err)
		}
		return tok
	}
	adminTok := createToken("admin@example.com", auth.RoleAdmin)
	viewerTok := createToken("viewer@example.com", auth.RoleViewer)

	for name, tok := range map[string]string{"admin": adminTok, "viewer": viewerTok} {
		req := httptest.NewRequest(http.MethodGet, "/api/system/update-status", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s expected 200, got %d (%s)", name, rec.Code, rec.Body.String())
		}
		var got update.StatusSummary
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s decode response: %v", name, err)
		}
		if got.LatestVersion != "v0.2.0" || got.CheckedAt != "2026-12-13T04:00:00Z" || got.LastApplyResult != update.ApplyResultOK {
			t.Fatalf("%s unexpected status payload: %+v", name, got)
		}
		if got.Deployment == "" {
			t.Fatalf("%s expected non-empty deployment mode", name)
		}
	}

	// 4. Verify POST is rejected (read-only surface)
	reqPost := httptest.NewRequest(http.MethodPost, "/api/system/update-status", nil)
	reqPost.Header.Set("Authorization", "Bearer "+adminTok)
	recPost := httptest.NewRecorder()
	mux.ServeHTTP(recPost, reqPost)
	if recPost.Code == http.StatusOK {
		t.Fatalf("POST /api/system/update-status must not succeed, got %d", recPost.Code)
	}

	// 5. Verify GET /api/system/update-status is strictly read-only and did NOT drain pending audits (M8 R1 M2)
	pageBefore, err := svcs.Audit.Query(context.Background(), audit.QueryFilter{
		Action: audit.ActionSystemUpdate,
	})
	if err != nil {
		t.Fatalf("query audit_logs before drain: %v", err)
	}
	if pageBefore.TotalItems != 0 {
		t.Fatalf("GET /api/system/update-status must not drain pending audits, got %d entries", pageBefore.TotalItems)
	}

	// 6. Verify explicit DrainPendingAudits writes pending audit into audit_logs
	if n := update.DrainPendingAudits(context.Background(), svcs.DataRootDir, svcs.Audit, nil); n != 1 {
		t.Fatalf("expected 1 drained pending audit, got %d", n)
	}
	page, err := svcs.Audit.Query(context.Background(), audit.QueryFilter{
		Action: audit.ActionSystemUpdate,
	})
	if err != nil {
		t.Fatalf("query audit_logs: %v", err)
	}
	if page.TotalItems != 1 {
		t.Fatalf("expected 1 drained system.update.apply audit entry, got %d", page.TotalItems)
	}
	if page.Items[0].Detail["from_version"] != "v0.0.9" || page.Items[0].Detail["to_version"] != "v0.1.0" {
		t.Fatalf("unexpected drained audit detail: %+v", page.Items[0].Detail)
	}
}
