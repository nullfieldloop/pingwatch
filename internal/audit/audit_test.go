package audit

import (
	"testing"

	"gitlab.com/nullfieldloop/pingwatch/internal/config"
	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
	"gitlab.com/nullfieldloop/pingwatch/internal/db"
)

func TestAuditRecordAndQueryFilters(t *testing.T) {
	tmp := t.TempDir()
	database, err := db.Open(tmp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer database.Close()

	cfg := &config.Config{DataDir: tmp, BootstrapAdminUsr: "admin", BootstrapAdminPwd: "pass"}
	if err := database.MigrateAndSeed(cfg, crypto.NewBox("secret")); err != nil {
		t.Fatalf("MigrateAndSeed failed: %v", err)
	}

	logger := NewLogger(database)
	logger.Record("u1", "alice", "admin", "10.0.0.1", "login_success", "", "Alice logged in", map[string]any{"ip": "10.0.0.1"})
	logger.Record("u2", "bob", "user", "10.0.0.2", "ping_start", "sess-1", "Started pinging 192.168.1.0/24", map[string]any{"hosts": 254})
	logger.Record("u2", "bob", "user", "10.0.0.2", "ping_stop", "sess-1", "Stopped pinging", nil)

	// Unfiltered query
	all, total, err := logger.Query(QueryFilter{Page: 1, Limit: 10})
	if err != nil || total != 3 || len(all) != 3 {
		t.Fatalf("expected 3 entries, got total=%d len=%d err=%v", total, len(all), err)
	}

	// Filter by username
	bobItems, bobTotal, err := logger.Query(QueryFilter{Username: "bob"})
	if err != nil || bobTotal != 2 || len(bobItems) != 2 {
		t.Fatalf("expected 2 entries for bob, got %d", bobTotal)
	}

	// Filter by action
	startItems, startTotal, err := logger.Query(QueryFilter{Action: "ping_start"})
	if err != nil || startTotal != 1 || startItems[0].SessionID != "sess-1" {
		t.Fatalf("expected 1 ping_start entry, got %d", startTotal)
	}

	// Filter by free-text query
	qItems, qTotal, err := logger.Query(QueryFilter{Query: "192.168.1.0/24"})
	if err != nil || qTotal != 1 || len(qItems) != 1 {
		t.Fatalf("expected 1 entry matching subnet query, got %d", qTotal)
	}

	// Pagination (limit 2, page 2 -> 1 remaining item)
	page2, totalP, err := logger.Query(QueryFilter{Page: 2, Limit: 2})
	if err != nil || totalP != 3 || len(page2) != 1 {
		t.Fatalf("expected page 2 to have 1 item out of 3, got len=%d total=%d", len(page2), totalP)
	}

	// PurgeOlderThan deletes backdated rows while preserving recent ones
	_, _ = database.Exec(`UPDATE audit_logs SET timestamp = '2020-01-01T00:00:00Z' WHERE username = 'alice'`)
	deleted, err := logger.PurgeOlderThan(30)
	if err != nil || deleted != 1 {
		t.Fatalf("expected PurgeOlderThan to delete 1 old row, got deleted=%d err=%v", deleted, err)
	}
}

func TestSanitizeCSVCell(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"alice", "alice"},
		{"127.0.0.1", "127.0.0.1"},
		{"=1+1", "'=1+1"},
		{"+cmd|' /C calc'!A0", "'+cmd|' /C calc'!A0"},
		{"-2+3", "'-2+3"},
		{"@SUM(A1:A2)", "'@SUM(A1:A2)"},
		{"\t=1+1", "'\t=1+1"},
		{"\r=1+1", "'\r=1+1"},
	}
	for _, tc := range cases {
		if got := SanitizeCSVCell(tc.in); got != tc.want {
			t.Fatalf("SanitizeCSVCell(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
