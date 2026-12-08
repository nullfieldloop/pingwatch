package auth

import (
	"net/http/httptest"
	"testing"
	"time"

	"gitlab.com/nullfieldloop/pingwatch/internal/config"
	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
	"gitlab.com/nullfieldloop/pingwatch/internal/db"
)

func TestSameOrigin(t *testing.T) {
	cases := []struct {
		origin string
		host   string
		want   bool
	}{
		{"", "localhost:8080", true},
		{"http://localhost:8080", "localhost:8080", true},
		{"https://ping.corp.local", "ping.corp.local", true},
		{"http://127.0.0.1:18090", "127.0.0.1:18090", true},
		{"http://evil127.0.0.1:18090", "127.0.0.1:18090", false},
		{"http://evil.localhost:8080", "localhost:8080", false},
		{"https://evil.com", "localhost:8080", false},
		{"javascript://localhost:8080", "localhost:8080", false},
		{"http://user@localhost:8080", "localhost:8080", false},
	}
	for _, tc := range cases {
		if got := SameOrigin(tc.origin, tc.host); got != tc.want {
			t.Errorf("SameOrigin(%q, %q) = %v, want %v", tc.origin, tc.host, got, tc.want)
		}
	}
}

func TestMapGroupsToRole(t *testing.T) {
	role, ok := MapGroupsToRole(
		[]string{"CN=NetAdmins,OU=Groups,DC=corp,DC=local"},
		[]string{"NetAdmins"},
		[]string{"NetUsers"},
		"user",
	)
	if !ok || role != "admin" {
		t.Fatalf("expected admin, got role=%q ok=%v", role, ok)
	}

	role, ok = MapGroupsToRole(
		[]string{"CN=NetUsers,OU=Groups,DC=corp,DC=local"},
		[]string{"NetAdmins"},
		[]string{"NetUsers"},
		"user",
	)
	if !ok || role != "user" {
		t.Fatalf("expected user, got role=%q ok=%v", role, ok)
	}

	role, ok = MapGroupsToRole(
		[]string{"CN=Random,DC=corp,DC=local"},
		[]string{"NetAdmins"},
		[]string{"NetUsers"},
		"user",
	)
	if ok {
		t.Fatalf("expected unauthorized user to be rejected, got role=%q", role)
	}

	// Default role when allowedUserGroups is empty
	role, ok = MapGroupsToRole([]string{}, []string{"NetAdmins"}, []string{}, "user")
	if !ok || role != "user" {
		t.Fatalf("expected fallback default role user, got role=%q ok=%v", role, ok)
	}
}

func TestAuthServiceLoginSessionAndPurge(t *testing.T) {
	tmp := t.TempDir()
	database, err := db.Open(tmp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer database.Close()

	box := crypto.NewBox("secret")
	cfg := &config.Config{DataDir: tmp, BootstrapAdminUsr: "admin", BootstrapAdminPwd: "adminpass", AuthMode: "local"}
	if err := database.MigrateAndSeed(cfg, box); err != nil {
		t.Fatalf("MigrateAndSeed failed: %v", err)
	}

	svc := NewService(database, box)

	// Invalid credentials
	if _, _, err := svc.Login("admin", "wrong", "127.0.0.1", "test"); err == nil {
		t.Fatal("expected error for wrong password")
	}

	// Case-insensitive login
	u, tok, err := svc.Login("ADMIN", "adminpass", "127.0.0.1", "test")
	if err != nil || u.Username != "admin" || tok == "" {
		t.Fatalf("Login failed: u=%+v tok=%q err=%v", u, tok, err)
	}

	valUser, err := svc.ValidateSession(tok)
	if err != nil || valUser.ID != u.ID {
		t.Fatalf("ValidateSession failed: %v", err)
	}

	// Insert an already-expired session and verify PurgeExpiredSessions removes it
	past := time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339)
	_, err = database.Exec(`INSERT INTO auth_sessions (token_hash, user_id, ip_address, user_agent, created_at, expires_at) VALUES ('expired_hash', ?, '127.0.0.1', 'ua', ?, ?)`, u.ID, past, past)
	if err != nil {
		t.Fatalf("insert expired session failed: %v", err)
	}
	svc.PurgeExpiredSessions()
	var count int
	_ = database.QueryRow(`SELECT COUNT(*) FROM auth_sessions WHERE token_hash='expired_hash'`).Scan(&count)
	if count != 0 {
		t.Fatalf("expected expired session to be purged, count=%d", count)
	}

	// Logout revokes token
	svc.Logout(tok)
	if _, err := svc.ValidateSession(tok); err == nil {
		t.Fatal("expected error validating logged-out token")
	}
}

func TestClientIPProxyHandling(t *testing.T) {
	r := httptest.NewRequest("GET", "http://localhost/", nil)
	r.RemoteAddr = "192.168.1.50:54321"
	r.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.1")

	if got := ClientIP(r, true); got != "203.0.113.9" {
		t.Fatalf("expected XFF first IP 203.0.113.9, got %q", got)
	}
	if got := ClientIP(r, false); got != "192.168.1.50" {
		t.Fatalf("expected RemoteAddr IP 192.168.1.50 when trustProxy=false, got %q", got)
	}
}
