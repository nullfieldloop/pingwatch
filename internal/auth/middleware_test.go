package auth

import (
	"errors"
	"fmt"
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

	if got := ClientIP(r, true); got != "10.0.0.1" {
		t.Fatalf("expected right-most (proxy-appended) XFF IP 10.0.0.1, got %q", got)
	}

	// A client-forged left-most entry must not change the derived IP.
	spoof := httptest.NewRequest("GET", "http://localhost/", nil)
	spoof.RemoteAddr = "192.168.1.50:54321"
	spoof.Header.Add("X-Forwarded-For", "1.2.3.4")
	spoof.Header.Add("X-Forwarded-For", "5.6.7.8, 198.51.100.7")
	if got := ClientIP(spoof, true); got != "198.51.100.7" {
		t.Fatalf("expected last XFF header's right-most IP 198.51.100.7, got %q", got)
	}

	// Garbage XFF falls back to X-Real-IP, then RemoteAddr.
	bad := httptest.NewRequest("GET", "http://localhost/", nil)
	bad.RemoteAddr = "192.168.1.50:54321"
	bad.Header.Set("X-Forwarded-For", "not-an-ip")
	if got := ClientIP(bad, true); got != "192.168.1.50" {
		t.Fatalf("expected RemoteAddr fallback for invalid XFF, got %q", got)
	}
	bad.Header.Set("X-Real-IP", "203.0.113.20")
	if got := ClientIP(bad, true); got != "203.0.113.20" {
		t.Fatalf("expected X-Real-IP fallback, got %q", got)
	}
	if got := ClientIP(r, false); got != "192.168.1.50" {
		t.Fatalf("expected RemoteAddr IP 192.168.1.50 when trustProxy=false, got %q", got)
	}
}

func TestLDAPUpsertRefusesLocalAccountTakeover(t *testing.T) {
	tmp := t.TempDir()
	database, err := db.Open(tmp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer database.Close()
	box := crypto.NewBox("secret")
	cfg := &config.Config{DataDir: tmp, BootstrapAdminUsr: "admin", BootstrapAdminPwd: "adminpass", AuthMode: "both"}
	if err := database.MigrateAndSeed(cfg, box); err != nil {
		t.Fatalf("MigrateAndSeed failed: %v", err)
	}
	svc := NewService(database, box)

	if _, err := svc.upsertLDAPUser(&LDAPUserResult{Username: "ADMIN", DisplayName: "Evil", Role: "user"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for LDAP login colliding with local admin, got %v", err)
	}
	var source, role, display string
	if err := database.QueryRow(`SELECT auth_source, role, display_name FROM users WHERE username = 'admin'`).Scan(&source, &role, &display); err != nil {
		t.Fatalf("load admin: %v", err)
	}
	if source != "local" || role != "admin" || display == "Evil" {
		t.Fatalf("local admin was modified by LDAP upsert: source=%q role=%q display=%q", source, role, display)
	}

	// Genuine LDAP users are still created and updated.
	u, err := svc.upsertLDAPUser(&LDAPUserResult{Username: "alice", DisplayName: "Alice", Role: "user"})
	if err != nil || u.AuthSource != "ldap" {
		t.Fatalf("expected new LDAP user, got u=%+v err=%v", u, err)
	}
	u2, err := svc.upsertLDAPUser(&LDAPUserResult{Username: "alice", DisplayName: "Alice A", Role: "admin"})
	if err != nil || u2.ID != u.ID || u2.Role != "admin" {
		t.Fatalf("expected LDAP user update, got u=%+v err=%v", u2, err)
	}
}

func TestPublicLoginError(t *testing.T) {
	cases := []struct {
		err   error
		want  string
		known bool
	}{
		{ErrInvalidCredentials, "invalid username or password", true},
		{ErrAccountDisabled, "account is disabled", true},
		{ErrCredentialsRequired, "username and password are required", true},
		{fmt.Errorf("wrapped: %w", ErrLDAPGroupDenied), "user is not in an authorized LDAP group", true},
		{errors.New("service bind failed: LDAP Result Code 49 \"Invalid Credentials\": 80090308: LdapErr"), "invalid username or password", false},
		{errors.New("user search failed: dial tcp 10.0.0.5:636: i/o timeout"), "invalid username or password", false},
	}
	for _, tc := range cases {
		got, known := PublicLoginError(tc.err)
		if got != tc.want || known != tc.known {
			t.Errorf("PublicLoginError(%v) = (%q, %v), want (%q, %v)", tc.err, got, known, tc.want, tc.known)
		}
	}
}
