package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"gitlab.com/nullfieldloop/pingwatch/internal/audit"
	"gitlab.com/nullfieldloop/pingwatch/internal/auth"
	"gitlab.com/nullfieldloop/pingwatch/internal/config"
	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
	"gitlab.com/nullfieldloop/pingwatch/internal/db"
	"gitlab.com/nullfieldloop/pingwatch/internal/pinger"
)

func TestForcedAdminPasswordChangeFlow(t *testing.T) {
	tmp := t.TempDir()
	cfg := &config.Config{
		DataDir:                  tmp,
		AppSecretKey:             "0123456789abcdef0123456789abcdef",
		BootstrapAdminUsr:        "admin",
		BootstrapAdminPwd:        "InitialAdminPass123",
		ForceAdminPasswordChange: true,
		AuthMode:                 "local",
	}
	box := crypto.NewBox(cfg.AppSecretKey)
	database, err := db.Open(tmp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer database.Close()
	if err := database.MigrateAndSeed(cfg, box); err != nil {
		t.Fatalf("MigrateAndSeed failed: %v", err)
	}

	auditor := audit.NewLogger(database)
	authSvc := auth.NewService(database, box)
	engine := pinger.NewEngine()
	defer engine.Close()
	sessions := pinger.NewManager(engine, database, auditor)
	defer sessions.CloseAll()

	srv := NewServer(cfg, database, box, auditor, authSvc, engine, sessions, nil)
	ts := httptest.NewServer(srv.Router())
	defer ts.Close()

	client := ts.Client()
	var cookie *http.Cookie

	doReq := func(method, path string, body any) (*http.Response, map[string]any) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, &buf)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "PingWatch") // as the web UI sends
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("do %s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp, out
	}

	// 1. Login succeeds and reports must_change_password = true
	resp, data := doReq("POST", "/api/auth/login", map[string]string{
		"username": "admin",
		"password": "InitialAdminPass123",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == auth.SessionCookieName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("expected session cookie on login")
	}
	userMap, _ := data["user"].(map[string]any)
	if must, _ := userMap["must_change_password"].(bool); !must {
		t.Fatalf("expected must_change_password=true, got %+v", userMap)
	}

	// 2. /api/auth/me is allowed, while protected endpoints return 403
	if r, _ := doReq("GET", "/api/auth/me", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("expected /api/auth/me 200, got %d", r.StatusCode)
	}
	if r, _ := doReq("GET", "/api/presets", nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected /api/presets 403 while must_change_password=true, got %d", r.StatusCode)
	}
	if r, _ := doReq("GET", "/api/admin/users", nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected /api/admin/users 403 while must_change_password=true, got %d", r.StatusCode)
	}

	// 3. Changing password clears the flag and restores full access
	if r, _ := doReq("POST", "/api/auth/change-password", map[string]string{
		"current_password": "InitialAdminPass123",
		"new_password":     "RotatedStrongPass456!",
	}); r.StatusCode != http.StatusOK {
		t.Fatalf("expected change-password 200, got %d", r.StatusCode)
	}
	if r, me := doReq("GET", "/api/auth/me", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("expected /api/auth/me 200, got %d", r.StatusCode)
	} else if u, _ := me["user"].(map[string]any); u["must_change_password"] != false {
		t.Fatalf("expected must_change_password=false after change, got %+v", u)
	}
	if r, _ := doReq("GET", "/api/presets", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("expected /api/presets 200 after password change, got %d", r.StatusCode)
	}
	if r, _ := doReq("GET", "/api/admin/users", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("expected /api/admin/users 200 after password change, got %d", r.StatusCode)
	}
}

func TestAdminCanRequirePasswordChange(t *testing.T) {
	tmp := t.TempDir()
	cfg := &config.Config{
		DataDir:           tmp,
		AppSecretKey:      "0123456789abcdef0123456789abcdef",
		BootstrapAdminUsr: "admin",
		BootstrapAdminPwd: "InitialAdminPass123",
		AuthMode:          "local",
	}
	box := crypto.NewBox(cfg.AppSecretKey)
	database, err := db.Open(tmp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer database.Close()
	if err := database.MigrateAndSeed(cfg, box); err != nil {
		t.Fatalf("MigrateAndSeed failed: %v", err)
	}
	auditor := audit.NewLogger(database)
	authSvc := auth.NewService(database, box)
	engine := pinger.NewEngine()
	defer engine.Close()
	sessions := pinger.NewManager(engine, database, auditor)
	defer sessions.CloseAll()
	srv := NewServer(cfg, database, box, auditor, authSvc, engine, sessions, nil)
	ts := httptest.NewServer(srv.Router())
	defer ts.Close()

	doReq := func(cookie *http.Cookie, method, path string, body any) (*http.Response, map[string]any) {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, &buf)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "PingWatch")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("do %s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp, out
	}
	login := func(username, password string) (*http.Cookie, map[string]any) {
		t.Helper()
		resp, data := doReq(nil, "POST", "/api/auth/login", map[string]string{"username": username, "password": password})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("login %s: %d", username, resp.StatusCode)
		}
		for _, c := range resp.Cookies() {
			if c.Name == auth.SessionCookieName {
				user, _ := data["user"].(map[string]any)
				return c, user
			}
		}
		t.Fatalf("login %s: no session cookie", username)
		return nil, nil
	}
	mustChange := func(user map[string]any) bool {
		v, _ := user["must_change_password"].(bool)
		return v
	}
	listedFlag := func(admin *http.Cookie, id string) bool {
		t.Helper()
		_, data := doReq(admin, "GET", "/api/admin/users", nil)
		users, _ := data["users"].([]any)
		for _, raw := range users {
			u, _ := raw.(map[string]any)
			if u["id"] == id {
				return mustChange(u)
			}
		}
		t.Fatalf("user %s not listed", id)
		return false
	}

	admin, _ := login("admin", "InitialAdminPass123")

	// Created with the flag: login works, everything else is 403 until the password changes.
	resp, data := doReq(admin, "POST", "/api/admin/users", map[string]any{
		"username": "alice", "password": "AliceTempPass123", "role": "user", "must_change_password": true,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create alice: %d %v", resp.StatusCode, data)
	}
	aliceID, _ := data["user"].(map[string]any)["id"].(string)
	if !listedFlag(admin, aliceID) {
		t.Fatal("expected alice to be listed with must_change_password=true")
	}
	alice, aliceUser := login("alice", "AliceTempPass123")
	if !mustChange(aliceUser) {
		t.Fatalf("expected alice login to report must_change_password=true, got %v", aliceUser)
	}
	if r, _ := doReq(alice, "GET", "/api/presets", nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 before password change, got %d", r.StatusCode)
	}
	if r, _ := doReq(alice, "POST", "/api/auth/change-password", map[string]string{
		"current_password": "AliceTempPass123", "new_password": "AliceOwnPass456!",
	}); r.StatusCode != http.StatusOK {
		t.Fatalf("alice change-password: %d", r.StatusCode)
	}
	if r, _ := doReq(alice, "GET", "/api/presets", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after password change, got %d", r.StatusCode)
	}
	if listedFlag(admin, aliceID) {
		t.Fatal("expected flag cleared after alice changed her password")
	}

	// Created without the flag (field omitted): no forced change.
	if r, d := doReq(admin, "POST", "/api/admin/users", map[string]any{
		"username": "bob", "password": "BobInitialPass123", "role": "user",
	}); r.StatusCode != http.StatusCreated {
		t.Fatalf("create bob: %d %v", r.StatusCode, d)
	}
	if _, bobUser := login("bob", "BobInitialPass123"); mustChange(bobUser) {
		t.Fatal("expected bob created without the flag to have must_change_password=false")
	}

	// Password reset with the flag: old logins are dropped, the new login is restricted.
	if r, d := doReq(admin, "PATCH", "/api/admin/users/"+aliceID, map[string]any{
		"password": "AliceResetPass789", "must_change_password": true,
	}); r.StatusCode != http.StatusOK {
		t.Fatalf("reset alice: %d %v", r.StatusCode, d)
	}
	if r, _ := doReq(alice, "GET", "/api/auth/me", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected old alice session revoked after reset, got %d", r.StatusCode)
	}
	alice, aliceUser = login("alice", "AliceResetPass789")
	if !mustChange(aliceUser) {
		t.Fatal("expected must_change_password=true after reset with flag")
	}
	if r, _ := doReq(alice, "GET", "/api/presets", nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 after reset with flag, got %d", r.StatusCode)
	}

	// Clearing the flag on its own lifts the restriction for the existing login.
	if r, d := doReq(admin, "PATCH", "/api/admin/users/"+aliceID, map[string]any{"must_change_password": false}); r.StatusCode != http.StatusOK {
		t.Fatalf("clear flag: %d %v", r.StatusCode, d)
	}
	if r, _ := doReq(alice, "GET", "/api/presets", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after flag cleared, got %d", r.StatusCode)
	}

	// Setting the flag on its own keeps the login but restricts it immediately.
	if r, d := doReq(admin, "PATCH", "/api/admin/users/"+aliceID, map[string]any{"must_change_password": true}); r.StatusCode != http.StatusOK {
		t.Fatalf("set flag: %d %v", r.StatusCode, d)
	}
	if r, me := doReq(alice, "GET", "/api/auth/me", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("expected alice still logged in, got %d", r.StatusCode)
	} else if u, _ := me["user"].(map[string]any); !mustChange(u) {
		t.Fatalf("expected /me to report must_change_password=true, got %v", u)
	}
	if r, _ := doReq(alice, "GET", "/api/presets", nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 after flag set, got %d", r.StatusCode)
	}

	// LDAP users have no local password, so the flag is rejected.
	if _, err := database.Exec(`INSERT INTO users (id, username, display_name, password_hash, role, auth_source, enabled, created_at, updated_at)
		VALUES ('ldap-1', 'carol', 'Carol', '', 'user', 'ldap', 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert ldap user: %v", err)
	}
	if r, _ := doReq(admin, "PATCH", "/api/admin/users/ldap-1", map[string]any{"must_change_password": true}); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for LDAP user, got %d", r.StatusCode)
	}
}
