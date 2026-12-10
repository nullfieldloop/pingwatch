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
