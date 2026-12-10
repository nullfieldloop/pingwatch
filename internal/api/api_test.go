package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gitlab.com/nullfieldloop/pingwatch/internal/audit"
	"gitlab.com/nullfieldloop/pingwatch/internal/auth"
	"gitlab.com/nullfieldloop/pingwatch/internal/config"
	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
	"gitlab.com/nullfieldloop/pingwatch/internal/db"
	"gitlab.com/nullfieldloop/pingwatch/internal/pinger"
)

func TestLoginRateLimiterAndSweep(t *testing.T) {
	rl := newLoginRateLimiter()
	key := "10.0.0.1|admin"
	for i := 0; i < 10; i++ {
		if !rl.allow(key) {
			t.Fatalf("expected attempt %d to be allowed", i+1)
		}
		rl.recordFailure(key)
	}
	if rl.allow(key) {
		t.Fatal("expected 11th attempt to be rate-limited")
	}

	// Backdate entries and verify sweep removes stale keys
	rl.mu.Lock()
	rl.attempts["stale|user"] = []time.Time{time.Now().Add(-10 * time.Minute)}
	rl.mu.Unlock()
	rl.sweep()
	rl.mu.Lock()
	_, exists := rl.attempts["stale|user"]
	rl.mu.Unlock()
	if exists {
		t.Fatal("expected stale key to be removed by sweep")
	}

	rl.reset(key)
	if !rl.allow(key) {
		t.Fatal("expected key to be allowed after reset")
	}
}

func TestAdminUserLifecycleAndSettingsAPI(t *testing.T) {
	tmp := t.TempDir()
	cfg := &config.Config{
		DataDir:           tmp,
		AppSecretKey:      "0123456789abcdef0123456789abcdef",
		BootstrapAdminUsr: "admin",
		BootstrapAdminPwd: "adminpw-test",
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

	client := ts.Client()

	doReq := func(method, path string, body any, cookie *http.Cookie) (*http.Response, map[string]any) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, ts.URL+path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "PingWatch") // as the web UI sends
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return resp, out
	}

	// HEAD /healthz (used by Docker HEALTHCHECK wget --spider) must return 200
	reqH, _ := http.NewRequest("HEAD", ts.URL+"/healthz", nil)
	respH, err := client.Do(reqH)
	if err != nil || respH.StatusCode != http.StatusOK {
		t.Fatalf("HEAD /healthz failed: err=%v resp=%v", err, respH)
	}
	_ = respH.Body.Close()

	// Admin login
	resp, _ := doReq("POST", "/api/auth/login", map[string]string{"username": "admin", "password": "adminpw-test"}, nil)
	if resp.StatusCode != http.StatusOK || len(resp.Cookies()) == 0 {
		t.Fatalf("admin login failed: %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers: %+v", resp.Header)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on /api response, got %q", resp.Header.Get("Cache-Control"))
	}
	adminCookie := resp.Cookies()[0]

	// Unauthenticated /api/auth/me returns 401 with application/json
	respUnauth, _ := doReq("GET", "/api/auth/me", nil, nil)
	if respUnauth.StatusCode != http.StatusUnauthorized || respUnauth.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("expected 401 JSON, got %d %q", respUnauth.StatusCode, respUnauth.Header.Get("Content-Type"))
	}

	// Reject short (<8) and overlong (>72) passwords with 400
	resp, _ = doReq("POST", "/api/admin/users", map[string]string{
		"username": "shortpw", "password": "123", "role": "user",
	}, adminCookie)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for short password, got %d", resp.StatusCode)
	}
	resp, _ = doReq("POST", "/api/admin/users", map[string]string{
		"username": "longpw", "password": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "role": "user",
	}, adminCookie)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for >72 char password, got %d", resp.StatusCode)
	}

	// Create user alice
	resp, created := doReq("POST", "/api/admin/users", map[string]string{
		"username": "alice", "display_name": "Alice", "password": "oldpassword1", "role": "user",
	}, adminCookie)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create user failed: %d %+v", resp.StatusCode, created)
	}
	aliceID := created["user"].(map[string]any)["id"].(string)

	// Reset alice's password and promote to admin
	resp, _ = doReq("PATCH", "/api/admin/users/"+aliceID, map[string]any{
		"password": "newpassword1", "role": "admin",
	}, adminCookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update user failed: %d", resp.StatusCode)
	}

	// Alice logs in with new password and changes her own password
	resp, aliceLogin := doReq("POST", "/api/auth/login", map[string]string{"username": "alice", "password": "newpassword1"}, nil)
	if resp.StatusCode != http.StatusOK || aliceLogin["user"].(map[string]any)["role"] != "admin" {
		t.Fatalf("alice login with new password failed: %d %+v", resp.StatusCode, aliceLogin)
	}
	aliceCookie := resp.Cookies()[0]

	resp, _ = doReq("POST", "/api/auth/change-password", map[string]string{
		"current_password": "newpassword1", "new_password": "selfchanged99",
	}, aliceCookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("change-password failed: %d", resp.StatusCode)
	}

	// The Prometheus metrics endpoint has been removed
	if resp, _ = doReq("GET", "/api/admin/metrics", nil, adminCookie); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected /api/admin/metrics 404, got %d", resp.StatusCode)
	}

	// Every admin route is restricted to the web UI: no X-Requested-With or a cross-site request -> 403
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/admin/users"}, {"GET", "/api/admin/settings"}, {"GET", "/api/admin/audit"},
		{"GET", "/api/admin/audit/export?format=csv"}, {"GET", "/api/admin/sessions"}, {"POST", "/api/admin/ldap/test"},
	} {
		for _, hdr := range []map[string]string{{}, {"X-Requested-With": "PingWatch", "Sec-Fetch-Site": "cross-site"}} {
			req, _ := http.NewRequest(tc.method, ts.URL+tc.path, nil)
			req.AddCookie(adminCookie)
			for k, v := range hdr {
				req.Header.Set(k, v)
			}
			r, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s %s failed: %v", tc.method, tc.path, err)
			}
			_ = r.Body.Close()
			if r.StatusCode != http.StatusForbidden {
				t.Fatalf("expected 403 for %s %s with headers %v, got %d", tc.method, tc.path, hdr, r.StatusCode)
			}
		}
	}
	if resp, _ = doReq("GET", "/api/admin/audit/export?format=json", nil, adminCookie); resp.StatusCode != http.StatusOK {
		t.Fatalf("expected audit export 200 from the web UI, got %d", resp.StatusCode)
	}

	// Invalid CIDR in guardrails rejected with 400
	resp, _ = doReq("PUT", "/api/admin/settings", map[string]any{
		"guardrails": map[string]any{
			"max_hosts_per_session": 512, "min_interval_ms": 1000, "max_sessions_per_user": 5,
			"disconnect_grace_seconds": 30, "max_history_per_host": 1000, "max_concurrent_probes_per_session": 64,
			"blocked_cidrs": []string{"not-a-cidr"},
		},
	}, adminCookie)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid blocked CIDR, got %d", resp.StatusCode)
	}

	// Disable alice -> her session cookie must immediately return 401, and wrong password must not reveal disabled state
	resp, _ = doReq("PATCH", "/api/admin/users/"+aliceID, map[string]any{"enabled": false}, adminCookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable alice failed: %d", resp.StatusCode)
	}
	resp, _ = doReq("GET", "/api/auth/me", nil, aliceCookie)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for disabled user session, got %d", resp.StatusCode)
	}
	resp, wrongDisabled := doReq("POST", "/api/auth/login", map[string]string{"username": "alice", "password": "definitely-wrong-pw"}, nil)
	if resp.StatusCode != http.StatusUnauthorized || wrongDisabled["error"] != "invalid username or password" {
		t.Fatalf("expected generic invalid credentials on disabled user with wrong pw, got %d %+v", resp.StatusCode, wrongDisabled)
	}

	// Re-enable alice, log in, then admin password reset must revoke alice's old session cookie
	resp, _ = doReq("PATCH", "/api/admin/users/"+aliceID, map[string]any{"enabled": true}, adminCookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("re-enable alice failed: %d", resp.StatusCode)
	}
	resp, _ = doReq("POST", "/api/auth/login", map[string]string{"username": "alice", "password": "selfchanged99"}, nil)
	if resp.StatusCode != http.StatusOK || len(resp.Cookies()) == 0 {
		t.Fatalf("alice re-login failed: %d", resp.StatusCode)
	}
	aliceOldCookie := resp.Cookies()[0]
	resp, _ = doReq("PATCH", "/api/admin/users/"+aliceID, map[string]any{"password": "adminreset99"}, adminCookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin password reset failed: %d", resp.StatusCode)
	}
	resp, _ = doReq("GET", "/api/auth/me", nil, aliceOldCookie)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected old session cookie to be revoked after admin password reset, got %d", resp.StatusCode)
	}

	// Save LDAP settings with bind_password, then update without bind_password -> has_bind_password stays true
	resp, settingsOut := doReq("PUT", "/api/admin/settings", map[string]any{
		"auth_config": map[string]any{
			"auth_mode":     "both",
			"ldap_url":      "ldaps://ldap.corp.local:636",
			"bind_dn":       "cn=svc,dc=corp,dc=local",
			"bind_password": "secret-bind-pw",
			"admin_groups":  []string{"NetAdmins"},
			"user_groups":   []string{"NetUsers"},
		},
	}, adminCookie)
	if resp.StatusCode != http.StatusOK || settingsOut["auth_config"].(map[string]any)["has_bind_password"] != true {
		t.Fatalf("expected has_bind_password=true, got %+v", settingsOut)
	}

	resp, settingsOut2 := doReq("PUT", "/api/admin/settings", map[string]any{
		"auth_config": map[string]any{
			"auth_mode": "both",
			"ldap_url":  "ldaps://ldap2.corp.local:636",
			"bind_dn":   "cn=svc,dc=corp,dc=local",
		},
	}, adminCookie)
	if resp.StatusCode != http.StatusOK || settingsOut2["auth_config"].(map[string]any)["has_bind_password"] != true {
		t.Fatalf("expected stored bind password to be preserved when omitted, got %+v", settingsOut2)
	}
}

func TestPresetValidation(t *testing.T) {
	tmp := t.TempDir()
	cfg := &config.Config{
		DataDir:           tmp,
		AppSecretKey:      "0123456789abcdef0123456789abcdef",
		BootstrapAdminUsr: "admin",
		BootstrapAdminPwd: "adminpw-test",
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
	ts := httptest.NewServer(NewServer(cfg, database, box, auditor, authSvc, engine, sessions, nil).Router())
	defer ts.Close()

	var cookie *http.Cookie
	doReq := func(method, path string, body any) (int, map[string]any) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, ts.URL+path, &buf)
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		if path == "/api/auth/login" && len(resp.Cookies()) > 0 {
			cookie = resp.Cookies()[0]
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	if st, _ := doReq("POST", "/api/auth/login", map[string]string{"username": "admin", "password": "adminpw-test"}); st != http.StatusOK {
		t.Fatalf("login failed: %d", st)
	}
	if st, _ := doReq("POST", "/api/auth/change-password", map[string]string{"current_password": "adminpw-test", "new_password": "a-much-better-pw-1"}); st != http.StatusOK {
		t.Fatalf("change-password failed: %d", st)
	}

	bad := []map[string]any{
		{"name": strings.Repeat("n", maxPresetNameChars+1), "raw_hosts": "127.0.0.1"},
		{"name": "x", "description": strings.Repeat("d", maxPresetDescriptionChars+1)},
		{"name": "x", "raw_hosts": strings.Repeat("a", maxPresetRawHostsBytes+1)},
		{"name": "x", "options_json": "{not json"},
		{"name": "x", "options_json": `{"k":"` + strings.Repeat("o", maxPresetOptionsJSONBytes) + `"}`},
	}
	for i, body := range bad {
		if st, out := doReq("POST", "/api/presets", body); st != http.StatusBadRequest {
			t.Fatalf("bad preset %d: expected 400, got %d %v", i, st, out)
		}
	}

	st, out := doReq("POST", "/api/presets", map[string]any{"name": "ok", "raw_hosts": "127.0.0.1", "options_json": `{"interval_ms":1000}`})
	if st != http.StatusCreated {
		t.Fatalf("valid preset: expected 201, got %d %v", st, out)
	}
	id := out["preset"].(map[string]any)["id"].(string)
	if st, _ := doReq("PUT", "/api/presets/"+id, map[string]any{"name": "ok", "options_json": "[1,"}); st != http.StatusBadRequest {
		t.Fatalf("update with invalid options_json: expected 400, got %d", st)
	}

	for i := 1; i < maxPersonalPresetsPerUser; i++ {
		if st, out := doReq("POST", "/api/presets", map[string]any{"name": fmt.Sprintf("p%d", i)}); st != http.StatusCreated {
			t.Fatalf("preset %d: expected 201, got %d %v", i, st, out)
		}
	}
	if st, _ := doReq("POST", "/api/presets", map[string]any{"name": "one too many"}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 once the personal preset cap is reached, got %d", st)
	}
	// Shared presets are not counted against the personal cap.
	if st, _ := doReq("POST", "/api/presets", map[string]any{"name": "team", "scope": "shared"}); st != http.StatusCreated {
		t.Fatalf("shared preset at personal cap: expected 201, got %d", st)
	}
}
