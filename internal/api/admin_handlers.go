package api

import (
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"gitlab.com/nullfieldloop/pingwatch/internal/audit"
	"gitlab.com/nullfieldloop/pingwatch/internal/auth"
	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
	"gitlab.com/nullfieldloop/pingwatch/internal/db"
)

type AuthConfigMasked struct {
	AuthMode        string   `json:"auth_mode"`
	LDAPURL         string   `json:"ldap_url"`
	StartTLS        bool     `json:"start_tls"`
	SkipTLSVerify   bool     `json:"skip_tls_verify"`
	CACertFile      string   `json:"ca_cert_file"`
	BindDN          string   `json:"bind_dn"`
	HasBindPassword bool     `json:"has_bind_password"`
	BindPassword    string   `json:"bind_password,omitempty"`
	UserBaseDN      string   `json:"user_base_dn"`
	UserFilter      string   `json:"user_filter"`
	DisplayNameAttr string   `json:"display_name_attr"`
	GroupAttr       string   `json:"group_attr"`
	GroupBaseDN     string   `json:"group_base_dn"`
	GroupFilter     string   `json:"group_filter"`
	AdminGroups     []string `json:"admin_groups"`
	UserGroups      []string `json:"user_groups"`
	DefaultRole     string   `json:"default_ldap_role"`
}

func maskAuthConfig(c db.AuthConfig) AuthConfigMasked {
	return AuthConfigMasked{
		AuthMode:        c.AuthMode,
		LDAPURL:         c.LDAPURL,
		StartTLS:        c.StartTLS,
		SkipTLSVerify:   c.SkipTLSVerify,
		CACertFile:      c.CACertFile,
		BindDN:          c.BindDN,
		HasBindPassword: c.BindPasswordEnc != "",
		UserBaseDN:      c.UserBaseDN,
		UserFilter:      c.UserFilter,
		DisplayNameAttr: c.DisplayNameAttr,
		GroupAttr:       c.GroupAttr,
		GroupBaseDN:     c.GroupBaseDN,
		GroupFilter:     c.GroupFilter,
		AdminGroups:     c.AdminGroups,
		UserGroups:      c.UserGroups,
		DefaultRole:     c.DefaultRole,
	}
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Query(
		`SELECT id, username, display_name, role, auth_source, enabled, must_change_password, created_at, last_login_at
		 FROM users ORDER BY role ASC, username ASC`,
	)
	if err != nil {
		writeInternalError(w, "failed to query users", err)
		return
	}
	defer rows.Close()

	users := make([]auth.User, 0)
	for rows.Next() {
		var u auth.User
		var enabled, mustChange int
		var lastLogin sql.NullString
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Role, &u.AuthSource, &enabled, &mustChange, &u.CreatedAt, &lastLogin); err != nil {
			writeInternalError(w, "failed to read user row", err)
			return
		}
		u.Enabled = enabled == 1
		u.MustChangePassword = mustChange == 1
		if lastLogin.Valid {
			v := lastLogin.String
			u.LastLoginAt = &v
		}
		users = append(users, u)
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	actor := auth.UserFromContext(r.Context())
	var req struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
		Role        string `json:"role"`
		// MustChangePassword forces a password change at the user's next login.
		MustChangePassword bool `json:"must_change_password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		writeError(w, http.StatusBadRequest, "username is required")
		return
	}
	if err := crypto.ValidatePassword(req.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Role != "admin" {
		req.Role = "user"
	}
	if req.DisplayName == "" {
		req.DisplayName = req.Username
	}
	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeInternalError(w, "failed to hash password", err)
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	u := auth.User{
		ID:          uuid.NewString(),
		Username:    req.Username,
		DisplayName: req.DisplayName,
		Role:        req.Role,
		AuthSource:  "local",
		Enabled:     true,
		CreatedAt:   now,

		MustChangePassword: req.MustChangePassword,
	}
	_, err = s.db.Exec(
		`INSERT INTO users (id, username, display_name, password_hash, role, auth_source, enabled, must_change_password, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, 'local', 1, ?, ?, ?)`,
		u.ID, u.Username, u.DisplayName, hash, u.Role, boolInt(u.MustChangePassword), now, now,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "username already exists")
			return
		}
		writeInternalError(w, "failed to create user", err)
		return
	}
	clientIP := auth.ClientIP(r, s.cfg.TrustProxyHeaders)
	s.auditor.Record(actor.ID, actor.Username, actor.Role, clientIP, "user_create", "", "Created local user "+u.Username, map[string]any{"target_user_id": u.ID, "role": u.Role, "must_change_password": u.MustChangePassword})
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	actor := auth.UserFromContext(r.Context())
	id := chi.URLParam(r, "id")
	var u auth.User
	var enabled, mustChange int
	var lastLogin sql.NullString
	err := s.db.QueryRow(
		`SELECT id, username, display_name, role, auth_source, enabled, must_change_password, created_at, last_login_at FROM users WHERE id = ?`, id,
	).Scan(&u.ID, &u.Username, &u.DisplayName, &u.Role, &u.AuthSource, &enabled, &mustChange, &u.CreatedAt, &lastLogin)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	} else if err != nil {
		writeInternalError(w, "failed to load user", err)
		return
	}
	u.Enabled = enabled == 1
	u.MustChangePassword = mustChange == 1
	if lastLogin.Valid {
		v := lastLogin.String
		u.LastLoginAt = &v
	}

	var req struct {
		DisplayName *string `json:"display_name"`
		Role        *string `json:"role"`
		Enabled     *bool   `json:"enabled"`
		Password    *string `json:"password"`
		// MustChangePassword sets or clears the forced password change at next login.
		MustChangePassword *bool `json:"must_change_password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.DisplayName != nil {
		u.DisplayName = strings.TrimSpace(*req.DisplayName)
	}
	if req.Role != nil && (*req.Role == "admin" || *req.Role == "user") {
		if u.Role == "admin" && *req.Role != "admin" {
			if s.countEnabledAdmins() <= 1 {
				writeError(w, http.StatusBadRequest, "cannot demote the last enabled admin")
				return
			}
		}
		u.Role = *req.Role
	}
	if req.Enabled != nil {
		if u.Role == "admin" && !*req.Enabled && s.countEnabledAdmins() <= 1 {
			writeError(w, http.StatusBadRequest, "cannot disable the last enabled admin")
			return
		}
		u.Enabled = *req.Enabled
	}
	requirePasswordChange := false
	if req.MustChangePassword != nil {
		if u.AuthSource != "local" {
			writeError(w, http.StatusBadRequest, "cannot require a password change for LDAP user")
			return
		}
		requirePasswordChange = *req.MustChangePassword && !u.MustChangePassword
		u.MustChangePassword = *req.MustChangePassword
	}

	now := time.Now().UTC().Format(time.RFC3339)
	enInt := 0
	if u.Enabled {
		enInt = 1
	}
	passwordReset := req.Password != nil && *req.Password != ""
	if passwordReset {
		if u.AuthSource != "local" {
			writeError(w, http.StatusBadRequest, "cannot set password for LDAP user")
			return
		}
		if err := crypto.ValidatePassword(*req.Password); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		hash, err := crypto.HashPassword(*req.Password)
		if err != nil {
			writeInternalError(w, "failed to hash password", err)
			return
		}
		_, err = s.db.Exec(`UPDATE users SET display_name=?, role=?, enabled=?, must_change_password=?, password_hash=?, updated_at=? WHERE id=?`,
			u.DisplayName, u.Role, enInt, boolInt(u.MustChangePassword), hash, now, u.ID)
		if err != nil {
			writeInternalError(w, "failed to update user", err)
			return
		}
	} else {
		_, err = s.db.Exec(`UPDATE users SET display_name=?, role=?, enabled=?, must_change_password=?, updated_at=? WHERE id=?`,
			u.DisplayName, u.Role, enInt, boolInt(u.MustChangePassword), now, u.ID)
		if err != nil {
			writeInternalError(w, "failed to update user", err)
			return
		}
	}
	if !u.Enabled || passwordReset {
		reason := "user_disabled"
		if u.Enabled && passwordReset {
			reason = "password_reset"
		}
		_, _ = s.db.Exec(`DELETE FROM auth_sessions WHERE user_id = ?`, u.ID)
		s.sessions.CloseUserSessions(u.ID, reason)
	} else if requirePasswordChange {
		// Keep the login so the user can change their password, but stop any live
		// ping session: an open WebSocket would otherwise outlive the restriction.
		s.sessions.CloseUserSessions(u.ID, "password_change_required")
	}

	clientIP := auth.ClientIP(r, s.cfg.TrustProxyHeaders)
	s.auditor.Record(actor.ID, actor.Username, actor.Role, clientIP, "user_update", "", "Updated user "+u.Username, map[string]any{"target_user_id": u.ID, "role": u.Role, "enabled": u.Enabled, "must_change_password": u.MustChangePassword, "password_reset": passwordReset})
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	actor := auth.UserFromContext(r.Context())
	id := chi.URLParam(r, "id")
	if id == actor.ID {
		writeError(w, http.StatusBadRequest, "cannot delete your own account")
		return
	}
	var username, role string
	err := s.db.QueryRow(`SELECT username, role FROM users WHERE id = ?`, id).Scan(&username, &role)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	} else if err != nil {
		writeInternalError(w, "failed to load user", err)
		return
	}
	if role == "admin" && s.countEnabledAdmins() <= 1 {
		writeError(w, http.StatusBadRequest, "cannot delete the last admin")
		return
	}
	if _, err := s.db.Exec(`DELETE FROM users WHERE id = ?`, id); err != nil {
		writeInternalError(w, "failed to delete user", err)
		return
	}
	s.sessions.CloseUserSessions(id, "user_deleted")
	clientIP := auth.ClientIP(r, s.cfg.TrustProxyHeaders)
	s.auditor.Record(actor.ID, actor.Username, actor.Role, clientIP, "user_delete", "", "Deleted user "+username, map[string]any{"target_user_id": id})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) countEnabledAdmins() int {
	var c int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE role = 'admin' AND enabled = 1`).Scan(&c)
	return c
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_config":        maskAuthConfig(s.db.GetAuthConfig()),
		"guardrails":         s.db.GetGuardrails(),
		"ldap_config_locked": s.cfg.LDAPConfigLocked,
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	actor := auth.UserFromContext(r.Context())
	var req struct {
		AuthConfig *AuthConfigMasked `json:"auth_config"`
		Guardrails *db.Guardrails    `json:"guardrails"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Guardrails != nil {
		g := *req.Guardrails
		if g.MaxHostsPerSession < 1 {
			g.MaxHostsPerSession = 1
		}
		if g.MinIntervalMs < 200 {
			g.MinIntervalMs = 200
		}
		if g.MaxSessionsPerUser < 1 {
			g.MaxSessionsPerUser = 1
		}
		if g.DisconnectGraceSeconds < 5 {
			g.DisconnectGraceSeconds = 5
		}
		if g.MaxHistoryPerHost < 50 {
			g.MaxHistoryPerHost = 50
		}
		if g.MaxConcurrentProbesPerSession < 1 {
			g.MaxConcurrentProbesPerSession = 1
		}
		if g.AuditRetentionDays < 0 {
			g.AuditRetentionDays = 0
		}
		for _, cidr := range g.AllowedCIDRs {
			if c := strings.TrimSpace(cidr); c != "" {
				if _, err := netip.ParsePrefix(c); err != nil {
					writeError(w, http.StatusBadRequest, "invalid allowed CIDR: "+c)
					return
				}
			}
		}
		for _, cidr := range g.BlockedCIDRs {
			if c := strings.TrimSpace(cidr); c != "" {
				if _, err := netip.ParsePrefix(c); err != nil {
					writeError(w, http.StatusBadRequest, "invalid blocked CIDR: "+c)
					return
				}
			}
		}
		if err := s.db.SaveGuardrails(g, actor.Username); err != nil {
			writeInternalError(w, "failed to save guardrails", err)
			return
		}
	}

	if req.AuthConfig != nil && !s.cfg.LDAPConfigLocked {
		cur := s.db.GetAuthConfig()
		next := db.AuthConfig{
			AuthMode:        req.AuthConfig.AuthMode,
			LDAPURL:         strings.TrimSpace(req.AuthConfig.LDAPURL),
			StartTLS:        req.AuthConfig.StartTLS,
			SkipTLSVerify:   req.AuthConfig.SkipTLSVerify,
			CACertFile:      strings.TrimSpace(req.AuthConfig.CACertFile),
			BindDN:          strings.TrimSpace(req.AuthConfig.BindDN),
			BindPasswordEnc: cur.BindPasswordEnc,
			UserBaseDN:      strings.TrimSpace(req.AuthConfig.UserBaseDN),
			UserFilter:      strings.TrimSpace(req.AuthConfig.UserFilter),
			DisplayNameAttr: strings.TrimSpace(req.AuthConfig.DisplayNameAttr),
			GroupAttr:       strings.TrimSpace(req.AuthConfig.GroupAttr),
			GroupBaseDN:     strings.TrimSpace(req.AuthConfig.GroupBaseDN),
			GroupFilter:     strings.TrimSpace(req.AuthConfig.GroupFilter),
			AdminGroups:     req.AuthConfig.AdminGroups,
			UserGroups:      req.AuthConfig.UserGroups,
			DefaultRole:     req.AuthConfig.DefaultRole,
		}
		if req.AuthConfig.BindPassword != "" {
			enc, err := s.box.Encrypt(req.AuthConfig.BindPassword)
			if err != nil {
				writeInternalError(w, "failed to encrypt bind password", err)
				return
			}
			next.BindPasswordEnc = enc
		}
		if err := s.db.SaveAuthConfig(next, actor.Username); err != nil {
			writeInternalError(w, "failed to save auth config", err)
			return
		}
	}

	clientIP := auth.ClientIP(r, s.cfg.TrustProxyHeaders)
	s.auditor.Record(actor.ID, actor.Username, actor.Role, clientIP, "settings_update", "", "Updated system settings", nil)
	s.handleGetSettings(w, r)
}

func (s *Server) handleTestLDAP(w http.ResponseWriter, r *http.Request) {
	actor := auth.UserFromContext(r.Context())
	var req struct {
		TestUsername string `json:"test_username"`
	}
	_ = decodeJSON(w, r, &req)

	ok, steps := auth.TestLDAPConnection(s.db.GetAuthConfig(), s.box, req.TestUsername)
	clientIP := auth.ClientIP(r, s.cfg.TrustProxyHeaders)
	s.auditor.Record(actor.ID, actor.Username, actor.Role, clientIP, "ldap_test", "", "Tested LDAP connection", map[string]any{"ok": ok, "test_username": req.TestUsername})
	writeJSON(w, http.StatusOK, map[string]any{"ok": ok, "steps": steps})
}

func parseAuditFilter(r *http.Request, defaultLimit int, honorPagination bool) audit.QueryFilter {
	q := r.URL.Query()
	page, limit := 1, defaultLimit
	if honorPagination {
		if p, _ := strconv.Atoi(q.Get("page")); p >= 1 {
			page = p
		}
		if l, _ := strconv.Atoi(q.Get("limit")); l >= 1 {
			limit = l
		}
	}
	return audit.QueryFilter{
		Query:    q.Get("q"),
		Username: q.Get("username"),
		Action:   q.Get("action"),
		From:     q.Get("from"),
		To:       q.Get("to"),
		Page:     page,
		Limit:    limit,
	}
}

func (s *Server) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	filter := parseAuditFilter(r, 50, true)
	items, total, err := s.auditor.Query(filter)
	if err != nil {
		writeInternalError(w, "failed to query audit logs", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"total": total,
		"page":  filter.Page,
		"limit": filter.Limit,
	})
}

func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(r.URL.Query().Get("format"))
	items, _, err := s.auditor.Query(parseAuditFilter(r, 500, false))
	if err != nil {
		writeInternalError(w, "failed to export audit logs", err)
		return
	}
	if format == "json" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="audit_logs.json"`)
		_ = json.NewEncoder(w).Encode(items)
		return
	}
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", `attachment; filename="audit_logs.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "timestamp", "username", "role", "client_ip", "action", "session_id", "summary", "details_json"})
	for _, it := range items {
		_ = cw.Write([]string{
			strconv.FormatInt(it.ID, 10),
			audit.SanitizeCSVCell(it.Timestamp),
			audit.SanitizeCSVCell(it.Username),
			audit.SanitizeCSVCell(it.Role),
			audit.SanitizeCSVCell(it.ClientIP),
			audit.SanitizeCSVCell(it.Action),
			audit.SanitizeCSVCell(it.SessionID),
			audit.SanitizeCSVCell(it.Summary),
			audit.SanitizeCSVCell(it.DetailsJSON),
		})
	}
	cw.Flush()
}

// requireBrowserUI restricts a route group to requests made by the PingWatch web UI:
// the UI always sends X-Requested-With: PingWatch, and browsers mark cross-site requests
// with Sec-Fetch-Site. This keeps the admin API from being scripted with a stolen cookie
// or driven from another site.
func requireBrowserUI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Requested-With") != "PingWatch" {
			writeError(w, http.StatusForbidden, "this endpoint is restricted to the web UI")
			return
		}
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" {
			writeError(w, http.StatusForbidden, "cross-origin request rejected")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	currentToken := ""
	if c, err := r.Cookie(auth.SessionCookieName); err == nil {
		currentToken = c.Value
	}
	sessions, err := s.authSvc.ListActiveSessions(currentToken)
	if err != nil {
		writeInternalError(w, "failed to list active sessions", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "session id is required")
		return
	}
	revoked, err := s.authSvc.RevokeSession(id)
	if err != nil {
		writeInternalError(w, "failed to revoke session", err)
		return
	}
	if !revoked {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	// Stop ping sessions opened with this login now instead of waiting for the next
	// WebSocket keepalive to notice the session is gone.
	s.sessions.CloseAuthSession(id, "admin_revoke")
	prefix := id
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}
	s.auditor.Record(admin.ID, admin.Username, admin.Role, auth.ClientIP(r, s.cfg.TrustProxyHeaders), "session_revoke", "", "Revoked active session "+prefix, map[string]any{
		"session_prefix": prefix,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
