package api

import (
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"gitlab.com/nullfieldloop/pingwatch/internal/auth"
	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
)

const MinPasswordLength = crypto.MinPasswordLength

const (
	loginWindow          = 5 * time.Minute
	maxFailuresPerUserIP = 10
	maxFailuresPerIP     = 30
)

type loginRateLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
}

func newLoginRateLimiter() *loginRateLimiter {
	return &loginRateLimiter{attempts: make(map[string][]time.Time)}
}

func (l *loginRateLimiter) allow(key string) bool {
	return l.allowWithLimit(key, maxFailuresPerUserIP)
}

func (l *loginRateLimiter) allowWithLimit(key string, limit int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := time.Now().Add(-loginWindow)
	prev := l.attempts[key]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(l.attempts, key)
	} else {
		l.attempts[key] = kept
	}
	return len(kept) < limit
}

func (l *loginRateLimiter) recordFailure(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempts[key] = append(l.attempts[key], time.Now())
}

func (l *loginRateLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
}

func (l *loginRateLimiter) sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := time.Now().Add(-loginWindow)
	for k, prev := range l.attempts {
		kept := prev[:0]
		for _, ts := range prev {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(l.attempts, k)
		} else {
			l.attempts[k] = kept
		}
	}
}

func (s *Server) SweepLoginLimiter() {
	if s.loginLimiter != nil {
		s.loginLimiter.sweep()
	}
}

func (s *Server) sessionCookie(r *http.Request, value string, maxAge int, expires time.Time) *http.Cookie {
	return &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
		Expires:  expires,
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	clientIP := auth.ClientIP(r, s.cfg.TrustProxyHeaders)
	userKey := clientIP + "|" + strings.ToLower(strings.TrimSpace(req.Username))
	ipKey := "ip|" + clientIP
	if !s.loginLimiter.allowWithLimit(userKey, maxFailuresPerUserIP) || !s.loginLimiter.allowWithLimit(ipKey, maxFailuresPerIP) {
		s.auditor.Record("", req.Username, "", clientIP, "login_failed", "", "Login rate limited", map[string]any{"username": req.Username})
		writeError(w, http.StatusTooManyRequests, "too many failed login attempts; please try again in a few minutes")
		return
	}

	user, token, err := s.authSvc.Login(req.Username, req.Password, clientIP, r.UserAgent())
	if err != nil {
		s.loginLimiter.recordFailure(userKey)
		s.loginLimiter.recordFailure(ipKey)
		publicMsg, known := auth.PublicLoginError(err)
		if !known {
			slog.Error("login failed with internal error", "username", req.Username, "client_ip", clientIP, "err", err)
		}
		s.auditor.Record("", req.Username, "", clientIP, "login_failed", "", "Login failed: "+err.Error(), map[string]any{"username": req.Username})
		writeError(w, http.StatusUnauthorized, publicMsg)
		return
	}
	s.loginLimiter.reset(userKey)

	http.SetCookie(w, s.sessionCookie(r, token, 0, time.Now().UTC().Add(24*time.Hour)))
	s.auditor.Record(user.ID, user.Username, user.Role, clientIP, "login_success", "", "User logged in", map[string]any{"auth_source": user.AuthSource})
	writeJSON(w, http.StatusOK, map[string]any{
		"user":       user,
		"guardrails": s.db.GetGuardrails(),
		"icmp_mode":  s.engine.ICMPMode(),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	if c, err := r.Cookie(auth.SessionCookieName); err == nil && c.Value != "" {
		s.authSvc.Logout(c.Value)
	}
	http.SetCookie(w, s.sessionCookie(r, "", -1, time.Time{}))
	if user != nil {
		s.sessions.CloseUserSessions(user.ID, "logout")
		clientIP := auth.ClientIP(r, s.cfg.TrustProxyHeaders)
		s.auditor.Record(user.ID, user.Username, user.Role, clientIP, "logout", "", "User logged out", nil)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"user":       user,
		"guardrails": s.db.GetGuardrails(),
		"icmp_mode":  s.engine.ICMPMode(),
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	if user.AuthSource != "local" {
		writeError(w, http.StatusBadRequest, "password changes are only supported for local accounts")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := crypto.ValidatePassword(req.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, "new "+err.Error())
		return
	}
	var curHash string
	if err := s.db.QueryRow(`SELECT password_hash FROM users WHERE id = ?`, user.ID).Scan(&curHash); err != nil {
		writeInternalError(w, "failed to load account", err)
		return
	}
	if !crypto.CheckPassword(curHash, req.CurrentPassword) {
		writeError(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	newHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		writeInternalError(w, "failed to hash password", err)
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := s.db.Exec(`UPDATE users SET password_hash = ?, must_change_password = 0, updated_at = ? WHERE id = ?`, newHash, now, user.ID); err != nil {
		writeInternalError(w, "failed to update password", err)
		return
	}
	// Revoke other active sessions for this user while keeping the current cookie valid
	if c, err := r.Cookie(auth.SessionCookieName); err == nil && c.Value != "" {
		_, _ = s.db.Exec(`DELETE FROM auth_sessions WHERE user_id = ? AND token_hash != ?`, user.ID, crypto.HashToken(c.Value))
	}
	clientIP := auth.ClientIP(r, s.cfg.TrustProxyHeaders)
	s.auditor.Record(user.ID, user.Username, user.Role, clientIP, "password_change", "", "User changed their own password", nil)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
