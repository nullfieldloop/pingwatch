package auth

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
	"gitlab.com/nullfieldloop/pingwatch/internal/db"
)

const SessionCookieName = "piv_session"

// Login errors that are safe to show to unauthenticated clients. Any other error
// returned by Login (LDAP connectivity, bind, search or database failures) is internal
// and must be logged server-side instead of being echoed back; see PublicLoginError.
var (
	ErrCredentialsRequired = errors.New("username and password are required")
	ErrInvalidCredentials  = errors.New("invalid username or password")
	ErrAccountDisabled     = errors.New("account is disabled")
	ErrLDAPGroupDenied     = errors.New("user is not in an authorized LDAP group")
)

// PublicLoginError maps a Login error to a message that is safe to return to the client.
// It reports whether err was a known public error; unknown errors map to the generic
// invalid-credentials message.
func PublicLoginError(err error) (string, bool) {
	for _, pub := range []error{ErrCredentialsRequired, ErrInvalidCredentials, ErrAccountDisabled, ErrLDAPGroupDenied} {
		if errors.Is(err, pub) {
			return pub.Error(), true
		}
	}
	return ErrInvalidCredentials.Error(), false
}

type User struct {
	ID                 string  `json:"id"`
	Username           string  `json:"username"`
	DisplayName        string  `json:"display_name"`
	Role               string  `json:"role"`
	AuthSource         string  `json:"auth_source"`
	Enabled            bool    `json:"enabled"`
	MustChangePassword bool    `json:"must_change_password"`
	CreatedAt          string  `json:"created_at"`
	LastLoginAt        *string `json:"last_login_at"`
}

type Service struct {
	db  *db.DB
	box *crypto.Box
}

func NewService(database *db.DB, box *crypto.Box) *Service {
	return &Service{db: database, box: box}
}

func (s *Service) Login(username, password, ipAddr, userAgent string) (*User, string, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return nil, "", ErrCredentialsRequired
	}

	authCfg := s.db.GetAuthConfig()
	mode := strings.ToLower(strings.TrimSpace(authCfg.AuthMode))
	if mode == "" {
		mode = "local"
	}

	var user *User
	var authErr error

	// Try local first if allowed
	if mode == "local" || mode == "both" {
		u, err := s.authenticateLocal(username, password)
		if err == nil {
			user = u
		} else {
			authErr = err
		}
	}

	// Fallback to LDAP if allowed and local did not succeed
	if user == nil && (mode == "ldap" || mode == "both") && strings.TrimSpace(authCfg.LDAPURL) != "" {
		res, err := AuthenticateLDAP(authCfg, s.box, username, password)
		if err == nil {
			u, upsertErr := s.upsertLDAPUser(res)
			if upsertErr != nil {
				return nil, "", upsertErr
			}
			user = u
		} else {
			authErr = err
		}
	}

	if user == nil {
		if authErr != nil {
			return nil, "", authErr
		}
		return nil, "", ErrInvalidCredentials
	}
	if !user.Enabled {
		return nil, "", ErrAccountDisabled
	}

	token, err := s.createSession(user.ID, ipAddr, userAgent)
	if err != nil {
		return nil, "", err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = s.db.Exec(`UPDATE users SET last_login_at = ? WHERE id = ?`, now, user.ID)
	user.LastLoginAt = &now
	return user, token, nil
}

func (s *Service) authenticateLocal(username, password string) (*User, error) {
	var u User
	var hash string
	var enabled int
	var mustChange int
	var lastLogin sql.NullString
	err := s.db.QueryRow(
		`SELECT id, username, display_name, password_hash, role, auth_source, enabled, must_change_password, created_at, last_login_at
		 FROM users WHERE username = ? AND auth_source = 'local'`,
		username,
	).Scan(&u.ID, &u.Username, &u.DisplayName, &hash, &u.Role, &u.AuthSource, &enabled, &mustChange, &u.CreatedAt, &lastLogin)
	if err != nil {
		crypto.DummyPasswordCheck(password)
		return nil, ErrInvalidCredentials
	}
	// Check password before revealing account-disabled state to prevent user enumeration
	if !crypto.CheckPassword(hash, password) {
		return nil, ErrInvalidCredentials
	}
	u.Enabled = enabled == 1
	u.MustChangePassword = mustChange == 1
	if lastLogin.Valid {
		v := lastLogin.String
		u.LastLoginAt = &v
	}
	if !u.Enabled {
		return nil, ErrAccountDisabled
	}
	return &u, nil
}

func (s *Service) upsertLDAPUser(res *LDAPUserResult) (*User, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	var id string
	var enabled int
	var createdAt string
	var source string
	err := s.db.QueryRow(`SELECT id, enabled, created_at, auth_source FROM users WHERE username = ?`, res.Username).Scan(&id, &enabled, &createdAt, &source)
	if err == nil && source != "ldap" {
		// Never let a directory account adopt (and re-role) an existing local account that
		// happens to share its username, e.g. the bootstrap "admin".
		slog.Warn("ldap login rejected: username belongs to a non-LDAP account", "username", res.Username, "auth_source", source)
		return nil, ErrInvalidCredentials
	}
	if errors.Is(err, sql.ErrNoRows) {
		id = uuid.NewString()
		_, err = s.db.Exec(
			`INSERT INTO users (id, username, display_name, password_hash, role, auth_source, enabled, created_at, updated_at)
			 VALUES (?, ?, ?, '', ?, 'ldap', 1, ?, ?)`,
			id, res.Username, res.DisplayName, res.Role, now, now,
		)
		if err != nil {
			return nil, err
		}
		return &User{
			ID:          id,
			Username:    res.Username,
			DisplayName: res.DisplayName,
			Role:        res.Role,
			AuthSource:  "ldap",
			Enabled:     true,
			CreatedAt:   now,
		}, nil
	} else if err != nil {
		return nil, err
	}

	_, err = s.db.Exec(
		`UPDATE users SET display_name = ?, role = ?, updated_at = ? WHERE id = ? AND auth_source = 'ldap'`,
		res.DisplayName, res.Role, now, id,
	)
	if err != nil {
		return nil, err
	}
	return &User{
		ID:          id,
		Username:    res.Username,
		DisplayName: res.DisplayName,
		Role:        res.Role,
		AuthSource:  "ldap",
		Enabled:     enabled == 1,
		CreatedAt:   createdAt,
	}, nil
}

func (s *Service) createSession(userID, ipAddr, userAgent string) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	rawToken := hex.EncodeToString(buf)
	hash := crypto.HashToken(rawToken)
	now := time.Now().UTC()
	exp := now.Add(24 * time.Hour)
	_, err := s.db.Exec(
		`INSERT INTO auth_sessions (token_hash, user_id, ip_address, user_agent, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
		hash, userID, ipAddr, userAgent, now.Format(time.RFC3339), exp.Format(time.RFC3339),
	)
	return rawToken, err
}

func (s *Service) ValidateSession(rawToken string) (*User, error) {
	if rawToken == "" {
		return nil, errors.New("missing session token")
	}
	hash := crypto.HashToken(rawToken)
	var u User
	var enabled int
	var mustChange int
	var lastLogin sql.NullString
	var expiresAt string
	err := s.db.QueryRow(
		`SELECT u.id, u.username, u.display_name, u.role, u.auth_source, u.enabled, u.must_change_password, u.created_at, u.last_login_at, s.expires_at
		 FROM auth_sessions s JOIN users u ON u.id = s.user_id
		 WHERE s.token_hash = ?`,
		hash,
	).Scan(&u.ID, &u.Username, &u.DisplayName, &u.Role, &u.AuthSource, &enabled, &mustChange, &u.CreatedAt, &lastLogin, &expiresAt)
	if err != nil {
		return nil, errors.New("invalid session")
	}
	expTime, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil || time.Now().UTC().After(expTime) {
		_, _ = s.db.Exec(`DELETE FROM auth_sessions WHERE token_hash = ?`, hash)
		return nil, errors.New("session expired")
	}
	u.Enabled = enabled == 1
	u.MustChangePassword = mustChange == 1
	if !u.Enabled {
		return nil, errors.New("account disabled")
	}
	if lastLogin.Valid {
		v := lastLogin.String
		u.LastLoginAt = &v
	}
	return &u, nil
}

func (s *Service) Logout(rawToken string) {
	if rawToken == "" {
		return
	}
	_, _ = s.db.Exec(`DELETE FROM auth_sessions WHERE token_hash = ?`, crypto.HashToken(rawToken))
}

type ActiveSession struct {
	ID         string `json:"id"`
	UserID     string `json:"user_id"`
	Username   string `json:"username"`
	Role       string `json:"role"`
	AuthSource string `json:"auth_source"`
	IPAddress  string `json:"ip_address"`
	UserAgent  string `json:"user_agent"`
	CreatedAt  string `json:"created_at"`
	ExpiresAt  string `json:"expires_at"`
	IsCurrent  bool   `json:"is_current"`
}

func (s *Service) ListActiveSessions(currentRawToken string) ([]ActiveSession, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	currentHash := ""
	if currentRawToken != "" {
		currentHash = crypto.HashToken(currentRawToken)
	}
	rows, err := s.db.Query(
		`SELECT s.token_hash, s.user_id, u.username, u.role, u.auth_source, s.ip_address, s.user_agent, s.created_at, s.expires_at
		 FROM auth_sessions s
		 JOIN users u ON u.id = s.user_id
		 WHERE s.expires_at > ?
		 ORDER BY s.created_at DESC`,
		now,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []ActiveSession{}
	for rows.Next() {
		var item ActiveSession
		if err := rows.Scan(&item.ID, &item.UserID, &item.Username, &item.Role, &item.AuthSource, &item.IPAddress, &item.UserAgent, &item.CreatedAt, &item.ExpiresAt); err != nil {
			continue
		}
		item.IsCurrent = currentHash != "" && item.ID == currentHash
		out = append(out, item)
	}
	return out, nil
}

func (s *Service) RevokeSession(tokenHash string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM auth_sessions WHERE token_hash = ?`, tokenHash)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Service) PurgeExpiredSessions() {
	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = s.db.Exec(`DELETE FROM auth_sessions WHERE expires_at <= ?`, now)
}
