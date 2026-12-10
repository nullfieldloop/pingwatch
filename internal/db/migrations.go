package db

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"gitlab.com/nullfieldloop/pingwatch/internal/config"
	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
)

type Guardrails struct {
	MaxHostsPerSession            int      `json:"max_hosts_per_session"`
	MinIntervalMs                 int      `json:"min_interval_ms"`
	MaxSessionsPerUser            int      `json:"max_sessions_per_user"`
	DisconnectGraceSeconds        int      `json:"disconnect_grace_seconds"`
	MaxHistoryPerHost             int      `json:"max_history_per_host"`
	MaxConcurrentProbesPerSession int      `json:"max_concurrent_probes_per_session"`
	AllowedCIDRs                  []string `json:"allowed_cidrs"`
	BlockedCIDRs                  []string `json:"blocked_cidrs"`
	AuditRetentionDays            int      `json:"audit_retention_days"`
}

func DefaultGuardrails() Guardrails {
	return Guardrails{
		MaxHostsPerSession:            512,
		MinIntervalMs:                 1000,
		MaxSessionsPerUser:            5,
		DisconnectGraceSeconds:        30,
		MaxHistoryPerHost:             1000,
		MaxConcurrentProbesPerSession: 64,
		AllowedCIDRs:                  []string{},
		BlockedCIDRs:                  []string{"169.254.0.0/16"},
		AuditRetentionDays:            90,
	}
}

type AuthConfig struct {
	AuthMode        string   `json:"auth_mode"`
	LDAPURL         string   `json:"ldap_url"`
	StartTLS        bool     `json:"start_tls"`
	SkipTLSVerify   bool     `json:"skip_tls_verify"`
	CACertFile      string   `json:"ca_cert_file"`
	BindDN          string   `json:"bind_dn"`
	BindPasswordEnc string   `json:"bind_password_enc,omitempty"`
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

const schemaSQL = `
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	username TEXT UNIQUE NOT NULL COLLATE NOCASE,
	display_name TEXT NOT NULL DEFAULT '',
	password_hash TEXT NOT NULL DEFAULT '',
	role TEXT NOT NULL DEFAULT 'user',
	auth_source TEXT NOT NULL DEFAULT 'local',
	enabled INTEGER NOT NULL DEFAULT 1,
	must_change_password INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS auth_sessions (
	token_hash TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	ip_address TEXT NOT NULL DEFAULT '',
	user_agent TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS presets (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	raw_hosts TEXT NOT NULL,
	options_json TEXT NOT NULL DEFAULT '{}',
	scope TEXT NOT NULL DEFAULT 'personal',
	owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value_json TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	updated_by TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	timestamp TEXT NOT NULL,
	user_id TEXT NOT NULL DEFAULT '',
	username TEXT NOT NULL DEFAULT '',
	role TEXT NOT NULL DEFAULT '',
	client_ip TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL,
	session_id TEXT NOT NULL DEFAULT '',
	summary TEXT NOT NULL DEFAULT '',
	details_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_username ON audit_logs(username);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
`

func (d *DB) MigrateAndSeed(cfg *config.Config, box *crypto.Box) error {
	if _, err := d.Exec(schemaSQL); err != nil {
		return err
	}
	// Idempotent schema upgrade for existing databases missing must_change_password.
	if _, err := d.Exec(`ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0`); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}

	now := time.Now().UTC().Format(time.RFC3339)

	// Seed bootstrap admin if no users exist
	var count int
	if err := d.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		pwd := cfg.BootstrapAdminPwd
		mustChange := 0
		if cfg.ForceAdminPasswordChange {
			mustChange = 1
		}
		if pwd == "" {
			mustChange = 1
			buf := make([]byte, 12)
			_, _ = rand.Read(buf)
			pwd = hex.EncodeToString(buf)
			slog.Warn("bootstrap admin created with generated password (password change required on first login)", "username", cfg.BootstrapAdminUsr, "generated_password", pwd)
		} else {
			if len(pwd) < crypto.MinPasswordLength || isKnownDefaultAdminPassword(pwd) {
				mustChange = 1
				slog.Warn("bootstrap admin password is too short or a published example value; password change required on first login", "username", cfg.BootstrapAdminUsr, "min_length", crypto.MinPasswordLength)
			}
			slog.Info("created initial admin user from environment", "username", cfg.BootstrapAdminUsr, "must_change_password", mustChange == 1)
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(pwd), crypto.BcryptCost)
		if err != nil {
			return err
		}
		_, err = d.Exec(
			`INSERT INTO users (id, username, display_name, password_hash, role, auth_source, enabled, must_change_password, created_at, updated_at) VALUES (?, ?, ?, ?, 'admin', 'local', 1, ?, ?, ?)`,
			uuid.NewString(), cfg.BootstrapAdminUsr, "Administrator", string(hash), mustChange, now, now,
		)
		if err != nil {
			return err
		}
	}

	// Seed guardrails if absent
	if err := d.seedSettingIfMissing("guardrails", DefaultGuardrails(), now); err != nil {
		return err
	}

	// Seed auth_config if absent
	encPwd, err := box.Encrypt(cfg.LDAP.BindPassword)
	if err != nil {
		return err
	}
	authCfg := AuthConfig{
		AuthMode:        cfg.AuthMode,
		LDAPURL:         cfg.LDAP.URL,
		StartTLS:        cfg.LDAP.StartTLS,
		SkipTLSVerify:   cfg.LDAP.SkipTLSVerify,
		CACertFile:      cfg.LDAP.CACertFile,
		BindDN:          cfg.LDAP.BindDN,
		BindPasswordEnc: encPwd,
		UserBaseDN:      cfg.LDAP.UserBaseDN,
		UserFilter:      cfg.LDAP.UserFilter,
		DisplayNameAttr: cfg.LDAP.DisplayNameAttr,
		GroupAttr:       cfg.LDAP.GroupAttr,
		GroupBaseDN:     cfg.LDAP.GroupBaseDN,
		GroupFilter:     cfg.LDAP.GroupFilter,
		AdminGroups:     cfg.LDAP.AdminGroups,
		UserGroups:      cfg.LDAP.UserGroups,
		DefaultRole:     cfg.LDAP.DefaultRole,
	}
	if err := d.seedSettingIfMissing("auth_config", authCfg, now); err != nil {
		return err
	}

	return nil
}

func (d *DB) seedSettingIfMissing(key string, val any, now string) error {
	var exists int
	if err := d.QueryRow(`SELECT COUNT(*) FROM settings WHERE key = ?`, key).Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		return nil
	}
	b, err := json.Marshal(val)
	if err != nil {
		return err
	}
	_, err = d.Exec(`INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES (?, ?, ?, 'system')`, key, string(b), now)
	return err
}

func (d *DB) GetGuardrails() Guardrails {
	g := DefaultGuardrails()
	var raw string
	if err := d.QueryRow(`SELECT value_json FROM settings WHERE key = 'guardrails'`).Scan(&raw); err == nil {
		_ = json.Unmarshal([]byte(raw), &g)
	}
	if g.AllowedCIDRs == nil {
		g.AllowedCIDRs = []string{}
	}
	if g.BlockedCIDRs == nil {
		g.BlockedCIDRs = []string{}
	}
	if g.AuditRetentionDays < 0 {
		g.AuditRetentionDays = 0
	}
	return g
}

func (d *DB) SaveGuardrails(g Guardrails, updatedBy string) error {
	b, err := json.Marshal(g)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = d.Exec(
		`INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES ('guardrails', ?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		string(b), now, updatedBy,
	)
	return err
}

func (d *DB) GetAuthConfig() AuthConfig {
	ac := AuthConfig{
		AuthMode:        "local",
		UserFilter:      "(&(objectClass=user)(sAMAccountName=%s))",
		DisplayNameAttr: "displayName",
		GroupAttr:       "memberOf",
		GroupFilter:     "(member=%s)",
		AdminGroups:     []string{},
		UserGroups:      []string{},
		DefaultRole:     "user",
	}
	var raw string
	if err := d.QueryRow(`SELECT value_json FROM settings WHERE key = 'auth_config'`).Scan(&raw); err == nil {
		_ = json.Unmarshal([]byte(raw), &ac)
	}
	if ac.AdminGroups == nil {
		ac.AdminGroups = []string{}
	}
	if ac.UserGroups == nil {
		ac.UserGroups = []string{}
	}
	return ac
}

func (d *DB) SaveAuthConfig(ac AuthConfig, updatedBy string) error {
	b, err := json.Marshal(ac)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = d.Exec(
		`INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES ('auth_config', ?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		string(b), now, updatedBy,
	)
	return err
}

// knownDefaultAdminPasswords are example values that have shipped in .env.example or the
// docs. A bootstrap admin seeded with one of them is forced to change it on first login.
var knownDefaultAdminPasswords = []string{"changeme-admin-password", "changeme", "admin", "password"}

func isKnownDefaultAdminPassword(pwd string) bool {
	for _, v := range knownDefaultAdminPasswords {
		if strings.EqualFold(pwd, v) {
			return true
		}
	}
	return false
}
