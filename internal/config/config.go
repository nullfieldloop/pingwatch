package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	ListenAddr               string
	TLSEnabled               bool
	TLSListenAddr            string
	TLSPublicPort            string
	TLSCertFile              string
	TLSKeyFile               string
	TLSAutoSelfSigned        bool
	TLSHosts                 []string
	TLSRedirectHTTP          bool
	DataDir                  string
	AppSecretKey             string
	TrustProxyHeaders        bool
	BootstrapAdminUsr        string
	BootstrapAdminPwd        string
	ForceAdminPasswordChange bool
	AuthMode                 string
	LDAPConfigLocked         bool
	LDAP                     LDAPEnvDefaults
}

type LDAPEnvDefaults struct {
	URL             string
	StartTLS        bool
	SkipTLSVerify   bool
	CACertFile      string
	BindDN          string
	BindPassword    string
	UserBaseDN      string
	UserFilter      string
	DisplayNameAttr string
	GroupAttr       string
	GroupBaseDN     string
	GroupFilter     string
	AdminGroups     []string
	UserGroups      []string
	DefaultRole     string
}

// Listeners is the subset of the configuration that says where the server listens.
type Listeners struct {
	ListenAddr    string // plain HTTP; empty when LISTEN_ADDR=off
	TLSEnabled    bool
	TLSListenAddr string
}

// LoadListeners reads only the listener settings (environment plus ENV_FILE). Unlike Load
// it has no side effects, so the healthcheck command can use it safely.
func LoadListeners() (Listeners, error) {
	if err := LoadDotEnv(getEnv("ENV_FILE", ".env")); err != nil {
		return Listeners{}, err
	}
	return listenersFromEnv(), nil
}

func listenersFromEnv() Listeners {
	listenAddr := getEnv("LISTEN_ADDR", ":8080")
	if strings.EqualFold(listenAddr, "off") || strings.EqualFold(listenAddr, "none") {
		listenAddr = ""
	}
	return Listeners{
		ListenAddr:    listenAddr,
		TLSEnabled:    getEnvBool("TLS_ENABLED", true),
		TLSListenAddr: getEnv("TLS_LISTEN_ADDR", ":8443"),
	}
}

func Load() (*Config, error) {
	envFile := getEnv("ENV_FILE", ".env")
	if err := LoadDotEnv(envFile); err != nil {
		return nil, err
	}

	dataDir := getEnv("DATA_DIR", "./data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dataDir, 0o700)

	secret := strings.TrimSpace(os.Getenv("APP_SECRET_KEY"))
	if secret == "" {
		secretPath := filepath.Join(dataDir, ".secret.key")
		if b, err := os.ReadFile(secretPath); err == nil && len(strings.TrimSpace(string(b))) >= 32 {
			secret = strings.TrimSpace(string(b))
		} else {
			buf := make([]byte, 32)
			if _, err := rand.Read(buf); err != nil {
				return nil, err
			}
			secret = hex.EncodeToString(buf)
			if err := os.WriteFile(secretPath, []byte(secret+"\n"), 0o600); err != nil {
				return nil, fmt.Errorf("persist generated APP_SECRET_KEY to %s (set APP_SECRET_KEY or make DATA_DIR writable): %w", secretPath, err)
			}
		}
	}

	listeners := listenersFromEnv()

	return &Config{
		ListenAddr:               listeners.ListenAddr,
		TLSEnabled:               listeners.TLSEnabled,
		TLSListenAddr:            listeners.TLSListenAddr,
		TLSPublicPort:            strings.TrimPrefix(strings.TrimSpace(os.Getenv("TLS_PUBLIC_PORT")), ":"),
		TLSCertFile:              strings.TrimSpace(os.Getenv("TLS_CERT_FILE")),
		TLSKeyFile:               strings.TrimSpace(os.Getenv("TLS_KEY_FILE")),
		TLSAutoSelfSigned:        getEnvBool("TLS_AUTO_SELF_SIGNED", true),
		TLSHosts:                 splitCSV(os.Getenv("TLS_HOSTS")),
		TLSRedirectHTTP:          getEnvBool("TLS_REDIRECT_HTTP", true),
		DataDir:                  dataDir,
		AppSecretKey:             secret,
		TrustProxyHeaders:        getEnvBool("TRUST_PROXY_HEADERS", false),
		BootstrapAdminUsr:        getEnv("BOOTSTRAP_ADMIN_USER", "admin"),
		BootstrapAdminPwd:        strings.TrimSpace(os.Getenv("BOOTSTRAP_ADMIN_PASSWORD")),
		ForceAdminPasswordChange: getEnvBool("FORCE_ADMIN_PASSWORD_CHANGE", false),
		AuthMode:                 getEnv("AUTH_MODE", "local"),
		LDAPConfigLocked:         getEnvBool("LDAP_CONFIG_LOCKED", false),
		LDAP: LDAPEnvDefaults{
			URL:             strings.TrimSpace(os.Getenv("LDAP_URL")),
			StartTLS:        getEnvBool("LDAP_STARTTLS", false),
			SkipTLSVerify:   getEnvBool("LDAP_SKIP_TLS_VERIFY", false),
			CACertFile:      strings.TrimSpace(os.Getenv("LDAP_CA_CERT_FILE")),
			BindDN:          strings.TrimSpace(os.Getenv("LDAP_BIND_DN")),
			BindPassword:    os.Getenv("LDAP_BIND_PASSWORD"),
			UserBaseDN:      strings.TrimSpace(os.Getenv("LDAP_USER_BASE_DN")),
			UserFilter:      getEnv("LDAP_USER_FILTER", "(&(objectClass=user)(sAMAccountName=%s))"),
			DisplayNameAttr: getEnv("LDAP_DISPLAY_NAME_ATTR", "displayName"),
			GroupAttr:       getEnv("LDAP_GROUP_ATTR", "memberOf"),
			GroupBaseDN:     strings.TrimSpace(os.Getenv("LDAP_GROUP_BASE_DN")),
			GroupFilter:     getEnv("LDAP_GROUP_FILTER", "(member=%s)"),
			AdminGroups:     splitCSV(os.Getenv("LDAP_ADMIN_GROUPS")),
			UserGroups:      splitCSV(os.Getenv("LDAP_USER_GROUPS")),
			DefaultRole:     getEnv("LDAP_DEFAULT_ROLE", "user"),
		},
	}, nil
}

func getEnv(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func getEnvBool(key string, def bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

func splitCSV(v string) []string {
	if strings.TrimSpace(v) == "" {
		return []string{}
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}
