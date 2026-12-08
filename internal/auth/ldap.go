package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
	"gitlab.com/nullfieldloop/pingwatch/internal/db"
)

const DefaultLDAPTimeout = 10 * time.Second

// ldapDialTimeout can be overridden in tests to verify fast dial/request timeouts.
var ldapDialTimeout = DefaultLDAPTimeout

type LDAPUserResult struct {
	Username    string
	DisplayName string
	Role        string
	Groups      []string
}

type LDAPTestStep struct {
	Step   string `json:"step"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

func buildTLSConfig(cfg db.AuthConfig) (*tls.Config, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if cfg.CACertFile != "" {
		pemBytes, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("read CA cert %q: %w", cfg.CACertFile, err)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("failed to parse PEM CA cert %q", cfg.CACertFile)
		}
	}
	return &tls.Config{
		RootCAs:            pool,
		InsecureSkipVerify: cfg.SkipTLSVerify,
		MinVersion:         tls.VersionTLS12,
	}, nil
}

func dialLDAP(cfg db.AuthConfig) (*ldap.Conn, error) {
	if strings.TrimSpace(cfg.LDAPURL) == "" {
		return nil, errors.New("LDAP URL is not configured")
	}
	tlsCfg, err := buildTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	timeout := ldapDialTimeout
	if timeout <= 0 {
		timeout = DefaultLDAPTimeout
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := ldap.DialURL(cfg.LDAPURL, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tlsCfg))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(timeout)
	if cfg.StartTLS && strings.HasPrefix(strings.ToLower(cfg.LDAPURL), "ldap://") {
		if err := conn.StartTLS(tlsCfg); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("StartTLS failed: %w", err)
		}
	}
	return conn, nil
}

func AuthenticateLDAP(cfg db.AuthConfig, box *crypto.Box, username, password string) (*LDAPUserResult, error) {
	if password == "" {
		return nil, errors.New("empty password")
	}
	conn, err := dialLDAP(cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	bindPwd, err := box.Decrypt(cfg.BindPasswordEnc)
	if err != nil {
		return nil, fmt.Errorf("decrypt bind password: %w", err)
	}
	if cfg.BindDN != "" {
		if err := conn.Bind(cfg.BindDN, bindPwd); err != nil {
			return nil, fmt.Errorf("service bind failed: %w", err)
		}
	}

	userFilter := cfg.UserFilter
	if userFilter == "" {
		userFilter = "(uid=%s)"
	}
	filter := fmt.Sprintf(userFilter, ldap.EscapeFilter(username))
	attrs := []string{"dn"}
	if cfg.DisplayNameAttr != "" {
		attrs = append(attrs, cfg.DisplayNameAttr)
	}
	if cfg.GroupAttr != "" {
		attrs = append(attrs, cfg.GroupAttr)
	}

	sr, err := conn.Search(ldap.NewSearchRequest(
		cfg.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false, filter, attrs, nil,
	))
	if err != nil {
		return nil, fmt.Errorf("user search failed: %w", err)
	}
	if len(sr.Entries) != 1 {
		return nil, errors.New("invalid username or password")
	}

	entry := sr.Entries[0]
	if err := conn.Bind(entry.DN, password); err != nil {
		return nil, errors.New("invalid username or password")
	}

	displayName := entry.GetAttributeValue(cfg.DisplayNameAttr)
	if displayName == "" {
		displayName = username
	}
	groups := collectGroups(conn, cfg, entry)
	role, allowed := MapGroupsToRole(groups, cfg.AdminGroups, cfg.UserGroups, cfg.DefaultRole)
	if !allowed {
		return nil, errors.New("user is not in an authorized LDAP group")
	}

	return &LDAPUserResult{
		Username:    username,
		DisplayName: displayName,
		Role:        role,
		Groups:      groups,
	}, nil
}

func collectGroups(conn *ldap.Conn, cfg db.AuthConfig, entry *ldap.Entry) []string {
	seen := map[string]struct{}{}
	out := []string{}
	add := func(g string) {
		g = strings.TrimSpace(g)
		if g == "" {
			return
		}
		if _, ok := seen[g]; !ok {
			seen[g] = struct{}{}
			out = append(out, g)
		}
	}
	if cfg.GroupAttr != "" {
		for _, g := range entry.GetAttributeValues(cfg.GroupAttr) {
			add(g)
		}
	}
	if cfg.GroupBaseDN != "" && cfg.GroupFilter != "" {
		gf := fmt.Sprintf(cfg.GroupFilter, ldap.EscapeFilter(entry.DN))
		if sr, err := conn.Search(ldap.NewSearchRequest(
			cfg.GroupBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 10, false, gf, []string{"dn", "cn"}, nil,
		)); err == nil {
			for _, ge := range sr.Entries {
				add(ge.DN)
				if cn := ge.GetAttributeValue("cn"); cn != "" {
					add(cn)
				}
			}
		}
	}
	return out
}

func matchLDAPGroup(userGroup, target string) bool {
	ug := strings.TrimSpace(userGroup)
	t := strings.TrimSpace(target)
	if ug == "" || t == "" {
		return false
	}

	// If target looks like a DN, require strict canonical case-insensitive DN equality.
	if strings.Contains(t, "=") {
		tDN, tErr := ldap.ParseDN(t)
		ugDN, ugErr := ldap.ParseDN(ug)
		if tErr == nil && ugErr == nil {
			return ugDN.EqualFold(tDN)
		}
		return strings.EqualFold(ug, t)
	}

	// Bare group name (e.g. "ping-admins"): match exact name or the first RDN's CN attribute.
	if strings.EqualFold(ug, t) {
		return true
	}
	if ugDN, err := ldap.ParseDN(ug); err == nil && len(ugDN.RDNs) > 0 {
		for _, attr := range ugDN.RDNs[0].Attributes {
			if strings.EqualFold(attr.Type, "cn") && strings.EqualFold(strings.TrimSpace(attr.Value), t) {
				return true
			}
		}
	}
	return false
}

func MapGroupsToRole(userGroups, adminGroups, allowedUserGroups []string, defaultRole string) (string, bool) {
	matchAny := func(targets []string) bool {
		for _, ug := range userGroups {
			for _, t := range targets {
				if matchLDAPGroup(ug, t) {
					return true
				}
			}
		}
		return false
	}

	if len(adminGroups) > 0 && matchAny(adminGroups) {
		return "admin", true
	}
	if len(allowedUserGroups) > 0 {
		if matchAny(allowedUserGroups) {
			return "user", true
		}
		return "", false
	}
	if defaultRole == "admin" || defaultRole == "user" {
		return defaultRole, true
	}
	return "user", true
}

func TestLDAPConnection(cfg db.AuthConfig, box *crypto.Box, testUsername string) (bool, []LDAPTestStep) {
	steps := []LDAPTestStep{}
	conn, err := dialLDAP(cfg)
	if err != nil {
		steps = append(steps, LDAPTestStep{Step: "connect", OK: false, Detail: err.Error()})
		return false, steps
	}
	defer conn.Close()
	steps = append(steps, LDAPTestStep{Step: "connect", OK: true, Detail: "Connected to " + cfg.LDAPURL})

	bindPwd, err := box.Decrypt(cfg.BindPasswordEnc)
	if err != nil {
		steps = append(steps, LDAPTestStep{Step: "bind", OK: false, Detail: err.Error()})
		return false, steps
	}
	if cfg.BindDN != "" {
		if err := conn.Bind(cfg.BindDN, bindPwd); err != nil {
			steps = append(steps, LDAPTestStep{Step: "bind", OK: false, Detail: err.Error()})
			return false, steps
		}
		steps = append(steps, LDAPTestStep{Step: "bind", OK: true, Detail: "Service bind succeeded for " + cfg.BindDN})
	} else {
		steps = append(steps, LDAPTestStep{Step: "bind", OK: true, Detail: "Anonymous bind (no Bind DN configured)"})
	}

	if strings.TrimSpace(testUsername) != "" {
		uf := cfg.UserFilter
		if uf == "" {
			uf = "(uid=%s)"
		}
		filter := fmt.Sprintf(uf, ldap.EscapeFilter(testUsername))
		sr, err := conn.Search(ldap.NewSearchRequest(
			cfg.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false, filter, []string{"dn", cfg.DisplayNameAttr, cfg.GroupAttr}, nil,
		))
		if err != nil {
			steps = append(steps, LDAPTestStep{Step: "user_lookup", OK: false, Detail: err.Error()})
			return false, steps
		}
		if len(sr.Entries) == 0 {
			steps = append(steps, LDAPTestStep{Step: "user_lookup", OK: false, Detail: "No user matched filter " + filter})
			return false, steps
		}
		groups := collectGroups(conn, cfg, sr.Entries[0])
		role, allowed := MapGroupsToRole(groups, cfg.AdminGroups, cfg.UserGroups, cfg.DefaultRole)
		steps = append(steps, LDAPTestStep{
			Step:   "user_lookup",
			OK:     allowed,
			Detail: fmt.Sprintf("Found DN %s (%d groups) -> role=%q allowed=%v", sr.Entries[0].DN, len(groups), role, allowed),
		})
		return allowed, steps
	}

	return true, steps
}
