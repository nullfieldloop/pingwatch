package auth

import (
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
	"gitlab.com/nullfieldloop/pingwatch/internal/db"
)

type mockLDAPEntry struct {
	DN    string
	Attrs map[string][]string
}

type mockLDAPServer struct {
	ln        net.Listener
	mu        sync.Mutex
	passwords map[string]string
	users     map[string]mockLDAPEntry
	groups    map[string][]mockLDAPEntry // keyed by member DN
	wg        sync.WaitGroup
}

func startMockLDAPServer(t *testing.T) *mockLDAPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ldap: %v", err)
	}
	s := &mockLDAPServer{
		ln: ln,
		passwords: map[string]string{
			"cn=svc,dc=example,dc=com":             "svc-secret",
			"uid=alice,ou=users,dc=example,dc=com": "alice-pass",
			"uid=bob,ou=users,dc=example,dc=com":   "bob-pass",
			"uid=eve,ou=users,dc=example,dc=com":   "eve-pass",
		},
		users: map[string]mockLDAPEntry{
			"alice": {
				DN: "uid=alice,ou=users,dc=example,dc=com",
				Attrs: map[string][]string{
					"displayName": {"Alice Admin"},
					"memberOf":    {"cn=ping-admins,ou=groups,dc=example,dc=com"},
				},
			},
			"bob": {
				DN: "uid=bob,ou=users,dc=example,dc=com",
				Attrs: map[string][]string{
					"displayName": {"Bob Operator"},
				},
			},
			"eve": {
				DN: "uid=eve,ou=users,dc=example,dc=com",
				Attrs: map[string][]string{
					"displayName": {"Eve Outsider"},
					"memberOf":    {"cn=guests,ou=groups,dc=example,dc=com"},
				},
			},
		},
		groups: map[string][]mockLDAPEntry{
			"uid=bob,ou=users,dc=example,dc=com": {
				{
					DN: "cn=ping-users,ou=groups,dc=example,dc=com",
					Attrs: map[string][]string{
						"cn": {"ping-users"},
					},
				},
			},
		},
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				defer c.Close()
				s.handleConn(c)
			}(conn)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		s.wg.Wait()
	})
	return s
}

func (s *mockLDAPServer) URL() string {
	return "ldap://" + s.ln.Addr().String()
}

func (s *mockLDAPServer) handleConn(conn net.Conn) {
	for {
		pkt, err := ber.ReadPacket(conn)
		if err != nil {
			if err != io.EOF {
				return
			}
			return
		}
		if len(pkt.Children) < 2 {
			return
		}
		msgID, ok := pkt.Children[0].Value.(int64)
		if !ok {
			return
		}
		op := pkt.Children[1]

		switch op.Tag {
		case 0: // BindRequest
			s.handleBind(conn, msgID, op)
		case 2: // UnbindRequest
			return
		case 3: // SearchRequest
			s.handleSearch(conn, msgID, op)
		default:
			return
		}
	}
}

func (s *mockLDAPServer) handleBind(conn net.Conn, msgID int64, op *ber.Packet) {
	var dn, pwd string
	if len(op.Children) >= 3 {
		dn = op.Children[1].Data.String()
		pwd = op.Children[2].Data.String()
	}

	code := int64(49) // InvalidCredentials
	diag := "invalid credentials"
	if dn == "" && pwd == "" {
		code = 0
		diag = ""
	} else {
		s.mu.Lock()
		expected, exists := s.passwords[dn]
		s.mu.Unlock()
		if exists && expected == pwd {
			code = 0
			diag = ""
		}
	}

	resp := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "MessageID"))
	bindResp := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 1, nil, "BindResponse")
	bindResp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "resultCode"))
	bindResp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	bindResp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, diag, "diagnosticMessage"))
	resp.AppendChild(bindResp)
	_, _ = conn.Write(resp.Bytes())
}

func extractEqualityFilterValue(filterPkt *ber.Packet) (string, string) {
	if filterPkt == nil {
		return "", ""
	}
	// EqualityMatch is Context-specific tag 3 with [attr, value]
	if filterPkt.ClassType == ber.ClassContext && filterPkt.Tag == 3 && len(filterPkt.Children) == 2 {
		return strings.ToLower(filterPkt.Children[0].Data.String()), filterPkt.Children[1].Data.String()
	}
	for _, ch := range filterPkt.Children {
		if k, v := extractEqualityFilterValue(ch); k != "" {
			return k, v
		}
	}
	return "", ""
}

func (s *mockLDAPServer) handleSearch(conn net.Conn, msgID int64, op *ber.Packet) {
	var baseDN string
	var attr, val string
	if len(op.Children) >= 7 {
		baseDN = op.Children[0].Data.String()
		attr, val = extractEqualityFilterValue(op.Children[6])
	}

	var entries []mockLDAPEntry
	s.mu.Lock()
	if strings.Contains(strings.ToLower(baseDN), "ou=groups") || attr == "member" {
		entries = append(entries, s.groups[val]...)
	} else if e, ok := s.users[val]; ok {
		entries = append(entries, e)
	}
	s.mu.Unlock()

	for _, e := range entries {
		msg := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
		msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "MessageID"))
		entryPkt := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "SearchResultEntry")
		entryPkt.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.DN, "objectName"))
		attrsPkt := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attributes")
		for k, vals := range e.Attrs {
			pa := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "PartialAttribute")
			pa.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, k, "type"))
			valSet := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "vals")
			for _, v := range vals {
				valSet.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "val"))
			}
			pa.AppendChild(valSet)
			attrsPkt.AppendChild(pa)
		}
		entryPkt.AppendChild(attrsPkt)
		msg.AppendChild(entryPkt)
		_, _ = conn.Write(msg.Bytes())
	}

	done := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	done.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "MessageID"))
	resDone := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 5, nil, "SearchResultDone")
	resDone.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, "resultCode"))
	resDone.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	resDone.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))
	done.AppendChild(resDone)
	_, _ = conn.Write(done.Bytes())
}

func makeLDAPTestConfig(t *testing.T, ldapURL string) (db.AuthConfig, *crypto.Box) {
	t.Helper()
	box := crypto.NewBox("test-session-secret-key-for-ldap")
	encPwd, err := box.Encrypt("svc-secret")
	if err != nil {
		t.Fatalf("encrypt bind password: %v", err)
	}
	cfg := db.AuthConfig{
		AuthMode:        "ldap",
		LDAPURL:         ldapURL,
		BindDN:          "cn=svc,dc=example,dc=com",
		BindPasswordEnc: encPwd,
		UserBaseDN:      "ou=users,dc=example,dc=com",
		UserFilter:      "(uid=%s)",
		DisplayNameAttr: "displayName",
		GroupAttr:       "memberOf",
		GroupBaseDN:     "ou=groups,dc=example,dc=com",
		GroupFilter:     "(member=%s)",
		AdminGroups:     []string{"ping-admins"},
		UserGroups:      []string{"ping-users"},
		DefaultRole:     "user",
	}
	return cfg, box
}

func TestLDAPMapGroupsToRole(t *testing.T) {
	cases := []struct {
		name        string
		userGroups  []string
		adminGroups []string
		allowed     []string
		defaultRole string
		wantRole    string
		wantOK      bool
	}{
		{
			name:        "admin match by CN inside DN",
			userGroups:  []string{"CN=Ping-Admins,OU=Groups,DC=example,DC=com"},
			adminGroups: []string{"ping-admins"},
			allowed:     []string{"ping-users"},
			defaultRole: "user",
			wantRole:    "admin",
			wantOK:      true,
		},
		{
			name:        "user match by exact group name",
			userGroups:  []string{"ping-users"},
			adminGroups: []string{"ping-admins"},
			allowed:     []string{"ping-users"},
			defaultRole: "user",
			wantRole:    "user",
			wantOK:      true,
		},
		{
			name:        "denied when not in allowed user groups",
			userGroups:  []string{"guests"},
			adminGroups: []string{"ping-admins"},
			allowed:     []string{"ping-users"},
			defaultRole: "user",
			wantRole:    "",
			wantOK:      false,
		},
		{
			name:        "fallback to default role when no userGroups restriction",
			userGroups:  nil,
			adminGroups: []string{"ping-admins"},
			allowed:     nil,
			defaultRole: "user",
			wantRole:    "user",
			wantOK:      true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			role, ok := MapGroupsToRole(tc.userGroups, tc.adminGroups, tc.allowed, tc.defaultRole)
			if role != tc.wantRole || ok != tc.wantOK {
				t.Fatalf("got (%q, %v), want (%q, %v)", role, ok, tc.wantRole, tc.wantOK)
			}
		})
	}
}

func TestAuthenticateLDAP_MockServer(t *testing.T) {
	srv := startMockLDAPServer(t)
	cfg, box := makeLDAPTestConfig(t, srv.URL())

	t.Run("admin login via memberOf", func(t *testing.T) {
		res, err := AuthenticateLDAP(cfg, box, "alice", "alice-pass")
		if err != nil {
			t.Fatalf("expected success, got error: %v", err)
		}
		if res.Username != "alice" || res.DisplayName != "Alice Admin" || res.Role != "admin" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("user login via secondary group search", func(t *testing.T) {
		res, err := AuthenticateLDAP(cfg, box, "bob", "bob-pass")
		if err != nil {
			t.Fatalf("expected success, got error: %v", err)
		}
		if res.Username != "bob" || res.DisplayName != "Bob Operator" || res.Role != "user" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("wrong user password rejected", func(t *testing.T) {
		if _, err := AuthenticateLDAP(cfg, box, "alice", "wrong-pass"); err == nil {
			t.Fatal("expected error for wrong password")
		}
	})

	t.Run("empty password rejected", func(t *testing.T) {
		if _, err := AuthenticateLDAP(cfg, box, "alice", ""); err == nil {
			t.Fatal("expected error for empty password")
		}
	})

	t.Run("unknown user rejected", func(t *testing.T) {
		if _, err := AuthenticateLDAP(cfg, box, "nobody", "some-pass"); err == nil {
			t.Fatal("expected error for unknown user")
		}
	})

	t.Run("unauthorized group rejected", func(t *testing.T) {
		_, err := AuthenticateLDAP(cfg, box, "eve", "eve-pass")
		if err == nil || !strings.Contains(err.Error(), "authorized") {
			t.Fatalf("expected unauthorized group error, got: %v", err)
		}
	})

	t.Run("invalid service bind password fails", func(t *testing.T) {
		badCfg := cfg
		badEnc, _ := box.Encrypt("wrong-svc-secret")
		badCfg.BindPasswordEnc = badEnc
		_, err := AuthenticateLDAP(badCfg, box, "alice", "alice-pass")
		if err == nil || !strings.Contains(err.Error(), "service bind failed") {
			t.Fatalf("expected service bind failure, got: %v", err)
		}
	})

	t.Run("empty LDAP URL fails", func(t *testing.T) {
		badCfg := cfg
		badCfg.LDAPURL = ""
		if _, err := AuthenticateLDAP(badCfg, box, "alice", "alice-pass"); err == nil {
			t.Fatal("expected error for empty LDAP URL")
		}
	})
}

func TestTestLDAPConnection_MockServer(t *testing.T) {
	srv := startMockLDAPServer(t)
	cfg, box := makeLDAPTestConfig(t, srv.URL())

	t.Run("connect bind and authorized user lookup", func(t *testing.T) {
		ok, steps := TestLDAPConnection(cfg, box, "alice")
		if !ok {
			t.Fatalf("expected ok=true, steps=%+v", steps)
		}
		if len(steps) != 3 || !steps[0].OK || !steps[1].OK || !steps[2].OK {
			t.Fatalf("expected 3 passing steps, got: %+v", steps)
		}
	})

	t.Run("user lookup fails for unknown user", func(t *testing.T) {
		ok, steps := TestLDAPConnection(cfg, box, "missing-user")
		if ok {
			t.Fatalf("expected ok=false, steps=%+v", steps)
		}
		if len(steps) != 3 || steps[2].OK {
			t.Fatalf("expected 3rd step to fail, got: %+v", steps)
		}
	})

	t.Run("user lookup reports unauthorized group", func(t *testing.T) {
		ok, steps := TestLDAPConnection(cfg, box, "eve")
		if ok {
			t.Fatalf("expected ok=false for unauthorized user, steps=%+v", steps)
		}
		if len(steps) != 3 || steps[2].OK {
			t.Fatalf("expected 3rd step to fail, got: %+v", steps)
		}
	})

	t.Run("unreachable server fails at connect step", func(t *testing.T) {
		badCfg := cfg
		badCfg.LDAPURL = fmt.Sprintf("ldap://127.0.0.1:1")
		ok, steps := TestLDAPConnection(badCfg, box, "")
		if ok || len(steps) != 1 || steps[0].Step != "connect" || steps[0].OK {
			t.Fatalf("expected connect failure, got ok=%v steps=%+v", ok, steps)
		}
	})
}

func TestMapGroupsToRole_StrictDNMatching(t *testing.T) {
	// Canonical DN equivalence (different whitespace & casing)
	role, ok := MapGroupsToRole(
		[]string{"CN=Ping-Admins, OU=Groups, DC=example, DC=com"},
		[]string{"cn=ping-admins,ou=groups,dc=example,dc=com"},
		nil,
		"user",
	)
	if !ok || role != "admin" {
		t.Fatalf("expected canonical DN match to grant admin, got role=%q ok=%v", role, ok)
	}

	// Spoofed DN containing 'cn=ping-admins' in a non-leading RDN must NOT grant admin
	role, ok = MapGroupsToRole(
		[]string{"cn=guests,ou=cn=ping-admins,dc=evil,dc=com"},
		[]string{"ping-admins"},
		[]string{"ping-users"},
		"user",
	)
	if ok || role != "" {
		t.Fatalf("expected spoofed DN to be denied, got role=%q ok=%v", role, ok)
	}
}

func TestAuthenticateLDAP_TimeoutOnStalledServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	// Accept connection and never respond so LDAP request timeout is exercised
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		time.Sleep(2 * time.Second)
	}()

	prev := ldapDialTimeout
	ldapDialTimeout = 150 * time.Millisecond
	t.Cleanup(func() { ldapDialTimeout = prev })

	cfg, box := makeLDAPTestConfig(t, "ldap://"+ln.Addr().String())
	start := time.Now()
	if _, err := AuthenticateLDAP(cfg, box, "alice", "alice-pass"); err == nil {
		t.Fatal("expected timeout error from stalled LDAP server")
	}
	if time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("expected LDAP request to time out quickly, took %v", time.Since(start))
	}
}
