package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadConfigAndSecretPersistence(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("DATA_DIR", tmp)
	t.Setenv("APP_SECRET_KEY", "")
	t.Setenv("LISTEN_ADDR", "127.0.0.1:9090")
	t.Setenv("TRUST_PROXY_HEADERS", "false")
	t.Setenv("AUTH_MODE", "both")
	t.Setenv("LDAP_STARTTLS", "true")
	t.Setenv("LDAP_ADMIN_GROUPS", " NetAdmins , Domain Admins , ")

	cfg1, err := Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg1.ListenAddr != "127.0.0.1:9090" || cfg1.TrustProxyHeaders != false || cfg1.AuthMode != "both" {
		t.Fatalf("unexpected cfg1: %+v", cfg1)
	}
	if !cfg1.TLSEnabled || !cfg1.TLSRedirectHTTP || !cfg1.TLSAutoSelfSigned || cfg1.TLSListenAddr != ":8443" {
		t.Fatalf("expected HTTPS + redirect enabled by default, got %+v", cfg1)
	}
	if !cfg1.LDAP.StartTLS || len(cfg1.LDAP.AdminGroups) != 2 || cfg1.LDAP.AdminGroups[0] != "NetAdmins" || cfg1.LDAP.AdminGroups[1] != "Domain Admins" {
		t.Fatalf("unexpected LDAP env defaults: %+v", cfg1.LDAP)
	}
	if len(cfg1.AppSecretKey) < 32 {
		t.Fatalf("expected generated secret >= 32 chars, got %q", cfg1.AppSecretKey)
	}

	// Second load without APP_SECRET_KEY should read the persisted .secret.key
	cfg2, err := Load()
	if err != nil {
		t.Fatalf("second Load failed: %v", err)
	}
	if cfg2.AppSecretKey != cfg1.AppSecretKey {
		t.Fatalf("expected persisted secret %q, got %q", cfg1.AppSecretKey, cfg2.AppSecretKey)
	}
}

func TestLoadDotEnvAndTLSAutoCert(t *testing.T) {
	tmp := t.TempDir()
	envPath := filepath.Join(tmp, "test.env")
	content := "# comment\nexport TLS_ENABLED=true\nTLS_LISTEN_ADDR=\":9443\"\nTLS_HOSTS=192.168.10.50, ping.lan # inline comment\nLISTEN_ADDR=off\n"
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write env file: %v", err)
	}

	t.Setenv("ENV_FILE", envPath)
	t.Setenv("DATA_DIR", tmp)
	t.Setenv("TLS_LISTEN_ADDR", ":8443") // existing OS env must override .env
	// Unset vars that .env should populate (restore via t.Setenv first so cleanup restores state)
	t.Setenv("TLS_ENABLED", "")
	t.Setenv("TLS_HOSTS", "")
	t.Setenv("LISTEN_ADDR", "")
	_ = os.Unsetenv("TLS_ENABLED")
	_ = os.Unsetenv("TLS_HOSTS")
	_ = os.Unsetenv("LISTEN_ADDR")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if !cfg.TLSEnabled || cfg.TLSListenAddr != ":8443" || cfg.ListenAddr != "" {
		t.Fatalf("unexpected TLS config from .env: %+v", cfg)
	}
	if len(cfg.TLSHosts) != 2 || cfg.TLSHosts[0] != "192.168.10.50" || cfg.TLSHosts[1] != "ping.lan" {
		t.Fatalf("unexpected TLS_HOSTS: %+v", cfg.TLSHosts)
	}

	certFile, keyFile, selfSigned, err := EnsureTLSCert(cfg)
	if err != nil || !selfSigned {
		t.Fatalf("EnsureTLSCert failed: err=%v selfSigned=%v", err, selfSigned)
	}
	keyInfo, err := os.Stat(keyFile)
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on key.pem, got err=%v mode=%v", err, keyInfo.Mode().Perm())
	}

	rawCert, _ := os.ReadFile(certFile)
	blk, _ := pem.Decode(rawCert)
	parsed, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("parse generated cert failed: %v", err)
	}
	foundDNS, foundIP := false, false
	for _, d := range parsed.DNSNames {
		if d == "ping.lan" {
			foundDNS = true
		}
	}
	for _, ip := range parsed.IPAddresses {
		if ip.String() == "192.168.10.50" {
			foundIP = true
		}
	}
	if !foundDNS || !foundIP {
		t.Fatalf("expected SANs to include ping.lan and 192.168.10.50, got DNS=%v IP=%v", parsed.DNSNames, parsed.IPAddresses)
	}

	// Second call reuses existing valid cert without regenerating
	modBefore, _ := os.Stat(certFile)
	_, _, _, err = EnsureTLSCert(cfg)
	if err != nil {
		t.Fatalf("second EnsureTLSCert failed: %v", err)
	}
	modAfter, _ := os.Stat(certFile)
	if !modBefore.ModTime().Equal(modAfter.ModTime()) {
		t.Fatal("expected EnsureTLSCert to reuse existing valid cert")
	}
}

func writeTestCertPair(t *testing.T, certPath, keyPath, cn, org string, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{org},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create test cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal test key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPEM, keyPEM
}

func TestEnsureTLSCertNeverOverwritesUserProvidedCert(t *testing.T) {
	expiredStart := time.Now().Add(-48 * time.Hour)
	expiredEnd := time.Now().Add(-24 * time.Hour)

	t.Run("explicit TLS_CERT_FILE and TLS_KEY_FILE never overwritten even if expired", func(t *testing.T) {
		tmp := t.TempDir()
		certPath := filepath.Join(tmp, "custom-cert.pem")
		keyPath := filepath.Join(tmp, "custom-key.pem")
		origCert, origKey := writeTestCertPair(t, certPath, keyPath, "ping.corp.local", "Corp IT", expiredStart, expiredEnd)

		cfg := &Config{
			DataDir:           tmp,
			TLSEnabled:        true,
			TLSAutoSelfSigned: true,
			TLSCertFile:       certPath,
			TLSKeyFile:        keyPath,
		}
		gotCert, gotKey, selfSigned, err := EnsureTLSCert(cfg)
		if err != nil {
			t.Fatalf("EnsureTLSCert failed: %v", err)
		}
		if selfSigned || gotCert != certPath || gotKey != keyPath {
			t.Fatalf("unexpected result: cert=%q key=%q selfSigned=%v", gotCert, gotKey, selfSigned)
		}
		afterCert, _ := os.ReadFile(certPath)
		afterKey, _ := os.ReadFile(keyPath)
		if !bytes.Equal(origCert, afterCert) || !bytes.Equal(origKey, afterKey) {
			t.Fatal("user-provided cert/key at TLS_CERT_FILE/TLS_KEY_FILE was modified")
		}
		if _, err := os.Stat(filepath.Join(tmp, "tls")); !os.IsNotExist(err) {
			t.Fatal("expected <DATA_DIR>/tls not to be created when explicit cert/key are provided")
		}
	})

	t.Run("user cert placed directly in DATA_DIR/tls never overwritten even if expired", func(t *testing.T) {
		tmp := t.TempDir()
		certPath := filepath.Join(tmp, "tls", "cert.pem")
		keyPath := filepath.Join(tmp, "tls", "key.pem")
		origCert, origKey := writeTestCertPair(t, certPath, keyPath, "ping.corp.local", "Corp IT", expiredStart, expiredEnd)

		cfg := &Config{
			DataDir:           tmp,
			TLSEnabled:        true,
			TLSAutoSelfSigned: true,
		}
		gotCert, gotKey, selfSigned, err := EnsureTLSCert(cfg)
		if err != nil {
			t.Fatalf("EnsureTLSCert failed: %v", err)
		}
		if selfSigned || gotCert != certPath || gotKey != keyPath {
			t.Fatalf("expected user cert preserved (selfSigned=false), got cert=%q key=%q selfSigned=%v", gotCert, gotKey, selfSigned)
		}
		afterCert, _ := os.ReadFile(certPath)
		afterKey, _ := os.ReadFile(keyPath)
		if !bytes.Equal(origCert, afterCert) || !bytes.Equal(origKey, afterKey) {
			t.Fatal("user-provided cert/key in <DATA_DIR>/tls was overwritten")
		}
	})

	t.Run("partial user file in DATA_DIR/tls refuses to overwrite", func(t *testing.T) {
		tmp := t.TempDir()
		keyPath := filepath.Join(tmp, "tls", "key.pem")
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		orig := []byte("user-private-key-bytes")
		if err := os.WriteFile(keyPath, orig, 0o600); err != nil {
			t.Fatalf("write key: %v", err)
		}

		cfg := &Config{
			DataDir:           tmp,
			TLSEnabled:        true,
			TLSAutoSelfSigned: true,
		}
		if _, _, _, err := EnsureTLSCert(cfg); err == nil {
			t.Fatal("expected error refusing to overwrite partial user TLS file")
		}
		after, _ := os.ReadFile(keyPath)
		if !bytes.Equal(orig, after) {
			t.Fatal("partial user key file was overwritten")
		}
	})

	t.Run("expired auto-generated cert in DATA_DIR/tls IS rotated", func(t *testing.T) {
		tmp := t.TempDir()
		certPath := filepath.Join(tmp, "tls", "cert.pem")
		keyPath := filepath.Join(tmp, "tls", "key.pem")
		origCert, _ := writeTestCertPair(t, certPath, keyPath, autoCertCommonName, autoCertOrg, expiredStart, expiredEnd)

		cfg := &Config{
			DataDir:           tmp,
			TLSEnabled:        true,
			TLSAutoSelfSigned: true,
		}
		gotCert, _, selfSigned, err := EnsureTLSCert(cfg)
		if err != nil {
			t.Fatalf("EnsureTLSCert failed: %v", err)
		}
		if !selfSigned || gotCert != certPath {
			t.Fatalf("expected rotated self-signed cert, got cert=%q selfSigned=%v", gotCert, selfSigned)
		}
		afterCert, _ := os.ReadFile(certPath)
		if bytes.Equal(origCert, afterCert) {
			t.Fatal("expected expired auto-generated cert to be rotated")
		}
		parsed, err := parseCertFile(certPath)
		if err != nil || !certValidFor(parsed, 350*24*time.Hour) {
			t.Fatalf("expected freshly valid 365-day cert, err=%v parsed=%v", err, parsed)
		}
	})
}

func TestTrustProxyHeadersDefaultsFalse(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("DATA_DIR", tmp)
	t.Setenv("ENV_FILE", filepath.Join(tmp, "missing.env"))
	t.Setenv("APP_SECRET_KEY", "0123456789abcdef0123456789abcdef")
	t.Setenv("TRUST_PROXY_HEADERS", "")
	_ = os.Unsetenv("TRUST_PROXY_HEADERS")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.TrustProxyHeaders {
		t.Fatal("expected TRUST_PROXY_HEADERS to default to false")
	}
}

func TestLoadFailsWhenGeneratedSecretCannotBePersisted(t *testing.T) {
	tmp := t.TempDir()
	// A directory at the secret path makes the read fail (so a key is generated) and the write fail.
	if err := os.Mkdir(filepath.Join(tmp, ".secret.key"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Setenv("DATA_DIR", tmp)
	t.Setenv("ENV_FILE", filepath.Join(tmp, "missing.env"))
	t.Setenv("APP_SECRET_KEY", "")
	if _, err := Load(); err == nil {
		t.Fatal("expected Load to fail when .secret.key cannot be written")
	}
}
