package config

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCertReloader_HotReloadAndFallback(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")

	if err := generateSelfSignedCert(certFile, keyFile, []string{"v1.local"}); err != nil {
		t.Fatalf("generate v1 cert: %v", err)
	}

	reloader, err := NewCertReloader(certFile, keyFile)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}
	c1, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate v1: %v", err)
	}
	x1, err := x509.ParseCertificate(c1.Certificate[0])
	if err != nil {
		t.Fatalf("parse v1 cert: %v", err)
	}

	// Unchanged files should not trigger a reload
	changed, err := reloader.ReloadIfChanged()
	if err != nil || changed {
		t.Fatalf("expected changed=false err=nil, got changed=%v err=%v", changed, err)
	}

	// Rotate cert on disk with a future mtime
	if err := generateSelfSignedCert(certFile, keyFile, []string{"v2.local"}); err != nil {
		t.Fatalf("generate v2 cert: %v", err)
	}
	future := time.Now().Add(5 * time.Second)
	_ = os.Chtimes(certFile, future, future)
	_ = os.Chtimes(keyFile, future, future)

	changed, err = reloader.ReloadIfChanged()
	if err != nil || !changed {
		t.Fatalf("expected hot reload changed=true err=nil, got changed=%v err=%v", changed, err)
	}
	c2, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate v2: %v", err)
	}
	x2, err := x509.ParseCertificate(c2.Certificate[0])
	if err != nil {
		t.Fatalf("parse v2 cert: %v", err)
	}
	if x1.SerialNumber.Cmp(x2.SerialNumber) == 0 {
		t.Fatal("expected rotated certificate to have a different serial number")
	}

	// Corrupt cert file: Reload must fail AND keep serving v2 cleanly
	if err := os.WriteFile(certFile, []byte("corrupted-pem"), 0o644); err != nil {
		t.Fatalf("corrupt cert: %v", err)
	}
	if _, err := reloader.Reload(); err == nil {
		t.Fatal("expected Reload to fail on corrupted cert file")
	}
	cStill, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate after failed reload: %v", err)
	}
	xStill, _ := x509.ParseCertificate(cStill.Certificate[0])
	if xStill.SerialNumber.Cmp(x2.SerialNumber) != 0 {
		t.Fatal("expected previous valid certificate to remain active after failed reload")
	}
}
