package db

import (
	"testing"

	"gitlab.com/nullfieldloop/pingwatch/internal/config"
	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
)

func TestOpenMigrateAndSettingsRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	database, err := Open(tmp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer database.Close()

	cfg := &config.Config{
		DataDir:           tmp,
		BootstrapAdminUsr: "admin",
		BootstrapAdminPwd: "initial-pass",
		AuthMode:          "local",
	}
	box := crypto.NewBox("test-secret")

	if err := database.MigrateAndSeed(cfg, box); err != nil {
		t.Fatalf("MigrateAndSeed failed: %v", err)
	}
	// Idempotent second call
	if err := database.MigrateAndSeed(cfg, box); err != nil {
		t.Fatalf("second MigrateAndSeed failed: %v", err)
	}

	var userCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM users WHERE username='admin' AND role='admin'`).Scan(&userCount); err != nil || userCount != 1 {
		t.Fatalf("expected 1 admin user, got %d (err=%v)", userCount, err)
	}

	g := database.GetGuardrails()
	if g.MaxHostsPerSession != 512 {
		t.Fatalf("expected default MaxHostsPerSession=512, got %d", g.MaxHostsPerSession)
	}
	g.MaxHostsPerSession = 256
	g.DisconnectGraceSeconds = 15
	if err := database.SaveGuardrails(g, "admin"); err != nil {
		t.Fatalf("SaveGuardrails failed: %v", err)
	}
	g2 := database.GetGuardrails()
	if g2.MaxHostsPerSession != 256 || g2.DisconnectGraceSeconds != 15 {
		t.Fatalf("unexpected guardrails after save: %+v", g2)
	}

	ac := database.GetAuthConfig()
	ac.AuthMode = "both"
	ac.LDAPURL = "ldaps://dc.example.com:636"
	ac.AdminGroups = []string{"Admins"}
	if err := database.SaveAuthConfig(ac, "admin"); err != nil {
		t.Fatalf("SaveAuthConfig failed: %v", err)
	}
	ac2 := database.GetAuthConfig()
	if ac2.AuthMode != "both" || ac2.LDAPURL != "ldaps://dc.example.com:636" || len(ac2.AdminGroups) != 1 {
		t.Fatalf("unexpected auth config after save: %+v", ac2)
	}
}
