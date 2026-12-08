package crypto

import "testing"

func TestBoxEncryptDecrypt(t *testing.T) {
	b1 := NewBox("super-secret-key-1")
	b2 := NewBox("different-secret-key-2")

	// Empty string passthrough
	if enc, err := b1.Encrypt(""); err != nil || enc != "" {
		t.Fatalf("expected empty encrypt, got %q err=%v", enc, err)
	}
	if dec, err := b1.Decrypt(""); err != nil || dec != "" {
		t.Fatalf("expected empty decrypt, got %q err=%v", dec, err)
	}

	plain := "ldap-bind-password-!@#$%^&*()"
	c1, err := b1.Encrypt(plain)
	if err != nil || c1 == "" || c1 == plain {
		t.Fatalf("encrypt failed: c1=%q err=%v", c1, err)
	}
	c2, err := b1.Encrypt(plain)
	if err != nil || c1 == c2 {
		t.Fatalf("expected random nonce per encryption, got identical ciphertexts")
	}

	got, err := b1.Decrypt(c1)
	if err != nil || got != plain {
		t.Fatalf("decrypt mismatch: got %q want %q (err=%v)", got, plain, err)
	}

	// Wrong key must fail authentication tag verification
	if _, err := b2.Decrypt(c1); err == nil {
		t.Fatal("expected error decrypting with wrong key")
	}

	// Invalid base64 and truncated ciphertext must fail
	if _, err := b1.Decrypt("not-valid-base64!!!"); err == nil {
		t.Fatal("expected error for invalid base64")
	}
	if _, err := b1.Decrypt("YWJj"); err == nil {
		t.Fatal("expected error for ciphertext shorter than GCM nonce")
	}
}
