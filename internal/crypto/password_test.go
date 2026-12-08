package crypto

import (
	"strings"
	"testing"
)

func TestPasswordValidationHashAndCheck(t *testing.T) {
	if err := ValidatePassword("short7!"); err == nil {
		t.Fatal("expected error for < 8 char password")
	}
	if err := ValidatePassword(strings.Repeat("a", 73)); err == nil {
		t.Fatal("expected error for > 72 char password")
	}
	hash, err := HashPassword("ValidPass123!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !CheckPassword(hash, "ValidPass123!") {
		t.Fatal("expected CheckPassword to succeed")
	}
	if CheckPassword(hash, "WrongPass123!") {
		t.Fatal("expected CheckPassword to fail for wrong password")
	}
	DummyPasswordCheck("anything")
	if len(HashToken("abc")) != 64 || HashToken("abc") != HashToken("abc") {
		t.Fatal("unexpected HashToken output")
	}
}
