package crypto

import (
	"bytes"
	"testing"
)

func TestChaChaEncryptDecrypt(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	original := []byte("PING")

	encrypted, err := EncryptChaCha(key, original)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := DecryptChaCha(key, encrypted)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(original, decrypted) {
		t.Fatalf("expected %q, got %q", original, decrypted)
	}
}
func TestChaChaTamperedCiphertextFails(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	encrypted, err := EncryptChaCha(key, []byte("PING"))
	if err != nil {
		t.Fatal(err)
	}

	// Deliberately change one byte.
	encrypted[len(encrypted)-1] ^= 0x01

	_, err = DecryptChaCha(key, encrypted)
	if err == nil {
		t.Fatal("expected tampered ciphertext to fail")
	}
}