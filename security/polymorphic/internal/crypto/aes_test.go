package crypto

import (
	"bytes"
	"testing"
)

func TestEncryptDecrypt(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	original := []byte("PING")

	encrypted, err := Encrypt(key, original)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := Decrypt(key, encrypted)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(original, decrypted) {
		t.Fatalf("expected %q, got %q", original, decrypted)
	}
}

func TestTamperedCiphertextFails(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	encrypted, err := Encrypt(key, []byte("PING"))
	if err != nil {
		t.Fatal(err)
	}

	// Deliberately modify one byte of the ciphertext.
	encrypted[len(encrypted)-1] ^= 1

	_, err = Decrypt(key, encrypted)
	if err == nil {
		t.Fatal("expected decryption to fail after ciphertext was modified")
	}
}

func TestWrongKeyFails(t *testing.T) {
	keyA, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	keyB, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	encrypted, err := Encrypt(keyA, []byte("PING"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = Decrypt(keyB, encrypted)
	if err == nil {
		t.Fatal("expected decryption with wrong key to fail")
	}
}
