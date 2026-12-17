package crypto

import (
	"bytes"
	"testing"
)

func TestTwofishEncryptDecrypt(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	original := []byte("PING")

	encrypted, err := EncryptTwofish(key, original)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := DecryptTwofish(key, encrypted)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(original, decrypted) {
		t.Fatalf("expected %q, got %q", original, decrypted)
	}
}

func TestTwofishTamperedCiphertextFails(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	encrypted, err := EncryptTwofish(key, []byte("PING"))
	if err != nil {
		t.Fatal(err)
	}

	// Deliberately modify one byte.
	encrypted[len(encrypted)-1] ^= 0x01

	_, err = DecryptTwofish(key, encrypted)
	if err == nil {
		t.Fatal("expected tampered ciphertext to fail")
	}
}

func TestTwofishWrongKeyFails(t *testing.T) {
	key1, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	key2, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	encrypted, err := EncryptTwofish(key1, []byte("PING"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = DecryptTwofish(key2, encrypted)
	if err == nil {
		t.Fatal("expected decryption with wrong key to fail")
	}
}
