package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestServerSignature(t *testing.T) {
	publicKey, privateKey, err :=
		ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	_, x25519PublicKey, err :=
		GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}

	signature :=
		SignServerKey(
			privateKey,
			x25519PublicKey,
		)

	if !VerifyServerKey(
		publicKey,
		x25519PublicKey,
		signature,
	) {
		t.Fatal(
			"valid server signature was rejected",
		)
	}
}

func TestTamperedServerKeyFails(t *testing.T) {
	publicKey, privateKey, err :=
		ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	_, x25519PublicKey, err :=
		GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}

	signature :=
		SignServerKey(
			privateKey,
			x25519PublicKey,
		)

	x25519PublicKey[0] ^= 0x01

	if VerifyServerKey(
		publicKey,
		x25519PublicKey,
		signature,
	) {
		t.Fatal(
			"tampered server key was accepted",
		)
	}
}

func TestWrongServerIdentityFails(t *testing.T) {
	_, realPrivateKey, err :=
		ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	wrongPublicKey, _, err :=
		ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	_, x25519PublicKey, err :=
		GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}

	signature :=
		SignServerKey(
			realPrivateKey,
			x25519PublicKey,
		)

	if VerifyServerKey(
		wrongPublicKey,
		x25519PublicKey,
		signature,
	) {
		t.Fatal(
			"wrong server identity was accepted",
		)
	}
}
