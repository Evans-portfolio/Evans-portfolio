package crypto

import (
	"bytes"
	"testing"
)

func TestX25519KeyAgreement(t *testing.T) {
	clientPrivate, clientPublic, err :=
		GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}

	serverPrivate, serverPublic, err :=
		GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}

	clientSessionKey, err :=
		DeriveSessionKey(
			clientPrivate,
			serverPublic,
		)
	if err != nil {
		t.Fatal(err)
	}

	serverSessionKey, err :=
		DeriveSessionKey(
			serverPrivate,
			clientPublic,
		)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(
		clientSessionKey,
		serverSessionKey,
	) {
		t.Fatal(
			"client and server derived different session keys",
		)
	}

	if len(clientSessionKey) != 32 {
		t.Fatalf(
			"expected 32-byte session key, got %d",
			len(clientSessionKey),
		)
	}
}
func TestX25519SessionUniqueness(t *testing.T) {
	newSession := func() []byte {
		t.Helper()

		clientPrivate, clientPublic, err := GenerateX25519KeyPair()
		if err != nil {
			t.Fatal(err)
		}

		serverPrivate, serverPublic, err := GenerateX25519KeyPair()
		if err != nil {
			t.Fatal(err)
		}

		clientKey, err := DeriveSessionKey(clientPrivate, serverPublic)
		if err != nil {
			t.Fatal(err)
		}

		serverKey, err := DeriveSessionKey(serverPrivate, clientPublic)
		if err != nil {
			t.Fatal(err)
		}

		if len(clientKey) != 32 || len(serverKey) != 32 {
			t.Fatalf(
				"expected 32-byte keys, got client=%d server=%d",
				len(clientKey), len(serverKey),
			)
		}

		if !bytes.Equal(clientKey, serverKey) {
			t.Fatal("client and server derived different session keys")
		}

		return clientKey
	}

	session1 := newSession()
	session2 := newSession()

	if bytes.Equal(session1, session2) {
		t.Fatal("independent sessions derived the same session key")
	}

	t.Log("Both sides agree within each session; keys differ across sessions")
}
