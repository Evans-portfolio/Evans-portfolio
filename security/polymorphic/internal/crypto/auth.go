package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
)

const (
	ServerPrivateKeyFile = "server_identity.key"
	ServerPublicKeyFile  = "server_identity.pub"
)

func GenerateServerIdentity() error {
	publicKey, privateKey, err :=
		ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}

	err = os.WriteFile(
		ServerPrivateKeyFile,
		privateKey,
		0600,
	)
	if err != nil {
		return err
	}

	err = os.WriteFile(
		ServerPublicKeyFile,
		publicKey,
		0644,
	)
	if err != nil {
		return err
	}

	return nil
}

func LoadServerPrivateKey() (ed25519.PrivateKey, error) {
	key, err :=
		os.ReadFile(ServerPrivateKeyFile)
	if err != nil {
		return nil, err
	}

	if len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf(
			"invalid Ed25519 private key size: %d",
			len(key),
		)
	}

	return ed25519.PrivateKey(key), nil
}

func LoadServerPublicKey() (ed25519.PublicKey, error) {
	key, err :=
		os.ReadFile(ServerPublicKeyFile)
	if err != nil {
		return nil, err
	}

	if len(key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf(
			"invalid Ed25519 public key size: %d",
			len(key),
		)
	}

	return ed25519.PublicKey(key), nil
}

func SignServerKey(
	privateKey ed25519.PrivateKey,
	x25519PublicKey []byte,
) []byte {

	return ed25519.Sign(
		privateKey,
		x25519PublicKey,
	)
}

func VerifyServerKey(
	publicKey ed25519.PublicKey,
	x25519PublicKey []byte,
	signature []byte,
) bool {

	return ed25519.Verify(
		publicKey,
		x25519PublicKey,
		signature,
	)
}
