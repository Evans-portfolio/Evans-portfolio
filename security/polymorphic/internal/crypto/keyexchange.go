package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
)

func GenerateX25519KeyPair() (*ecdh.PrivateKey, []byte, error) {
	curve := ecdh.X25519()

	privateKey, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	publicKey := privateKey.PublicKey().Bytes()

	return privateKey, publicKey, nil
}

func DeriveSessionKey(
	privateKey *ecdh.PrivateKey,
	peerPublicBytes []byte,
) ([]byte, error) {

	curve := ecdh.X25519()

	peerPublicKey, err :=
		curve.NewPublicKey(peerPublicBytes)
	if err != nil {
		return nil, fmt.Errorf(
			"invalid peer public key: %w",
			err,
		)
	}

	sharedSecret, err :=
		privateKey.ECDH(peerPublicKey)
	if err != nil {
		return nil, fmt.Errorf(
			"key agreement failed: %w",
			err,
		)
	}

	// Derive a fixed 256-bit session key from the
	// X25519 shared secret.
	sessionKey := sha256.Sum256(sharedSecret)

	return sessionKey[:], nil
}
