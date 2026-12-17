package crypto

import (
	"fmt"
	"os"
)

const KeySize = 32

func SaveSessionKey(filename string, key []byte) error {
	if len(key) != KeySize {
		return fmt.Errorf("invalid key size: got %d bytes", len(key))
	}

	return os.WriteFile(filename, key, 0600)
}

func LoadSessionKey(filename string) ([]byte, error) {
	key, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	if len(key) != KeySize {
		return nil, fmt.Errorf("invalid key size: got %d bytes", len(key))
	}

	return key, nil
}
