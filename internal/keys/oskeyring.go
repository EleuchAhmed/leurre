package keys

import (
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"
)

// OSKeyring is the system keyring (Secret Service on Linux) through
// go-keyring.
type OSKeyring struct{}

// Get reads a secret; a missing entry is ErrNotFound.
func (OSKeyring) Get(service, user string) (string, error) {
	s, err := keyring.Get(service, user)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("keyring get: %w", err)
	}
	return s, nil
}

// Set stores a secret.
func (OSKeyring) Set(service, user, secret string) error {
	if err := keyring.Set(service, user, secret); err != nil {
		return fmt.Errorf("keyring set: %w", err)
	}
	return nil
}
