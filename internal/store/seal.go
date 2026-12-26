package store

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// sealVersion is the first byte of every encrypted cell, so that the format
// or the key can change later.
const sealVersion = 1

var errOpen = errors.New("cannot be decrypted")

// sealer encrypts single cells: version || nonce || ciphertext, with a fresh
// random nonce each time. The associated data names the cell's place.
type sealer struct{ aead cipher.AEAD }

func newSealer(key []byte) (sealer, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return sealer{}, fmt.Errorf("store cipher: %w", err)
	}
	return sealer{aead}, nil
}

func (s sealer) seal(plain []byte, place string) ([]byte, error) {
	out := make([]byte, 1+chacha20poly1305.NonceSizeX, 1+chacha20poly1305.NonceSizeX+len(plain)+chacha20poly1305.Overhead)
	out[0] = sealVersion
	if _, err := rand.Read(out[1:]); err != nil {
		return nil, fmt.Errorf("store nonce: %w", err)
	}
	return s.aead.Seal(out, out[1:], plain, []byte(place)), nil
}

func (s sealer) open(sealed []byte, place string) ([]byte, error) {
	const head = 1 + chacha20poly1305.NonceSizeX
	if len(sealed) < head+chacha20poly1305.Overhead || sealed[0] != sealVersion {
		return nil, errOpen
	}
	plain, err := s.aead.Open(nil, sealed[1:head], sealed[head:], []byte(place))
	if err != nil {
		return nil, errOpen
	}
	return plain, nil
}

// eventPlace binds the details to their row, and the row's plaintext columns
// to the details: a cell that was moved, or a row whose time or kind was
// changed, no longer opens.
func eventPlace(id, at int64, kind Kind) string {
	return fmt.Sprintf("leurre-store|events|details|%d|%d|%s", id, at, kind)
}

func metaPlace(name string) string { return "leurre-store|meta|value|" + name }
