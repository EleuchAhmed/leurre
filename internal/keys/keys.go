// Package keys holds Leurre's master key and derives its subkeys (D26).
//
// The master key is 32 random bytes kept in the system keyring, or in a
// 0600 key file in Leurre's data directory when no keyring is usable (a
// visible warning). Every use gets its own HKDF-SHA256 subkey; the master
// key itself is never used directly, logged or returned.
package keys

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// Size is the length of the master key and of every subkey.
const Size = 32

// Subkey labels (HKDF info). A label is never reused for another purpose.
const (
	LabelFingerprint = "leurre/v1/fingerprint"
	LabelTrapValues  = "leurre/v1/trap-values"
	LabelRegistry    = "leurre/v1/registry"
	LabelStore       = "leurre/v1/store"
)

const (
	keyringService = "leurre"
	keyringUser    = "master-key"
	keyringTimeout = 3 * time.Second
	keyFileName    = "master.key"
)

// Storage says where the master key lives.
type Storage string

// Storages.
const (
	StorageKeyring Storage = "keyring"
	StorageFile    Storage = "file" // fallback: shown as a warning
)

// Errors.
var (
	ErrNotFound   = errors.New("no master key in the keyring")
	ErrUnsafeFile = errors.New("master key file is unsafe")
	ErrBadKey     = errors.New("master key has the wrong size or encoding")
)

// Keyring is the part of the system keyring Leurre uses. Get returns
// ErrNotFound when the entry does not exist; any other error means the
// keyring is not usable.
type Keyring interface {
	Get(service, user string) (string, error)
	Set(service, user, secret string) error
}

// Master is the loaded master key.
type Master struct {
	key     []byte
	storage Storage
}

// Storage reports where the key is kept.
func (m *Master) Storage() Storage { return m.storage }

// Subkey derives the subkey for label.
func (m *Master) Subkey(label string) ([]byte, error) {
	k, err := hkdf.Key(sha256.New, m.key, nil, label, Size)
	if err != nil {
		return nil, fmt.Errorf("derive %s: %w", label, err)
	}
	return k, nil
}

// Format never prints the key, whatever the verb.
func (m *Master) Format(f fmt.State, _ rune) { _, _ = fmt.Fprintf(f, "keys.Master(%s)", m.storage) }

// KeySource adapts one subkey to match.KeySource.
type KeySource struct {
	Master *Master
	Label  string
}

// Key returns the subkey.
func (s KeySource) Key(context.Context) ([]byte, error) { return s.Master.Subkey(s.Label) }

// Load returns the master key, creating it on first use. A key file left by
// an earlier fallback is used first, so the key never changes between
// starts; otherwise the keyring is tried, and the file is created only when
// the keyring is not usable.
func Load(ctx context.Context, kr Keyring, dataDir string) (*Master, error) {
	if !filepath.IsAbs(dataDir) {
		return nil, fmt.Errorf("%w: data directory %q is not absolute", ErrUnsafeFile, dataDir)
	}
	path := filepath.Join(dataDir, keyFileName)
	key, err := readKeyFile(path)
	switch {
	case err == nil:
		return &Master{key: key, storage: StorageFile}, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}

	if kr != nil {
		secret, err := withTimeout(ctx, func() (string, error) { return kr.Get(keyringService, keyringUser) })
		switch {
		case err == nil:
			key, err := decode(secret)
			if err != nil {
				return nil, err
			}
			return &Master{key: key, storage: StorageKeyring}, nil
		case errors.Is(err, ErrNotFound):
			key, err := newKey()
			if err != nil {
				return nil, err
			}
			if _, err := withTimeout(ctx, func() (string, error) {
				return "", kr.Set(keyringService, keyringUser, base64.StdEncoding.EncodeToString(key))
			}); err == nil {
				return &Master{key: key, storage: StorageKeyring}, nil
			}
			// The keyring answered but refused the write: fall back.
		case ctx.Err() != nil:
			return nil, fmt.Errorf("read keyring: %w", ctx.Err())
		}
	}

	key, err = newKey()
	if err != nil {
		return nil, err
	}
	if err := writeKeyFile(dataDir, path, key); err != nil {
		if errors.Is(err, os.ErrExist) { // another process created it first
			if key, err := readKeyFile(path); err == nil {
				return &Master{key: key, storage: StorageFile}, nil
			}
		}
		return nil, err
	}
	return &Master{key: key, storage: StorageFile}, nil
}

// withTimeout bounds a keyring call, which can block on a locked or absent
// Secret Service. The call goroutine is left behind on timeout; it holds no
// lock and ends when the keyring answers.
func withTimeout(ctx context.Context, f func() (string, error)) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, keyringTimeout)
	defer cancel()
	type result struct {
		s   string
		err error
	}
	done := make(chan result, 1)
	go func() {
		s, err := f()
		done <- result{s, err}
	}()
	select {
	case r := <-done:
		return r.s, r.err
	case <-ctx.Done():
		return "", fmt.Errorf("keyring: %w", ctx.Err())
	}
}

func newKey() ([]byte, error) {
	key := make([]byte, Size)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}
	return key, nil
}

func decode(secret string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(secret)
	if err != nil || len(key) != Size {
		return nil, ErrBadKey
	}
	return key, nil
}

// readKeyFile reads the key file without following a symlink, and only if
// it is a regular file of ours, readable by us alone.
func readKeyFile(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %s is a symlink", ErrUnsafeFile, path)
		}
		return nil, fmt.Errorf("open master key file: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("stat master key file: %w", err)
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrUnsafeFile, path)
	case st.Uid != uint32(os.Getuid()): //nolint:gosec // uids fit in uint32
		return nil, fmt.Errorf("%w: %s is owned by uid %d", ErrUnsafeFile, path, st.Uid)
	case st.Mode&0o077 != 0:
		return nil, fmt.Errorf("%w: %s has mode %04o, want 0600", ErrUnsafeFile, path, st.Mode&0o777)
	case st.Size != Size:
		return nil, ErrBadKey
	}
	key := make([]byte, Size)
	if _, err := f.ReadAt(key, 0); err != nil {
		return nil, fmt.Errorf("read master key file: %w", err)
	}
	return key, nil
}

// writeKeyFile creates the key file with its final mode (no chmod later),
// failing if it exists, and syncs it before returning.
func writeKeyFile(dir, path string, key []byte) error {
	if err := EnsureDir(dir); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600) //nolint:gosec // Leurre's own data directory
	if err != nil {
		return fmt.Errorf("create master key file: %w", err)
	}
	if _, err := f.Write(key); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write master key file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("sync master key file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close master key file: %w", err)
	}
	return nil
}

// EnsureDir creates Leurre's data directory 0700, or checks an existing one:
// a real directory (no symlink), owned by us, not readable by others.
func EnsureDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(dir), err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create data directory: %w", err)
	}
	return CheckDir(dir)
}

// CheckDir verifies that dir is a real directory owned by us with mode 0700
// (no group or other access).
func CheckDir(dir string) error {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return fmt.Errorf("stat data directory: %w", err)
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafeFile, dir)
	case st.Uid != uint32(os.Getuid()): //nolint:gosec // uids fit in uint32
		return fmt.Errorf("%w: %s is owned by uid %d", ErrUnsafeFile, dir, st.Uid)
	case st.Mode&0o077 != 0:
		return fmt.Errorf("%w: %s has mode %04o, want 0700", ErrUnsafeFile, dir, st.Mode&0o777)
	}
	return nil
}

// DataDir returns Leurre's data directory: $XDG_DATA_HOME/leurre, or
// ~/.local/share/leurre. It returns "" if neither is an absolute path.
func DataDir(getenv func(string) string) string {
	if d := getenv("XDG_DATA_HOME"); filepath.IsAbs(d) {
		return filepath.Join(d, "leurre")
	}
	if h := getenv("HOME"); filepath.IsAbs(h) {
		return filepath.Join(h, ".local", "share", "leurre")
	}
	return ""
}

// ConfigDir returns Leurre's config directory: $XDG_CONFIG_HOME/leurre, or
// ~/.config/leurre. It returns "" if neither is an absolute path.
func ConfigDir(getenv func(string) string) string {
	if d := getenv("XDG_CONFIG_HOME"); filepath.IsAbs(d) {
		return filepath.Join(d, "leurre")
	}
	if h := getenv("HOME"); filepath.IsAbs(h) {
		return filepath.Join(h, ".config", "leurre")
	}
	return ""
}
