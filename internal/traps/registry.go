package traps

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/match"
)

const (
	// RegistryFile is the registry's name in Leurre's data directory.
	RegistryFile     = "traps.reg"
	registryVersion  = 1
	registryAAD      = "leurre-registry-v1"
	maxRegistryBytes = 1 << 20
	maxTraps         = 1024
)

// Errors.
var (
	ErrCorrupt = errors.New("trap registry cannot be decrypted or is malformed")
	ErrUnsafe  = errors.New("trap registry file is unsafe")
)

// Trap is one registry entry. It never holds the value (rule 2, D26).
type Trap struct {
	ID        match.TrapID `json:"id"`
	Kind      Kind         `json:"kind"`
	Placement string       `json:"placement"` // absolute path of the trap file (M5)
	Created   time.Time    `json:"created"`
}

// Registry lists the traps of this installation.
type Registry struct {
	Version int    `json:"version"`
	Traps   []Trap `json:"traps"`
	// Files is set once the user agreed to trap files in their home
	// (`leurre traps enable`, rule 4). Without it only trap values exist.
	Files bool `json:"files,omitempty"`
}

// Dir returns the decoy directory, which holds every trap.
func (r Registry) Dir() (string, error) {
	if len(r.Traps) == 0 {
		return "", errors.New("no traps registered")
	}
	dir := filepath.Dir(r.Traps[0].Placement)
	for _, t := range r.Traps {
		if filepath.Dir(t.Placement) != dir {
			return "", errors.New("traps are in several directories")
		}
	}
	return dir, nil
}

func (r Registry) validate() error {
	if r.Version != registryVersion || len(r.Traps) > maxTraps {
		return ErrCorrupt
	}
	seen := map[match.TrapID]bool{}
	for _, t := range r.Traps {
		if !ValidID(t.ID) || seen[t.ID] || !t.Kind.Known() || !filepath.IsAbs(t.Placement) {
			return ErrCorrupt
		}
		seen[t.ID] = true
	}
	return nil
}

// LoadRegistry reads and decrypts the registry in dir with key (the registry
// subkey). A missing file is an empty registry and ok == false.
func LoadRegistry(ctx context.Context, dir string, key []byte) (reg Registry, ok bool, err error) {
	if err := ctx.Err(); err != nil {
		return Registry{}, false, fmt.Errorf("load registry: %w", err)
	}
	path := filepath.Join(dir, RegistryFile)
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return Registry{Version: registryVersion}, false, nil
	}
	if err != nil {
		return Registry{}, false, fmt.Errorf("%w: open: %w", ErrUnsafe, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return Registry{}, false, fmt.Errorf("stat registry: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Getuid()) || st.Mode&0o077 != 0 { //nolint:gosec // uids fit in uint32
		return Registry{}, false, fmt.Errorf("%w: not a private regular file of ours", ErrUnsafe)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRegistryBytes+1))
	if err != nil {
		return Registry{}, false, fmt.Errorf("read registry: %w", err)
	}
	if len(data) > maxRegistryBytes {
		return Registry{}, false, ErrCorrupt
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return Registry{}, false, fmt.Errorf("registry cipher: %w", err)
	}
	if len(data) < 1+aead.NonceSize()+aead.Overhead() || data[0] != registryVersion {
		return Registry{}, false, ErrCorrupt
	}
	nonce, sealed := data[1:1+aead.NonceSize()], data[1+aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, sealed, []byte(registryAAD))
	if err != nil {
		return Registry{}, false, ErrCorrupt
	}
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&reg); err != nil {
		return Registry{}, false, ErrCorrupt
	}
	if err := reg.validate(); err != nil {
		return Registry{}, false, err
	}
	return reg, true, nil
}

// SaveRegistry encrypts reg and replaces the registry in dir atomically: a
// new 0600 file in the same directory, synced, then renamed.
func SaveRegistry(ctx context.Context, dir string, key []byte, reg Registry) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("save registry: %w", err)
	}
	reg.Version = registryVersion
	if err := reg.validate(); err != nil {
		return fmt.Errorf("save registry: %w", err)
	}
	plain, err := json.Marshal(reg)
	if err != nil {
		return fmt.Errorf("encode registry: %w", err)
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return fmt.Errorf("registry cipher: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("registry nonce: %w", err)
	}
	out := append([]byte{registryVersion}, nonce...)
	out = aead.Seal(out, nonce, plain, []byte(registryAAD))

	tmp, err := os.CreateTemp(dir, ".traps-*.tmp") // mode 0600
	if err != nil {
		return fmt.Errorf("create registry: %w", err)
	}
	cleanup := func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }
	if _, err := tmp.Write(out); err != nil {
		cleanup()
		return fmt.Errorf("write registry: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync registry: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("close registry: %w", err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, RegistryFile)); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("replace registry: %w", err)
	}
	return nil
}
