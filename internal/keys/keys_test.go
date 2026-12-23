package keys

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// fakeKeyring is an in-memory keyring. getErr/setErr make it unusable;
// block makes Get hang until the test ends.
type fakeKeyring struct {
	mu      sync.Mutex
	entries map[string]string
	getErr  error
	setErr  error
	block   chan struct{}
	gets    int
}

func newFake() *fakeKeyring { return &fakeKeyring{entries: map[string]string{}} }

func (k *fakeKeyring) Get(service, user string) (string, error) {
	if k.block != nil {
		<-k.block
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.gets++
	if k.getErr != nil {
		return "", k.getErr
	}
	s, ok := k.entries[service+"/"+user]
	if !ok {
		return "", ErrNotFound
	}
	return s, nil
}

func (k *fakeKeyring) Set(service, user, secret string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.setErr != nil {
		return k.setErr
	}
	k.entries[service+"/"+user] = secret
	return nil
}

var errLocked = errors.New("secret service locked")

func dataDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "share", "leurre")
}

func mustLoad(t *testing.T, kr Keyring, dir string) *Master {
	t.Helper()
	m, err := Load(t.Context(), kr, dir)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	return m
}

func sub(t *testing.T, m *Master, label string) []byte {
	t.Helper()
	k, err := m.Subkey(label)
	if err != nil {
		t.Fatalf("Subkey(%q) error = %v", label, err)
	}
	return k
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestLoadKeyring(t *testing.T) {
	t.Parallel()
	kr, dir := newFake(), dataDir(t)
	m := mustLoad(t, kr, dir)
	if m.Storage() != StorageKeyring {
		t.Fatalf("storage = %s, want keyring", m.Storage())
	}
	if _, err := os.Lstat(filepath.Join(dir, keyFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key file exists with a usable keyring (err = %v)", err)
	}
	raw, err := base64.StdEncoding.DecodeString(kr.entries[keyringService+"/"+keyringUser])
	if err != nil || len(raw) != Size {
		t.Fatalf("keyring entry is not a base64 %d-byte key", Size)
	}
	// Same key at the next start.
	m2 := mustLoad(t, kr, dir)
	if !bytes.Equal(sub(t, m, LabelFingerprint), sub(t, m2, LabelFingerprint)) {
		t.Fatal("the key changed between two loads")
	}
}

func TestLoadFileFallback(t *testing.T) {
	t.Parallel()
	for name, kr := range map[string]Keyring{
		"no keyring":       nil,
		"keyring locked":   &fakeKeyring{getErr: errLocked},
		"keyring readonly": &fakeKeyring{entries: map[string]string{}, setErr: errLocked},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := dataDir(t)
			m := mustLoad(t, kr, dir)
			if m.Storage() != StorageFile {
				t.Fatalf("storage = %s, want file", m.Storage())
			}
			if got := mode(t, dir); got != 0o700 {
				t.Errorf("data directory mode = %04o, want 0700", got)
			}
			if got := mode(t, filepath.Join(dir, keyFileName)); got != 0o600 {
				t.Errorf("key file mode = %04o, want 0600", got)
			}
			m2 := mustLoad(t, kr, dir)
			if m2.Storage() != StorageFile || !bytes.Equal(sub(t, m, LabelRegistry), sub(t, m2, LabelRegistry)) {
				t.Fatal("the key changed between two loads")
			}
		})
	}
}

// A key file left by an earlier fallback wins over the keyring, so the key
// (and every trap value) does not change when the keyring comes back.
func TestLoadFilePreferred(t *testing.T) {
	t.Parallel()
	dir := dataDir(t)
	m := mustLoad(t, nil, dir)
	kr := newFake()
	m2 := mustLoad(t, kr, dir)
	if m2.Storage() != StorageFile || !bytes.Equal(sub(t, m, LabelTrapValues), sub(t, m2, LabelTrapValues)) {
		t.Fatal("the keyring replaced an existing key file")
	}
	if kr.gets != 0 || len(kr.entries) != 0 {
		t.Fatal("the keyring was used although a key file exists")
	}
}

func TestLoadKeyringTimeout(t *testing.T) {
	t.Parallel()
	kr := &fakeKeyring{entries: map[string]string{}, block: make(chan struct{})}
	t.Cleanup(func() { close(kr.block) })
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Load(ctx, kr, dataDir(t))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Load() error = %v, want a deadline error", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Load() took %s with a hung keyring", d)
	}
}

func TestLoadBadKeyringValue(t *testing.T) {
	t.Parallel()
	for name, v := range map[string]string{
		"not base64": "%%%",
		"too short":  base64.StdEncoding.EncodeToString(make([]byte, Size-1)),
		"too long":   base64.StdEncoding.EncodeToString(make([]byte, Size+1)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			kr := newFake()
			kr.entries[keyringService+"/"+keyringUser] = v
			if _, err := Load(t.Context(), kr, dataDir(t)); !errors.Is(err, ErrBadKey) {
				t.Fatalf("Load() error = %v, want ErrBadKey", err)
			}
		})
	}
}

func TestLoadUnsafeFile(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		setup func(t *testing.T, dir, key string)
		want  error
	}{
		"relative data dir": {want: ErrUnsafeFile},
		"group-readable file": {
			setup: func(t *testing.T, _, key string) { write(t, key, make([]byte, Size), 0o640) },
			want:  ErrUnsafeFile,
		},
		"wrong size": {
			setup: func(t *testing.T, _, key string) { write(t, key, make([]byte, Size+1), 0o600) },
			want:  ErrBadKey,
		},
		"symlink": {
			setup: func(t *testing.T, dir, key string) {
				target := filepath.Join(filepath.Dir(dir), "elsewhere")
				write(t, target, make([]byte, Size), 0o600)
				if err := os.Symlink(target, key); err != nil {
					t.Fatal(err)
				}
			},
			want: ErrUnsafeFile,
		},
		"directory": {
			setup: func(t *testing.T, _, key string) {
				if err := os.Mkdir(key, 0o700); err != nil {
					t.Fatal(err)
				}
			},
			want: ErrUnsafeFile,
		},
		"open data dir": {
			setup: func(t *testing.T, dir, _ string) {
				if err := os.Chmod(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			},
			want: ErrUnsafeFile,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := dataDir(t)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if tc.setup != nil {
				tc.setup(t, dir, filepath.Join(dir, keyFileName))
			} else {
				dir = "relative/leurre"
			}
			_, err := Load(t.Context(), nil, dir)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Load() error = %v, want %v", err, tc.want)
			}
		})
	}
}

func write(t *testing.T, p string, data []byte, perm os.FileMode) {
	t.Helper()
	if err := os.WriteFile(p, data, perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, perm); err != nil { // umask
		t.Fatal(err)
	}
}

func TestEnsureDir(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	dir := filepath.Join(base, "a", "leurre")
	if err := EnsureDir(dir); err != nil {
		t.Fatalf("EnsureDir() error = %v", err)
	}
	if err := EnsureDir(dir); err != nil {
		t.Fatalf("EnsureDir() again error = %v", err)
	}
	if got := mode(t, dir); got != 0o700 {
		t.Fatalf("mode = %04o, want 0700", got)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDir(link); !errors.Is(err, ErrUnsafeFile) {
		t.Fatalf("EnsureDir(symlink) error = %v, want ErrUnsafeFile", err)
	}
}

func TestSubkeys(t *testing.T) {
	t.Parallel()
	m := &Master{key: bytes.Repeat([]byte{1}, Size), storage: StorageFile}
	other := &Master{key: bytes.Repeat([]byte{2}, Size), storage: StorageFile}
	seen := map[string]string{}
	for _, label := range []string{LabelFingerprint, LabelTrapValues, LabelRegistry} {
		k := sub(t, m, label)
		if len(k) != Size {
			t.Fatalf("%s: %d bytes, want %d", label, len(k), Size)
		}
		if bytes.Equal(k, m.key) {
			t.Fatalf("%s: subkey equals the master key", label)
		}
		if prev, dup := seen[string(k)]; dup {
			t.Fatalf("%s and %s share a subkey", label, prev)
		}
		seen[string(k)] = label
		if !bytes.Equal(k, sub(t, m, label)) {
			t.Fatalf("%s: not deterministic", label)
		}
		if bytes.Equal(k, sub(t, other, label)) {
			t.Fatalf("%s: same subkey for two master keys", label)
		}
	}
	ks := KeySource{Master: m, Label: LabelFingerprint}
	k, err := ks.Key(t.Context())
	if err != nil || !bytes.Equal(k, sub(t, m, LabelFingerprint)) {
		t.Fatalf("KeySource.Key() = %x, %v", k, err)
	}
}

// The master key never shows up when a Master is printed or logged.
func TestMasterFormat(t *testing.T) {
	t.Parallel()
	m := &Master{key: []byte("0123456789abcdef0123456789ABCDEF"), storage: StorageKeyring}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X"} {
		got := fmt.Sprintf(verb, m)
		for _, leak := range []string{string(m.key), fmt.Sprintf("%x", m.key), base64.StdEncoding.EncodeToString(m.key), "0123456789"} {
			if bytes.Contains([]byte(got), []byte(leak)) {
				t.Fatalf("Sprintf(%q) = %q shows the key", verb, got)
			}
		}
	}
}

func TestDirs(t *testing.T) {
	t.Parallel()
	env := func(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }
	tests := []struct {
		name         string
		env          map[string]string
		data, config string
	}{
		{"xdg", map[string]string{"XDG_DATA_HOME": "/x/data", "XDG_CONFIG_HOME": "/x/cfg", "HOME": "/h"}, "/x/data/leurre", "/x/cfg/leurre"},
		{"home", map[string]string{"HOME": "/h"}, "/h/.local/share/leurre", "/h/.config/leurre"},
		{"relative xdg ignored", map[string]string{"XDG_DATA_HOME": "rel", "XDG_CONFIG_HOME": "rel", "HOME": "/h"}, "/h/.local/share/leurre", "/h/.config/leurre"},
		{"nothing usable", map[string]string{"HOME": "rel"}, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := DataDir(env(tc.env)); got != tc.data {
				t.Errorf("DataDir() = %q, want %q", got, tc.data)
			}
			if got := ConfigDir(env(tc.env)); got != tc.config {
				t.Errorf("ConfigDir() = %q, want %q", got, tc.config)
			}
		})
	}
}
