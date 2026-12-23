package traps

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/EleuchAhmed/leurre/internal/match"
)

func sampleRegistry(t *testing.T) Registry {
	t.Helper()
	reg := Registry{Version: registryVersion}
	for i, k := range Kinds {
		reg.Traps = append(reg.Traps, Trap{
			ID:        ids(t, 1)[0],
			Kind:      k,
			Placement: filepath.Join("/home/u/decoy-dir-marker", string(k)+".env"),
			Created:   time.Date(2026, 12, 21, 10, i, 0, 0, time.UTC),
		})
	}
	return reg
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "leurre")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRegistryRoundTrip(t *testing.T) {
	t.Parallel()
	dir, key := privateDir(t), testKey(4)
	reg, ok, err := LoadRegistry(t.Context(), dir, key)
	if err != nil || ok || len(reg.Traps) != 0 {
		t.Fatalf("missing registry: %v, ok=%v, err=%v", reg, ok, err)
	}
	want := sampleRegistry(t)
	if err := SaveRegistry(t.Context(), dir, key, want); err != nil {
		t.Fatalf("SaveRegistry() error = %v", err)
	}
	got, ok, err := LoadRegistry(t.Context(), dir, key)
	if err != nil || !ok {
		t.Fatalf("LoadRegistry() ok=%v err=%v", ok, err)
	}
	wj, _ := json.Marshal(want)
	gj, _ := json.Marshal(got)
	if !bytes.Equal(wj, gj) {
		t.Fatalf("round trip changed the registry:\n got %s\nwant %s", gj, wj)
	}

	path := filepath.Join(dir, RegistryFile)
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("registry mode = %v (%v), want 0600", fi.Mode(), err)
	}
	// Placements tell where the traps are (A9): sealed, not readable.
	raw, err := os.ReadFile(path) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"decoy-dir-marker", string(want.Traps[0].ID), "placement"} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Fatalf("registry file shows %q in plaintext", leak)
		}
	}
	// Atomic write leaves no temporary file behind.
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("data directory holds %d entries, want only the registry", len(entries))
	}
	// A second save uses a fresh nonce.
	if err := SaveRegistry(t.Context(), dir, key, want); err != nil {
		t.Fatal(err)
	}
	raw2, _ := os.ReadFile(path) //nolint:gosec // test temp dir
	if bytes.Equal(raw[1:25], raw2[1:25]) {
		t.Fatal("two saves reused a nonce")
	}
}

func TestRegistryRejects(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		mutate func(t *testing.T, dir string, raw []byte)
		key    []byte
		want   error
	}{
		"wrong key": {key: testKey(5), want: ErrCorrupt},
		"flipped byte": {
			mutate: func(t *testing.T, dir string, raw []byte) {
				raw[len(raw)-3] ^= 1
				writeReg(t, dir, raw, 0o600)
			},
			want: ErrCorrupt,
		},
		"unknown version": {
			mutate: func(t *testing.T, dir string, raw []byte) {
				raw[0] = 2
				writeReg(t, dir, raw, 0o600)
			},
			want: ErrCorrupt,
		},
		"truncated": {
			mutate: func(t *testing.T, dir string, raw []byte) { writeReg(t, dir, raw[:20], 0o600) },
			want:   ErrCorrupt,
		},
		"oversized": {
			mutate: func(t *testing.T, dir string, _ []byte) {
				writeReg(t, dir, make([]byte, maxRegistryBytes+1), 0o600)
			},
			want: ErrCorrupt,
		},
		"group readable": {
			mutate: func(t *testing.T, dir string, raw []byte) { writeReg(t, dir, raw, 0o640) },
			want:   ErrUnsafe,
		},
		"symlink": {
			mutate: func(t *testing.T, dir string, raw []byte) {
				target := filepath.Join(filepath.Dir(dir), "elsewhere.reg")
				if err := os.WriteFile(target, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				p := filepath.Join(dir, RegistryFile)
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, p); err != nil {
					t.Fatal(err)
				}
			},
			want: ErrUnsafe,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := privateDir(t)
			if err := SaveRegistry(t.Context(), dir, testKey(4), sampleRegistry(t)); err != nil {
				t.Fatal(err)
			}
			if tc.mutate != nil {
				raw, err := os.ReadFile(filepath.Join(dir, RegistryFile)) //nolint:gosec // test temp dir
				if err != nil {
					t.Fatal(err)
				}
				tc.mutate(t, dir, raw)
			}
			key := tc.key
			if key == nil {
				key = testKey(4)
			}
			if _, ok, err := LoadRegistry(t.Context(), dir, key); !errors.Is(err, tc.want) || ok {
				t.Fatalf("LoadRegistry() ok=%v err=%v, want %v", ok, err, tc.want)
			}
		})
	}
}

func writeReg(t *testing.T, dir string, data []byte, perm os.FileMode) {
	t.Helper()
	p := filepath.Join(dir, RegistryFile)
	if err := os.WriteFile(p, data, perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, perm); err != nil {
		t.Fatal(err)
	}
}

func TestSaveRegistryValidates(t *testing.T) {
	t.Parallel()
	tests := map[string]func(r *Registry){
		"bad id":             func(r *Registry) { r.Traps[0].ID = "T-NOTVALID!" },
		"duplicate id":       func(r *Registry) { r.Traps[1].ID = r.Traps[0].ID },
		"unknown kind":       func(r *Registry) { r.Traps[0].Kind = "azure" },
		"relative placement": func(r *Registry) { r.Traps[0].Placement = "decoy/aws.env" },
		"too many traps": func(r *Registry) {
			for len(r.Traps) <= maxTraps {
				r.Traps = append(r.Traps, Trap{ID: match.TrapID("t-" + strings.Repeat("a", 6) + base32ish(len(r.Traps))), Kind: KindAWS, Placement: "/p"})
			}
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := privateDir(t)
			reg := sampleRegistry(t)
			mutate(&reg)
			if err := SaveRegistry(t.Context(), dir, testKey(4), reg); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("SaveRegistry() error = %v, want ErrCorrupt", err)
			}
			if _, err := os.Lstat(filepath.Join(dir, RegistryFile)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("an invalid registry was written")
			}
		})
	}
}

// base32ish encodes n as 4 characters of the ID alphabet.
func base32ish(n int) string {
	const a = "abcdefghijklmnopqrstuvwxyz234567"
	out := make([]byte, 4)
	for i := 3; i >= 0; i-- {
		out[i] = a[n%32]
		n /= 32
	}
	return string(out)
}

func TestRegistryCanceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dir := privateDir(t)
	if err := SaveRegistry(ctx, dir, testKey(4), sampleRegistry(t)); !errors.Is(err, context.Canceled) {
		t.Fatalf("SaveRegistry() error = %v", err)
	}
	if _, _, err := LoadRegistry(ctx, dir, testKey(4)); !errors.Is(err, context.Canceled) {
		t.Fatalf("LoadRegistry() error = %v", err)
	}
}

// FuzzRegistryPlaintext seals arbitrary plaintext with the registry key, as
// an attacker holding the key could, and loads it: no panic, and anything
// accepted is a valid registry that saves and loads back.
func FuzzRegistryPlaintext(f *testing.F) {
	seed, _ := json.Marshal(Registry{Version: 1, Traps: []Trap{{ID: "t-abcdefghij", Kind: KindAWS, Placement: "/h/x"}}})
	f.Add(seed)
	f.Add([]byte(`{"version":1,"traps":[]}`))
	f.Add([]byte(`{"version":1,"traps":null,"extra":1}`))
	f.Add([]byte(`{"version":1,"traps":[{"id":"t-abcdefghij","kind":"aws","placement":"/a"},{"id":"t-abcdefghij","kind":"npm","placement":"/b"}]}`))
	f.Add([]byte(`[`))
	key := testKey(4)
	f.Fuzz(func(t *testing.T, plain []byte) {
		dir := privateDir(t)
		aead, err := chacha20poly1305.NewX(key)
		if err != nil {
			t.Fatal(err)
		}
		nonce := make([]byte, aead.NonceSize())
		_, _ = rand.Read(nonce)
		out := aead.Seal(append([]byte{registryVersion}, nonce...), nonce, plain, []byte(registryAAD))
		writeReg(t, dir, out, 0o600)
		reg, ok, err := LoadRegistry(t.Context(), dir, key)
		if err != nil {
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("LoadRegistry() error = %v, want ErrCorrupt", err)
			}
			return
		}
		if !ok || reg.validate() != nil {
			t.Fatalf("accepted an invalid registry: ok=%v", ok)
		}
		if err := SaveRegistry(t.Context(), dir, key, reg); err != nil {
			t.Fatalf("re-save: %v", err)
		}
		if _, _, err := LoadRegistry(t.Context(), dir, key); err != nil {
			t.Fatalf("re-load: %v", err)
		}
	})
}
