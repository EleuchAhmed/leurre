package traps

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EleuchAhmed/leurre/internal/keys"
)

// noKeyring is never usable: the master key goes to the key file.
type noKeyring struct{}

func (noKeyring) Get(string, string) (string, error) { return "", errors.New("test: no keyring") }
func (noKeyring) Set(string, string, string) error   { return errors.New("test: no keyring") }

// memKeyring is a working keyring that creates no file.
type memKeyring map[string]string

func (m memKeyring) Get(s, u string) (string, error) {
	v, ok := m[s+"/"+u]
	if !ok {
		return "", keys.ErrNotFound
	}
	return v, nil
}

func (m memKeyring) Set(s, u, v string) error { m[s+"/"+u] = v; return nil }

type install struct {
	home, data string
	master     *keys.Master
	logs       *bytes.Buffer
	logger     *slog.Logger
}

func newInstall(t *testing.T, kr keys.Keyring) install {
	t.Helper()
	home := t.TempDir()
	data := filepath.Join(home, ".local", "share", "leurre")
	m, err := keys.Load(t.Context(), kr, data)
	if err != nil {
		t.Fatalf("keys.Load() error = %v", err)
	}
	var logs bytes.Buffer
	return install{home: home, data: data, master: m, logs: &logs, logger: slog.New(slog.NewTextHandler(&logs, nil))}
}

func (in install) ensure(t *testing.T) Setup {
	t.Helper()
	s, err := Ensure(t.Context(), in.master, in.data, in.home, in.logger)
	if err != nil {
		t.Fatalf("Ensure() error = %v", err)
	}
	return s
}

// TestEnsure: the first start creates one trap per kind; the next start
// loads the same traps and derives the same values.
func TestEnsure(t *testing.T) {
	t.Parallel()
	for name, kr := range map[string]keys.Keyring{"key file": noKeyring{}, "keyring": memKeyring{}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := newInstall(t, kr)
			first := in.ensure(t)
			if !first.Created || len(first.Registry.Traps) != len(Kinds) {
				t.Fatalf("first start: created=%v, %d traps", first.Created, len(first.Registry.Traps))
			}
			if len(first.Match) != len(Kinds)+1 { // AWS has two values
				t.Fatalf("%d match values, want %d", len(first.Match), len(Kinds)+1)
			}
			fi, err := os.Lstat(in.data)
			if err != nil || fi.Mode().Perm() != 0o700 {
				t.Fatalf("data directory: %v, %v", fi, err)
			}
			second := in.ensure(t)
			if second.Created {
				t.Fatal("second start created new traps")
			}
			for i := range first.Match {
				if first.Match[i].ID != second.Match[i].ID || first.Match[i].Value != second.Match[i].Value {
					t.Fatal("second start derived different values")
				}
			}
			for _, tr := range first.Registry.Traps {
				if _, err := os.Lstat(tr.Placement); err == nil {
					t.Fatalf("placement %s was created; M4 only plans", tr.Placement)
				}
			}
		})
	}
}

// A registry that cannot be decrypted (master key changed) is replaced by
// new traps, with a warning.
func TestEnsureRegeneratesCorrupt(t *testing.T) {
	t.Parallel()
	in := newInstall(t, noKeyring{})
	first := in.ensure(t)
	p := filepath.Join(in.data, RegistryFile)
	raw, err := os.ReadFile(p) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	writeReg(t, in.data, raw, 0o600)
	second := in.ensure(t)
	if !second.Created || second.Registry.Traps[0].ID == first.Registry.Traps[0].ID {
		t.Fatal("a corrupt registry was not replaced by new traps")
	}
	if !strings.Contains(in.logs.String(), "cannot be decrypted") {
		t.Fatalf("no warning logged: %q", in.logs.String())
	}
}

// An unsafe registry file (not a corruption) stops the start instead of
// silently replacing the traps.
func TestEnsureUnsafeRegistry(t *testing.T) {
	t.Parallel()
	in := newInstall(t, noKeyring{})
	in.ensure(t)
	if err := os.Chmod(filepath.Join(in.data, RegistryFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Ensure(t.Context(), in.master, in.data, in.home, in.logger); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("Ensure() error = %v, want ErrUnsafe", err)
	}
}

// TestEnsureNoValueStored: no trap value, piece or encoding of one reaches
// any file Leurre wrote or its log (rule 2, M4). The store and reports come
// in M8 and M9, which repeat this test for their outputs.
func TestEnsureNoValueStored(t *testing.T) {
	t.Parallel()
	in := newInstall(t, noKeyring{})
	s := in.ensure(t)
	in.ensure(t)
	var forms []string
	for _, v := range s.Match {
		mid := len(v.Value) / 2
		forms = append(forms, v.Value, v.Value[mid-6:mid+6], base64.StdEncoding.EncodeToString([]byte(v.Value)))
	}
	check := func(what string, data []byte) {
		for _, f := range forms {
			if bytes.Contains(data, []byte(f)) {
				t.Fatalf("%s contains a trap value (or a piece or encoding of it)", what)
			}
		}
	}
	check("log", in.logs.Bytes())
	err := filepath.WalkDir(in.home, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(p) //nolint:gosec // test temp dir
		if err != nil {
			return err
		}
		check(p, data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
