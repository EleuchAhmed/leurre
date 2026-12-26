// Package system describes a hardened installation (D7, D36): the daemon runs
// as the system user "leurre" for one user of the machine. The description is
// a file that only root can write, so an agent can neither turn hardened mode
// on nor off.
package system

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Fixed places of a hardened installation.
const (
	ConfigPath = "/etc/leurre/system.json"
	User       = "leurre"

	runDir    = "/run"
	dataDir   = "/var/lib"
	configDir = "/etc"

	configVersion = 1
	maxConfig     = 4 << 10
)

const (
	// envVar is answered by Getenv only; the real environment is never
	// asked for it.
	envVar    = "LEURRE_SYSTEM"
	uncovered = "uncovered"
	// SessionRuntimeDir is the XDG_RUNTIME_DIR of the user's session, for the
	// desktop notifications.
	SessionRuntimeDir = "LEURRE_SESSION_RUNTIME_DIR"
)

// ErrConfig: the file exists but cannot be trusted or understood.
var ErrConfig = errors.New(ConfigPath + " is not usable")

// Config is the user that the system daemon protects.
type Config struct {
	Version int    `json:"version"`
	UID     uint32 `json:"uid"`
	GID     uint32 `json:"gid"`
	Home    string `json:"home"`
}

// New returns the description for one user.
func New(uid, gid uint32, home string) Config {
	return Config{Version: configVersion, UID: uid, GID: gid, Home: home}
}

func (c Config) valid() bool {
	return c.Version == configVersion && c.UID != 0 && filepath.IsAbs(c.Home) && filepath.Clean(c.Home) == c.Home && c.Home != "/"
}

// Encode returns the content of the file.
func (c Config) Encode() ([]byte, error) {
	if !c.valid() {
		return nil, errors.New("hardened mode needs a normal user with a home directory")
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode: %w", err)
	}
	return append(b, '\n'), nil
}

// Load reads the description; nil without an error when there is none. The
// file and its directory must belong to owner (root) and be writable by
// nobody else.
func Load(path string, owner uint32) (*Config, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0) //nolint:gosec // a fixed path, checked below
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil //nolint:nilnil // documented: standard mode
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	defer func() { _ = f.Close() }()
	var file, dir unix.Stat_t
	if err := errors.Join(unix.Fstat(int(f.Fd()), &file), unix.Lstat(filepath.Dir(path), &dir)); err != nil { //nolint:gosec // a valid file descriptor
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	if file.Mode&unix.S_IFMT != unix.S_IFREG || dir.Mode&unix.S_IFMT != unix.S_IFDIR ||
		file.Uid != owner || dir.Uid != owner || (file.Mode|dir.Mode)&0o022 != 0 {
		return nil, fmt.Errorf("%w: it must belong to root and be writable by root only", ErrConfig)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if len(b) > maxConfig || dec.Decode(&c) != nil || !c.valid() {
		return nil, fmt.Errorf("%w: unexpected content", ErrConfig)
	}
	return &c, nil
}

// DaemonID returns the IDs of the "leurre" user.
func DaemonID() (uid, gid uint32, err error) {
	u, err := user.Lookup(User)
	if err != nil {
		return 0, 0, fmt.Errorf("system user: %w", err)
	}
	id, err1 := strconv.ParseUint(u.Uid, 10, 32)
	group, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err := errors.Join(err1, err2); err != nil || id == 0 {
		return 0, 0, fmt.Errorf("system user %s has no usable ID", User)
	}
	return uint32(id), uint32(group), nil
}

// Getenv returns the environment of a process of user uid: in a hardened
// installation, Leurre's directories are the system's for the protected user,
// for root and for the daemon. Other users keep their own. c can be nil.
func (c *Config) Getenv(getenv func(string) string, uid uint32) func(string) string {
	if c == nil {
		return func(k string) string {
			if k == envVar || k == SessionRuntimeDir {
				return ""
			}
			return getenv(k)
		}
	}
	covered := uid == 0 || uid == c.UID
	if !covered {
		id, _, err := DaemonID()
		covered = err == nil && id == uid
	}
	return func(k string) string {
		switch {
		case k == envVar && covered:
			return fmt.Sprintf("%d:%d:%s", c.UID, c.GID, c.Home)
		case k == envVar:
			return uncovered
		case !covered:
		case k == "XDG_RUNTIME_DIR":
			return runDir
		case k == "XDG_DATA_HOME":
			return dataDir
		case k == "XDG_CONFIG_HOME":
			return configDir
		case k == "HOME" && uid != c.UID:
			return c.Home
		case k == SessionRuntimeDir:
			return getenv("XDG_RUNTIME_DIR")
		}
		return getenv(k)
	}
}

// From returns the hardened installation that this environment belongs to.
func From(getenv func(string) string) (c Config, ok bool) {
	parts := strings.SplitN(getenv(envVar), ":", 3)
	if len(parts) != 3 {
		return Config{}, false
	}
	uid, err1 := strconv.ParseUint(parts[0], 10, 32)
	gid, err2 := strconv.ParseUint(parts[1], 10, 32)
	c = New(uint32(uid), uint32(gid), parts[2]) //nolint:gosec // parsed as 32 bits
	return c, err1 == nil && err2 == nil && c.valid()
}

// Uncovered reports whether there is a hardened installation, for another
// user than this one.
func Uncovered(getenv func(string) string) bool { return getenv(envVar) == uncovered }
