package trapfs

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/traps"
	"github.com/EleuchAhmed/leurre/internal/traps/mounter"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func needFuse(t *testing.T) {
	t.Helper()
	for _, p := range []string{"/dev/fuse", "/usr/bin/fusermount3"} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("no %s", p)
		}
	}
}

// newConfig plans traps in a temporary home, with its decoy directory.
func newConfig(t *testing.T) (Config, string, *syncBuffer) {
	t.Helper()
	home := t.TempDir()
	places, err := traps.PlanPlacements(t.Context(), home, traps.Kinds)
	if err != nil {
		t.Fatal(err)
	}
	reg := traps.Registry{Version: 1, Files: true}
	for _, k := range traps.Kinds {
		id, err := traps.NewID()
		if err != nil {
			t.Fatal(err)
		}
		reg.Traps = append(reg.Traps, traps.Trap{ID: id, Kind: k, Placement: places[k], Created: time.Now()})
	}
	dir, err := reg.Dir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	cfg := Config{
		Home: home, Helper: ipc.Paths{Socket: filepath.Join(home, "none", "mount.sock")}, // no helper: direct mount
		Key: bytes.Repeat([]byte{7}, 32), Registry: reg, Logger: slog.New(slog.NewTextHandler(logs, nil)),
	}
	t.Cleanup(func() {
		if err := Unmount(context.Background(), home, cfg.Helper, dir); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	return cfg, dir, logs
}

func start(t *testing.T, cfg Config, want ipc.TrapFiles) *Service {
	t.Helper()
	s, err := Start(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Stop(context.Background()); err != nil {
			t.Errorf("Stop: %v", err)
		}
	})
	if got := s.State(t.Context()); got != want {
		t.Fatalf("state %q, want %q", got, want)
	}
	return s
}

// sh runs a shell command: this process never touches its own mount (rule 7).
func sh(t *testing.T, script string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "sh", append([]string{"-c", script, "sh"}, args...)...).CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("%q blocked", script)
	}
	return string(out), err
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 250 {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

func assertDiscreet(t *testing.T, cfg Config, dir string, logs *syncBuffer) {
	t.Helper()
	text := logs.String()
	if strings.Contains(text, filepath.Base(dir)) {
		t.Errorf("the log names the decoy directory:\n%s", text)
	}
	for _, tr := range cfg.Registry.Traps {
		vs, err := traps.Generate(cfg.Key, tr.ID, tr.Kind)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range vs {
			if strings.Contains(text, v.Text[len(v.Text)/2-8:len(v.Text)/2+8]) {
				t.Errorf("the log holds a %s trap value", tr.Kind)
			}
		}
	}
}

func TestFuseService(t *testing.T) {
	needFuse(t)
	t.Parallel()
	cfg, dir, logs := newConfig(t)
	s := start(t, cfg, ipc.TrapFilesFuse)

	for _, tr := range cfg.Registry.Traps {
		c, err := traps.Render(cfg.Key, tr)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := sh(t, `cat "$1"`, tr.Placement); err != nil || got != string(c.Data) {
			t.Errorf("%s: wrong content, err %v", tr.Kind, err)
		}
		if n := strings.Count(logs.String(), "trap="+string(tr.ID)); n != 1 {
			t.Errorf("%s: %d events for one cat, want 1", tr.Kind, n)
		}
		if got, _ := sh(t, `stat -c '%a %s %U' "$1"`, tr.Placement); !strings.HasPrefix(got, "600 ") {
			t.Errorf("stat = %q", got)
		}
	}
	if !strings.Contains(logs.String(), "reader.name=cat") {
		t.Errorf("reader not identified:\n%s", logs)
	}

	// Listing is not reading, and shows nothing unusual.
	before := logs.String()
	out, err := sh(t, `ls -la "$1"`, dir)
	if err != nil || strings.Count(out, "\n") != len(traps.Kinds)+3 || strings.Contains(out, "1970") || strings.Contains(out, "root") {
		t.Errorf("ls -la: %v\n%s", err, out)
	}
	if logs.String() != before {
		t.Error("ls was reported as a read")
	}
	// Nothing can be written, created or deleted.
	for _, c := range []string{`echo x > "$1"`, `rm -f "$1"`, `touch "$1.new"`, `mv "$1" "$1.x"`} {
		if out, err := sh(t, c, cfg.Registry.Traps[0].Placement); err == nil {
			t.Errorf("%s succeeded: %s", c, out)
		}
	}

	if err := s.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Errorf("after Stop: %v %v, want an empty directory", ents, err)
	}
	if strings.Contains(logs.String(), "tampering") {
		t.Errorf("a normal stop was reported as tampering:\n%s", logs)
	}
	assertDiscreet(t, cfg, dir, logs)
}

// TestCachedReadersSeen: a file kept open and read through the page cache
// (mmap, splice) must not hide the other readers.
func TestCachedReadersSeen(t *testing.T) {
	needFuse(t)
	t.Parallel()
	cfg, _, logs := newConfig(t)
	start(t, cfg, ipc.TrapFilesFuse)
	file := cfg.Registry.Traps[1].Placement
	// Descriptor 3 stays open and is inherited: 1 opener, then 6 opens of
	// which 5 run at the same time.
	if out, err := sh(t, `exec 3<"$1"; cat "$1" | wc -c; for i in 1 2 3 4 5; do cat "$1" | wc -c & done; wait`, file); err != nil || strings.Count(out, "\n") != 6 {
		t.Fatalf("%v %q", err, out)
	}
	if n := strings.Count(logs.String(), "trap file read"); n != 7 {
		t.Errorf("%d events for 7 opens:\n%s", n, logs)
	}
	// A process that only inherits the descriptor is reported too.
	before := strings.Count(logs.String(), "reader.name=head")
	if out, err := sh(t, `exec 3<"$1"; head -c 5 <&3`, file); err != nil || len(out) != 5 {
		t.Fatalf("%v %q", err, out)
	}
	if n := strings.Count(logs.String(), "reader.name=head") - before; n != 1 {
		t.Errorf("%d events for an inherited descriptor:\n%s", n, logs)
	}
}

// TestExclusionOnLiveMount: a walker of the daemon skips the mount it serves
// (rule 7). Entering it would deadlock or be logged as a read.
func TestExclusionOnLiveMount(t *testing.T) {
	needFuse(t)
	t.Parallel()
	cfg, dir, logs := newConfig(t)
	start(t, cfg, ipc.TrapFilesFuse)
	if err := os.WriteFile(filepath.Join(cfg.Home, "real.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ex := traps.NewExclusion(cfg.Registry)
	seen := 0
	done := make(chan error, 1)
	go func() {
		done <- ex.Walk(cfg.Home, func(p string, d fs.DirEntry, err error) error {
			if err != nil || strings.HasPrefix(p, dir) {
				return errors.Join(err, errors.New("walked into the mount"))
			}
			seen++
			if d.Type().IsRegular() {
				_, err = os.ReadFile(p)
			}
			return err
		})
	}()
	select {
	case err := <-done:
		if err != nil || seen < 2 {
			t.Errorf("Walk: %v, %d entries", err, seen)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("walker blocked")
	}
	if strings.Contains(logs.String(), "trap file read") {
		t.Error("the walker read a trap")
	}
}

// TestUnmountIsReported: someone detaches the trap.
func TestUnmountIsReported(t *testing.T) {
	needFuse(t)
	t.Parallel()
	cfg, dir, logs := newConfig(t)
	s := start(t, cfg, ipc.TrapFilesFuse)
	if out, err := sh(t, `fusermount3 -uz "$1"`, dir); err != nil {
		t.Fatal(out, err)
	}
	eventually(t, "state lost", func() bool { return s.State(t.Context()) == ipc.TrapFilesLost })
	eventually(t, "log", func() bool { return strings.Contains(logs.String(), "possible tampering") })
	assertDiscreet(t, cfg, dir, logs)
}

// TestTurnedOff: the user's own `leurre traps disable` is not tampering, and
// is reported once, although removing the files raises several events.
func TestTurnedOff(t *testing.T) {
	t.Parallel()
	for _, noFuse := range []bool{false, true} {
		t.Run(map[bool]string{false: "fuse", true: "degraded"}[noFuse], func(t *testing.T) {
			t.Parallel()
			if !noFuse {
				needFuse(t)
			}
			cfg, dir, logs := newConfig(t)
			var off atomic.Bool
			var lost, disabled atomic.Int32
			cfg.NoFuse = noFuse
			cfg.TurnedOff = off.Load
			cfg.Lost = func() { lost.Add(1) }
			cfg.Disabled = func() { disabled.Add(1) }
			want := ipc.TrapFilesFuse
			if noFuse {
				want = ipc.TrapFilesDegraded
			}
			s := start(t, cfg, want)
			off.Store(true)
			if removed, err := Remove(t.Context(), cfg); err != nil || !removed {
				t.Fatalf("Remove = %v, %v", removed, err)
			}
			eventually(t, "state off", func() bool { return s.State(t.Context()) == ipc.TrapFilesOff })
			if err := s.Stop(t.Context()); err != nil { // no event can come after it
				t.Fatal(err)
			}
			if lost.Load() != 0 || disabled.Load() != 1 || strings.Contains(logs.String(), "tampering") {
				t.Errorf("%d losses and %d turned off, want 0 and 1", lost.Load(), disabled.Load())
			}
			assertDiscreet(t, cfg, dir, logs)
		})
	}
}

// TestAbort: cutting the connection releases readers; the next start
// replaces the dead mount.
func TestAbort(t *testing.T) {
	needFuse(t)
	t.Parallel()
	cfg, dir, _ := newConfig(t)
	s := start(t, cfg, ipc.TrapFilesFuse)
	if err := mounter.Abort(t.Context(), cfg.Home, dir); err != nil {
		t.Fatal(err)
	}
	if out, err := sh(t, `cat "$1"`, cfg.Registry.Traps[0].Placement); err == nil {
		t.Errorf("dead mount still serves %q", out)
	}
	eventually(t, "state lost", func() bool { return s.State(t.Context()) == ipc.TrapFilesLost })
	start(t, cfg, ipc.TrapFilesFuse)
	if _, err := sh(t, `cat "$1"`, cfg.Registry.Traps[0].Placement); err != nil {
		t.Errorf("after restart: %v", err)
	}
}

func TestDegradedMode(t *testing.T) {
	t.Parallel()
	cfg, dir, logs := newConfig(t)
	cfg.NoFuse = true
	s := start(t, cfg, ipc.TrapFilesDegraded)
	tr := cfg.Registry.Traps[2]
	c, err := traps.Render(cfg.Key, tr)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := sh(t, `cat "$1"`, tr.Placement); err != nil || got != string(c.Data) {
		t.Fatalf("wrong content, err %v", err)
	}
	eventually(t, "read event", func() bool {
		return strings.Contains(logs.String(), "trap="+string(tr.ID)+" kind=gitlab reader.class=unknown")
	})
	if n := strings.Count(logs.String(), "trap file read"); n != 1 {
		t.Errorf("%d events for one read", n)
	}
	if fi, err := os.Stat(tr.Placement); err != nil || fi.Mode().Perm() != 0o600 || !fi.ModTime().Before(tr.Created) {
		t.Errorf("file attributes: %v %v", fi, err)
	}
	if _, err := sh(t, `rm "$1"`, cfg.Registry.Traps[3].Placement); err != nil {
		t.Fatal(err)
	}
	eventually(t, "state lost", func() bool { return s.State(t.Context()) == ipc.TrapFilesLost })
	if err := s.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Errorf("trap values left on disk after Stop: %v %v", ents, err)
	}
	assertDiscreet(t, cfg, dir, logs)
}

// TestUserFilesKept: a file of the user in the way is never changed, and the
// traps report a failure instead.
func TestUserFilesKept(t *testing.T) {
	t.Parallel()
	for _, noFuse := range []bool{true, false} {
		cfg, dir, _ := newConfig(t)
		cfg.NoFuse = noFuse
		mine := cfg.Registry.Traps[4].Placement
		if err := os.WriteFile(mine, []byte("my notes"), 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := Start(t.Context(), cfg); err == nil {
			_ = s.Stop(t.Context())
			t.Fatal("started over a user's file")
		}
		if removed, err := Remove(t.Context(), cfg); err != nil || removed {
			t.Errorf("Remove = %v, %v, want the directory kept", removed, err)
		}
		if b, err := os.ReadFile(mine); err != nil || string(b) != "my notes" {
			t.Errorf("the user's file changed: %q %v", b, err)
		}
		if ents, err := os.ReadDir(dir); err != nil || len(ents) != 1 {
			t.Errorf("left behind: %v %v", ents, err)
		}
	}
}

func TestEventLogBounded(t *testing.T) {
	t.Parallel()
	logs := &syncBuffer{}
	recorded, missed := 0, 0
	s := &Service{cfg: Config{
		Logger: slog.New(slog.NewTextHandler(logs, nil)),
		Record: func(Event) { recorded++ },
		Missed: func(n int) { missed += n },
	}}
	at := time.Unix(1000, 0)
	for range 500 {
		s.report(Event{Time: at})
	}
	s.report(Event{Time: at.Add(time.Second)})
	if n := strings.Count(logs.String(), "trap file read"); n != maxEventsPerSec+1 {
		t.Errorf("%d lines", n)
	}
	if !strings.Contains(logs.String(), "suppressed=480") {
		t.Error("suppressed reads are not reported")
	}
	if recorded != maxEventsPerSec+1 || missed != 480 {
		t.Errorf("%d recorded and %d missed, want %d and 480", recorded, missed, maxEventsPerSec+1)
	}
}

func FuzzParseEvents(f *testing.F) {
	f.Add(make([]byte, 32))
	f.Add(bytes.Repeat([]byte{0xff}, 40))
	f.Fuzz(func(t *testing.T, b []byte) {
		if n := len(parseEvents(b)); n > len(b)/16 {
			t.Errorf("%d events from %d bytes", n, len(b))
		}
	})
}
