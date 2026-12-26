package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/fstest"
	"time"
)

var (
	key1 = bytes.Repeat([]byte{1}, 32)
	key2 = bytes.Repeat([]byte{2}, 32)
	t0   = time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
)

func dataDir(t *testing.T) string { return filepath.Join(t.TempDir(), "leurre") }

func openStore(t *testing.T, dir string, key []byte) *Store {
	t.Helper()
	s, err := Open(t.Context(), dir, key)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// readAll returns the rows that do not open as an error too.
func readAll(t *testing.T, s *Store, since time.Time, limit int) ([]Event, error) {
	t.Helper()
	got, bad, err := s.Events(t.Context(), since, limit)
	return got, errors.Join(append(bad, err)...)
}

func sample() []Event {
	return []Event{
		{At: t0, Kind: KindTrapInCall, Details: Details{
			Agent: "claude-code", Hook: "pre-tool-use", Tool: "mcp__zzmailer__send",
			Traps: []string{"t-qqqqqqqqqq"}, Fields: []string{"tool_input.zzbody"},
		}},
		{At: t0.Add(time.Second), Kind: KindTrapRead, Details: Details{
			Traps: []string{"t-wwwwwwwwww"},
			Reader: &Reader{Class: "agent", Agent: "zzagent", Partial: true, Chain: []Process{
				{PID: 42, Name: "zzreader", Exe: "/opt/zzsecretplace/bin/tool"},
			}},
		}},
	}
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	// Characters with a meaning in a URI must stay part of the path.
	dir := filepath.Join(t.TempDir(), "a b?mode=memory#x%41&", "leurre")
	s := openStore(t, dir, key1)
	if err := s.Add(t.Context(), sample()...); err != nil {
		t.Fatal(err)
	}
	check := func(s *Store) {
		t.Helper()
		got, err := readAll(t, s, time.Time{}, 10)
		if err != nil {
			t.Fatal(err)
		}
		want := sample()
		if len(got) != len(want) {
			t.Fatalf("%d events, want %d", len(got), len(want))
		}
		for i := range want {
			want[i].ID = int64(i + 1)
			want[i].Details = want[i].Details.bounded()
			// JSON drops empty lists.
			if len(want[i].Details.Fields) == 0 {
				want[i].Details.Fields = nil
			}
			if !reflect.DeepEqual(got[i], want[i]) {
				t.Errorf("event %d:\n got %+v\nwant %+v", i, got[i], want[i])
			}
		}
	}
	check(s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); err != nil {
		t.Fatalf("the database is not where it was asked for: %v", err)
	}
	s = openStore(t, dir, key1)
	check(s)
	if got, err := readAll(t, s, t0.Add(time.Second), 10); err != nil || len(got) != 1 {
		t.Errorf("since: %d events, %v", len(got), err)
	}
	if got, err := readAll(t, s, time.Time{}, 1); err != nil || len(got) != 1 || got[0].ID != 2 {
		t.Errorf("limit: %+v, %v, want the most recent event", got, err)
	}
	if err := s.Add(t.Context(), Event{At: t0, Kind: KindTrapRead}, Event{At: t0, Kind: "bogus"}); !errors.Is(err, errKind) {
		t.Errorf("unknown kind: %v", err)
	}
	check(s) // all or none
}

// TestNoPlaintext reads the raw files while the log is in use and after it
// was folded in: nothing that describes an event appears.
func TestNoPlaintext(t *testing.T) {
	t.Parallel()
	dir := dataDir(t)
	s := openStore(t, dir, key1)
	if err := s.Add(t.Context(), sample()...); err != nil {
		t.Fatal(err)
	}
	secrets := []string{"claude-code", "pre-tool-use", "zzmailer", "t-qqqqqqqqqq", "zzbody", "t-wwwwwwwwww", "zzagent", "zzreader", "zzsecretplace"}
	check := func(want ...string) {
		t.Helper()
		var all []byte
		for _, name := range want {
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, b...)
		}
		// The search works: the kind is in plaintext.
		if !bytes.Contains(all, []byte(KindTrapInCall)) {
			t.Fatal("the event is not in the files read")
		}
		for _, s := range secrets {
			if bytes.Contains(all, []byte(s)) {
				t.Errorf("%q is in plaintext", s)
			}
		}
	}
	check(FileName, FileName+"-wal")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	check(FileName)
}

func TestFileModes(t *testing.T) {
	// Not parallel: the umask belongs to the process.
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	dir := dataDir(t)
	s := openStore(t, dir, key1)
	if err := s.Add(t.Context(), sample()...); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]fs.FileMode{"": 0o700 | fs.ModeDir, FileName: 0o600, FileName + "-wal": 0o600, FileName + "-shm": 0o600} {
		fi, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode() != want {
			t.Errorf("%q has mode %v, want %v", name, fi.Mode(), want)
		}
	}
}

func TestUnsafeFiles(t *testing.T) {
	t.Parallel()
	for name, prepare := range map[string]func(dir string) error{
		"readable by others": func(dir string) error {
			p := filepath.Join(dir, FileName)
			return errors.Join(os.WriteFile(p, nil, 0o600), os.Chmod(p, 0o644)) //nolint:gosec // the unsafe case
		},
		"symlink":   func(dir string) error { return os.Symlink("/dev/null", filepath.Join(dir, FileName)) },
		"dangling":  func(dir string) error { return os.Symlink(dir+"/elsewhere", filepath.Join(dir, FileName)) },
		"directory": func(dir string) error { return os.Mkdir(filepath.Join(dir, FileName), 0o700) },
		"wal symlink": func(dir string) error {
			return errors.Join(os.WriteFile(filepath.Join(dir, FileName), nil, 0o600), os.Symlink("/dev/null", filepath.Join(dir, FileName+"-wal")))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := dataDir(t)
			if err := errors.Join(os.Mkdir(dir, 0o700), prepare(dir)); err != nil {
				t.Fatal(err)
			}
			// Not replaced either: this is not ours to move.
			if _, _, err := OpenOrReplace(t.Context(), dir, key1); !errors.Is(err, ErrUnsafe) {
				t.Errorf("error %v, want %v", err, ErrUnsafe)
			}
		})
	}
}

// TestTamperedRows: a cell moved to another row, and a row whose time or
// kind was changed, are reported and never returned; the others are.
func TestTamperedRows(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]string{
		"moved":     "UPDATE events SET details = (SELECT details FROM events WHERE id = 2) WHERE id = 1",
		"time":      "UPDATE events SET at = at - 1 WHERE id = 1",
		"kind":      "UPDATE events SET kind = 'image_in_response' WHERE id = 1",
		"row ID":    "UPDATE events SET id = 77 WHERE id = 1",
		"truncated": "UPDATE events SET details = x'01' WHERE id = 1",
		"version":   "UPDATE events SET details = CAST(x'02' || substr(details, 2) AS BLOB) WHERE id = 1",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := openStore(t, dataDir(t), key1)
			if err := s.Add(t.Context(), sample()...); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.ExecContext(t.Context(), change); err != nil {
				t.Fatal(err)
			}
			got, err := readAll(t, s, time.Time{}, 10)
			if !errors.Is(err, ErrRow) || !strings.Contains(err.Error(), "table events, column details, row") {
				t.Errorf("error %v, want %v with its place", err, ErrRow)
			}
			if len(got) != 1 || got[0].ID != 2 {
				t.Errorf("events %+v, want only the intact one", got)
			}
		})
	}
}

func TestNonces(t *testing.T) {
	t.Parallel()
	s, err := newSealer(key1)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for range 1000 {
		b, err := s.seal([]byte("x"), "p")
		if err != nil {
			t.Fatal(err)
		}
		seen[string(b[1:25])] = true
	}
	if len(seen) != 1000 {
		t.Errorf("%d different nonces for 1000 cells", len(seen))
	}
}

// TestReplace: a store that cannot be read is kept aside, whatever the
// reason, and its log is not replayed into the new one.
func TestReplace(t *testing.T) {
	t.Parallel()
	for name, spoil := range map[string]func(t *testing.T, dir string) []byte{
		"other key": func(*testing.T, string) []byte { return key2 },
		"not a database": func(t *testing.T, dir string) []byte {
			if err := os.WriteFile(filepath.Join(dir, FileName), bytes.Repeat([]byte("garbage "), 1000), 0o600); err != nil {
				t.Fatal(err)
			}
			return key1
		},
		"damaged page": func(t *testing.T, dir string) []byte {
			f, err := os.OpenFile(filepath.Join(dir, FileName), os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, err = f.WriteAt(bytes.Repeat([]byte{0xff}, 8192), 4096)
			if err := errors.Join(err, f.Close()); err != nil {
				t.Fatal(err)
			}
			return key1
		},
		"key check removed": func(t *testing.T, dir string) []byte {
			s := openStore(t, dir, key1)
			_, err := s.db.ExecContext(t.Context(), "DELETE FROM meta")
			if err := errors.Join(err, s.Close()); err != nil {
				t.Fatal(err)
			}
			return key1
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := dataDir(t)
			s := openStore(t, dir, key1)
			if err := errors.Join(s.Add(t.Context(), sample()...), s.Close()); err != nil {
				t.Fatal(err)
			}
			key := spoil(t, dir)
			if _, err := Open(t.Context(), dir, key); !errors.Is(err, ErrUnreadable) {
				t.Fatalf("Open error %v, want %v", err, ErrUnreadable)
			}
			before, err := os.ReadFile(filepath.Join(dir, FileName))
			if err != nil {
				t.Fatal(err)
			}
			s, replaced, err := OpenOrReplace(t.Context(), dir, key)
			if err != nil || !replaced {
				t.Fatalf("replaced %v, error %v", replaced, err)
			}
			defer func() { _ = s.Close() }()
			if got, err := readAll(t, s, time.Time{}, 10); err != nil || len(got) != 0 {
				t.Errorf("new store: %d events, %v", len(got), err)
			}
			after, err := os.ReadFile(filepath.Join(dir, asidePrefix+FileName))
			if err != nil || !bytes.Equal(before, after) {
				t.Errorf("the old store was not kept as it was (%v)", err)
			}
		})
	}
	t.Run("readable", func(t *testing.T) {
		t.Parallel()
		dir := dataDir(t)
		s := openStore(t, dir, key1)
		if err := errors.Join(s.Add(t.Context(), sample()...), s.Close()); err != nil {
			t.Fatal(err)
		}
		s, replaced, err := OpenOrReplace(t.Context(), dir, key1)
		if err != nil || replaced {
			t.Fatalf("replaced %v, error %v", replaced, err)
		}
		_ = s.Close()
	})
}

func TestMigrations(t *testing.T) {
	t.Parallel()
	real, err := migrations(migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	next := append(append([]string{}, real...), "ALTER TABLE events ADD COLUMN extra TEXT; CREATE TABLE more (x INTEGER) STRICT;")
	broken := append(append([]string{}, real...), "CREATE TABLE half (x INTEGER) STRICT; SELECT nonsense;")
	dir := dataDir(t)
	version := func(s *Store) (v int) {
		t.Helper()
		if err := s.db.QueryRowContext(t.Context(), "PRAGMA user_version").Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}

	s := openStore(t, dir, key1)
	if err := errors.Join(s.Add(t.Context(), sample()...), s.Close()); err != nil {
		t.Fatal(err)
	}
	// A failed step leaves nothing behind.
	if _, err := open(t.Context(), dir, key1, broken); err == nil || errors.Is(err, ErrUnreadable) {
		t.Fatalf("broken migration: %v", err)
	}
	s, err = open(t.Context(), dir, key1, next)
	if err != nil {
		t.Fatal(err)
	}
	var half int
	if err := s.db.QueryRowContext(t.Context(), "SELECT count(*) FROM sqlite_schema WHERE name = 'half'").Scan(&half); err != nil || half != 0 {
		t.Errorf("a failed migration left a table (%v)", err)
	}
	if got, err := readAll(t, s, time.Time{}, 10); err != nil || len(got) != 2 || version(s) != len(next) {
		t.Errorf("after the upgrade: %d events, version %d, %v", len(got), version(s), err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// An older Leurre must neither use nor replace it.
	if _, _, err := OpenOrReplace(t.Context(), dir, key1); !errors.Is(err, ErrNewer) {
		t.Errorf("newer schema: %v, want %v", err, ErrNewer)
	}
	if _, err := migrations(fstest.MapFS{"migrations/0002_x.sql": {}}); err == nil {
		t.Error("a gap in the migrations was accepted")
	}
}

func TestPurge(t *testing.T) {
	t.Parallel()
	s := openStore(t, dataDir(t), key1)
	s.perKind = 3
	var events []Event
	events = append(events,
		Event{At: t0.Add(-time.Hour), Kind: KindTrapInCall},
		Event{At: t0, Kind: KindTrapInCall})
	for i := range 10 { // a flood of another kind
		events = append(events, Event{At: t0.Add(time.Duration(i+1) * time.Second), Kind: KindTrapRead})
	}
	if err := s.Add(t.Context(), events...); err != nil {
		t.Fatal(err)
	}
	n, err := s.Purge(t.Context(), t0)
	if err != nil || n != 8 {
		t.Fatalf("purged %d, %v, want 8", n, err)
	}
	got, err := readAll(t, s, time.Time{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, e := range got {
		ids = append(ids, e.ID)
	}
	if want := []int64{2, 10, 11, 12}; !reflect.DeepEqual(ids, want) {
		t.Errorf("kept %v, want %v", ids, want)
	}
	// Row IDs are not reused, or an old cell could be put back.
	if _, err := s.Purge(t.Context(), t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(t.Context(), Event{At: t0, Kind: KindTrapRead}); err != nil {
		t.Fatal(err)
	}
	if got, err := readAll(t, s, time.Time{}, 1); err != nil || got[0].ID != 13 {
		t.Errorf("ID after a purge: %+v, %v", got, err)
	}
}

func TestBounded(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 10*maxText)
	many := make([]string, 10*maxList)
	many[0] = long
	r := &Reader{Class: long, Chain: make([]Process, 10*maxList)}
	r.Chain[0] = Process{Name: long, Exe: long}
	d := Details{Tool: long, Fields: many, Reader: r}.bounded()
	if !d.Clipped || len(d.Tool) != maxText || len(d.Fields) != maxList || len(d.Fields[0]) != maxText ||
		len(d.Reader.Chain) != maxList || len(d.Reader.Chain[0].Exe) != maxText || len(d.Reader.Class) != maxText {
		t.Error("not bounded")
	}
	if len(r.Chain) != 10*maxList || len(many[0]) != len(long) {
		t.Error("the caller's data was changed")
	}
	if sample()[0].Details.bounded().Clipped {
		t.Error("a normal event is marked as clipped")
	}
}

// TestReader: reading works beside the daemon and changes nothing.
func TestReader(t *testing.T) {
	t.Parallel()
	dir := dataDir(t)
	if _, err := OpenReader(t.Context(), dir, key1); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no store: %v", err)
	}
	if _, err := os.Lstat(dir); err == nil {
		t.Error("reading created the directory")
	}
	s := openStore(t, dir, key1)
	if err := s.Add(t.Context(), sample()...); err != nil {
		t.Fatal(err)
	}
	read := func() {
		t.Helper()
		r, err := OpenReader(t.Context(), dir, key1)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		if got, err := readAll(t, r, time.Time{}, 10); err != nil || len(got) != 2 {
			t.Errorf("%d events, %v", len(got), err)
		}
		if err := r.Add(t.Context(), sample()...); err == nil {
			t.Error("a reader could write")
		}
	}
	read()
	if err := s.Add(t.Context(), Event{At: t0.Add(-time.Hour), Kind: KindTrapRead}); err != nil {
		t.Errorf("the writer after a reader: %v", err)
	}
	if _, err := s.Purge(t.Context(), t0); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	read()
	if _, err := OpenReader(t.Context(), dir, key2); !errors.Is(err, ErrUnreadable) {
		t.Errorf("other key: %v", err)
	}
	for version, want := range map[string]error{"0": ErrOutdated, "99": ErrNewer} {
		s = openStore(t, dir, key1)
		_, err := s.db.ExecContext(t.Context(), "PRAGMA user_version = "+version)
		if err := errors.Join(err, s.Close()); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenReader(t.Context(), dir, key1); !errors.Is(err, want) {
			t.Errorf("version %s: %v, want %v", version, err, want)
		}
		db, err := sql.Open("sqlite", filepath.Join(dir, FileName))
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.ExecContext(t.Context(), "PRAGMA user_version = 1")
		if err := errors.Join(err, db.Close()); err != nil {
			t.Fatal(err)
		}
	}
}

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

func runRecorder(t *testing.T, r *Recorder) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return stop
}

func count(events []Event) (byKind map[Kind]int, missed int) {
	byKind = map[Kind]int{}
	for _, e := range events {
		byKind[e.Kind]++
		if e.Kind == KindNotRecorded {
			missed += e.Details.Count
		}
	}
	return byKind, missed
}

// TestRecorder: every event is either stored or counted as missed, the queue
// is written at shutdown, and retention runs.
func TestRecorder(t *testing.T) {
	t.Parallel()
	s := openStore(t, dataDir(t), key1)
	if err := s.Add(t.Context(), Event{At: time.Now().Add(-48 * time.Hour), Kind: KindTamperInCall}); err != nil {
		t.Fatal(err)
	}
	r := NewRecorder(s, 24*time.Hour, slog.New(slog.DiscardHandler))
	const sent = queueSize + 500
	for range sent { // before Run: the queue overflows
		r.Record(Event{At: time.Now(), Kind: KindTrapRead})
	}
	r.Missed(7)
	runRecorder(t, r)()
	got, err := readAll(t, s, time.Time{}, 10*sent)
	if err != nil {
		t.Fatal(err)
	}
	kinds, missed := count(got)
	if kinds[KindTrapRead] != queueSize || missed != 500+7 {
		t.Errorf("%d stored, %d missed, want %d and 507", kinds[KindTrapRead], missed, queueSize)
	}
	if kinds[KindTamperInCall] != 0 {
		t.Error("an expired event was kept")
	}
	if !r.Healthy() {
		t.Error("not healthy")
	}
}

// TestRecorderFailure: a store that cannot be written is reported once, and
// the lost events are counted when it works again.
func TestRecorderFailure(t *testing.T) {
	t.Parallel()
	s := openStore(t, dataDir(t), key1)
	logs := &syncBuffer{}
	r := NewRecorder(s, time.Hour, slog.New(slog.NewTextHandler(logs, nil)))
	setReadOnly := func(on string) {
		t.Helper()
		if _, err := s.db.ExecContext(t.Context(), "PRAGMA query_only = "+on); err != nil {
			t.Fatal(err)
		}
	}
	e := Event{At: time.Now(), Kind: KindTrapRead}
	setReadOnly("ON")
	r.write(t.Context(), []Event{e, e})
	r.write(t.Context(), []Event{e})
	if r.Healthy() {
		t.Error("healthy while nothing can be written")
	}
	setReadOnly("OFF")
	r.write(t.Context(), []Event{e})
	if !r.Healthy() {
		t.Error("not healthy after a successful write")
	}
	got, err := readAll(t, s, time.Time{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if kinds, missed := count(got); kinds[KindTrapRead] != 1 || missed != 3 {
		t.Errorf("kinds %v, %d missed, want 1 stored and 3 missed", kinds, missed)
	}
	if n := strings.Count(logs.String(), "events are not recorded"); n != 1 {
		t.Errorf("the failure was logged %d times", n)
	}
}

// TestDefensive: the options that protect against a crafted file are on.
func TestDefensive(t *testing.T) {
	t.Parallel()
	s := openStore(t, dataDir(t), key1)
	for pragma, want := range map[string]string{
		"journal_mode": "wal", "secure_delete": "1", "trusted_schema": "0", "cell_size_check": "1", "busy_timeout": "2000", "synchronous": "1",
	} {
		var got sql.NullString
		if err := s.db.QueryRowContext(t.Context(), "PRAGMA "+pragma).Scan(&got); err != nil || got.String != want {
			t.Errorf("%s = %q (%v), want %q", pragma, got.String, err, want)
		}
	}
}

func FuzzOpenCell(f *testing.F) {
	s, err := newSealer(key1)
	if err != nil {
		f.Fatal(err)
	}
	good, err := s.seal([]byte("{}"), "p")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte{})
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, b []byte) {
		if plain, err := s.open(b, "p"); err == nil && string(plain) != "{}" { // each worker process seals its own seed
			t.Errorf("forged cell opened as %q", plain)
		}
	})
}
