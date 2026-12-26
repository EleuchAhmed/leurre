// Package store keeps Leurre's history in an encrypted SQLite database (D8,
// D31). The daemon owns it; the hook never opens it.
//
// It never receives a secret, a trap value or the content of a call or a
// response. What it does hold, such as which trap was hit and by which
// program, is encrypted, because it helps an attacker (L2, A9).
package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/sys/unix"
	"modernc.org/sqlite"

	"github.com/EleuchAhmed/leurre/internal/keys"
)

const (
	// FileName is the database's name in Leurre's data directory.
	FileName = "store.db"
	// asidePrefix marks a database that could not be read and was replaced.
	asidePrefix = "unreadable-"

	keyCheckName = "key_check"

	// DefaultRetention is how long events are kept.
	DefaultRetention = 90 * 24 * time.Hour
	// maxPerKind bounds each kind on its own, so that flooding one kind does
	// not push out the others.
	maxPerKind = 5000
)

// SQLite's primary result codes for a damaged file.
const (
	sqliteCorrupt = 11
	sqliteNotADB  = 26
)

// Errors.
var (
	// ErrUnreadable: the database is damaged, or encrypted with another key.
	ErrUnreadable = errors.New("the store cannot be read")
	// ErrNewer: written by a later version of Leurre.
	ErrNewer = errors.New("the store was written by a newer version of Leurre")
	// ErrUnsafe: not a private regular file of this user.
	ErrUnsafe = errors.New("the store file is unsafe")
	// ErrOutdated: the daemon that owns the store has not upgraded it yet.
	ErrOutdated = errors.New("the store was written by an older version of Leurre; restart the daemon")
	// ErrRow: one encrypted cell does not open; it was changed or moved.
	ErrRow = errors.New("encrypted cell does not open")
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Store is an open database.
type Store struct {
	db      *sql.DB
	sealer  sealer
	perKind int
}

// Open opens the store in dir, creating it if needed. key is the store
// subkey of the master key.
func Open(ctx context.Context, dir string, key []byte) (*Store, error) {
	list, err := migrations(migrationFiles)
	if err != nil {
		return nil, err
	}
	return open(ctx, dir, key, list)
}

// OpenOrReplace is Open, except that a database that cannot be read is set
// aside (replacing the one set aside before) and a new one started. Its
// content is lost without its key, so replaced must be shown to the user.
func OpenOrReplace(ctx context.Context, dir string, key []byte) (s *Store, replaced bool, err error) {
	s, err = Open(ctx, dir, key)
	if !errors.Is(err, ErrUnreadable) {
		return s, false, err
	}
	// The log first: left behind, it would be replayed into the new database.
	for _, suffix := range []string{"-wal", "-shm", ""} {
		from, to := filepath.Join(dir, FileName+suffix), filepath.Join(dir, asidePrefix+FileName+suffix)
		if err := os.Remove(to); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, false, fmt.Errorf("set the unreadable store aside: %w", err)
		}
		if err := os.Rename(from, to); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, false, fmt.Errorf("set the unreadable store aside: %w", err)
		}
	}
	s, err = Open(ctx, dir, key)
	return s, err == nil, err
}

// OpenReader opens an existing store to read it, also while the daemon
// writes. It never creates, upgrades or changes one. Without a store the
// error is fs.ErrNotExist.
func OpenReader(ctx context.Context, dir string, key []byte) (*Store, error) {
	list, err := migrations(migrationFiles)
	if err != nil {
		return nil, err
	}
	sl, err := newSealer(key)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, FileName)
	if err := checkFiles(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn(path)+"&_query_only=1")
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, sealer: sl, perKind: maxPerKind}
	if err := s.checkReader(ctx, len(list)); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return s, nil
}

func (s *Store) checkReader(ctx context.Context, known int) error {
	var have int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&have); err != nil {
		return damaged("store version", err)
	}
	switch {
	case have > known:
		return ErrNewer
	case have < known:
		return ErrOutdated
	}
	found, err := s.hasKey(ctx)
	if err == nil && !found {
		err = fmt.Errorf("%w: its key check is missing", ErrUnreadable)
	}
	return err
}

func open(ctx context.Context, dir string, key []byte, list []string) (*Store, error) {
	sl, err := newSealer(key)
	if err != nil {
		return nil, err
	}
	if err := keys.EnsureDir(dir); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	path := filepath.Join(dir, FileName)
	if err := prepareFile(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	// One connection: the daemon is the only writer, and settings such as
	// secure_delete belong to a connection.
	db.SetMaxOpenConns(1)
	s := &Store{db: db, sealer: sl, perKind: maxPerKind}
	if err := s.init(ctx, list); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return s, nil
}

// dsn is a file: URI, so that no character of the path is read as an option.
func dsn(path string) string {
	q := url.Values{
		"_defensive":    {"1"}, // the file could have been crafted
		"_dqs":          {"0"},
		"_busy_timeout": {"2000"},
		"_pragma": {
			"trusted_schema(0)",
			"cell_size_check(1)",
			"secure_delete(1)", // expired rows are overwritten
			"journal_mode(WAL)",
			"synchronous(NORMAL)",
			"journal_size_limit(4194304)",
		},
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}
	return u.String()
}

// prepareFile creates the database 0600 before SQLite opens it (SQLite would
// use 0644), and gives the -wal and -shm files that mode too. Existing files
// must be private regular files of ours.
func prepareFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600) //nolint:gosec // Leurre's own data directory
	if err == nil {
		return f.Close() //nolint:wrapcheck // nothing was written
	}
	if !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("create store: %w", err)
	}
	return checkFiles(path)
}

func checkFiles(path string) error {
	for _, suffix := range []string{"", "-wal", "-shm"} {
		var st unix.Stat_t
		err := unix.Lstat(path+suffix, &st)
		if suffix != "" && errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return fmt.Errorf("stat store: %w", err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Getuid()) || st.Mode&0o077 != 0 { //nolint:gosec // uids fit in uint32
			return fmt.Errorf("%w: %s must be a regular file of yours with mode 0600", ErrUnsafe, FileName+suffix)
		}
	}
	return nil
}

func (s *Store) init(ctx context.Context, list []string) error {
	var result string
	if err := s.db.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&result); err != nil {
		return damaged("check store", err)
	}
	if result != "ok" {
		return fmt.Errorf("%w: it is damaged", ErrUnreadable)
	}
	if err := migrate(ctx, s.db, list); err != nil {
		return err
	}
	return s.checkKey(ctx)
}

// damaged wraps err, as ErrUnreadable when SQLite says the file is broken.
func damaged(doing string, err error) error {
	var se *sqlite.Error
	if errors.As(err, &se) && (se.Code()&0xff == sqliteCorrupt || se.Code()&0xff == sqliteNotADB) {
		return fmt.Errorf("%s: %w: %w", doing, ErrUnreadable, err)
	}
	return fmt.Errorf("%s: %w", doing, err)
}

// migrations returns the embedded scripts in order. Script n brings the
// schema from version n-1 to n.
func migrations(files fs.FS) ([]string, error) {
	names, err := fs.Glob(files, "migrations/*.sql")
	if err != nil {
		return nil, fmt.Errorf("migrations: %w", err)
	}
	slices.Sort(names)
	list := make([]string, 0, len(names))
	for i, name := range names {
		if want := fmt.Sprintf("%04d_", i+1); filepath.Base(name)[:min(5, len(filepath.Base(name)))] != want {
			return nil, fmt.Errorf("migrations: %s is out of sequence, want %s*", name, want)
		}
		b, err := fs.ReadFile(files, name)
		if err != nil {
			return nil, fmt.Errorf("migrations: %w", err)
		}
		list = append(list, string(b))
	}
	return list, nil
}

// migrate applies the missing scripts, each in its own transaction with its
// version number, so an interrupted upgrade continues where it stopped.
func migrate(ctx context.Context, db *sql.DB, list []string) error {
	var have int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&have); err != nil {
		return damaged("store version", err)
	}
	if have > len(list) {
		return fmt.Errorf("%w (schema %d, this version knows %d)", ErrNewer, have, len(list))
	}
	if have < 0 {
		return fmt.Errorf("%w: invalid schema version", ErrUnreadable)
	}
	for v := have + 1; v <= len(list); v++ {
		err := inTx(ctx, db, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, list[v-1]); err != nil {
				return err //nolint:wrapcheck // wrapped below
			}
			_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", v))
			return err //nolint:wrapcheck // wrapped below
		})
		if err != nil {
			return damaged(fmt.Sprintf("migrate store to schema %d", v), err)
		}
	}
	return nil
}

func inTx(ctx context.Context, db *sql.DB, f func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	if err := f(tx); err != nil {
		_ = tx.Rollback() // the first error is the useful one
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// checkKey tells a changed master key at once, not at the first read. The
// check value is written only while the store is empty.
func (s *Store) checkKey(ctx context.Context) error {
	if found, err := s.hasKey(ctx); found || err != nil {
		return err
	}
	var used bool
	if err := s.db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM events)").Scan(&used); err != nil {
		return damaged("store key check", err)
	}
	if used {
		return fmt.Errorf("%w: its key check is missing", ErrUnreadable)
	}
	sealed, err := s.sealer.seal([]byte(keyCheckName), metaPlace(keyCheckName))
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "INSERT INTO meta (name, value) VALUES (?, ?)", keyCheckName, sealed); err != nil {
		return damaged("store key check", err)
	}
	return nil
}

// hasKey reports whether the check value exists; one that does not open is
// an error.
func (s *Store) hasKey(ctx context.Context) (bool, error) {
	var sealed []byte
	err := s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE name = ?", keyCheckName).Scan(&sealed)
	switch {
	case err == nil:
		if _, err := s.sealer.open(sealed, metaPlace(keyCheckName)); err != nil {
			return false, fmt.Errorf("%w: it was encrypted with another key", ErrUnreadable)
		}
		return true, nil
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	}
	return false, damaged("store key check", err)
}

// Close closes the database and folds its log into it.
func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("close store: %w", err)
	}
	return nil
}

// Add stores events, all or none.
func (s *Store) Add(ctx context.Context, events ...Event) error {
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		for _, e := range events {
			if err := s.add(ctx, tx, e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return damaged("store events", err)
	}
	return nil
}

func (s *Store) add(ctx context.Context, tx *sql.Tx, e Event) error {
	if !e.Kind.known() {
		return errKind
	}
	plain, err := json.Marshal(e.Details.bounded())
	if err != nil {
		return fmt.Errorf("encode event: %w", err)
	}
	at := e.At.UnixMilli()
	// The row ID is part of the associated data, so it must exist first.
	var id int64
	err = tx.QueryRowContext(ctx, "INSERT INTO events (at, kind, details) VALUES (?, ?, x'') RETURNING id", at, string(e.Kind)).Scan(&id)
	if err != nil {
		return err //nolint:wrapcheck // wrapped by Add
	}
	sealed, err := s.sealer.seal(plain, eventPlace(id, at, e.Kind))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE events SET details = ? WHERE id = ?", sealed, id)
	return err //nolint:wrapcheck // wrapped by Add
}

// Events returns the events since the given time, oldest first, at most
// limit of them (the most recent ones). Rows that do not open are left out
// and named in bad (ErrRow).
func (s *Store) Events(ctx context.Context, since time.Time, limit int) (events []Event, bad []error, err error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, at, kind, details FROM events WHERE at >= ? ORDER BY at DESC, id DESC LIMIT ?", since.UnixMilli(), max(limit, 0))
	if err != nil {
		return nil, nil, damaged("read events", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			e      Event
			at     int64
			kind   string
			sealed []byte
		)
		if err := rows.Scan(&e.ID, &at, &kind, &sealed); err != nil {
			return nil, nil, damaged("read events", err)
		}
		e.At, e.Kind = time.UnixMilli(at).UTC(), Kind(kind)
		plain, err := s.sealer.open(sealed, eventPlace(e.ID, at, e.Kind))
		if err == nil {
			err = json.Unmarshal(plain, &e.Details)
		}
		if err != nil {
			bad = append(bad, fmt.Errorf("%w: table events, column details, row %d", ErrRow, e.ID))
			continue
		}
		events = append(events, e)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, damaged("read events", err)
	}
	slices.Reverse(events)
	return events, bad, nil
}

// SaveState keeps a small encrypted value of the daemon under name.
func (s *Store) SaveState(ctx context.Context, name string, value []byte) error {
	sealed, err := s.sealer.seal(value, metaPlace(name))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "INSERT INTO meta (name, value) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value", name, sealed)
	if err != nil {
		return damaged("save state", err)
	}
	return nil
}

// LoadState returns the value saved under name, nil if there is none. One
// that does not open is an ErrRow.
func (s *Store) LoadState(ctx context.Context, name string) ([]byte, error) {
	var sealed []byte
	err := s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE name = ?", name).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, damaged("load state", err)
	}
	value, err := s.sealer.open(sealed, metaPlace(name))
	if err != nil {
		return nil, fmt.Errorf("%w: table meta, column value, row %s", ErrRow, name)
	}
	return value, nil
}

// DeleteState forgets the value saved under name.
func (s *Store) DeleteState(ctx context.Context, name string) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM meta WHERE name = ?", name); err != nil {
		return damaged("delete state", err)
	}
	return nil
}

// Purge deletes the events before the given time, and the oldest ones of
// each kind over the limit. It returns how many were deleted.
func (s *Store) Purge(ctx context.Context, before time.Time) (int64, error) {
	var n int64
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		for _, q := range []struct {
			sql string
			arg int64
		}{
			{"DELETE FROM events WHERE at < ?", before.UnixMilli()},
			{`DELETE FROM events WHERE id IN (
				SELECT id FROM (SELECT id, row_number() OVER (PARTITION BY kind ORDER BY id DESC) AS n FROM events) WHERE n > ?)`, int64(s.perKind)},
		} {
			res, err := tx.ExecContext(ctx, q.sql, q.arg)
			if err != nil {
				return err //nolint:wrapcheck // wrapped below
			}
			deleted, err := res.RowsAffected()
			if err != nil {
				return err //nolint:wrapcheck // wrapped below
			}
			n += deleted
		}
		return nil
	})
	if err != nil {
		return 0, damaged("purge events", err)
	}
	return n, nil
}
