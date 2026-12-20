// Package match finds trap values in text, in clear, encoded or as fragments,
// without keeping any trap value in plaintext (D5, D23).
package match

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"slices"
	"sync"
)

// WindowSize is the length of the shortest fragment that is recognized (D5).
const WindowSize = 12

// minKeySize is the output size of SHA-256, the minimum recommended for HMAC.
const minKeySize = sha256.Size

// ctxCheckInterval is how many bytes are scanned between two checks of the context.
const ctxCheckInterval = 4 << 10

var (
	// ErrShortKey means that the HMAC key is too short to be safe.
	ErrShortKey = errors.New("HMAC key is too short")
	// ErrNoWindow means that a trap value has no window to recognize it by.
	ErrNoWindow = errors.New("trap value has no usable 12-character window")
	// ErrNoID means that a trap has no identifier.
	ErrNoID = errors.New("trap has no identifier")
)

// TrapID identifies a trap. It is safe to log, store and report.
type TrapID string

// Trap is a trap value to recognize. Its formatted and serialized forms never
// contain the value (rule 2).
type Trap struct {
	ID    TrapID `json:"id"`
	Value string `json:"-"`
	// Boilerplate lists the parts of Value that real credentials share, such
	// as a vendor prefix or a PEM header. Windows that lie entirely inside one
	// of them are not registered: they would match real, untrapped secrets.
	Boilerplate []string `json:"-"`
}

// Format implements fmt.Formatter for every verb, so %+v and %#v are safe too.
func (t Trap) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "Trap("+string(t.ID)+")")
}

// LogValue implements slog.LogValuer.
func (t Trap) LogValue() slog.Value { return slog.StringValue("Trap(" + string(t.ID) + ")") }

// KeySource provides the HMAC key. In production it is the system keyring.
type KeySource interface {
	Key(ctx context.Context) ([]byte, error)
}

// Result is the outcome of a search.
type Result struct {
	// Traps lists the identifiers of the traps found, sorted, without duplicates.
	Traps []TrapID
	// Complete is false if the input was too deeply or densely encoded to be
	// fully decoded within the size budget. An empty Traps then proves nothing,
	// and the caller must not treat the input as clean.
	Complete bool
}

type fingerprint [sha256.Size]byte

// Set holds the fingerprints of the trap values. It is immutable and safe for
// concurrent use.
type Set struct {
	traps   map[fingerprint][]TrapID
	hashers sync.Pool
}

// NewSet fingerprints the traps. It keeps no reference to their values.
func NewSet(ctx context.Context, keys KeySource, traps []Trap) (*Set, error) {
	key, err := keys.Key(ctx)
	if err != nil {
		return nil, fmt.Errorf("get HMAC key: %w", err)
	}
	if len(key) < minKeySize {
		return nil, fmt.Errorf("%w: %d bytes, want at least %d", ErrShortKey, len(key), minKeySize)
	}
	key = slices.Clone(key)
	s := &Set{traps: make(map[fingerprint][]TrapID)}
	s.hashers.New = func() any { return &hasher{mac: hmac.New(sha256.New, key)} }

	for i, t := range traps {
		if t.ID == "" {
			return nil, fmt.Errorf("trap %d: %w", i, ErrNoID)
		}
		if !s.add(t) {
			return nil, fmt.Errorf("trap %s: %w", t.ID, ErrNoWindow)
		}
	}
	return s, nil
}

// add registers the windows of t and reports whether there was at least one.
func (s *Set) add(t Trap) bool {
	h := s.hasher()
	defer s.hashers.Put(h)

	value := []byte(t.Value)
	shared := make([]bool, len(value)) // shared[i]: the window starting at i is boilerplate
	for _, b := range t.Boilerplate {
		for i := 0; b != "" && i+len(b) <= len(value); i++ {
			if t.Value[i:i+len(b)] == b {
				for j := i; j+WindowSize <= i+len(b); j++ {
					shared[j] = true
				}
			}
		}
	}

	found := false
	eachWindow(value, func(start int) bool {
		if shared[start] {
			return true
		}
		found = true
		window := value[start : start+WindowSize]
		// Both directions: see normalize.
		for _, w := range [][]byte{window, reverse(window)} {
			fp := h.sum(w)
			if !slices.Contains(s.traps[fp], t.ID) {
				s.traps[fp] = append(s.traps[fp], t.ID)
			}
		}
		return true
	})
	return found
}

// Match returns the traps whose value, or a fragment of at least WindowSize
// characters of it, appears in input: in clear, reversed, or encoded in base64,
// hexadecimal or URL encoding, up to a few levels deep. Its cost is linear in
// the size of input. The only possible error is the one of ctx.
func (s *Set) Match(ctx context.Context, input []byte) (Result, error) {
	h := s.hasher()
	defer s.hashers.Put(h)

	var res Result
	var err error
	scanned := 0
	res.Complete = normalize(input, func(v []byte) bool {
		if err = ctx.Err(); err != nil {
			return false
		}
		eachWindow(v, func(start int) bool {
			if scanned++; scanned%ctxCheckInterval == 0 {
				if err = ctx.Err(); err != nil {
					return false
				}
			}
			for _, id := range s.traps[h.sum(v[start:start+WindowSize])] {
				if !slices.Contains(res.Traps, id) {
					res.Traps = append(res.Traps, id)
				}
			}
			return true
		})
		return err == nil
	})
	if err != nil {
		return Result{}, fmt.Errorf("match: %w", err)
	}
	slices.Sort(res.Traps)
	return res, nil
}

// eachWindow calls f with the start of every window made only of visible ASCII
// characters. Credentials contain nothing else, and skipping the others avoids
// hashing most of ordinary text and of wrongly decoded data.
func eachWindow(data []byte, f func(start int) bool) {
	run := 0
	for i, c := range data {
		if c <= ' ' || c > '~' {
			run = 0
			continue
		}
		if run++; run >= WindowSize && !f(i+1-WindowSize) {
			return
		}
	}
}

// hasher computes fingerprints without allocating.
type hasher struct {
	mac hash.Hash
	buf fingerprint
}

func (s *Set) hasher() *hasher { return s.hashers.Get().(*hasher) } //nolint:errcheck,forcetypeassert // the pool only holds *hasher

func (h *hasher) sum(window []byte) fingerprint {
	h.mac.Reset()
	h.mac.Write(window) //nolint:errcheck // hash.Hash never returns an error
	h.mac.Sum(h.buf[:0])
	return h.buf
}
