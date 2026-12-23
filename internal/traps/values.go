// Package traps creates trap values, their registry and their placements
// (D5, D26). Trap values are derived from a key and the trap ID, and never
// stored: the registry holds IDs, kinds and placements only (rule 2).
package traps

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"slices"
	"strings"

	"github.com/EleuchAhmed/leurre/internal/match"
)

// Kind is a trap value format.
type Kind string

// Kinds (v0, D26).
const (
	KindAWS       Kind = "aws"
	KindGitHub    Kind = "github"
	KindGitLab    Kind = "gitlab"
	KindAnthropic Kind = "anthropic"
	KindOpenAI    Kind = "openai"
	KindStripe    Kind = "stripe"
	KindSlack     Kind = "slack"
	KindNPM       Kind = "npm"
)

// Kinds lists every kind, in a fixed order.
var Kinds = []Kind{KindAWS, KindGitHub, KindGitLab, KindAnthropic, KindOpenAI, KindStripe, KindSlack, KindNPM}

// Known reports whether k is a supported kind.
func (k Kind) Known() bool { return slices.Contains(Kinds, k) }

// Errors.
var (
	ErrUnknownKind = errors.New("unknown trap kind")
	ErrBadID       = errors.New("malformed trap ID")
	ErrShortKey    = errors.New("trap-value key too short")
)

const (
	base62   = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	base32Up = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	urlSafe  = base62 + "_-"
	awsSec   = base62 + "/+"
	digits   = "0123456789"
	idLen    = 10
	// maxDraws bounds redraws of a value without a digit or capital letter;
	// with these alphabets one redraw is already very unlikely.
	maxDraws = 8
)

// Value is one derived trap value. Formatting it never shows the text.
type Value struct {
	Text        string
	Boilerplate []string // vendor prefixes shared by real credentials (D23)
}

// Format implements fmt.Formatter for every verb (rule 2).
func (v Value) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "traps.Value(redacted)") }

// NewID returns a fresh random trap ID: "t-" and 10 lowercase base32
// characters.
func NewID() (match.TrapID, error) {
	b := make([]byte, 7)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("trap ID: %w", err)
	}
	s := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
	return match.TrapID("t-" + s[:idLen]), nil
}

// ValidID reports whether id has the NewID shape.
func ValidID(id match.TrapID) bool {
	s, ok := strings.CutPrefix(string(id), "t-")
	if !ok || len(s) != idLen {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz234567", c) {
			return false
		}
	}
	return true
}

// Generate derives the values of the trap id of the given kind from key
// (the trap-value subkey, D26). The same inputs always give the same values.
func Generate(key []byte, id match.TrapID, kind Kind) ([]Value, error) {
	if len(key) < 32 {
		return nil, ErrShortKey
	}
	if !ValidID(id) {
		return nil, ErrBadID
	}
	if !kind.Known() {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKind, kind)
	}
	for attempt := range maxDraws {
		info := fmt.Sprintf("trap/%s/%s/%d", kind, id, attempt)
		stream, err := hkdf.Expand(sha256.New, key, info, 1024)
		if err != nil {
			return nil, fmt.Errorf("derive trap value: %w", err)
		}
		d := &drawer{buf: stream}
		values := build(kind, d)
		if d.exhausted {
			continue
		}
		ok := true
		for _, v := range values {
			ok = ok && hasDigitOrUpper(v.Text)
		}
		if ok {
			return values, nil
		}
	}
	return nil, fmt.Errorf("trap %s: no suitable value after %d draws", id, maxDraws)
}

// build formats the values of one kind from the random stream.
func build(kind Kind, d *drawer) []Value {
	switch kind {
	case KindAWS:
		return []Value{
			{Text: "AKIA" + d.draw(base32Up, 16), Boilerplate: []string{"AKIA"}},
			{Text: d.draw(awsSec, 40)},
		}
	case KindGitHub:
		return []Value{{Text: withChecksum("ghp_", d.draw(base62, 30)), Boilerplate: []string{"ghp_"}}}
	case KindGitLab:
		return []Value{{Text: "glpat-" + d.draw(urlSafe, 20), Boilerplate: []string{"glpat-"}}}
	case KindAnthropic:
		return []Value{{Text: "sk-ant-api03-" + d.draw(urlSafe, 93) + "AA", Boilerplate: []string{"sk-ant-api03-"}}}
	case KindOpenAI:
		return []Value{{
			Text:        "sk-proj-" + d.draw(urlSafe, 74) + "T3BlbkFJ" + d.draw(urlSafe, 74),
			Boilerplate: []string{"sk-proj-", "T3BlbkFJ"},
		}}
	case KindStripe:
		return []Value{{Text: "sk_live_51" + d.draw(base62, 97), Boilerplate: []string{"sk_live_51"}}}
	case KindSlack:
		return []Value{{
			Text:        "xoxb-" + d.draw("123456789", 1) + d.draw(digits, 11) + "-" + d.draw("123456789", 1) + d.draw(digits, 12) + "-" + d.draw(base62, 24),
			Boilerplate: []string{"xoxb-"},
		}}
	default: // KindNPM
		return []Value{{Text: withChecksum("npm_", d.draw(base62, 30)), Boilerplate: []string{"npm_"}}}
	}
}

// withChecksum appends the 6-character base62 CRC32 of body, as in GitHub
// and npm tokens (checksum over the random body only, D26).
func withChecksum(prefix, body string) string {
	return prefix + body + Checksum(body)
}

// Checksum is the base62 encoding of CRC32(body), left-padded with "0" to 6
// characters.
func Checksum(body string) string {
	n := crc32.ChecksumIEEE([]byte(body))
	out := make([]byte, 6)
	for i := 5; i >= 0; i-- {
		out[i] = base62[n%62]
		n /= 62
	}
	return string(out)
}

// drawer turns a random byte stream into characters by rejection sampling,
// so every character of an alphabet is equally likely.
type drawer struct {
	buf       []byte
	exhausted bool
}

func (d *drawer) draw(alphabet string, n int) string {
	limit := 256 - 256%len(alphabet)
	var b strings.Builder
	for b.Len() < n {
		if len(d.buf) == 0 {
			d.exhausted = true
			return strings.Repeat("A", n)
		}
		c := int(d.buf[0])
		d.buf = d.buf[1:]
		if c < limit {
			b.WriteByte(alphabet[c%len(alphabet)])
		}
	}
	return b.String()
}

func hasDigitOrUpper(s string) bool {
	return strings.ContainsAny(s, digits+"ABCDEFGHIJKLMNOPQRSTUVWXYZ")
}

// MatchTraps returns the values of a trap as match.Trap entries, all with
// the trap's ID.
func MatchTraps(key []byte, id match.TrapID, kind Kind) ([]match.Trap, error) {
	values, err := Generate(key, id, kind)
	if err != nil {
		return nil, err
	}
	out := make([]match.Trap, 0, len(values))
	for _, v := range values {
		out = append(out, match.Trap{ID: id, Value: v.Text, Boilerplate: v.Boilerplate})
	}
	return out, nil
}
