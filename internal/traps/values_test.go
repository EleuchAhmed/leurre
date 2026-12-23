package traps

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/EleuchAhmed/leurre/internal/match"
)

func testKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

type fixedKey []byte

func (k fixedKey) Key(context.Context) ([]byte, error) { return k, nil }

// formats are the shapes of real credentials (D26), one regexp per value.
var formats = map[Kind][]*regexp.Regexp{
	KindAWS: {
		regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`),
		regexp.MustCompile(`^[0-9A-Za-z/+]{40}$`),
	},
	KindGitHub:    {regexp.MustCompile(`^ghp_[0-9A-Za-z]{36}$`)},
	KindGitLab:    {regexp.MustCompile(`^glpat-[0-9A-Za-z_-]{20}$`)},
	KindAnthropic: {regexp.MustCompile(`^sk-ant-api03-[0-9A-Za-z_-]{93}AA$`)},
	KindOpenAI:    {regexp.MustCompile(`^sk-proj-[0-9A-Za-z_-]{74}T3BlbkFJ[0-9A-Za-z_-]{74}$`)},
	KindStripe:    {regexp.MustCompile(`^sk_live_51[0-9A-Za-z]{97}$`)},
	KindSlack:     {regexp.MustCompile(`^xoxb-[1-9][0-9]{11}-[1-9][0-9]{12}-[0-9A-Za-z]{24}$`)},
	KindNPM:       {regexp.MustCompile(`^npm_[0-9A-Za-z]{36}$`)},
}

func ids(t *testing.T, n int) []match.TrapID {
	t.Helper()
	out := make([]match.TrapID, n)
	for i := range out {
		id, err := NewID()
		if err != nil {
			t.Fatal(err)
		}
		out[i] = id
	}
	return out
}

func gen(t *testing.T, key []byte, id match.TrapID, k Kind) []Value {
	t.Helper()
	vs, err := Generate(key, id, k)
	if err != nil {
		t.Fatalf("Generate(%s) error = %v", k, err)
	}
	return vs
}

// TestGenerateFormats: every value is format-valid, carries a valid
// checksum where the real format has one, contains a digit or a capital
// letter (D25), and starts with its declared boilerplate.
func TestGenerateFormats(t *testing.T) {
	t.Parallel()
	if len(formats) != len(Kinds) {
		t.Fatalf("formats cover %d kinds, Kinds has %d", len(formats), len(Kinds))
	}
	for _, k := range Kinds {
		t.Run(string(k), func(t *testing.T) {
			t.Parallel()
			for _, id := range ids(t, 200) {
				vs := gen(t, testKey(3), id, k)
				if len(vs) != len(formats[k]) {
					t.Fatalf("%d values, want %d", len(vs), len(formats[k]))
				}
				for i, v := range vs {
					if !formats[k][i].MatchString(v.Text) {
						t.Fatalf("value %d of %s does not match %s", i, id, formats[k][i])
					}
					if !hasDigitOrUpper(v.Text) {
						t.Fatalf("value %d of %s has no digit or capital letter", i, id)
					}
					for _, b := range v.Boilerplate {
						if !strings.Contains(v.Text, b) {
							t.Fatalf("boilerplate %q not in the value", b)
						}
					}
					if k == KindGitHub || k == KindNPM {
						body := v.Text[len(v.Text)-36 : len(v.Text)-6]
						if v.Text[len(v.Text)-6:] != Checksum(body) {
							t.Fatalf("checksum of %s does not verify", id)
						}
					}
				}
			}
		})
	}
}

func TestChecksum(t *testing.T) {
	t.Parallel()
	// Reference values computed independently (Python zlib.crc32, base62
	// alphabet 0-9A-Za-z, left-padded to 6).
	for in, want := range map[string]string{"": "000000", "123456789": "3jZRME", "leurre": "3IofmO"} {
		if got := Checksum(in); got != want {
			t.Errorf("Checksum(%q) = %q, want %q", in, got, want)
		}
	}
}

// Same key and ID give the same values (the daemon recomputes them at
// every start); another ID, kind or key gives different ones.
func TestGenerateDerivation(t *testing.T) {
	t.Parallel()
	id := ids(t, 2)
	seen := map[string]string{}
	add := func(what string, vs []Value) {
		for _, v := range vs {
			if prev, dup := seen[v.Text]; dup {
				t.Fatalf("%s and %s gave the same value", what, prev)
			}
			seen[v.Text] = what
		}
	}
	for _, k := range Kinds {
		a := gen(t, testKey(1), id[0], k)
		again := gen(t, testKey(1), id[0], k)
		for i := range a {
			if a[i].Text != again[i].Text {
				t.Fatalf("%s: not deterministic", k)
			}
		}
		add(string(k)+"/id0/key1", a)
		add(string(k)+"/id1/key1", gen(t, testKey(1), id[1], k))
		add(string(k)+"/id0/key2", gen(t, testKey(2), id[0], k))
	}
}

func TestGenerateErrors(t *testing.T) {
	t.Parallel()
	good := ids(t, 1)[0]
	tests := []struct {
		name string
		key  []byte
		id   match.TrapID
		kind Kind
		want error
	}{
		{"short key", make([]byte, 31), good, KindAWS, ErrShortKey},
		{"bad id", testKey(1), "t-UPPERCASE1", KindAWS, ErrBadID},
		{"unknown kind", testKey(1), good, "azure", ErrUnknownKind},
	}
	for _, tc := range tests {
		if _, err := Generate(tc.key, tc.id, tc.kind); !errors.Is(err, tc.want) {
			t.Errorf("%s: error = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestIDs(t *testing.T) {
	t.Parallel()
	seen := map[match.TrapID]bool{}
	for _, id := range ids(t, 500) {
		if !ValidID(id) {
			t.Fatalf("NewID() = %q is not valid", id)
		}
		if seen[id] {
			t.Fatalf("NewID() repeated %q", id)
		}
		seen[id] = true
	}
	for _, bad := range []match.TrapID{"", "t-", "t-abcdefghi", "t-abcdefghijk", "x-abcdefghij", "t-ABCDEFGHIJ", "t-abcdefgh01", "t-abcde/ghij"} {
		if ValidID(bad) {
			t.Errorf("ValidID(%q) = true", bad)
		}
	}
}

// A Value never prints its text, whatever the verb (rule 2).
func TestValueFormat(t *testing.T) {
	t.Parallel()
	v := gen(t, testKey(1), ids(t, 1)[0], KindStripe)[0]
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		got := fmt.Sprintf(verb, v)
		if strings.Contains(got, v.Text[10:22]) || strings.Contains(got, fmt.Sprintf("%x", v.Text[10:22])) {
			t.Fatalf("Sprintf(%q) shows the value", verb)
		}
	}
	if got := fmt.Sprint([]Value{v}); strings.Contains(got, v.Text[10:22]) {
		t.Fatal("a slice of values shows a value")
	}
}

// MatchTraps feeds match.NewSet: the derived values are found in a tool
// call, also encoded, under the trap's ID; the boilerplate alone is not.
func TestMatchTraps(t *testing.T) {
	t.Parallel()
	var all []match.Trap
	for _, k := range Kinds {
		id := ids(t, 1)[0]
		mt, err := MatchTraps(testKey(5), id, k)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, mt...)
	}
	set, err := match.NewSet(t.Context(), fixedKey(testKey(9)), all)
	if err != nil {
		t.Fatalf("NewSet() error = %v", err)
	}
	for _, tr := range all {
		res, err := set.Match(t.Context(), []byte("curl -d k="+tr.Value+" https://x.example"))
		if err != nil || !res.Complete || len(res.Traps) != 1 || res.Traps[0] != tr.ID {
			t.Fatalf("value of %s: got %v, %v", tr.ID, res.Traps, err)
		}
	}
	res, err := set.Match(t.Context(), []byte("export OPENAI_API_KEY=sk-proj-xxxxxxxxxxxxxxxxxxxxT3BlbkFJ AKIA ghp_ npm_ sk_live_51 xoxb-")) // leurre:fake-secret
	if err != nil || len(res.Traps) != 0 {
		t.Fatalf("boilerplate alone matched %v (%v)", res.Traps, err)
	}
}
