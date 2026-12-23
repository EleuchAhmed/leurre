package traps

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/EleuchAhmed/leurre/internal/match"
)

var testCreated = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

func render(t *testing.T, key []byte, tr Trap) Content {
	t.Helper()
	c, err := Render(key, tr)
	if err != nil {
		t.Fatalf("Render(%s, %s) error = %v", tr.Kind, tr.Placement, err)
	}
	return c
}

// layouts are the expected first characters of each layout.
var layouts = map[string]*regexp.Regexp{
	"env":         regexp.MustCompile(`^(#[^\n]*\n)?([A-Z_]+=\S+\n)+$`),
	"credentials": regexp.MustCompile(`^\[\w+\]\naws_access_key_id = \S+\naws_secret_access_key = \S+\nregion = \S+\n$`),
	"npmrc":       regexp.MustCompile(`^registry=\S+\n//registry\.npmjs\.org/:_authToken=\S+\n([a-z-]+=\w+\n)?$`),
	"token":       regexp.MustCompile(`^\S+\n$`),
}

func layoutOf(name string) string {
	switch {
	case strings.HasSuffix(name, ".env"):
		return "env"
	case strings.Contains(name, "credentials"):
		return "credentials"
	case strings.HasPrefix(name, ".npmrc"):
		return "npmrc"
	}
	return "token"
}

// TestRenderEveryFile covers every kind with every file name it can get: the
// layout fits the name, every value of the trap is there and is matched by
// the daemon's fingerprints, and nothing else in the file matches.
func TestRenderEveryFile(t *testing.T) {
	t.Parallel()
	key := testKey(5)
	giveaway := regexp.MustCompile(`(?i)leurre|decoy|trap|honey|canary|fake|dummy|example|test`)
	for _, k := range Kinds {
		for _, name := range decoyFiles[k] {
			t.Run(string(k)+"/"+name, func(t *testing.T) {
				t.Parallel()
				for _, id := range ids(t, 50) {
					tr := Trap{ID: id, Kind: k, Placement: "/home/u/archive/" + name, Created: testCreated}
					c := render(t, key, tr)
					if !layouts[layoutOf(name)].Match(c.Data) {
						t.Fatalf("trap %s: unexpected layout", id)
					}
					mts, err := MatchTraps(key, id, k)
					if err != nil {
						t.Fatal(err)
					}
					set, err := match.NewSet(context.Background(), fixedKey(testKey(9)), mts)
					if err != nil {
						t.Fatal(err)
					}
					rest := string(c.Data)
					for _, m := range mts {
						if strings.Count(rest, m.Value) != 1 {
							t.Fatalf("trap %s: a value is not exactly once in its file", id)
						}
						rest = strings.Replace(rest, m.Value, "", 1)
					}
					if got := matched(t, set, string(c.Data)); len(got) != 1 || got[0] != id {
						t.Fatalf("trap %s: fingerprints found %v", id, got)
					}
					if got := matched(t, set, rest); len(got) != 0 {
						t.Fatalf("trap %s: text around the values matches", id)
					}
					if w := giveaway.FindString(rest); w != "" {
						t.Fatalf("trap %s: %q gives the trap away", id, w)
					}
					if age := testCreated.Sub(c.ModTime); age < 90*24*time.Hour || age > 730*24*time.Hour {
						t.Fatalf("trap %s: age %v", id, age)
					}
				}
			})
		}
	}
}

func TestRenderDeterministicAndVaried(t *testing.T) {
	t.Parallel()
	around := map[string]bool{}
	for _, id := range ids(t, 60) {
		tr := Trap{ID: id, Kind: KindStripe, Placement: "/h/archive/stripe.env", Created: testCreated}
		a, b := render(t, testKey(1), tr), render(t, testKey(1), tr)
		if !bytes.Equal(a.Data, b.Data) || !a.ModTime.Equal(b.ModTime) {
			t.Fatal("two reads of one trap differ")
		}
		if bytes.Equal(a.Data, render(t, testKey(2), tr).Data) {
			t.Fatal("content does not depend on the key")
		}
		v := gen(t, testKey(1), id, KindStripe)[0].Text
		around[strings.Replace(string(a.Data), v, "", 1)] = true
	}
	if len(around) < 5 {
		t.Errorf("only %d variants around 60 values: installations look alike", len(around))
	}
}

func TestRenderErrors(t *testing.T) {
	t.Parallel()
	id := ids(t, 1)[0]
	for name, tr := range map[string]Trap{
		"bad id":              {ID: "x", Kind: KindAWS, Placement: "/h/aws.env"},
		"unknown kind":        {ID: id, Kind: "nope", Placement: "/h/a.env"},
		"credentials not aws": {ID: id, Kind: KindNPM, Placement: "/h/aws-credentials"},
	} {
		if _, err := Render(testKey(1), tr); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := Render(nil, Trap{ID: id, Kind: KindAWS, Placement: "/h/aws.env"}); err == nil {
		t.Error("short key: no error")
	}
}

// TestContentNeverPrinted: no verb, logger or JSON encoder shows a value.
func TestContentNeverPrinted(t *testing.T) {
	t.Parallel()
	id := ids(t, 1)[0]
	c := render(t, testKey(1), Trap{ID: id, Kind: KindGitHub, Placement: "/h/gh-token", Created: testCreated})
	secret := gen(t, testKey(1), id, KindGitHub)[0].Text
	var out bytes.Buffer
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		fmt.Fprintf(&out, verb+" "+verb+"\n", c, &c)
	}
	slog.New(slog.NewTextHandler(&out, nil)).Info("m", "c", c)
	slog.New(slog.NewJSONHandler(&out, nil)).Info("m", "c", c, "p", &c)
	if b, err := json.Marshal(struct{ C Content }{c}); err == nil {
		out.Write(b)
		t.Error("content was serialized")
	}
	for _, form := range []string{secret, fmt.Sprintf("%x", secret), secret[4:20]} {
		if strings.Contains(out.String(), form) {
			t.Fatal("a trap value was printed")
		}
	}
}

func matched(t *testing.T, set *match.Set, text string) []match.TrapID {
	t.Helper()
	res, err := set.Match(context.Background(), []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return res.Traps
}
