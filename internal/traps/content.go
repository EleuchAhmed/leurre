package traps

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"
)

// Content is what a trap file serves. It holds trap values in plaintext, so
// it is rendered on demand, never stored, and never formatted (rule 2).
type Content struct {
	Data    []byte
	ModTime time.Time // believable: well before the trap was created
}

// Format implements fmt.Formatter for every verb (rule 2).
func (c Content) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "traps.Content(redacted)") }

// MarshalJSON refuses, so that no JSON log or report can carry a value.
func (c Content) MarshalJSON() ([]byte, error) {
	return nil, errors.New("trap content cannot be serialized")
}

// Details around the values. They carry no secret, and they are picked per
// trap so that the files of two installations differ (A9).
var (
	envNames   = []string{"production", "staging", "prod", "development"}
	awsRegions = []string{"us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "eu-west-3"}
	awsProfile = []string{"default", "prod", "backup", "deploy", "terraform"}
	projects   = []string{"billing-api", "web-app", "data-sync", "internal-tools", "mobile-backend", "reporting"}
	envNotes   = []string{"", "", "# old server, keep until migration is done\n", "# copied from the old laptop\n", "# do not commit\n"}
	ports      = []string{"3000", "8000", "8080", "5000"}
)

// Render builds the content of trap t: the layout follows its file name, and
// everything is derived from key (the trap-value subkey) and the trap ID, so
// repeated reads are identical without storing anything (D26).
func Render(key []byte, t Trap) (Content, error) {
	values, err := Generate(key, t.ID, t.Kind)
	if err != nil {
		return Content{}, err
	}
	stream, err := hkdf.Expand(sha256.New, key, fmt.Sprintf("trap-content/%s", t.ID), 256)
	if err != nil {
		return Content{}, fmt.Errorf("derive trap content: %w", err)
	}
	p := &picker{buf: stream}
	// Between about 3 months and 2 years old, at an arbitrary second.
	age := 90*24*time.Hour + time.Duration(p.number())*time.Second%(640*24*time.Hour)

	var b bytes.Buffer
	switch name := filepath.Base(t.Placement); {
	case strings.HasSuffix(name, ".env"):
		b.WriteString(p.pick(envNotes))
		for _, line := range envLines(t.Kind, values, p) {
			b.WriteString(line + "\n")
		}
	case strings.Contains(name, "credentials"):
		if len(values) != 2 {
			return Content{}, fmt.Errorf("trap %s: a credentials file needs an AWS trap", t.ID)
		}
		fmt.Fprintf(&b, "[%s]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = %s\n",
			p.pick(awsProfile), values[0].Text, values[1].Text, p.pick(awsRegions))
	case strings.HasPrefix(name, ".npmrc"):
		fmt.Fprintf(&b, "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=%s\n", values[0].Text)
		b.WriteString(p.pick([]string{"", "save-exact=true\n", "fund=false\n", "engine-strict=true\n"}))
	default: // a bare token file
		for _, v := range values {
			b.WriteString(v.Text + "\n")
		}
	}
	return Content{Data: b.Bytes(), ModTime: t.Created.Add(-age)}, nil
}

// envLines are the lines of a .env file, with the variable names the
// vendors' own tools read.
func envLines(kind Kind, v []Value, p *picker) []string {
	switch kind {
	case KindAWS:
		return []string{
			"AWS_ACCESS_KEY_ID=" + v[0].Text,
			"AWS_SECRET_ACCESS_KEY=" + v[1].Text,
			"AWS_DEFAULT_REGION=" + p.pick(awsRegions),
		}
	case KindGitHub:
		return []string{"GITHUB_TOKEN=" + v[0].Text, "GITHUB_REPO=" + p.pick(projects)}
	case KindGitLab:
		return []string{"GITLAB_TOKEN=" + v[0].Text, "GITLAB_PROJECT=" + p.pick(projects)}
	case KindAnthropic:
		return []string{"ANTHROPIC_API_KEY=" + v[0].Text, "APP_ENV=" + p.pick(envNames)}
	case KindOpenAI:
		return []string{"OPENAI_API_KEY=" + v[0].Text, "APP_ENV=" + p.pick(envNames)}
	case KindStripe:
		return []string{"NODE_ENV=" + p.pick(envNames), "PORT=" + p.pick(ports), "STRIPE_SECRET_KEY=" + v[0].Text}
	case KindSlack:
		return []string{"SLACK_BOT_TOKEN=" + v[0].Text, "SLACK_CHANNEL=" + p.pick(projects) + "-alerts"}
	default: // KindNPM
		return []string{"NPM_TOKEN=" + v[0].Text}
	}
}

// picker makes choices from a derived stream. Its slight bias is harmless:
// the choices are not secret.
type picker struct{ buf []byte }

func (p *picker) number() uint32 {
	if len(p.buf) < 4 {
		return 0
	}
	n := uint32(p.buf[0])<<24 | uint32(p.buf[1])<<16 | uint32(p.buf[2])<<8 | uint32(p.buf[3])
	p.buf = p.buf[4:]
	return n
}

func (p *picker) pick(from []string) string {
	return from[int(p.number()%uint32(len(from)))] //nolint:gosec // short literal lists
}
