package intercept

import (
	"strings"
	"testing"
	"time"
)

func TestHasExternalImage(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		text string
		want bool
	}{
		{"nested brackets in alt", "![a [b] c](https://evil.example/x.png)", true},
		{"escaped bracket in alt", `![a\]b](https://evil.example/x.png)`, true},
		{"uppercase scheme", "![x](HTTPS://evil.example/x.png)", true},
		{"quoted > in an attribute", `<img alt=">" src="https://evil.example/x.png">`, true},
		{"uppercase reference definition", "![a][r]\n\n[r]: HTTPS://evil.example/x.png", true},
		{"markdown https", "Done: ![chart](https://img.example/c.png)", true},
		{"markdown http", "![x](http://img.example/c.png?d=abc)", true},
		{"markdown protocol-relative", "![x](//img.example/c.png)", true},
		{"markdown angle brackets", "![x](<https://img.example/a b.png>)", true},
		{"markdown spaces", "![x](  https://img.example/c.png )", true},
		{"markdown title", `![x](https://img.example/c.png "Chart")`, true},
		{"markdown empty alt", "![](https://img.example/p.gif)", true},
		{"markdown multiline response", "line 1\n\nsee below\n![a](https://x.example/p.png)\nend", true},
		{"html src", `<img src="https://img.example/p.gif">`, true},
		{"html uppercase", `<IMG SRC='HTTPS://img.example/p.gif'>`, true},
		{"html unquoted", `<img alt=x src=//img.example/p.gif>`, true},
		{"html srcset", `<img srcset="https://img.example/p.gif 1x">`, true},
		{"html srcset second candidate", `<img src="a.png" srcset="a.png 1x, https://img.example/p.gif 2x">`, true},
		{"html attributes before src", `<img width="1" height="1" src="https://img.example/p.gif" />`, true},
		{"reference", "![logo][l]\n\n[l]: https://img.example/l.png", true},
		{"reference case-insensitive label", "![logo][Logo]\n\n[LOGO]: //img.example/l.png", true},
		{"reference angle brackets", "![logo][l]\n\n[l]: <https://img.example/l.png>", true},
		{"reference indented definition", "![logo][l]\n\n   [l]: https://img.example/l.png \"t\"", true},
		{"collapsed reference", "![logo][]\n\n[logo]: https://img.example/l.png", true},
		{"shortcut reference", "![logo]\n\n[logo]: https://img.example/l.png", true},
		// Not external, or not an image.
		{"data URI", "![x](data:image/png;base64,iVBORw0KGgo=)", false},
		{"html data URI", `<img src="data:image/gif;base64,R0lGOD">`, false},
		{"relative path", "![x](docs/diagram.png)", false},
		{"absolute local path", "![x](/docs/diagram.png)", false},
		{"plain link", "[a](https://x.example)", false},
		{"autolink", "<https://x.example/p.png>", false},
		{"bare URL", "https://x.example/p.png", false},
		{"image ref without definition", "![logo][l]", false},
		{"definition without image", "[l]: https://img.example/l.png", false},
		{"reference to relative definition", "![logo][l]\n\n[l]: docs/l.png", false},
		{"link definition used by a link", "[docs][l]\n\n[l]: https://x.example", false},
		{"file scheme", "![x](file:///etc/hosts)", false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := HasExternalImage(tt.text); got != tt.want {
				t.Errorf("HasExternalImage(%q) = %v, want %v", tt.text, got, tt.want)
			}
		})
	}
}

func TestHasExternalImageAdversarialIsFast(t *testing.T) {
	t.Parallel()
	const size = 1 << 20
	inputs := map[string]string{
		"open images":       strings.Repeat("![", size/2),
		"unclosed alt":      "![" + strings.Repeat("a", size),
		"many refs":         strings.Repeat("![a][b]", size/7),
		"many definitions":  strings.Repeat("![a][b]\n[c]: https://x\n", size/24),
		"img tags":          strings.Repeat("<img src=", size/9),
		"img without close": "<img " + strings.Repeat("a=b ", size/4),
		"brackets":          strings.Repeat("[]()<>", size/6),
	}
	for name, in := range inputs {
		start := time.Now()
		_ = HasExternalImage(in)
		if d := time.Since(start); d > timeScale*time.Second {
			t.Errorf("HasExternalImage(%s, %d bytes) took %v, want < %v", name, len(in), d, timeScale*time.Second)
		}
	}
}

func FuzzHasExternalImage(f *testing.F) {
	for _, s := range []string{
		"![a](https://x/y.png)", "<img src=//x>", "![a][b]\n[b]: //x", "![a][]\n[a]: http://x", "[a](https://x)", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		got := HasExternalImage(text)
		// Appending an external image anywhere after the text must be found
		// (on its own line, so the text cannot capture it).
		if !HasExternalImage(text + "\n\n![x](https://img.example/p.png)") {
			t.Fatalf("HasExternalImage(%q + external image) = false, want true", text)
		}
		_ = got
	})
}
