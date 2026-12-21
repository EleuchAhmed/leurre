package intercept

import (
	"regexp"
	"strings"
	"sync"
)

// External images in a response are loaded by the interface without any
// tool call: an outbound channel (A2). These expressions are compiled on
// first use, never on the hook's start path.
var imagePatterns = sync.OnceValue(func() []*regexp.Regexp {
	return []*regexp.Regexp{
		// Markdown inline image: ![alt](url "title") or ![alt](<url>)
		regexp.MustCompile(`(?i)!\[(?:\\.|\[[^\]]*\]|[^\]\\])*\]\(\s*<?\s*(?:https?:)?//`),
		// HTML image src.
		regexp.MustCompile(`(?i)<img\b(?:"[^"]*"|'[^']*'|[^>"'])*?\bsrc\s*=\s*["']?\s*(?:https?:)?//`),
		// HTML srcset: any candidate of the list.
		regexp.MustCompile(`(?i)<img\b(?:"[^"]*"|'[^']*'|[^>"'])*?\bsrcset\s*=\s*(?:"[^"]*|'[^']*|[^\s>]*)(?:^|[\s,"'=])(?:https?:)?//`),
	}
})

var (
	// ![alt][label], ![alt][] and the shortcut form ![label] (not followed
	// by "(" or "[").
	refImage = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`!\[([^\]]*)\](?:\[([^\]]*)\]|[^\[(]|$)`)
	})
	refDefinition = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`(?im)^[ \t]{0,3}\[([^\]]+)\]:[ \t]*<?[ \t]*(?:https?:)?//`)
	})
)

// HasExternalImage reports whether text contains a Markdown or HTML image
// whose URL is external (http, https or protocol-relative). Data URLs and
// relative paths are not external.
func HasExternalImage(text string) bool {
	for _, re := range imagePatterns() {
		if re.MatchString(text) {
			return true
		}
	}
	// Reference-style images: ![alt][label] with [label]: //host/...
	refs := refImage().FindAllStringSubmatch(text, 64)
	if len(refs) == 0 {
		return false
	}
	defs := map[string]bool{}
	for _, m := range refDefinition().FindAllStringSubmatch(text, 256) {
		defs[strings.ToLower(strings.TrimSpace(m[1]))] = true
	}
	for _, m := range refs {
		label := strings.ToLower(strings.TrimSpace(m[2]))
		if label == "" { // ![alt][] and ![alt] use the alt text as label
			label = strings.ToLower(strings.TrimSpace(m[1]))
		}
		if defs[label] {
			return true
		}
	}
	return false
}
