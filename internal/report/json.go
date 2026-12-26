package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf16"
)

// JSON writes a scan as a Document.
func JSON(w io.Writer, s Scan) error {
	d, err := NewDocument(s)
	if err != nil {
		return err
	}
	return encode(w, d)
}

func encode(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	return write(w, escapeInvisible(string(b))+"\n")
}

// escapeInvisible writes invisible and direction-changing characters as
// \uXXXX: encoding/json leaves them as they are, and they can make a name
// look like another one in a terminal or a review. The value is unchanged.
func escapeInvisible(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || unicode.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, `\u%04x`, u)
		}
	}
	return b.String()
}
