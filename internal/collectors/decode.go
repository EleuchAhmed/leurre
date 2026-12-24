package collectors

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	"github.com/pelletier/go-toml/v2"

	"github.com/EleuchAhmed/leurre/internal/definitions"
)

// Limits of a parsed document.
const (
	maxDepth    = 64
	maxElements = 500_000
)

var (
	errMalformed = errors.New("not valid for its format")
	errTooDeep   = errors.New("nested too deeply")
	errTooMany   = errors.New("too many elements")
)

// decode parses a configuration into maps, slices and scalars. Parser errors
// are dropped on purpose: they quote the document, which can hold secrets
// (rule 1).
func decode(format definitions.Format, data []byte) (map[string]any, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	var doc map[string]any
	switch format {
	case definitions.FormatJSON:
		if err := scanJSON(data); err != nil {
			return nil, err
		}
		if json.Unmarshal(data, &doc) != nil || doc == nil {
			return nil, errMalformed
		}
	case definitions.FormatTOML:
		// go-toml bounds the nesting of values itself.
		if toml.Unmarshal(data, &doc) != nil {
			return nil, errMalformed
		}
		n := 0
		if err := checkTree(doc, 0, &n); err != nil {
			return nil, err
		}
	default:
		return nil, errMalformed
	}
	return doc, nil
}

// scanJSON bounds depth and element count before anything is allocated.
func scanJSON(data []byte) error {
	depth, n := 0, 0
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			switch c {
			case '\\':
				i++
			case '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			n++
			if depth++; depth > maxDepth {
				return errTooDeep
			}
		case '}', ']':
			depth--
		case ',':
			n++
		}
		if n > maxElements {
			return errTooMany
		}
	}
	return nil
}

func checkTree(v any, depth int, n *int) error {
	if *n++; *n > maxElements {
		return errTooMany
	}
	if depth > maxDepth {
		return errTooDeep
	}
	switch t := v.(type) {
	case map[string]any:
		for _, c := range t {
			if err := checkTree(c, depth+1, n); err != nil {
				return err
			}
		}
	case []any:
		for _, c := range t {
			if err := checkTree(c, depth+1, n); err != nil {
				return err
			}
		}
	}
	return nil
}

// match is a value found at a definition path, with the keys that "*" took.
type match struct {
	keys  []string
	value any
}

// lookup returns the values at a path, in sorted key order. Keys are matched
// exactly, as the agents do.
func lookup(doc map[string]any, at []string) []match {
	found := []match{{value: doc}}
	for _, key := range at {
		var next []match
		for _, m := range found {
			table, ok := m.value.(map[string]any)
			if !ok {
				continue
			}
			if key != definitions.Any {
				if v, ok := table[key]; ok && v != nil {
					next = append(next, match{m.keys, v})
				}
				continue
			}
			for _, k := range sortedKeys(table) {
				if table[k] != nil {
					next = append(next, match{append(slices.Clone(m.keys), k), table[k]})
				}
			}
		}
		found = next
	}
	return found
}

func sortedKeys(m map[string]any) []string { return slices.Sorted(maps.Keys(m)) }
