package match

import "bytes"

// Limits of the normalization. They bound the work an attacker can cause with
// nested or very dense encodings (rule 6).
const (
	// maxDepth is how many encodings may be stacked around a trap value.
	maxDepth = 3
	// budgetFactor and budgetFloor bound the total size of all decoded views:
	// budgetFactor*len(input) + budgetFloor bytes.
	budgetFactor = 16
	budgetFloor  = 64 << 10
	// minBase64Run and minHexRun are the encoded lengths of one window: shorter
	// runs cannot contain a complete one.
	minBase64Run = WindowSize * 4 / 3
	minHexRun    = WindowSize * 2
)

const invalid = 0xFF

var (
	base64Values = base64Table()
	hexValues    = hexTable()
)

// base64Table accepts the standard and the URL alphabets at the same time.
func base64Table() (t [256]byte) {
	for i := range t {
		t[i] = invalid
	}
	const std = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for i := range len(std) {
		t[std[i]] = byte(i)
	}
	t['-'], t['_'] = 62, 63
	return t
}

func hexTable() (t [256]byte) {
	for i := range t {
		t[i] = invalid
	}
	for c := byte('0'); c <= '9'; c++ {
		t[c] = c - '0'
	}
	for c := byte('a'); c <= 'f'; c++ {
		t[c] = c - 'a' + 10
		t[c-'a'+'A'] = c - 'a' + 10
	}
	return t
}

// view is one way to read the input.
type view struct {
	data     []byte
	depth    int
	reversed bool // data is already a reversal: do not reverse it back
}

// normalize calls visit with the input itself, then with every decoded reading
// of it, nearest first. It stops when visit returns false.
//
// Reversed readings are decoded too, but not visited: a fragment appears in
// reverse(v) exactly when the reversed fragment appears in v, so the caller
// looks for both in v. This halves the number of windows to hash.
//
// It reports false if the size budget ran out before every view was produced:
// the input was then only partly analyzed.
func normalize(input []byte, visit func([]byte) bool) (complete bool) {
	budget := budgetFactor*len(input) + budgetFloor
	complete = true
	queue := []view{{data: input}}

	for len(queue) > 0 {
		v := queue[0]
		queue[0] = view{} // release the memory
		queue = queue[1:]
		if !v.reversed && !visit(v.data) {
			return complete
		}

		push := func(data []byte, depth int, reversed bool) {
			if len(data) >= WindowSize {
				queue = append(queue, view{data: data, depth: depth, reversed: reversed})
			}
		}
		// reserve takes n bytes from the budget before they are allocated.
		reserve := func(n int) bool {
			if n > budget {
				complete = false
				return false
			}
			budget -= n
			return true
		}

		if !v.reversed && v.depth < maxDepth && reserve(len(v.data)) {
			push(reverse(v.data), v.depth, true)
		}
		if v.depth == maxDepth {
			continue
		}
		if bytes.IndexByte(v.data, '%') >= 0 && reserve(len(v.data)) {
			if decoded, changed := decodePercent(v.data); changed {
				push(decoded, v.depth+1, false)
			}
		}
		decodeRuns(v.data, &hexValues, 4, minHexRun, reserve, func(d []byte) { push(d, v.depth+1, false) })
		decodeRuns(v.data, &base64Values, 6, minBase64Run, reserve, func(d []byte) { push(d, v.depth+1, false) })
	}
	return complete
}

func reverse(in []byte) []byte {
	out := make([]byte, len(in))
	for i, c := range in {
		out[len(in)-1-i] = c
	}
	return out
}

// decodePercent decodes every valid %XX sequence and keeps the rest as it is.
func decodePercent(in []byte) (out []byte, changed bool) {
	out = make([]byte, 0, len(in))
	for i := 0; i < len(in); i++ {
		if in[i] == '%' && i+2 < len(in) {
			hi, lo := hexValues[in[i+1]], hexValues[in[i+2]]
			if hi != invalid && lo != invalid {
				out = append(out, hi<<4|lo)
				i += 2
				changed = true
				continue
			}
		}
		out = append(out, in[i])
	}
	return out, changed
}

// decodeRuns finds every run of at least minLen symbols of the alphabet and
// emits its decodings. Line breaks inside a run are skipped, because encoders
// wrap their output.
//
// The text before an encoded value may belong to the same alphabet ("/d/" in a
// URL), so the first symbol of the run is not always the first of a group:
// every alignment is decoded.
func decodeRuns(in []byte, table *[256]byte, bits uint, minLen int, reserve func(int) bool, emit func([]byte)) {
	alignments := 2 // hex: 2 symbols per byte
	if bits == 6 {
		alignments = 4 // base64: groups of 4 symbols
	}
	for i := 0; i < len(in); {
		if table[in[i]] == invalid {
			i++
			continue
		}
		start, symbols := i, 0
		for ; i < len(in); i++ {
			if table[in[i]] != invalid {
				symbols++
			} else if !isLineBreak(in[i]) {
				break
			}
		}
		if symbols < minLen {
			continue
		}
		size := symbols * int(bits) / 8
		if !reserve(size * alignments) {
			continue
		}
		for skip := range alignments {
			emit(decodeRun(in[start:i], table, bits, skip, size))
		}
	}
}

func decodeRun(run []byte, table *[256]byte, bits uint, skip, size int) []byte {
	out := make([]byte, 0, size)
	var acc, have uint
	for _, c := range run {
		v := table[c]
		if v == invalid { // line break
			continue
		}
		if skip > 0 {
			skip--
			continue
		}
		acc = acc<<bits | uint(v)
		have += bits
		if have >= 8 {
			have -= 8
			out = append(out, byte(acc>>have)) //nolint:gosec // G115: keeping the low byte is the point
			acc &= 1<<have - 1
		}
	}
	return out
}

func isLineBreak(c byte) bool { return c == '\n' || c == '\r' }
