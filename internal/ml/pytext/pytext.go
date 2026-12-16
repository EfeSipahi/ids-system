// Package pytext gives Python's text functions to the ML layer, so that the IDS
// reads a request exactly as Lorica's Python did when its model was trained.
// Go's standard library differs from Python in every function here
// (docs/ml/build-plan-ml-layer.md, section 3); the Unicode data comes from
// Python 3.14.3 through tools/ml-export/gen_tables.py (tables_gen.go).
//
// Strings are UTF-8. Python can hold lone surrogates in a str, Go cannot;
// where Python would make one, these functions give U+FFFD, which is what
// Lorica's normalisation turns every lone surrogate into before it uses the
// text.
package pytext

import (
	"sort"
	"strings"
	"unicode/utf8"
)

type runeRange struct{ lo, hi rune }

func in(r rune, rs []runeRange) bool {
	i := sort.Search(len(rs), func(i int) bool { return rs[i].hi >= r })
	return i < len(rs) && rs[i].lo <= r
}

// IsSpace is Python's str.isspace() for one character, which is also what
// re's \s matches in a str pattern.
func IsSpace(r rune) bool {
	if r < 0x80 {
		return r == ' ' || r >= '\t' && r <= '\r' || r >= 0x1c && r <= 0x1f
	}
	return in(r, spaceRanges)
}

// IsPrintable is Python's str.isprintable() for one character.
func IsPrintable(r rune) bool {
	if r < 0x80 {
		return r >= 0x20 && r < 0x7f
	}
	return in(r, printableRanges)
}

// IsWord is what re's \w matches in a str pattern.
func IsWord(r rune) bool {
	if r < 0x80 {
		return r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
	}
	return in(r, wordRanges)
}

// Digit is the value of a character that re's \d matches in a str pattern,
// as int() reads it, or -1.
func Digit(r rune) int {
	if r >= '0' && r <= '9' {
		return int(r - '0')
	}
	if r < 0x80 {
		return -1
	}
	i := sort.Search(len(digitZeros), func(i int) bool { return digitZeros[i]+9 >= r })
	if i < len(digitZeros) && digitZeros[i] <= r {
		return int(r - digitZeros[i])
	}
	return -1
}

// NFKCDelimiter reports whether the NFKC form of r holds one of / ? # @ :,
// which makes urlsplit refuse a netloc that holds r.
func NFKCDelimiter(r rune) bool { return r >= 0x80 && in(r, nfkcDelimiters) }

// Strip is Python's str.strip() with no argument.
func Strip(s string) string {
	return strings.TrimFunc(s, IsSpace)
}

// Len is the length of s in characters (code points), as Python's len().
func Len(s string) int { return utf8.RuneCountInString(s) }

// Lower is Python's str.lower(): the full Unicode mapping, where İ becomes
// two characters, and a capital sigma becomes a final sigma at the end of a
// word (CPython's handle_capital_sigma).
func Lower(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return strings.ToLower(s)
	}
	var b strings.Builder
	b.Grow(len(s))
	var runes []rune
	for i, r := range s {
		switch {
		case r < 0x80:
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
			b.WriteRune(r)
		case r == 0x3a3:
			if runes == nil {
				runes = []rune(s)
			}
			b.WriteRune(capitalSigma(runes, utf8.RuneCountInString(s[:i])))
		default:
			if m, ok := lowerMap[r]; ok {
				b.WriteString(m)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// capitalSigma is the lower case of the capital sigma at runes[i]: final
// when a cased character comes before it, past case-ignorable ones, and no
// cased character after it, past case-ignorable ones.
func capitalSigma(runes []rune, i int) rune {
	j := i - 1
	for ; j >= 0; j-- {
		if !in(runes[j], caseIgnorable) {
			break
		}
	}
	final := j >= 0 && isCased(runes[j])
	if final && i+1 < len(runes) {
		j = i + 1
		for ; j < len(runes); j++ {
			if !in(runes[j], caseIgnorable) {
				break
			}
		}
		final = j == len(runes) || !isCased(runes[j])
	}
	if final {
		return 0x3c2
	}
	return 0x3c3
}

// isCased is for a character that is not case-ignorable.
func isCased(r rune) bool { return in(r, casedNotIgnorable) }

// DecodeBytes is Lorica's decode_bytes: the bytes as UTF-8, or, when they
// are not valid UTF-8, as Latin-1, where every byte is one character.
func DecodeBytes(b []byte) (text string, latin1 bool) {
	if utf8.Valid(b) {
		return string(b), false
	}
	return Latin1(b), true
}

// Latin1 reads every byte as the character of that number.
func Latin1(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b) * 2)
	for _, c := range b {
		sb.WriteRune(rune(c))
	}
	return sb.String()
}

// Latin1Bytes is the reverse of Latin1, and ok is false when s holds a
// character above U+00FF.
func Latin1Bytes(s string) (b []byte, ok bool) {
	b = make([]byte, 0, len(s))
	for _, r := range s {
		if r > 0xff {
			return nil, false
		}
		b = append(b, byte(r))
	}
	return b, true
}

// DecodeReplace is bytes.decode("utf-8", "replace"): every maximal part of
// an ill-formed sequence becomes one U+FFFD, as the Unicode standard
// recommends and CPython does. Go's own decoding gives one U+FFFD per byte.
func DecodeReplace(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	sb.Grow(len(b) + 8)
	for i := 0; i < len(b); {
		c := b[i]
		if c < 0x80 {
			sb.WriteByte(c)
			i++
			continue
		}
		n, lo, hi := 0, byte(0x80), byte(0xbf)
		switch {
		case c >= 0xc2 && c <= 0xdf:
			n = 1
		case c == 0xe0:
			n, lo = 2, 0xa0
		case c >= 0xe1 && c <= 0xec, c == 0xee, c == 0xef:
			n = 2
		case c == 0xed:
			n, hi = 2, 0x9f
		case c == 0xf0:
			n, lo = 3, 0x90
		case c >= 0xf1 && c <= 0xf3:
			n = 3
		case c == 0xf4:
			n, hi = 3, 0x8f
		}
		if n == 0 {
			sb.WriteRune(utf8.RuneError)
			i++
			continue
		}
		j := i + 1
		ok := true
		for k := 0; k < n; k++ {
			if j >= len(b) {
				ok = false
				break
			}
			l, h := byte(0x80), byte(0xbf)
			if k == 0 {
				l, h = lo, hi
			}
			if b[j] < l || b[j] > h {
				ok = false
				break
			}
			j++
		}
		if ok {
			sb.Write(b[i:j])
		} else {
			sb.WriteRune(utf8.RuneError)
		}
		i = j
	}
	return sb.String()
}

// UnquoteToBytes is urllib.parse.unquote_to_bytes on bytes: each %XX
// becomes its byte; a % without two hex digits stays.
func UnquoteToBytes(b []byte) []byte {
	i := indexByte(b, '%')
	if i < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	out = append(out, b[:i]...)
	for ; i < len(b); i++ {
		c := b[i]
		if c == '%' && i+2 < len(b) && isHex(b[i+1]) && isHex(b[i+2]) {
			out = append(out, unhex(b[i+1])<<4|unhex(b[i+2]))
			i += 2
			continue
		}
		out = append(out, c)
	}
	return out
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// Unquote is urllib.parse.unquote(s, errors="replace"): each run of ASCII
// characters is percent-decoded and read as UTF-8 with DecodeReplace; other
// characters stay as they are.
func Unquote(s string) string {
	if strings.IndexByte(s, '%') < 0 {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); {
		j := i
		for j < len(s) && s[j] < 0x80 {
			j++
		}
		if j > i {
			sb.WriteString(DecodeReplace(UnquoteToBytes([]byte(s[i:j]))))
			i = j
			continue
		}
		for j < len(s) && s[j] >= 0x80 {
			j++
		}
		sb.WriteString(s[i:j])
		i = j
	}
	return sb.String()
}

// UnquoteU replaces each %uXXXX by its character, as Lorica's _unquote_u. A
// surrogate becomes U+FFFD (see the package comment).
func UnquoteU(s string) string {
	if !strings.Contains(s, "%u") {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+5 < len(s) && s[i+1] == 'u' && isHex(s[i+2]) && isHex(s[i+3]) && isHex(s[i+4]) && isHex(s[i+5]) {
			r := rune(unhex(s[i+2]))<<12 | rune(unhex(s[i+3]))<<8 | rune(unhex(s[i+4]))<<4 | rune(unhex(s[i+5]))
			if r >= 0xd800 && r <= 0xdfff {
				r = utf8.RuneError
			}
			sb.WriteRune(r)
			i += 5
			continue
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}
