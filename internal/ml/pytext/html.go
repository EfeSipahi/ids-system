package pytext

import (
	"strings"
	"unicode/utf8"
)

// HTMLUnescape is Python's html.unescape. It differs from Go's
// html.UnescapeString: a reference to an invalid code point such as &#1;
// gives nothing, and the entity table and its longest-prefix rule are
// Python's (html.entities.html5).
func HTMLUnescape(s string) string {
	i := strings.IndexByte(s, '&')
	if i < 0 {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	sb.WriteString(s[:i])
	for i < len(s) {
		if s[i] != '&' {
			j := strings.IndexByte(s[i:], '&')
			if j < 0 {
				sb.WriteString(s[i:])
				break
			}
			sb.WriteString(s[i : i+j])
			i += j
			continue
		}
		end, repl, ok := charref(s, i+1)
		if !ok {
			sb.WriteByte('&')
			i++
			continue
		}
		sb.WriteString(repl)
		i = end
	}
	return sb.String()
}

// charref matches html._charref after the "&" at s[start-1] and gives the
// end of the match and its replacement.
func charref(s string, start int) (end int, repl string, ok bool) {
	if start >= len(s) {
		return 0, "", false
	}
	if s[start] == '#' {
		j := start + 1
		hexa := false
		if j < len(s) && isDigit(s[j]) {
			for j < len(s) && isDigit(s[j]) {
				j++
			}
		} else if j+1 < len(s) && (s[j] == 'x' || s[j] == 'X') && isHex(s[j+1]) {
			hexa = true
			j++
			for j < len(s) && isHex(s[j]) {
				j++
			}
		} else {
			return 0, "", false // "#" is not in the named form's characters
		}
		digits := s[start+1 : j]
		if hexa {
			digits = digits[1:]
		}
		if j < len(s) && s[j] == ';' {
			j++
		}
		return j, numericRef(digits, hexa), true
	}
	j, n := start, 0
	for j < len(s) && n < 32 {
		r, size := utf8.DecodeRuneInString(s[j:])
		if r == '\t' || r == '\n' || r == '\f' || r == ' ' || r == '<' || r == '&' || r == '#' || r == ';' {
			break
		}
		j += size
		n++
	}
	if n == 0 {
		return 0, "", false
	}
	if j < len(s) && s[j] == ';' {
		j++
	}
	return j, namedRef(s[start:j]), true
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func numericRef(digits string, hexa bool) string {
	base := 10
	if hexa {
		base = 16
	}
	num := 0
	for i := 0; i < len(digits); i++ {
		num = num*base + int(unhex(digits[i]))
		if num > 0x10ffff {
			num = 0x110000 // larger than any code point: the rest does not matter
			break
		}
	}
	if r, ok := invalidCharrefs[num]; ok {
		return r
	}
	if num >= 0xd800 && num <= 0xdfff || num > 0x10ffff {
		return "\ufffd"
	}
	if in(rune(num), invalidCodepoints) {
		return ""
	}
	return string(rune(num))
}

func namedRef(name string) string {
	if r, ok := html5[name]; ok {
		return r
	}
	// The longest name that the reference starts with, of 2 or more
	// characters and shorter than the whole.
	ends := make([]int, 0, 33)
	for i := range name {
		ends = append(ends, i)
	}
	for x := len(ends) - 1; x >= 2; x-- {
		if r, ok := html5[name[:ends[x]]]; ok {
			return r + name[ends[x]:]
		}
	}
	return "&" + name
}
