package lorica

import (
	"math"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A jsonValue is a document as Python's json.loads reads it. A leaf keeps
// the text Lorica scores: a string itself, a number or true or false as
// json.dumps writes them.
type jsonValue struct {
	kind  jsonKind
	text  string
	keys  []string
	items []*jsonValue
}

type jsonKind int

const (
	jsonNull jsonKind = iota
	jsonLeaf
	jsonObject
	jsonArray
)

// maxJSONDepth: Python stops a deeper document with RecursionError, which
// Lorica does not catch, so its data has none; the IDS reads one as a raw
// body.
const maxJSONDepth = 512

// maxIntDigits is Python's limit for turning a long run of digits into an
// int (sys.get_int_max_str_digits); json.loads refuses a longer integer.
const maxIntDigits = 4300

// parseJSON is json.loads on a str: Python's grammar, with NaN, Infinity and
// -Infinity, any size of integer, and a repeated key kept at its first place
// with its last value.
func parseJSON(s string) (*jsonValue, bool) {
	p := jsonParser{s: s}
	p.space()
	v, ok := p.value(0)
	if !ok {
		return nil, false
	}
	p.space()
	if p.i != len(p.s) {
		return nil, false
	}
	return v, true
}

type jsonParser struct {
	s string
	i int
}

func (p *jsonParser) space() {
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *jsonParser) value(depth int) (*jsonValue, bool) {
	if depth > maxJSONDepth || p.i >= len(p.s) {
		return nil, false
	}
	switch c := p.s[p.i]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		str, ok := p.str()
		return &jsonValue{kind: jsonLeaf, text: str}, ok
	case strings.HasPrefix(p.s[p.i:], "null"):
		p.i += 4
		return &jsonValue{kind: jsonNull}, true
	case strings.HasPrefix(p.s[p.i:], "true"):
		p.i += 4
		return &jsonValue{kind: jsonLeaf, text: "true"}, true
	case strings.HasPrefix(p.s[p.i:], "false"):
		p.i += 5
		return &jsonValue{kind: jsonLeaf, text: "false"}, true
	case strings.HasPrefix(p.s[p.i:], "NaN"):
		p.i += 3
		return &jsonValue{kind: jsonLeaf, text: "NaN"}, true
	case strings.HasPrefix(p.s[p.i:], "Infinity"):
		p.i += 8
		return &jsonValue{kind: jsonLeaf, text: "Infinity"}, true
	case strings.HasPrefix(p.s[p.i:], "-Infinity"):
		p.i += 9
		return &jsonValue{kind: jsonLeaf, text: "-Infinity"}, true
	case c == '-' || c >= '0' && c <= '9':
		return p.number()
	}
	return nil, false
}

func (p *jsonParser) object(depth int) (*jsonValue, bool) {
	p.i++
	v := &jsonValue{kind: jsonObject}
	index := map[string]int{}
	p.space()
	if p.i < len(p.s) && p.s[p.i] == '}' {
		p.i++
		return v, true
	}
	for {
		if p.i >= len(p.s) || p.s[p.i] != '"' {
			return nil, false
		}
		key, ok := p.str()
		if !ok {
			return nil, false
		}
		p.space()
		if p.i >= len(p.s) || p.s[p.i] != ':' {
			return nil, false
		}
		p.i++
		p.space()
		item, ok := p.value(depth + 1)
		if !ok {
			return nil, false
		}
		if k, seen := index[key]; seen {
			v.items[k] = item
		} else {
			index[key] = len(v.keys)
			v.keys = append(v.keys, key)
			v.items = append(v.items, item)
		}
		p.space()
		if p.i >= len(p.s) {
			return nil, false
		}
		switch p.s[p.i] {
		case ',':
			p.i++
			p.space()
		case '}':
			p.i++
			return v, true
		default:
			return nil, false
		}
	}
}

func (p *jsonParser) array(depth int) (*jsonValue, bool) {
	p.i++
	v := &jsonValue{kind: jsonArray}
	p.space()
	if p.i < len(p.s) && p.s[p.i] == ']' {
		p.i++
		return v, true
	}
	for {
		item, ok := p.value(depth + 1)
		if !ok {
			return nil, false
		}
		v.items = append(v.items, item)
		p.space()
		if p.i >= len(p.s) {
			return nil, false
		}
		switch p.s[p.i] {
		case ',':
			p.i++
			p.space()
		case ']':
			p.i++
			return v, true
		default:
			return nil, false
		}
	}
}

// str reads a JSON string: control characters are refused, as Python's
// strict mode does; a lone surrogate becomes U+FFFD.
func (p *jsonParser) str() (string, bool) {
	p.i++
	var b strings.Builder
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return b.String(), true
		case c < 0x20:
			return "", false
		case c == '\\':
			if p.i+1 >= len(p.s) {
				return "", false
			}
			e := p.s[p.i+1]
			p.i += 2
			switch e {
			case '"', '\\', '/':
				b.WriteByte(e)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, ok := p.hex4()
				if !ok {
					return "", false
				}
				if r >= 0xd800 && r <= 0xdbff && strings.HasPrefix(p.s[p.i:], "\\u") {
					save := p.i
					p.i += 2
					if r2, ok := p.hex4(); ok && r2 >= 0xdc00 && r2 <= 0xdfff {
						r = 0x10000 + (r-0xd800)<<10 + (r2 - 0xdc00)
					} else {
						p.i = save
					}
				}
				if r >= 0xd800 && r <= 0xdfff {
					r = utf8.RuneError
				}
				b.WriteRune(r)
			default:
				return "", false
			}
		default:
			r, size := utf8.DecodeRuneInString(p.s[p.i:])
			b.WriteRune(r)
			p.i += size
		}
	}
	return "", false
}

func (p *jsonParser) hex4() (rune, bool) {
	if p.i+4 > len(p.s) {
		return 0, false
	}
	var r rune
	for k := 0; k < 4; k++ {
		c := p.s[p.i+k]
		var d byte
		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, false
		}
		r = r<<4 | rune(d)
	}
	p.i += 4
	return r, true
}

// number reads (-?(0|[1-9][0-9]*))(\.[0-9]+)?([eE][-+]?[0-9]+)?, then writes
// it as json.dumps writes the int or float Python makes of it.
func (p *jsonParser) number() (*jsonValue, bool) {
	start := p.i
	if p.s[p.i] == '-' {
		p.i++
	}
	digits := func() int {
		n := 0
		for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
			p.i++
			n++
		}
		return n
	}
	if p.i < len(p.s) && p.s[p.i] == '0' {
		p.i++
	} else if digits() == 0 {
		return nil, false
	}
	intEnd := p.i
	isFloat := false
	if p.i+1 < len(p.s) && p.s[p.i] == '.' && p.s[p.i+1] >= '0' && p.s[p.i+1] <= '9' {
		p.i++
		digits()
		isFloat = true
	}
	if p.i < len(p.s) && (p.s[p.i] == 'e' || p.s[p.i] == 'E') {
		save := p.i
		p.i++
		if p.i < len(p.s) && (p.s[p.i] == '+' || p.s[p.i] == '-') {
			p.i++
		}
		if digits() == 0 {
			p.i = save
		} else {
			isFloat = true
		}
	}
	lit := p.s[start:p.i]
	if !isFloat {
		neg := strings.HasPrefix(lit, "-")
		d := strings.TrimPrefix(lit[:intEnd-start], "-")
		if len(d) > maxIntDigits {
			return nil, false
		}
		if d == "0" {
			neg = false
		}
		if neg {
			d = "-" + d
		}
		return &jsonValue{kind: jsonLeaf, text: d}, true
	}
	f, _ := strconv.ParseFloat(lit, 64) // a value out of range is ±Inf or 0, as Python's float()
	return &jsonValue{kind: jsonLeaf, text: PyFloatRepr(f)}, true
}

// PyFloatRepr is json.dumps of a float: repr(), with NaN, Infinity and
// -Infinity.
func PyFloatRepr(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	sign := ""
	if math.Signbit(f) {
		sign = "-"
		f = -f
	}
	if f == 0 {
		return sign + "0.0"
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // shortest digits: "d.ddde±XX"
	mant, expStr, _ := strings.Cut(e, "e")
	digits := strings.Replace(mant, ".", "", 1)
	exp, _ := strconv.Atoi(expStr)
	decpt := exp + 1
	if decpt < -3 || decpt > 16 {
		m := digits[:1]
		if len(digits) > 1 {
			m += "." + digits[1:]
		}
		es := "+"
		if exp < 0 {
			es = "-"
			exp = -exp
		}
		x := strconv.Itoa(exp)
		if len(x) < 2 {
			x = "0" + x
		}
		return sign + m + "e" + es + x
	}
	switch {
	case decpt <= 0:
		return sign + "0." + strings.Repeat("0", -decpt) + digits
	case decpt >= len(digits):
		return sign + digits + strings.Repeat("0", decpt-len(digits)) + ".0"
	}
	return sign + digits[:decpt] + "." + digits[decpt:]
}

// isIPv6 is ipaddress.ip_address(host) giving an IPv6 address; an IPv4
// address in brackets is refused, as Python refuses it.
func isIPv6(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && a.Is6()
}
