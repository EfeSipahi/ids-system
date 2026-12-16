package rules

import (
	"bytes"
	"encoding/binary"
	"unicode/utf8"
)

type argKind int

type pickleOp struct {
	name string
	arg  argKind
}

// genops walks a pickle as pickletools.genops does, without running it: the
// names of the opcodes up to STOP, and false where genops raises (an unknown
// opcode, data that ends early, an argument its reader refuses) or the data
// ends before STOP.
func genops(b []byte) (map[string]bool, bool) {
	ops := map[string]bool{}
	r := &reader{b: b}
	for {
		if r.i >= len(r.b) {
			return ops, false
		}
		code := r.b[r.i]
		r.i++
		op, ok := pickleOps[code]
		if !ok {
			return ops, false
		}
		if !r.arg(op.arg) {
			return ops, false
		}
		ops[op.name] = true
		if code == '.' {
			return ops, true
		}
	}
}

type reader struct {
	b []byte
	i int
}

func (r *reader) take(n uint64) ([]byte, bool) {
	if n > uint64(len(r.b)-r.i) {
		return nil, false
	}
	out := r.b[r.i : r.i+int(n)]
	r.i += int(n)
	return out, true
}

// line is f.readline(): the data up to a "\n", which it must have.
func (r *reader) line() ([]byte, bool) {
	k := bytes.IndexByte(r.b[r.i:], '\n')
	if k < 0 {
		r.i = len(r.b)
		return nil, false
	}
	out := r.b[r.i : r.i+k]
	r.i += k + 1
	return out, true
}

func (r *reader) arg(kind argKind) bool {
	switch kind {
	case argNone:
		return true
	case arg_uint1:
		_, ok := r.take(1)
		return ok
	case arg_uint2:
		_, ok := r.take(2)
		return ok
	case arg_int4, arg_uint4:
		_, ok := r.take(4)
		return ok
	case arg_uint8, arg_float8:
		_, ok := r.take(8)
		return ok
	case arg_string1, arg_bytes1:
		return r.counted(1, false, false)
	case arg_unicodestring1:
		return r.counted(1, false, true)
	case arg_long1:
		return r.counted(1, false, false)
	case arg_string4, arg_long4:
		return r.counted(4, true, false)
	case arg_bytes4:
		return r.counted(4, false, false)
	case arg_unicodestring4:
		return r.counted(4, false, true)
	case arg_bytes8, arg_bytearray8:
		return r.counted(8, false, false)
	case arg_unicodestring8:
		return r.counted(8, false, true)
	case arg_stringnl:
		return r.stringnl(true)
	case arg_stringnl_noescape:
		return r.stringnl(false)
	case arg_stringnl_noescape_pair:
		return r.stringnl(false) && r.stringnl(false)
	case arg_unicodestringnl:
		data, ok := r.line()
		return ok && rawUnicodeEscapeOK(data)
	case arg_decimalnl_short:
		data, ok := r.line()
		return ok && (string(data) == "00" || string(data) == "01" || pyIntOK(data))
	case arg_decimalnl_long:
		data, ok := r.line()
		if ok && bytes.HasSuffix(data, []byte("L")) {
			data = data[:len(data)-1]
		}
		return ok && pyIntOK(data)
	case arg_floatnl:
		data, ok := r.line()
		return ok && pyFloatOK(data)
	}
	return false
}

// counted reads a length of size bytes, little-endian (signed when signed,
// where a negative one is refused), then that many bytes; for a unicode
// string they must be UTF-8, surrogates allowed ("surrogatepass").
func (r *reader) counted(size int, signed, unicode bool) bool {
	raw, ok := r.take(uint64(size))
	if !ok {
		return false
	}
	var n uint64
	switch size {
	case 1:
		n = uint64(raw[0])
	case 4:
		v := binary.LittleEndian.Uint32(raw)
		if signed && int32(v) < 0 {
			return false
		}
		n = uint64(v)
	case 8:
		n = binary.LittleEndian.Uint64(raw)
		if n > 1<<63-1 { // sys.maxsize
			return false
		}
	}
	data, ok := r.take(n)
	if !ok {
		return false
	}
	return !unicode || utf8SurrogatePass(data)
}

// stringnl is read_stringnl: with quotes, the quoted, escaped form of
// STRING; without (stringnl_noescape), a name that must be UTF-8 after
// escape_decode.
func (r *reader) stringnl(quoted bool) bool {
	data, ok := r.line()
	if !ok {
		return false
	}
	if quoted {
		if len(data) == 0 || data[0] != '"' && data[0] != '\'' {
			return false
		}
		q := data[0]
		if len(data) < 2 || data[len(data)-1] != q {
			return false
		}
		data = data[1 : len(data)-1]
	}
	out, ok := escapeDecode(data)
	if !ok {
		return false
	}
	return quoted || utf8.Valid(out)
}

// escapeDecode is codecs.escape_decode: false for a trailing backslash or a
// \x without two hex digits.
func escapeDecode(b []byte) ([]byte, bool) {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c != '\\' {
			out = append(out, c)
			continue
		}
		i++
		if i >= len(b) {
			return nil, false
		}
		switch e := b[i]; e {
		case '\n':
		case '\\', '\'', '"':
			out = append(out, e)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 't':
			out = append(out, '\t')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 'v':
			out = append(out, '\v')
		case 'a':
			out = append(out, 7)
		case '0', '1', '2', '3', '4', '5', '6', '7':
			v := int(e - '0')
			for k := 0; k < 2 && i+1 < len(b) && b[i+1] >= '0' && b[i+1] <= '7'; k++ {
				i++
				v = v*8 + int(b[i]-'0')
			}
			out = append(out, byte(v))
		case 'x':
			if i+2 >= len(b) || !isHexDigit(b[i+1]) || !isHexDigit(b[i+2]) {
				return nil, false
			}
			out = append(out, hexVal(b[i+1])<<4|hexVal(b[i+2]))
			i += 2
		default:
			out = append(out, '\\', e)
		}
	}
	return out, true
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// rawUnicodeEscapeOK is whether str(b, "raw-unicode-escape") succeeds: a
// \u needs 4 hex digits and a \U 8 that make a code point, when an odd
// number of backslashes comes before the u.
func rawUnicodeEscapeOK(b []byte) bool {
	for i := 0; i < len(b); {
		if b[i] != '\\' {
			i++
			continue
		}
		j := i
		for j < len(b) && b[j] == '\\' {
			j++
		}
		if (j-i)%2 == 1 && j < len(b) && (b[j] == 'u' || b[j] == 'U') {
			n := 4
			if b[j] == 'U' {
				n = 8
			}
			if j+n >= len(b) {
				return false
			}
			var v uint64
			for k := 1; k <= n; k++ {
				if !isHexDigit(b[j+k]) {
					return false
				}
				v = v<<4 | uint64(hexVal(b[j+k]))
			}
			if v > 0x10ffff {
				return false
			}
			i = j + 1 + n
			continue
		}
		i = j
	}
	return true
}

// utf8SurrogatePass is whether bytes decode as UTF-8 when encoded
// surrogates (ED A0..BF xx) are allowed.
func utf8SurrogatePass(b []byte) bool {
	for i := 0; i < len(b); {
		if b[i] < 0x80 {
			i++
			continue
		}
		if b[i] == 0xed && i+2 < len(b) && b[i+1] >= 0xa0 && b[i+1] <= 0xbf && b[i+2] >= 0x80 && b[i+2] <= 0xbf {
			i += 3
			continue
		}
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size <= 1 {
			return false
		}
		i += size
	}
	return true
}

func isPySpace(c byte) bool { return c == ' ' || c >= '\t' && c <= '\r' }

func trimPySpace(b []byte) []byte {
	return bytes.TrimFunc(b, func(r rune) bool { return r < 0x80 && isPySpace(byte(r)) })
}

// digitsOK is [0-9](_?[0-9])*: digits, with single underscores between.
func digitsOK(b []byte) bool {
	if len(b) == 0 || b[0] < '0' || b[0] > '9' || b[len(b)-1] == '_' {
		return false
	}
	for i := 1; i < len(b); i++ {
		if b[i] == '_' {
			if b[i-1] == '_' {
				return false
			}
			continue
		}
		if b[i] < '0' || b[i] > '9' {
			return false
		}
	}
	return true
}

// pyIntOK is whether int(bytes) succeeds: optional white space, a sign, and
// decimal digits with single underscores between them.
func pyIntOK(b []byte) bool {
	b = trimPySpace(b)
	if len(b) > 0 && (b[0] == '+' || b[0] == '-') {
		b = b[1:]
	}
	return digitsOK(b)
}

// pyFloatOK is whether float(bytes) succeeds.
func pyFloatOK(b []byte) bool {
	b = trimPySpace(b)
	if len(b) > 0 && (b[0] == '+' || b[0] == '-') {
		b = b[1:]
	}
	switch string(bytes.ToLower(b)) {
	case "inf", "infinity", "nan":
		return true
	}
	mant, exp := b, []byte(nil)
	if k := bytes.IndexAny(b, "eE"); k >= 0 {
		mant, exp = b[:k], b[k+1:]
		if len(exp) > 0 && (exp[0] == '+' || exp[0] == '-') {
			exp = exp[1:]
		}
		if !digitsOK(exp) {
			return false
		}
	}
	whole, frac, dot := bytes.Cut(mant, []byte("."))
	switch {
	case !dot:
		return digitsOK(whole)
	case len(whole) == 0:
		return digitsOK(frac)
	case len(frac) == 0:
		return digitsOK(whole)
	}
	return digitsOK(whole) && digitsOK(frac)
}
