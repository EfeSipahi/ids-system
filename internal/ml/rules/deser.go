package rules

import (
	"bytes"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/EfeSipahi/ids-system/internal/ml/lorica"
	"github.com/EfeSipahi/ids-system/internal/ml/pytext"
)

// DeserVersion is deser_rules.RULE_VERSION.
const DeserVersion = 1

const (
	deserMinChars = 10    // MIN_CHARS: shorter values can't hold any format
	deserMaxBytes = 65536 // MAX_BYTES: longer decoded data is cut
)

// The outcomes of a format's check.
const (
	OutcomeAlarm     = "alarm"
	OutcomeNoObject  = "no-object"
	OutcomeNotParsed = "not-parsed"
)

// An Observation is what deser_rules.scan finds of one format in one
// decoding of a value.
type Observation struct {
	Format, Outcome, Check, Decoding string
}

var (
	javaMagic    = []byte{0xac, 0xed, 0x00, 0x05}
	dotnetHeader = []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	pickle0Re    = regexp.MustCompile(`(?:^|[\n(])[ci][A-Za-z_][\w.]*\n[A-Za-z_][\w.]*\n`)
	hexRe        = regexp.MustCompile(`(?:0x)?([0-9A-Fa-f]{16,})`)
	hexStarts    = []string{"aced0005", "8002", "8003", "8004", "8005", "0001000000ffffffff"}
)

const nodeMarker = "_$$ND_FUNC$$_"

// Scan is deser_rules.scan: every observation of a value, in the rule's
// order: the text formats of each text form, then the binary formats of each
// byte form (and the text formats of decoded base64 and hex).
func Scan(value string) []Observation {
	if value == "" || utf8.RuneCountInString(value) < deserMinChars {
		return nil
	}
	texts := textForms(value)
	var obs []Observation
	for _, t := range texts {
		for _, o := range checkText(t.s) {
			o.Decoding = t.dec
			obs = append(obs, o)
		}
	}
	for _, f := range byteForms(value, texts) {
		if o, ok := checkBytes(f.b); ok {
			o.Decoding = f.dec
			obs = append(obs, o)
		}
		if f.dec == "base64" || f.dec == "hex" {
			for _, o := range checkText(pytext.Latin1(f.b)) {
				o.Decoding = f.dec
				obs = append(obs, o)
			}
		}
	}
	return obs
}

// Match is deser_rules.match: the first alarm of a value.
func Match(value string) (Observation, bool) {
	for _, o := range Scan(value) {
		if o.Outcome == OutcomeAlarm {
			return o, true
		}
	}
	return Observation{}, false
}

type textForm struct{ dec, s string }

// textForms is _text_forms: the value, then each decoding pass that changed
// it, as in the normalisation but without lower case.
func textForms(value string) []textForm {
	forms := []textForm{{"raw", value}}
	text := value
	for range 2 {
		before := text
		text = lorica.DecodePass(text)
		if text == before {
			break
		}
		forms = append(forms, textForm{"url", text})
	}
	return forms
}

type byteForm struct {
	dec string
	b   []byte
}

// byteForms is _byte_forms.
func byteForms(value string, texts []textForm) []byteForm {
	var out []byteForm
	if b, ok := pytext.Latin1Bytes(value); ok {
		out = append(out, byteForm{"raw", b})
	} else {
		out = append(out, byteForm{"raw", []byte(value)})
	}
	if strings.Contains(value, "%") {
		out = append(out, byteForm{"url-bytes", pytext.UnquoteToBytes([]byte(value))})
	}
	seen, seenHex := map[string]bool{}, map[string]bool{}
	for _, t := range texts {
		if utf8.RuneCountInString(t.s) < 16 {
			continue
		}
		for _, token := range lorica.B64Tokens(t.s, 3) {
			if seen[token] {
				continue
			}
			seen[token] = true
			if raw := lorica.DecodeB64(token); len(raw) > 0 {
				out = append(out, byteForm{"base64", raw})
			}
		}
		for _, m := range hexRe.FindAllStringSubmatch(t.s, -1) {
			h := m[1]
			if len(h)%2 != 0 || seenHex[h] || !hexStart(h) {
				continue
			}
			seenHex[h] = true
			if len(h) > 2*deserMaxBytes {
				h = h[:2*deserMaxBytes]
			}
			b, err := hex.DecodeString(h)
			if err == nil {
				out = append(out, byteForm{"hex", b})
			}
		}
	}
	return out
}

func hexStart(h string) bool {
	if len(h) > 18 {
		h = h[:18]
	}
	h = strings.ToLower(h)
	for _, s := range hexStarts {
		if strings.HasPrefix(h, s) {
			return true
		}
	}
	return false
}

// checkBytes is check_bytes: the first of pickle, Java and .NET that the
// bytes are.
func checkBytes(b []byte) (Observation, bool) {
	if o, ok := checkPickle(b); ok {
		return o, true
	}
	if o, ok := checkJava(b); ok {
		return o, true
	}
	return checkDotnet(b)
}

func checkPickle(b []byte) (Observation, bool) {
	var kind string
	switch {
	case len(b) >= 2 && b[0] == 0x80 && b[1] >= 2 && b[1] <= 5:
		kind = "protocol-" + string(rune('0'+b[1]))
	case len(b) > 0 && (b[0] == 'c' || b[0] == 'i' || b[0] == '(') && pickle0Re.Match(b[:min(len(b), 512)]) && endsWithDot(b):
		kind = "protocol-0"
	default:
		return Observation{}, false
	}
	if len(b) > deserMaxBytes {
		b = b[:deserMaxBytes]
	}
	ops, ok := genops(b)
	if !ok {
		return Observation{"pickle", OutcomeNotParsed, kind, ""}, true
	}
	global := ops["GLOBAL"] || ops["STACK_GLOBAL"] || ops["INST"]
	call := ops["REDUCE"] || ops["INST"] || ops["OBJ"] || ops["NEWOBJ"] || ops["NEWOBJ_EX"] || ops["BUILD"]
	if global && call {
		return Observation{"pickle", OutcomeAlarm, kind + " global+call", ""}, true
	}
	return Observation{"pickle", OutcomeNoObject, kind, ""}, true
}

// endsWithDot is b.rstrip()[-1:] == b".", with bytes' white space.
func endsWithDot(b []byte) bool {
	t := bytes.TrimRight(b, " \t\n\r\x0b\x0c")
	return len(t) > 0 && t[len(t)-1] == '.'
}

func checkJava(b []byte) (Observation, bool) {
	if !bytes.HasPrefix(b, javaMagic) {
		return Observation{}, false
	}
	o := Observation{Format: "java"}
	switch {
	case len(b) < 6:
		o.Outcome, o.Check = OutcomeNotParsed, "header"
	case b[4] != 0x73:
		o.Outcome, o.Check = OutcomeNoObject, "first 0x"+hex.EncodeToString(b[4:5])
	case b[5] == 0x7d:
		o.Outcome, o.Check = OutcomeAlarm, "object proxy-classdesc"
	case b[5] != 0x72 || len(b) < 8:
		o.Outcome, o.Check = OutcomeNotParsed, "object"
	default:
		n := int(b[6])<<8 | int(b[7])
		name := b[8:min(len(b), 8+n)]
		if n == 0 || len(name) < n || !visibleASCII(name) {
			o.Outcome, o.Check = OutcomeNotParsed, "classdesc"
		} else {
			o.Outcome, o.Check = OutcomeAlarm, "object classdesc"
		}
	}
	return o, true
}

// visibleASCII is _JAVA_NAME.fullmatch: [\x21-\x7e]+.
func visibleASCII(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func checkDotnet(b []byte) (Observation, bool) {
	if bytes.HasPrefix(b, dotnetHeader) {
		return Observation{"dotnet", OutcomeAlarm, "binaryformatter header", ""}, true
	}
	if bytes.HasPrefix(b, dotnetHeader[:9]) {
		return Observation{"dotnet", OutcomeNotParsed, "binaryformatter header", ""}, true
	}
	return Observation{}, false
}

// checkText is check_text: a PHP object, a JSON $type with a .NET type
// name, a node-serialize function.
func checkText(t string) []Observation {
	var out []Observation
	if strings.Contains(t, "O:") && phpObject(t) {
		out = append(out, Observation{"php", OutcomeAlarm, "object", ""})
	}
	if strings.Contains(t, "$type") && dotnetType(t) {
		out = append(out, Observation{"dotnet", OutcomeAlarm, "json $type", ""})
	}
	if strings.Contains(t, nodeMarker) {
		out = append(out, Observation{"node", OutcomeAlarm, "function marker", ""})
	}
	return out
}

// phpObject is the PHP part of check_text: O:<n>:"<name>":<k>:{ where the
// name is n bytes of a PHP class name. Python's \d takes any Unicode digit,
// and int() reads it.
func phpObject(t string) bool {
	for i := 0; i+1 < len(t); {
		j := strings.Index(t[i:], "O:")
		if j < 0 {
			return false
		}
		start := i + j
		k, n, digits := start+2, 0, 0
		for k < len(t) && digits < 6 {
			r, size := utf8.DecodeRuneInString(t[k:])
			d := pytext.Digit(r)
			if d < 0 {
				break
			}
			n = n*10 + d
			k += size
			digits++
		}
		if digits >= 1 && digits <= 5 && strings.HasPrefix(t[k:], `:"`) {
			end := k + 2 // the regex's match ends after :"
			if n > 0 {
				name, after := takeRunes(t[end:], n)
				if len(name) == n && phpName(name) && phpAfter(t[end+after:]) {
					return true
				}
			}
			i = end
			continue
		}
		i = start + 1
	}
	return false
}

// takeRunes gives the first n characters of s, or all of s when it is
// shorter, and the bytes they take.
func takeRunes(s string, n int) (string, int) {
	i := 0
	for c := 0; c < n; c++ {
		if i >= len(s) {
			return s, len(s)
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
	}
	return s[:i], i
}

// phpName is _PHP_NAME.fullmatch.
func phpName(s string) bool {
	for i, r := range s {
		ok := r == '_' || r == '\\' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= 0x80 && r <= 0xffff
		if i > 0 {
			ok = ok || r >= '0' && r <= '9'
		}
		if !ok {
			return false
		}
	}
	return s != ""
}

// phpAfter is _PHP_AFTER.match: ":<1 to 5 digits>:{.
func phpAfter(s string) bool {
	if !strings.HasPrefix(s, `":`) {
		return false
	}
	k, digits := 2, 0
	for k < len(s) && digits < 6 {
		r, size := utf8.DecodeRuneInString(s[k:])
		if pytext.Digit(r) < 0 {
			break
		}
		k += size
		digits++
	}
	return digits >= 1 && digits <= 5 && strings.HasPrefix(s[k:], ":{")
}

// dotnetType is the $type part of check_text: the first
// "$type"\s*:\s*"<1 to 512 characters>" whose name, stripped, is a .NET type
// name with a namespace.
func dotnetType(t string) bool {
	const key = `"$type"`
	for i := 0; ; {
		j := strings.Index(t[i:], key)
		if j < 0 {
			return false
		}
		k := i + j + len(key)
		i = i + j + 1
		k = skipSpace(t, k)
		if k >= len(t) || t[k] != ':' {
			continue
		}
		k = skipSpace(t, k+1)
		if k >= len(t) || t[k] != '"' {
			continue
		}
		k++
		q := strings.IndexByte(t[k:], '"')
		if q < 0 {
			continue
		}
		name := t[k : k+q]
		if n := utf8.RuneCountInString(name); n < 1 || n > 512 {
			continue
		}
		return dotnetName(pytext.Strip(name))
	}
}

func skipSpace(t string, k int) int {
	for k < len(t) {
		r, size := utf8.DecodeRuneInString(t[k:])
		if !pytext.IsSpace(r) {
			break
		}
		k += size
	}
	return k
}

// dotnetName is _DOTNET_NAME.fullmatch:
// [A-Za-z_][\w`+\[\]]*(?:\.[A-Za-z_][\w`+\[\]]*)+(?:\s*,.*)?
// Its parts can't overlap, so reading each as far as it goes gives the
// regex's answer.
func dotnetName(s string) bool {
	k := 0
	part := func() bool {
		if k >= len(s) || !(isASCIILetter(s[k]) || s[k] == '_') {
			return false
		}
		k++
		for k < len(s) {
			r, size := utf8.DecodeRuneInString(s[k:])
			if !(pytext.IsWord(r) || r == '`' || r == '+' || r == '[' || r == ']') {
				break
			}
			k += size
		}
		return true
	}
	if !part() {
		return false
	}
	segments := 0
	for k < len(s) && s[k] == '.' {
		k++
		if !part() {
			return false
		}
		segments++
	}
	if segments == 0 {
		return false
	}
	if k == len(s) {
		return true
	}
	k = skipSpace(s, k)
	return k < len(s) && s[k] == ',' && !strings.Contains(s[k:], "\n")
}

func isASCIILetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
