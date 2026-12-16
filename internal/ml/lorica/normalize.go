// Package lorica reads a request the way Lorica's Python reads it: its split
// into fields (split_fields.py, common_format.py), its normalisation of a
// value and the readable text inside base64 (model_features.py). Every
// engine for a Lorica model and the two side rules use it. The text
// functions are Python's (internal/ml/pytext), so the results are the same
// as Lorica's to the character; the test vectors of each model package hold
// them to that.
package lorica

import (
	"encoding/base64"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/EfeSipahi/ids-system/internal/ml/pytext"
)

// The normalisation versions this IDS has (model_features.NORM_VERSIONS):
// 2 is the path rule's, 3 the v6 model's. Version 1 was only Lorica's
// first model.
const (
	NormVersion2 = 2
	NormVersion3 = 3
)

// extraPasses is EXTRA_DECODE_PASSES: up to two more decoding passes.
const extraPasses = 2

// Cut is how a long value is cut (MAX_CHARS, HEAD, TAIL): past Max
// characters, the first Head and the last Tail are kept.
type Cut struct{ Max, Head, Tail int }

// V6Cut is the cut of the v6 model and of the path rule.
var V6Cut = Cut{Max: 2048, Head: 1536, Tail: 512}

var percentRe = regexp.MustCompile(`%[0-9A-Fa-f]{2}|%u[0-9A-Fa-f]{4}`)

// hasEntity is _ENTITY.search: "&", then "#" and decimal digits, "#x" and
// hex digits, or ASCII letters, then ";". The decimal digits are re's \d,
// which in Python takes any Unicode digit.
func hasEntity(text string) bool {
	for i := strings.IndexByte(text, '&'); i >= 0 && i < len(text); {
		j := i + 1
		switch {
		case j < len(text) && text[j] == '#' && j+1 < len(text) && (text[j+1] == 'x' || text[j+1] == 'X') && j+2 < len(text) && isHexByte(text[j+2]):
			k := j + 2
			for k < len(text) && isHexByte(text[k]) {
				k++
			}
			if k < len(text) && text[k] == ';' {
				return true
			}
			// "#x" may also start decimal digits: "&#x" can't, so go on.
		case j < len(text) && text[j] == '#':
			k, n := j+1, 0
			for k < len(text) {
				r, size := utf8.DecodeRuneInString(text[k:])
				if pytext.Digit(r) < 0 {
					break
				}
				k += size
				n++
			}
			if n > 0 && k < len(text) && text[k] == ';' {
				return true
			}
		default:
			k := j
			for k < len(text) && (text[k] >= 'a' && text[k] <= 'z' || text[k] >= 'A' && text[k] <= 'Z') {
				k++
			}
			if k > j && k < len(text) && text[k] == ';' {
				return true
			}
		}
		next := strings.IndexByte(text[i+1:], '&')
		if next < 0 {
			return false
		}
		i += 1 + next
	}
	return false
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// DecodePass is one decoding pass of normalize_passes and of the
// deserialization rule's text forms: %uXXXX and percent codes when the text
// has a percent code, then HTML references when it has one.
func DecodePass(text string) string {
	if percentRe.MatchString(text) {
		text = pytext.Unquote(pytext.UnquoteU(text))
	}
	if hasEntity(text) {
		text = pytext.HTMLUnescape(text)
	}
	return text
}

// Normalize is normalize_passes: the value with up to two more decoding
// passes, in lower case, "+" as a space, white space marked, cut; and the
// number of passes that changed the text (0, 1 or 2). version is 2 or 3.
func Normalize(value string, version int, cut Cut) (string, int) {
	text := value
	passes := 0
	for range extraPasses {
		before := text
		text = DecodePass(text)
		if text == before {
			break
		}
		passes++
	}
	text = pytext.Lower(text)
	text = strings.ReplaceAll(text, "+", " ")
	text = markSpace(text, version >= NormVersion3)
	// Lone surrogates are U+FFFD already (internal/ml/pytext).
	if n := utf8.RuneCountInString(text); n > cut.Max {
		text = headTail(text, n, cut)
	}
	return text, passes
}

// markSpace replaces each run of white space by one space, or, with
// lineBreaks, by one "\n" when the run holds \r or \n.
func markSpace(text string, lineBreaks bool) string {
	var b strings.Builder
	b.Grow(len(text))
	inRun, brk := false, false
	flush := func() {
		if brk {
			b.WriteByte('\n')
		} else {
			b.WriteByte(' ')
		}
	}
	for _, r := range text {
		if pytext.IsSpace(r) {
			if !inRun {
				inRun, brk = true, false
			}
			if lineBreaks && (r == '\n' || r == '\r') {
				brk = true
			}
			continue
		}
		if inRun {
			flush()
			inRun = false
		}
		b.WriteRune(r)
	}
	if inRun {
		flush()
	}
	return b.String()
}

// headTail keeps the first cut.Head and the last cut.Tail characters of a
// text of n characters.
func headTail(text string, n int, cut Cut) string {
	head, i := 0, 0
	for i = range text {
		if head == cut.Head {
			break
		}
		head++
	}
	tailStart, k := len(text), 0
	for k < cut.Tail && tailStart > 0 {
		_, size := utf8.DecodeLastRuneInString(text[:tailStart])
		tailStart -= size
		k++
	}
	return text[:i] + text[tailStart:]
}

// The base64 text (model_features.base64_text).
const (
	b64MinText   = 8
	b64Wordish   = 0.9
	b64MaxTokens = 3
	b64MaxValue  = 16384
)

var (
	b64TokenRe    = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)
	hexOrDigitsRe = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
)

// B64Tokens are the distinct base64 tokens of text, the longest first and,
// at equal length, in the order of their text; at most max of them.
func B64Tokens(text string, max int) []string {
	found := b64TokenRe.FindAllString(text, -1)
	if len(found) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(found))
	tokens := found[:0:0]
	for _, t := range found {
		if !seen[t] {
			seen[t] = true
			tokens = append(tokens, t)
		}
	}
	sort.Slice(tokens, func(i, j int) bool {
		if len(tokens[i]) != len(tokens[j]) {
			return len(tokens[i]) > len(tokens[j])
		}
		return tokens[i] < tokens[j]
	})
	if len(tokens) > max {
		tokens = tokens[:max]
	}
	return tokens
}

// DecodeB64 is _decode_b64: the bytes of a token, or nil when it is not
// base64: a length no base64 has, a hex string or number, or both alphabets
// mixed.
func DecodeB64(token string) []byte {
	core := strings.TrimRight(token, "=")
	if len(core)%4 == 1 || hexOrDigitsRe.MatchString(core) {
		return nil
	}
	urlSafe := strings.ContainsAny(core, "-_")
	if urlSafe && strings.ContainsAny(core, "+/") {
		return nil
	}
	padded := core + strings.Repeat("=", (4-len(core)%4)%4)
	enc := base64.StdEncoding
	if urlSafe {
		enc = base64.URLEncoding
	}
	b, err := enc.DecodeString(padded)
	if err != nil {
		return nil
	}
	return b
}

// Base64Text is base64_text: the readable text inside the base64 tokens of
// a value, and false when there is none.
func Base64Text(value string) (string, bool) {
	n := utf8.RuneCountInString(value)
	if n < 16 || n > b64MaxValue {
		return "", false
	}
	var parts []string
	for _, token := range B64Tokens(value, b64MaxTokens) {
		raw := DecodeB64(token)
		if len(raw) == 0 {
			continue
		}
		if utf8.Valid(raw) {
			text := string(raw)
			total, good := 0, 0
			for _, r := range text {
				total++
				if pytext.IsPrintable(r) || r == '\t' || r == '\r' || r == '\n' {
					good++
				}
			}
			if float64(good) >= 0.9*float64(total) {
				parts = append(parts, text)
				continue
			}
		}
		parts = append(parts, readableRuns(raw)...)
	}
	text := strings.Join(parts, " ")
	visible := 0
	for _, r := range text {
		if !pytext.IsSpace(r) {
			visible++
		}
	}
	if visible < b64MinText {
		return "", false
	}
	return text, true
}

// readableRuns are the runs of 5 or more printable ASCII bytes that are
// mostly letters, digits, spaces and ./_:- (_READABLE_RUN, _WORDISH).
func readableRuns(raw []byte) []string {
	var out []string
	for i := 0; i < len(raw); {
		if raw[i] < 0x20 || raw[i] > 0x7e {
			i++
			continue
		}
		j := i
		for j < len(raw) && raw[j] >= 0x20 && raw[j] <= 0x7e {
			j++
		}
		if j-i >= 5 {
			run := raw[i:j]
			w := 0
			for _, c := range run {
				if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte(" ./_:-", c) >= 0 {
					w++
				}
			}
			if float64(w) >= b64Wordish*float64(len(run)) {
				out = append(out, string(run))
			}
		}
		i = j
	}
	return out
}

// Short is train_model.short: a value too short to score, with fewer than
// minChars characters once white space is stripped.
func Short(value string, minChars int) bool {
	return minChars > 0 && utf8.RuneCountInString(pytext.Strip(value)) < minChars
}
