package operator

import (
	"errors"
	"regexp"
	"regexp/syntax"
	"sort"
	"unicode/utf8"

	re2 "github.com/wasilibs/go-re2"
)

// maxCaptures is the number of TX.0 to TX.9 slots.
const maxCaptures = 10

// rx is the @rx operator: it matches when the pattern is found anywhere in
// the value.
//
// The pattern is compiled once in newRx, by two engines: Google's RE2,
// through the go-re2 library, which runs it, and Go's regexp, which stays
// for what RE2 doesn't do here (docs/engine/development-plan-re2.md). Both
// read the same syntax, find the same leftmost match and the same groups,
// and take time that grows only linearly with the value. Go's regexp has
// no DFA: on a long value it carries every live state of a pattern from
// byte to byte, which for CRS's long command patterns is thousands of
// states a byte; RE2 builds the DFA's states as it meets them and keeps
// them, so most bytes cost one look-up. Both are safe to use from many
// goroutines at once.
//
// Go's regexp runs the pattern when RE2 is switched off (Options.GoRegexp),
// when RE2 refuses the pattern (none of CRS's), and for a pattern in byte
// mode on a value that isn't pure ASCII (O5).
//
// Differences from ModSecurity, which uses the PCRE library:
//
//   - Go's regexp package uses RE2 syntax. It has no backreferences and no
//     lookaround; a pattern that needs them fails in newRx. In exchange,
//     matching time grows only linearly with the input.
//   - Go reads the value as UTF-8 text, PCRE as single bytes. A valid
//     multi-byte character counts as one character here and as several
//     there; each invalid byte counts as one in both. Patterns that only
//     name ASCII characters are not affected. A pattern that names a byte
//     above 0x7F is matched byte by byte instead; see byteMode.
//   - A pattern containing a macro is not supported.
type rx struct {
	re *regexp.Regexp
	// byteMode is set for a pattern that names bytes above 0x7F, written
	// as \x80 to \xff or as \x{80} to \x{ff}. In Go such an escape means the character with that
	// number, which in UTF-8 is two bytes, so the pattern would never find
	// the single byte it is looking for. In byte mode every byte of the
	// value is turned into the character with the same number before
	// matching, which makes "one character" mean "one byte" on both
	// sides, as it does in PCRE.
	byteMode bool
	// pre is a quick word test that comes first, or nil; see prefilter.
	pre *prefilter
	// r2 is the pattern compiled by RE2, or nil when Go's regexp runs it;
	// re2Err is then why RE2 refused it, or nil when RE2 is off.
	r2     *re2.Regexp
	re2Err error
}

// highByteEscape finds \x80 to \xff in a pattern, also in the form \x{80}.
var highByteEscape = regexp.MustCompile(`\\x(?:[89a-fA-F][0-9a-fA-F]|\{0*[89a-fA-F][0-9a-fA-F]\})`)

func newRx(pattern string, useRE2 bool) (Operator, error) {
	if hasMacro(pattern) {
		return nil, errors.New("a pattern containing a macro is not supported")
	}
	// (?s) lets "." match a newline, as ModSecurity's PCRE_DOTALL does.
	// "$" already means only the very end of the value in Go, which is
	// what PCRE_DOLLAR_ENDONLY sets.
	re, err := regexp.Compile("(?s)" + pattern)
	if err != nil {
		return nil, err
	}
	o := rx{re: re, byteMode: highByteEscape.MatchString(pattern)}
	if tree, err := syntax.Parse("(?s)"+pattern, syntax.Perl); err == nil {
		o.pre = newPrefilter(tree)
	}
	if useRE2 {
		o.r2, o.re2Err = re2.Compile("(?s)" + pattern)
	}
	return o, nil
}

// RE2Refused returns why RE2 did not take op's pattern, so that Go's
// regexp runs it, or nil: for an operator other than @rx, when RE2 is off,
// and when RE2 took the pattern.
func RE2Refused(op Operator) error {
	switch o := op.(type) {
	case not:
		return RE2Refused(o.inner)
	case rx:
		return o.re2Err
	}
	return nil
}

func (o rx) Match(value string, _ func(string) string) Result {
	ascii := isASCII(value)
	if o.pre != nil && ascii && !o.pre.mayMatch(value) {
		return Result{}
	}
	return o.match(value, ascii, nil)
}

// match runs the expression, its prefilter passed; ascii says whether the
// value is pure ASCII. A WordIndex calls it with what its scan found, and
// with the scan, which keeps the value as RE2 reads it (O4) for every rule
// that reads the same value.
func (o rx) match(value string, ascii bool, sc *Scan) Result {
	if o.r2 != nil && (ascii || !o.byteMode) {
		return o.matchRE2(value, ascii, sc)
	}
	if o.byteMode && !ascii {
		value := bytesAsRunes(value)
		if !o.re.MatchString(value) {
			return Result{}
		}
		m := o.re.FindStringSubmatch(value)
		if m == nil {
			return Result{}
		}
		if len(m) > maxCaptures {
			m = m[:maxCaptures]
		}
		for i := range m {
			m[i] = runesAsBytes(m[i])
		}
		return Result{Matched: true, Captures: m}
	}
	// Most values do not match. Finding that out without keeping track of
	// the groups is much cheaper; the groups are only looked for when
	// there is a match.
	if !o.re.MatchString(value) {
		return Result{}
	}
	m := o.re.FindStringSubmatch(value)
	if m == nil {
		return Result{}
	}
	if len(m) > maxCaptures {
		m = m[:maxCaptures]
	}
	return Result{Matched: true, Captures: m}
}

// matchRE2 runs the expression on RE2. The groups are the received bytes:
// where a byte that isn't UTF-8 was given to RE2 as U+FFFD, the positions
// RE2 found are mapped back (O3).
func (o rx) matchRE2(value string, ascii bool, sc *Scan) Result {
	text, fix := value, (*replaced)(nil)
	if !ascii {
		text, fix = readableText(value, sc)
	}
	// As with Go's regexp, finding out whether it matches is cheaper than
	// finding where: RE2 then needs only its DFA.
	if !o.r2.MatchString(text) {
		return Result{}
	}
	loc := o.r2.FindStringSubmatchIndex(text)
	if loc == nil {
		return Result{}
	}
	m := make([]string, min(len(loc)/2, maxCaptures))
	for i := range m {
		start, end := loc[2*i], loc[2*i+1]
		if start < 0 {
			continue // a group that took no part, "" as in Go's regexp
		}
		if fix != nil {
			start, end = fix.original(start), fix.original(end)
		}
		m[i] = value[start:end]
	}
	return Result{Matched: true, Captures: m}
}

// readableText returns value as RE2 must read it to find what Go's regexp
// finds (O4): RE2 stops reading at a byte that isn't UTF-8, while Go's
// regexp reads each such byte as U+FFFD, so each one is written as U+FFFD.
// fix maps positions back; it is nil when value is valid UTF-8, as almost
// every value is. With sc, the text is made once for the value.
func readableText(value string, sc *Scan) (text string, fix *replaced) {
	if sc != nil && sc.readable {
		return sc.text, sc.fix
	}
	text = value
	if !utf8.ValidString(value) {
		fix = &replaced{}
		b := make([]byte, 0, len(value)+len(value)/8)
		for i := 0; i < len(value); {
			r, n := utf8.DecodeRuneInString(value[i:])
			if r == utf8.RuneError && n == 1 {
				fix.at = append(fix.at, len(b))
				b = utf8.AppendRune(b, utf8.RuneError)
			} else {
				b = append(b, value[i:i+n]...)
			}
			i += n
		}
		text = string(b)
	}
	if sc != nil {
		sc.readable, sc.text, sc.fix = true, text, fix
	}
	return text, fix
}

// replaced records where readableText wrote U+FFFD for a byte.
type replaced struct {
	// at are the positions in the new text, ascending, of each U+FFFD
	// written for a byte; each made the text two bytes longer.
	at []int
}

// original returns the position in the received value of position p of
// the new text. RE2 matches whole characters, so p is never inside one of
// the U+FFFD written.
func (r *replaced) original(p int) int {
	return p - 2*sort.SearchInts(r.at, p)
}

func isASCII(s string) bool {
	// Eight bytes at a time: one test for the eight, not one each.
	i := 0
	for ; i+8 <= len(s); i += 8 {
		if (s[i]|s[i+1]|s[i+2]|s[i+3]|s[i+4]|s[i+5]|s[i+6]|s[i+7])&0x80 != 0 {
			return false
		}
	}
	for ; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// bytesAsRunes returns a string in which every byte of s has become the
// character with the same number.
func bytesAsRunes(s string) string {
	runes := make([]rune, len(s))
	for i := 0; i < len(s); i++ {
		runes[i] = rune(s[i])
	}
	return string(runes)
}

// runesAsBytes is the reverse of bytesAsRunes.
func runesAsBytes(s string) string {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		out = append(out, byte(r))
	}
	return string(out)
}
