package rules

import (
	"strings"
	"testing"
	"time"
)

func TestPickle(t *testing.T) {
	cases := []struct {
		name, data, outcome, check string
	}{
		{"protocol 0 os.system", "cos\nsystem\n(S'id'\ntR.", OutcomeAlarm, "protocol-0 global+call"},
		{"protocol 4 stack global", "\x80\x04\x95\x15\x00\x00\x00\x00\x00\x00\x00\x8c\x02os\x94\x8c\x06system\x94\x93\x94\x8c\x02id\x94\x85\x94R\x94.", OutcomeAlarm, "protocol-4 global+call"},
		{"protocol 2 plain list", "\x80\x02]q\x00(K\x01K\x02e.", OutcomeNoObject, "protocol-2"},
		{"cut short", "\x80\x04\x95\x15\x00\x00\x00\x00\x00\x00\x00\x8c\x02o", OutcomeNotParsed, "protocol-4"},
		{"unknown opcode", "\x80\x03\xff.", OutcomeNotParsed, "protocol-3"},
		{"no STOP", "\x80\x02K\x01", OutcomeNotParsed, "protocol-2"},
	}
	for _, c := range cases {
		o, ok := checkPickle([]byte(c.data))
		if !ok || o.Outcome != c.outcome || o.Check != c.check {
			t.Errorf("%s: %+v %v; want %s %s", c.name, o, ok, c.outcome, c.check)
		}
	}
	if _, ok := checkPickle([]byte("hello world")); ok {
		t.Error("text taken for a pickle")
	}
}

func TestReaders(t *testing.T) {
	for _, c := range []struct {
		in string
		ok bool
	}{{"12", true}, {" -1_000 ", true}, {"1__0", false}, {"_1", false}, {"1_", false}, {"", false}, {"0x10", false}} {
		if pyIntOK([]byte(c.in)) != c.ok {
			t.Errorf("int(%q): %v", c.in, !c.ok)
		}
	}
	for _, c := range []struct {
		in string
		ok bool
	}{{"1.5", true}, {".5", true}, {"5.", true}, {"1e5", true}, {"-inf", true}, {"NaN", true}, {"1_0.5", true}, {"1e", false}, {".", false}, {"1.5.2", false}, {"infx", false}} {
		if pyFloatOK([]byte(c.in)) != c.ok {
			t.Errorf("float(%q): %v", c.in, !c.ok)
		}
	}
	for _, c := range []struct {
		in string
		ok bool
	}{{`a\x41`, true}, {`\777`, true}, {`a\`, false}, {`\x4`, false}, {`\xZZ`, false}, {`\q`, true}} {
		if _, ok := escapeDecode([]byte(c.in)); ok != c.ok {
			t.Errorf("escape_decode(%q): %v", c.in, ok)
		}
	}
	for _, c := range []struct {
		in string
		ok bool
	}{{`\u0041`, true}, {`\\u00`, true}, {`\u00`, false}, {`\U00110000`, false}, {`\U0010ffff`, true}, {`\\\u12`, false}} {
		if rawUnicodeEscapeOK([]byte(c.in)) != c.ok {
			t.Errorf("raw-unicode-escape(%q): %v", c.in, !c.ok)
		}
	}
}

func TestText(t *testing.T) {
	cases := []struct {
		in     string
		format string
	}{
		{`O:8:"stdClass":1:{s:1:"a";i:1;}`, "php"},
		{`a:1:{i:0;O:4:"Evil":0:{}}`, "php"},
		{`{"$type":"System.Windows.Data.ObjectDataProvider, PresentationFramework","x":1}`, "dotnet"},
		{`{"rce":"_$$ND_FUNC$$_function(){require('child_process')}()"}`, "node"},
		{"rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==", "java"},
		{"aced0005737200116a6176612e7574696c2e486173684d6170", "java"},
	}
	for _, c := range cases {
		o, ok := Match(c.in)
		if !ok || o.Format != c.format {
			t.Errorf("%q: %+v %v; want %s", c.in, o, ok, c.format)
		}
	}
	for _, in := range []string{`O:3:"ab":1:{`, `{"$type":"Simple"}`, "plain text value", `O:0:"":0:{}`} {
		if o, ok := Match(in); ok {
			t.Errorf("%q matched %+v", in, o)
		}
	}
}

// FuzzScan: any value is scanned without a panic, in time bounded by its
// size.
func FuzzScan(f *testing.F) {
	f.Add("cos\nsystem\n(S'id'\ntR.")
	f.Add("gASVFQAAAAAAAACMAm9zlIwGc3lzdGVtlJOUjAJpZJSFlFKULg==")
	f.Add(`O:8:"stdClass":1:{} {"$type":"A.B, C"} _$$ND_FUNC$$_`)
	f.Add("%80%04%95" + strings.Repeat("%8c", 20))
	f.Fuzz(func(t *testing.T, v string) {
		start := time.Now()
		Scan(v)
		if d := time.Since(start); d > time.Second+time.Duration(len(v))*20*time.Microsecond {
			t.Fatalf("Scan took %v for %d bytes", d, len(v))
		}
	})
}
