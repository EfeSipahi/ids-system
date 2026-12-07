package engine

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/offline"
)

// referenceFile holds what the Coraza engine found for the example
// requests. It is written by tools/coraza-reference; see the README next to
// the file.
// There is one file per paranoia level that is compared: level 1, the
// default, and level 4, at which every rule runs.
var referenceFiles = []string{
	"../../testdata/reference/coraza-first-engine.json",
	"../../testdata/reference/coraza-first-engine-pl4.json",
	// The requests with a response
	// (docs/engine/development-plan-response-rules.md, stage 6).
	"../../testdata/reference/coraza-responses.json",
	"../../testdata/reference/coraza-responses-pl4.json",
}

// minimumCompared is how many requests of each reference file must be
// compared, and how many of them with a match, so that the comparison
// does not shrink without notice.
var minimumCompared = map[string][2]int{
	"coraza-first-engine.json":     {3900, 2200},
	"coraza-first-engine-pl4.json": {3900, 2200},
	"coraza-responses.json":        {119, 70},
	"coraza-responses-pl4.json":    {119, 70},
}

type referenceDoc struct {
	Engine        string `json:"engine"`
	ParanoiaLevel int    `json:"paranoia_level"`
	Results       []struct {
		Source        string `json:"source"`
		Index         int    `json:"index"`
		Name          string `json:"name"`
		Score         int    `json:"score"`
		OutboundScore int    `json:"outbound_score"`
		Matches       []struct {
			RuleID    int      `json:"rule_id"`
			Variables []string `json:"variables"`
		} `json:"matches"`
	} `json:"results"`
}

// compared reports whether a rule's matches are compared. Those are the
// detection rules of files 930, 941 and 942 and the rule that evaluates the
// score. Setup rules are left out: some of them are excluded in our
// configuration, and the reference lists some that only log in Coraza.
func compared(ruleID int) bool {
	// The detection rules of files 911 to 944, and the one rule of 949
	// that reports the total; of the response files 950 to 956, and the
	// one rule of 959 that reports the outbound total. File 980 is left
	// out: its rules of phase 5 only write ModSecurity's log line, which
	// the IDS does not run (B1).
	file := ruleID / 1000
	return (file >= 911 && file <= 944) || ruleID == 949110 || (file >= 950 && file <= 956) || ruleID == 959100
}

// TestAgainstCoraza compares our engine with the reference engine, request
// by request: which rules matched, in which places and how often, and the
// total anomaly score.
//
// Two kinds of request are treated specially:
//
//   - A request whose body our engine could not read to its end is not
//     compared; the request itself reports that.
//
//   - The requests in knownDifferences are compared on nothing; each has a
//     written reason.
//
//   - A request with a parameter or header value that is not valid UTF-8 is
//     compared on the set of matched rules only. Coraza's utf8toUnicode
//     rewrites an invalid byte as %ufffd; ours copies the byte, as
//     ModSecurity v2 does. Coraza's value therefore changes at that step,
//     and a multiMatch rule such as 930110 tests it one more time. The rule
//     is found by both engines; Coraza counts it more often and ends with a
//     higher score.
//
//   - A request with a body of a type that has no reader, such as
//     text/plain. We give such a body to the rules as one text, the
//     variable REQUEST_BODY, which is what ModSecurity does with the CRS
//     defaults (CRS rule 901340). Coraza also splits it into parameters as
//     if it were a form. So Coraza may have more matches, all of them in
//     ARGS or ARGS_NAMES, and a higher score, which can also bring rule
//     949110. Everything we find, Coraza must find too. CRS test 934210-9
//     shows the cost of Coraza's way: a JSON text sent as text/plain
//     becomes one long parameter name, and SQL injection rules match it.
//
//   - A request whose target Go's URL parser, which Coraza uses, rejects or
//     writes differently. Coraza then sees REQUEST_URI re-encoded ("\"
//     becomes "%5C"), or, when the parser rejects the target, takes the
//     path for REQUEST_FILENAME without decoding it. ModSecurity uses the
//     path as sent for REQUEST_URI, and we do the same; for
//     REQUEST_FILENAME we decode it once, as Coraza does for every target
//     its parser accepts. On such a request we may have more matches, on
//     REQUEST_URI or REQUEST_FILENAME only (rules 920460 and 920250), and
//     a higher score. Coraza must not find anything that we do not.
//
// knownDifferences lists single requests on which the two engines are known
// to disagree, with the reason. The key is the example file and the position
// in it.
var knownDifferences = map[string]string{
	// A request line without a version (HTTP/0.9). Apache gives
	// ModSecurity the line as sent, "GET /", and so does our engine; the
	// reference program has to give Coraza a version, so its REQUEST_LINE
	// is "GET / HTTP/0.9". Rule 920100 therefore finds an invalid line only
	// in ours, and the exception of rule 905100, which looks for exactly
	// "GET /", applies only in ours.
	"920430#4":            "REQUEST_LINE of an HTTP/0.9 request",
	"common-exceptions#6": "REQUEST_LINE of an HTTP/0.9 request",
}

func TestAgainstCoraza(t *testing.T) {
	for _, file := range referenceFiles {
		t.Run(filepath.Base(file), func(t *testing.T) { compareWithCoraza(t, file) })
	}
}

func compareWithCoraza(t *testing.T, referenceFile string) {
	data, err := os.ReadFile(referenceFile)
	if err != nil {
		t.Fatal(err)
	}
	var ref referenceDoc
	if err := json.Unmarshal(data, &ref); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ref.Engine, "coraza v3.") {
		t.Fatalf("reference engine = %q", ref.Engine)
	}

	rs := loadWithResponsesAt(t, crsTestConfig, ref.ParanoiaLevel)
	examples := map[string][]offline.Example{}
	load := func(source string) []offline.Example {
		if list, ok := examples[source]; ok {
			return list
		}
		var path string
		for _, dir := range []string{"", "crs", "generated"} {
			path = filepath.Join("../../testdata/requests", dir, source+".json")
			if _, err := os.Stat(path); err == nil {
				break
			}
		}
		list, err := offline.LoadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		examples[source] = list
		return list
	}

	comparedCount, skipped, withMatches, differences := 0, 0, 0, 0
	unparsed, unparsedDiffer, unparsedRulesDiffer := 0, 0, 0
	reencoded := 0
	invalidUTF8, invalidUTF8Differ := 0, 0
	seenKnown := map[string]bool{}
	for _, want := range ref.Results {
		list := load(want.Source)
		if want.Index > len(list) || list[want.Index-1].Name != want.Name {
			t.Fatalf("%s #%d: the reference does not belong to the current example files; run tools/coraza-reference again", want.Source, want.Index)
		}
		ex := list[want.Index-1]
		// A body that a reader gave up on is not compared.
		noReader := !ex.Request.Status.Body.Complete() && ex.Request.Status.BodyFormat == ""
		if !ex.Request.Status.Body.Complete() && !noReader {
			skipped++
			continue
		}
		key := fmt.Sprintf("%s#%d", want.Source, want.Index)
		if _, known := knownDifferences[key]; known {
			seenKnown[key] = true
			continue
		}
		comparedCount++

		var wantMatches []string
		for _, m := range want.Matches {
			if !compared(m.RuleID) {
				continue
			}
			for _, v := range m.Variables {
				wantMatches = append(wantMatches, fmt.Sprintf("%d@%s", m.RuleID, comparableName(v)))
			}
		}
		res := rs.Evaluate(ex.Request)
		var gotMatches []string
		for _, m := range res.Matches {
			if compared(m.RuleID) {
				gotMatches = append(gotMatches, fmt.Sprintf("%d@%s", m.RuleID, comparableName(m.VarName)))
			}
		}
		if len(wantMatches) > 0 {
			withMatches++
		}
		// The order of matches inside one rule is not compared.
		sort.Strings(wantMatches)
		sort.Strings(gotMatches)
		// The reference holds the score that rule 949110 reports, so it is
		// 0 for a request whose score stays below the threshold. Ours is
		// brought to the same form.
		gotScore := res.Score("blocking_inbound_anomaly_score")
		if gotScore < res.Score("inbound_anomaly_score_threshold") {
			gotScore = 0
		}
		// The same for the outbound score, which rule 959100 reports.
		gotOutbound := res.Score("blocking_outbound_anomaly_score")
		if gotOutbound < res.Score("outbound_anomaly_score_threshold") {
			gotOutbound = 0
		}
		same := strings.Join(gotMatches, " ") == strings.Join(wantMatches, " ") && gotScore == want.Score && gotOutbound == want.OutboundScore

		if hasInvalidUTF8(ex.Request) {
			invalidUTF8++
			if same {
				continue
			}
			invalidUTF8Differ++
			// The same rules must be found, and Coraza is the one
			// that counts more.
			if strings.Join(ruleIDs(gotMatches), " ") != strings.Join(ruleIDs(wantMatches), " ") || gotScore > want.Score {
				t.Errorf("%s #%d (%s), a request with invalid UTF-8\n  ours:   score %d, %v\n  coraza: score %d, %v", want.Source, want.Index, ex.Name, gotScore, gotMatches, want.Score, wantMatches)
			}
			continue
		}
		if noReader {
			// See the comment of TestAgainstCoraza.
			unparsed++
			if same {
				continue
			}
			unparsedDiffer++
			extra, missing := difference(wantMatches, gotMatches)
			for _, m := range extra {
				id, variable, _ := strings.Cut(m, "@")
				for strings.HasPrefix(variable, "matched_vars:") {
					variable = strings.TrimPrefix(variable, "matched_vars:")
				}
				// 949110 follows from the score: the extra matches can
				// lift Coraza over the threshold where we stay below. A
				// chain that started on the extra parameters can end on a
				// TX variable that its first rule captured.
				fromScore := id == "949110" && gotScore < want.Score
				fromChain := strings.HasPrefix(variable, "tx:")
				// Rule 920240 looks at REQUEST_BODY only when it is read
				// as a form, which Coraza does with such a body and we
				// don't (CRS tests 953100-6 and 956110-4).
				asForm := id == "920240" && variable == "request_body"
				if !fromScore && !fromChain && !asForm && !strings.HasPrefix(variable, "args:") && !strings.HasPrefix(variable, "args_names:") {
					t.Errorf("%s #%d (%s), a body without a reader: Coraza alone has %s", want.Source, want.Index, ex.Name, m)
				}
			}
			if len(missing) > 0 || gotScore > want.Score {
				t.Errorf("%s #%d (%s), a body without a reader\n  ours:   score %d, %v\n  coraza: score %d, %v", want.Source, want.Index, ex.Name, gotScore, gotMatches, want.Score, wantMatches)
			}
			if onlyCoraza, _ := difference(ruleIDs(wantMatches), ruleIDs(gotMatches)); len(onlyCoraza) > 0 {
				unparsedRulesDiffer++
			}
			continue
		}
		if !same && reencodedByCoraza(ex.Request.Received.Target) {
			// See the comment of TestAgainstCoraza.
			reencoded++
			onlyCoraza, onlyOurs := difference(wantMatches, gotMatches)
			for _, m := range onlyOurs {
				id, variable, _ := strings.Cut(m, "@")
				if variable != "request_uri" && variable != "request_filename" && !(id == "949110" && gotScore > want.Score) {
					t.Errorf("%s #%d (%s), a target Go's parser changes: only ours has %s", want.Source, want.Index, ex.Name, m)
				}
			}
			if len(onlyCoraza) > 0 || gotScore < want.Score {
				t.Errorf("%s #%d (%s), a target Go's parser changes\n  ours:   score %d, %v\n  coraza: score %d, %v", want.Source, want.Index, ex.Name, gotScore, gotMatches, want.Score, wantMatches)
			}
			continue
		}
		if !same {
			differences++
			if differences <= 15 {
				t.Errorf("%s #%d (%s)\n  ours:   score %d, outbound %d, %v\n  coraza: score %d, outbound %d, %v", want.Source, want.Index, ex.Name, gotScore, gotOutbound, gotMatches, want.Score, want.OutboundScore, wantMatches)
			}
		}
	}
	if differences > 15 {
		t.Errorf("%d more differences not shown", differences-15)
	}
	t.Logf("%s at paranoia level %d: %d requests have a body without a reader; on %d of them Coraza has more matches, on %d of those also a rule we do not have",
		ref.Engine, ref.ParanoiaLevel, unparsed, unparsedDiffer, unparsedRulesDiffer)
	t.Logf("%s at paranoia level %d: on %d requests whose target Go's URL parser changes, we have more matches on REQUEST_URI or REQUEST_FILENAME", ref.Engine, ref.ParanoiaLevel, reencoded)
	t.Logf("%s at paranoia level %d: %d requests compared (%d with a match), %d differences; %d of them have invalid UTF-8, of which %d differ in match count only; %d skipped because their body was not read to its end",
		ref.Engine, ref.ParanoiaLevel, comparedCount, withMatches, differences, invalidUTF8, invalidUTF8Differ, skipped)

	sources := map[string]bool{}
	for _, r := range ref.Results {
		sources[r.Source] = true
	}
	for key := range knownDifferences {
		source, _, _ := strings.Cut(key, "#")
		if sources[source] && !seenKnown[key] {
			t.Errorf("known difference %s is not in the reference file any more; remove it", key)
		}
	}

	// The comparison must not shrink without notice.
	if least := minimumCompared[filepath.Base(referenceFile)]; comparedCount < least[0] || withMatches < least[1] {
		t.Errorf("only %d requests compared, %d with a match", comparedCount, withMatches)
	}
}

// hasInvalidUTF8 reports whether a value the rules inspect is not valid
// UTF-8.
func hasInvalidUTF8(req *httpmodel.Request) bool {
	for _, p := range req.Args() {
		if !utf8.ValidString(p.Value) {
			return true
		}
	}
	for _, h := range req.Received.Headers {
		if !utf8.ValidString(h.Value) {
			return true
		}
	}
	return !utf8.ValidString(req.Received.Target)
}

// ruleIDs returns the distinct rule ids of sorted "id@variable" entries.
func ruleIDs(matches []string) []string {
	var ids []string
	for _, m := range matches {
		id, _, _ := strings.Cut(m, "@")
		if len(ids) == 0 || ids[len(ids)-1] != id {
			ids = append(ids, id)
		}
	}
	return ids
}

var multipartCounter = regexp.MustCompile(`^(tx:multipart_headers_content_types_)[0-9]+$`)

// reencodedByCoraza reports whether Go's URL parser rejects the target, or
// gives back a path and query that differ from those sent.
func reencodedByCoraza(target string) bool {
	target, _, _ = strings.Cut(target, "#")
	u, err := url.ParseRequestURI(target)
	return err != nil || u.String() != target
}

// difference returns the entries of a that are not in b, and those of b
// that are not in a. An entry that appears twice counts twice.
func difference(a, b []string) (onlyA, onlyB []string) {
	count := map[string]int{}
	for _, x := range b {
		count[x]++
	}
	for _, x := range a {
		if count[x] > 0 {
			count[x]--
		} else {
			onlyA = append(onlyA, x)
		}
	}
	count = map[string]int{}
	for _, x := range a {
		count[x]++
	}
	for _, x := range b {
		if count[x] > 0 {
			count[x]--
		} else {
			onlyB = append(onlyB, x)
		}
	}
	return onlyA, onlyB
}

// comparableName brings a variable name into a form both engines share.
// Names are compared without regard to case. Coraza reports XML content
// under the name REQUEST_XML. For an uploaded file, Coraza reports "FILES"
// where we report "FILES:" and the form field, so the field is left out.
// For a rule that counts values, written with "&", we report the name with
// the "&" and Coraza without.
//
// Rule 922150 numbers the header lines of multipart parts in the order it
// sees them, in TX variables named multipart_headers_content_types_N.
// Coraza goes through the headers of a part in the order of a Go map, which
// is random, so its N differs from run to run; ours follow the order
// received, as in ModSecurity. The number is left out.
func comparableName(name string) string {
	name = strings.ToLower(strings.TrimPrefix(name, "&"))
	name = multipartCounter.ReplaceAllString(name, "${1}N")
	name = strings.ReplaceAll(name, "request_xml:", "xml:")
	for _, prefix := range []string{"files_names", "files"} {
		if name == prefix || strings.HasPrefix(name, prefix+":") {
			return prefix
		}
	}
	return name
}
