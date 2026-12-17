package alerts

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/EfeSipahi/ids-system/internal/version"
)

// The syslog message formats (AO4): the event as JSON, or a CEF line.
const (
	FormatJSON = "json"
	FormatCEF  = "cef"
)

// The syslog severities used (RFC 5424, section 6.2.1).
const (
	sevError   = 3
	sevWarning = 4
	sevNotice  = 5
	sevInfo    = 6
)

// Facilities by name (RFC 5424, section 6.2.1): the ones a sender of
// events may choose.
var Facilities = map[string]int{
	"user": 1, "daemon": 3, "auth": 4, "authpriv": 10, "security": 13,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19,
	"local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

// Syslog writes events as RFC 5424 messages (section 7.1 of the plan).
type Syslog struct {
	// Facility is a number of Facilities; Host the message's HOSTNAME.
	Facility int
	Host     string
	// Format is FormatJSON or FormatCEF.
	Format string
}

// Message returns the RFC 5424 message of an event, without the length
// that TCP and TLS put in front of it. seq is the destination's count of
// messages, from 1 (the meta SD-ID's sequenceId).
func (s Syslog) Message(ev Event, seq int) ([]byte, error) {
	var msg []byte
	if s.Format == FormatCEF {
		msg = []byte(CEF(ev))
	} else {
		var err error
		if msg, err = JSON(ev); err != nil {
			return nil, err
		}
	}
	b := make([]byte, 0, len(msg)+160)
	b = fmt.Appendf(b, "<%d>1 %s %s ids - %s ", s.Facility*8+severity(ev), ev.Time.UTC().Format("2006-01-02T15:04:05.000000Z"), headerField(s.Host, 255), headerField(ev.Type, 32))
	b = fmt.Appendf(b, `[origin software="ids-alerts" swVersion="%s"][meta sequenceId="%d"] `, sdValue(cutASCII(version.Version, 32)), seq)
	return append(b, msg...), nil
}

// severity is an event's syslog severity.
func severity(ev Event) int {
	switch {
	case ev.Type == TypeHealth && (ev.State == StateBegan || ev.State == StateContinues):
		return sevError
	case ev.Type == TypeHealth && ev.State == StateEnded:
		return sevNotice
	case ev.Type == TypeHeartbeat || ev.Type == TypeTest:
		return sevInfo
	}
	return sevWarning
}

// headerField returns s as a header field of RFC 5424: printable ASCII
// without spaces, at most max characters; "-" when nothing is left.
func headerField(s string, max int) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < max; i++ {
		if c := s[i]; c >= 33 && c <= 126 {
			b = append(b, c)
		}
	}
	if len(b) == 0 {
		return "-"
	}
	return string(b)
}

// cutASCII keeps the printable ASCII of s, at most max characters.
func cutASCII(s string, max int) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < max; i++ {
		if c := s[i]; c >= 32 && c <= 126 {
			b = append(b, c)
		}
	}
	return string(b)
}

// sdValue escapes a structured data value: '"', '\' and ']' get a '\'
// (RFC 5424, section 6.3.3).
func sdValue(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(s)
}

// CEF returns an event as a CEF line (section 7.2 of the plan), as the
// ArcSight Common Event Format standard (version 25) has it: the header's
// '|' and '\' escaped with '\'; in the extension '=' and '\' escaped, and
// a new line written "\n".
func CEF(ev Event) string {
	sum := ev
	if ev.Record != nil {
		summarise(&sum, ev.Record)
	}
	sig, name, sev := cefHeader(sum)
	var b strings.Builder
	fmt.Fprintf(&b, "CEF:0|ids-system|ids|%s|%s|%s|%d|", cefHeaderValue(version.Version), cefHeaderValue(sig), cefHeaderValue(name), sev)
	ext := cefExtension{b: &b}
	ext.add("rt", strconv.FormatInt(ev.Time.UnixMilli(), 10))
	switch ev.Type {
	case TypeAlert:
		if c := sum.Client; c != nil {
			if ip, err := netip.ParseAddr(c.IP); err == nil && ip.Is4() {
				ext.add("src", c.IP)
			} else if err == nil {
				ext.add("c6a2", c.IP)
				ext.add("c6a2Label", "Source IPv6 Address")
			}
			if c.Port > 0 {
				ext.add("spt", strconv.Itoa(c.Port))
			}
		}
		host := ""
		if sum.Server != nil {
			host = sum.Server.Host
			ext.add("dhost", cefCut(host, 1020))
		}
		r := sum.Request
		ext.add("requestMethod", cefCut(r.Method, 1020))
		url := r.Scheme + "://" + host + r.Path
		if ev.Record != nil && ev.Record.HTTP.Query != "" {
			url += "?" + ev.Record.HTTP.Query
		}
		ext.add("request", cefCut(url, 1020))
		ext.add("app", strings.ToUpper(r.Scheme))
		ext.add("act", "alert")
		if sum.Application != "" {
			ext.add("cs1Label", "application")
			ext.add("cs1", sum.Application)
		}
		ext.add("cn1Label", "score")
		ext.add("cn1", strconv.Itoa(sum.Score.Total))
		ext.add("cn2Label", "threshold")
		ext.add("cn2", strconv.Itoa(sum.Score.Threshold))
		// cs5 and cs6 name a health event's check and state; an alert
		// takes them for the ML layer, with its own labels.
		if len(sum.FoundBy) > 0 {
			ext.add("cs6Label", "found_by")
			ext.add("cs6", strings.Join(sum.FoundBy, " "))
		}
		if m := sum.ML; m != nil {
			ext.add("cs5Label", "ml model")
			ext.add("cs5", m.Model)
			if m.Score != nil {
				ext.add("cfp1Label", "ml score")
				ext.add("cfp1", strconv.FormatFloat(*m.Score, 'f', 4, 64))
			}
			ext.add("cfp2Label", "ml threshold")
			ext.add("cfp2", strconv.FormatFloat(m.Threshold, 'f', 4, 64))
		}
		var ids, msgs []string
		for _, rule := range sum.Rules {
			ids = append(ids, strconv.Itoa(rule.ID))
			msgs = append(msgs, strconv.Itoa(rule.ID)+" "+rule.Message)
		}
		for _, p := range sum.Profile {
			msgs = append(msgs, "profile "+p.Kind+" "+p.Location)
		}
		if sum.ML.Found() {
			msgs = append(msgs, "ml "+sum.ML.Text(4))
		}
		if len(ids) > 0 {
			ext.add("cs2Label", "rules")
			ext.add("cs2", cefCut(strings.Join(ids, " "), 3990))
		}
		if len(msgs) > 0 {
			ext.add("msg", cefCut(strings.Join(msgs, "; "), 1020))
		}
		if ev.Record != nil {
			if ua := ev.Record.HTTP.UserAgent; ua != "" {
				ext.add("requestClientApplication", cefCut(ua, 1020))
			}
			var matched []string
			for _, f := range ev.Record.Findings {
				if f.Matched != "" && !scoring(f) {
					matched = append(matched, f.Matched)
				}
			}
			if len(matched) > 0 {
				ext.add("cs4Label", "matched")
				ext.add("cs4", cefCut(strings.Join(matched, "; "), 3990))
			}
		}
	case TypeSummary:
		ext.add("cnt", strconv.Itoa(ev.Alerts))
		ext.addTimes(ev.From, ev.To)
		ext.add("msg", cefCut(ev.Message, 1020))
	default:
		if ev.Check != "" {
			ext.add("cs5Label", "check")
			ext.add("cs5", ev.Check)
		}
		if ev.State != "" {
			ext.add("cs6Label", "state")
			ext.add("cs6", ev.State)
		}
		// The destination a not_sent or destination_failing event is
		// about, and how many events a not_sent or gap event counts, as
		// fields a SIEM's rule can use (stage 9, note 6 of the plan).
		if ev.Destination != "" {
			ext.add("destinationServiceName", cefCut(ev.Destination, 1020))
		}
		n := ev.NotSent
		for _, m := range ev.Missed {
			n += m
		}
		if n > 0 {
			ext.add("cnt", strconv.Itoa(n))
		}
		ext.addTimes(ev.From, ev.To)
		if ev.Message != "" {
			ext.add("msg", cefCut(ev.Message, 1020))
		}
	}
	ext.add("externalId", ev.ID)
	if ev.Link != "" {
		ext.add("cs3Label", "link")
		ext.add("cs3", cefCut(ev.Link, 3990))
	}
	return b.String()
}

// cefHeader returns an event's signature ID, name and severity (0–10).
func cefHeader(ev Event) (sig, name string, sev int) {
	switch ev.Type {
	case TypeAlert:
		switch {
		case len(ev.Rules) > 0:
			main := ev.Rules[0]
			return strconv.Itoa(main.ID), main.Message, map[int]int{4: 9, 3: 7, 2: 5, 1: 3, 0: 5}[severityRank(main.Severity)]
		case len(ev.Profile) > 0:
			return "profile:" + ev.Profile[0].Kind, "Profile finding: " + ev.Profile[0].Kind, 5
		case ev.ML.Found():
			return "ml", "ML finding: " + ev.ML.Model, 5
		}
		return "alert", "Alert", 5
	case TypeSummary:
		return "summary", ev.Message, 7
	case TypeHealth:
		switch ev.State {
		case StateBegan, StateContinues:
			sev = 7
		case StateEnded:
			sev = 3
		default:
			sev = 5
		}
		return "health:" + ev.Check, ev.Message, sev
	}
	return ev.Type, ev.Message, 0
}

// cefHeaderValue escapes a header field: '\' and '|'. A control
// character, which a header can't hold, becomes a space.
func cefHeaderValue(s string) string {
	return strings.NewReplacer(`\`, `\\`, `|`, `\|`).Replace(noControls(s, false))
}

// cefExtension writes the key=value pairs of the extension.
type cefExtension struct {
	b       *strings.Builder
	started bool
}

func (e *cefExtension) add(key, value string) {
	if e.started {
		e.b.WriteByte(' ')
	}
	e.started = true
	e.b.WriteString(key)
	e.b.WriteByte('=')
	e.b.WriteString(cefValue(value))
}

func (e *cefExtension) addTimes(from, to *time.Time) {
	if from != nil {
		e.add("start", strconv.FormatInt(from.UnixMilli(), 10))
	}
	if to != nil {
		e.add("end", strconv.FormatInt(to.UnixMilli(), 10))
	}
}

// cefValue escapes an extension value: '\' and '=', and new lines as "\n"
// and "\r". Another control character becomes a space.
func cefValue(s string) string {
	return strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\n", `\n`, "\r", `\r`).Replace(noControls(s, true))
}

// cefCut makes s valid UTF-8 without control characters but new lines,
// then cuts it to max bytes, so the cut holds for what is written.
func cefCut(s string, max int) string {
	return Cut(noControls(s, true), max)
}

// noControls replaces the control characters of s by spaces, but for new
// lines when lines is true.
func noControls(s string, lines bool) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			if lines && (r == '\n' || r == '\r') {
				return r
			}
			return ' '
		}
		return r
	}, s)
}
