package dashboard

// The Test tab's own rules (N9 of docs/engine/development-plan-own-rules.md):
// choosing an own rule writes a request from its conditions, checks with
// the IDS's own rules that the rule matches it, and expects the rule, as a
// CRS test expects its rules. A rule written as text, or one with a regular
// expression or "not", gets no request; it is still expected, and the user
// writes the request.

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/config"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/result"
)

// testOwnRule is an own rule of the IDS's configuration on disk, as the
// tab's picker lists it.
type testOwnRule struct {
	ID           int      `json:"id"`
	Msg          string   `json:"msg"`
	Applications []string `json:"applications,omitempty"`
}

// testOwnExample is what choosing an own rule loads.
type testOwnExample struct {
	Rule int    `json:"rule"`
	Msg  string `json:"msg"`
	// Example is the request written from the rule's conditions, which
	// the rule matches; nil when none is written, and Why says why.
	Example *testExample `json:"example,omitempty"`
	Why     string       `json:"why,omitempty"`
}

// ownRulesOf lists the own rules of a configuration for the picker.
func ownRulesOf(cfg *config.Product) ([]testOwnRule, error) {
	rules, err := engine.ReadOwnRules(cfg.Config)
	list := []testOwnRule{}
	for _, r := range rules {
		list = append(list, testOwnRule{ID: r.ID, Msg: r.Msg, Applications: r.Applications})
	}
	return list, err
}

// ownExample writes the request of own rule id of the IDS's configuration
// as it is on disk.
func (t *tester) ownExample(ctx context.Context, id int) (testOwnExample, error) {
	if t.ids < 0 {
		return testOwnExample{}, &testError{status: http.StatusNotFound, msg: "the dashboard does not know the IDS's configuration, which has the own rules"}
	}
	cfg, err := config.Load(t.configs[t.ids])
	if err != nil {
		return testOwnExample{}, &testError{status: http.StatusInternalServerError, msg: "the IDS's configuration can't be loaded: " + err.Error()}
	}
	rules, err := engine.ReadOwnRules(cfg.Config)
	if err != nil {
		return testOwnExample{}, &testError{status: http.StatusInternalServerError, msg: "the own rules can't be read: " + err.Error()}
	}
	i := slices.IndexFunc(rules, func(r engine.OwnRule) bool { return r.ID == id })
	if i < 0 {
		return testOwnExample{}, &testError{status: http.StatusNotFound, msg: fmt.Sprintf("the IDS's configuration has no own rule %d", id)}
	}
	rule := rules[i]
	out := testOwnExample{Rule: id, Msg: rule.Msg}
	form, _ := formOf(rule.ID, rule.Text)
	if form == nil {
		out.Why = "it is written as text"
		return out, nil
	}
	text, client, why := ownRequest(*form, cfg.Applications)
	if why != "" {
		out.Why = why
		return out, nil
	}
	a, err := t.run(ctx, testRequest{Config: t.ids, Text: text, Client: client}, "")
	if err != nil {
		return testOwnExample{}, err
	}
	if !slices.ContainsFunc(a.Result.Findings, func(f result.Finding) bool { return f.RuleID == id }) {
		out.Why = "a request written from its conditions does not match it"
		return out, nil
	}
	out.Example = &testExample{Name: fmt.Sprintf("Own rule %d: %s", id, rule.Msg), Text: text, Writable: true, Client: client, ExpectIDs: []int{id}}
	return out, nil
}

// ownValue is what the conditions on one place of the request ask of its
// value: all of them hold for begins + middle + ends, or for exact.
type ownValue struct {
	exact         *string
	begins, ends  string
	middle        []string
	beginsOrExact bool // a condition fixes the value's start
	place, key    string
	conflict      bool
}

func (v *ownValue) String() string {
	if v.exact != nil {
		return *v.exact
	}
	return v.begins + strings.Join(v.middle, "") + v.ends
}

// ownRequest writes a request that the form's rule should match, as the
// Test tab's raw text, with its client address; or says why it writes
// none. Every condition must match, so each place gets a value that meets
// all the conditions on it. The caller checks that the rule matches.
func ownRequest(f ownForm, apps []profile.AppConfig) (text, client, why string) {
	var values []*ownValue
	valueOf := func(place, key string) *ownValue {
		for _, v := range values {
			if v.place == place && strings.EqualFold(v.key, key) {
				return v
			}
		}
		v := &ownValue{place: place, key: key}
		values = append(values, v)
		return v
	}
	for _, c := range f.Conditions {
		switch {
		case c.Not:
			return "", "", `a condition has "not"`
		case c.Test == "rx":
			return "", "", "a condition tests a regular expression"
		}
		v := valueOf(c.Place, c.Key)
		value := c.Value
		switch c.Test {
		case "streq":
			if v.exact != nil && *v.exact != value {
				v.conflict = true
			}
			v.exact, v.beginsOrExact = &value, true
		case "beginsWith":
			switch {
			case strings.HasPrefix(v.begins, value):
			case strings.HasPrefix(value, v.begins):
				v.begins = value
			default:
				v.conflict = true
			}
			v.beginsOrExact = true
		case "endsWith":
			switch {
			case strings.HasSuffix(v.ends, value):
			case strings.HasSuffix(value, v.ends):
				v.ends = value
			default:
				v.conflict = true
			}
		case "contains":
			v.middle = append(v.middle, value)
		case "pm":
			if words := strings.Fields(value); len(words) > 0 {
				v.middle = append(v.middle, words[0])
			}
		case "ipMatch":
			first, _, _ := strings.Cut(value, ",")
			first = strings.TrimSpace(first)
			if p, err := netip.ParsePrefix(first); err == nil {
				addr := p.Masked().Addr()
				if p.Bits() < addr.BitLen() {
					addr = addr.Next()
				}
				first = addr.String()
			}
			v.exact = &first
		}
	}

	method, path, target, host, prefix, body := "GET", "/", "", "localhost", "", ""
	var query, cookies []string
	var headers [][2]string
	pathGiven := false
	for _, v := range values {
		if v.conflict {
			return "", "", "two of its conditions want different values of " + placeName(v)
		}
		value := v.String()
		switch v.place {
		case "REQUEST_FILENAME", "REQUEST_URI":
			if !strings.HasPrefix(value, "/") {
				if v.beginsOrExact {
					return "", "", "its condition on the path wants a value that does not start with /, which a request's path always does"
				}
				value = "/" + value
			}
			pathGiven = true
			if v.place == "REQUEST_FILENAME" {
				path = value
				break
			}
			// The path with the query is read as sent, so it must be
			// sendable as it is.
			if strings.ContainsFunc(value, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == '#' }) {
				return "", "", "its value of the path with the query string can't be sent as it is in a request line"
			}
			target = value
		case "REQUEST_METHOD":
			if !validToken(value) {
				return "", "", fmt.Sprintf("%q can't be a request's method", value)
			}
			method = value
		case "REQUEST_HEADERS":
			if strings.EqualFold(v.key, "Host") {
				host = value
			} else {
				headers = append(headers, [2]string{v.key, value})
			}
		case "REQUEST_COOKIES":
			cookies = append(cookies, v.key+"="+value)
		case "ARGS":
			name := v.key
			if name == "" {
				name = "q"
			}
			query = append(query, url.QueryEscape(name)+"="+url.QueryEscape(value))
		case "ARGS_NAMES":
			query = append(query, url.QueryEscape(value)+"=1")
		case "REQUEST_BODY":
			body = value
		case "REMOTE_ADDR":
			addr, err := netip.ParseAddr(value)
			if err != nil || addr.Zone() != "" {
				return "", "", fmt.Sprintf("%q is not a client address", value)
			}
			client = addr.String()
		}
	}

	// The application: the first one the rule names, by its first host
	// and path prefix; a host of no application for a rule of requests of
	// no application only; for a rule of every request, the first
	// application, so the request looks like the site's.
	pick := func(name string) bool {
		for _, a := range apps {
			if a.Name == name && len(a.Hosts) > 0 {
				host = a.Hosts[0]
				if len(a.Paths) > 0 {
					prefix = a.Paths[0]
				}
				return true
			}
		}
		return false
	}
	if hostGiven := slices.ContainsFunc(values, func(v *ownValue) bool {
		return v.place == "REQUEST_HEADERS" && strings.EqualFold(v.key, "Host")
	}); !hostGiven {
		switch {
		case len(f.Applications) == 0:
			if len(apps) > 0 {
				pick(apps[0].Name)
			}
		case slices.ContainsFunc(f.Applications, func(a string) bool { return a != engine.NoApplicationTag && pick(a) }):
		case slices.Contains(f.Applications, engine.NoApplicationTag):
			host = "no-application.invalid"
		default:
			return "", "", "none of its applications has a host"
		}
	}
	if !pathGiven && prefix != "" {
		path = prefix
	}

	if target == "" {
		target = (&url.URL{Path: path}).EscapedPath()
	}
	if len(query) > 0 {
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		target += sep + strings.Join(query, "&")
	}
	if body != "" && !slices.ContainsFunc(values, func(v *ownValue) bool { return v.place == "REQUEST_METHOD" }) {
		method = "POST"
	}
	lines := []string{method + " " + target + " HTTP/1.1", "Host: " + host}
	for _, h := range headers {
		lines = append(lines, h[0]+": "+h[1])
	}
	if len(cookies) > 0 {
		lines = append(lines, "Cookie: "+strings.Join(cookies, "; "))
	}
	if body != "" {
		lines = append(lines, "Content-Type: application/x-www-form-urlencoded", "Content-Length: "+strconv.Itoa(len(body)))
		return strings.Join(lines, "\n") + "\n\n" + body, client, ""
	}
	return strings.Join(lines, "\n") + "\n", client, ""
}

// placeName names a place of the request in a sentence.
func placeName(v *ownValue) string {
	p := findPlace(v.place)
	if p == nil {
		return v.place
	}
	name := strings.ToLower(p.Label)
	if v.key != "" {
		name += " " + v.key
	}
	return "the " + name
}

// validToken reports whether s is an HTTP token, as a method is.
func validToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r > 0x7e || r <= ' ' || strings.ContainsRune(`"(),/:;<=>?@[\]{}`, r) {
			return false
		}
	}
	return true
}

// apiTestOwn gives the request of one own rule for the tab (N9).
func (s *Server) apiTestOwn(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		badRequest(w, fmt.Errorf("rule %q is not a number", r.PathValue("id")))
		return
	}
	ex, err := s.test.ownExample(r.Context(), id)
	if err != nil {
		s.writeTestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ex)
}
