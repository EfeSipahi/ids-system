package lorica

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/ml/pytext"
)

// The locations of Lorica's fields (common_format.LOCATIONS).
const (
	LocBodyForm     = "body-form"
	LocBodyJSON     = "body-json"
	LocBodyRaw      = "body-raw"
	LocCookie       = "cookie"
	LocHeader       = "header"
	LocPath         = "path"
	LocQuery        = "query"
	LocReferer      = "referer"
	LocRefererHost  = "referer-host"
	LocRefererPath  = "referer-path"
	LocRefererQuery = "referer-query"
)

// Locations are all of them, in the order of model_features.LOCATIONS.
var Locations = []string{LocBodyForm, LocBodyJSON, LocBodyRaw, LocCookie, LocHeader, LocPath, LocQuery, LocReferer, LocRefererHost, LocRefererPath, LocRefererQuery}

// A Field is one input of a request: its location, its name (Named is
// false where Lorica's name is None: the path, a raw body, a query part
// without "=", the Referer's parts), and its value as the application reads
// it.
type Field struct {
	Location string
	Name     string
	Named    bool
	Value    string
}

// text is a part of the request read as Lorica's converters read it, with
// the encoding it was read in, so its characters can be turned back into
// the same bytes (common_format.to_bytes).
type text struct {
	s      string
	latin1 bool
}

func readText(b []byte) text {
	s, latin1 := pytext.DecodeBytes(b)
	return text{s, latin1}
}

func (t text) bytes(s string) []byte {
	if t.latin1 {
		if b, ok := pytext.Latin1Bytes(s); ok {
			return b
		}
	}
	return []byte(s)
}

// percentDecode is common_format.percent_decode; formDecode is form_decode,
// where "+" is a space.
func (t text) percentDecode(s string) string {
	v, _ := pytext.DecodeBytes(pytext.UnquoteToBytes(t.bytes(s)))
	return v
}

func (t text) formDecode(s string) string {
	b := t.bytes(s)
	if strings.IndexByte(s, '+') >= 0 {
		b = []byte(strings.ReplaceAll(string(b), "+", " "))
	}
	v, _ := pytext.DecodeBytes(pytext.UnquoteToBytes(b))
	return v
}

// Split is Splitter.split: the fields of a request in Lorica's order: the
// path, the query's parts, the body's fields, then the headers in their
// order, with the cookie's pairs and the Referer's parts where their header
// is. Empty values are left out.
func Split(rec *httpmodel.Received) []Field {
	s := splitter{}
	target := readText([]byte(rec.Target))
	path, query, hasQuery := strings.Cut(target.s, "?")
	s.emit(LocPath, "", false, target.percentDecode(path))
	if hasQuery && query != "" {
		s.pairs(query, LocQuery, target, "&", false, false)
	}

	body := readText(rec.Body)
	var contentType *string
	for _, h := range rec.Headers {
		name := readText([]byte(h.Name)).s
		if pytext.Lower(name) == "content-type" {
			v := readText([]byte(h.Value)).s
			contentType = &v
			break
		}
	}
	switch kind, doc := bodyKind(contentType, body.s); kind {
	case "form":
		s.pairs(body.s, LocBodyForm, body, "&", false, false)
	case "json":
		s.jsonLeaves(doc)
	case "raw":
		s.emit(LocBodyRaw, "", false, body.s)
	}

	for _, h := range rec.Headers {
		name := readText([]byte(h.Name)).s
		value := readText([]byte(h.Value))
		switch pytext.Lower(name) {
		case "cookie":
			s.pairs(value.s, LocCookie, value, ";", true, true)
		case "referer":
			s.referer(value)
		default:
			s.emit(LocHeader, name, true, value.s)
		}
	}
	return s.out
}

type splitter struct{ out []Field }

func (s *splitter) emit(loc, name string, named bool, value string) {
	if value == "" {
		return
	}
	s.out = append(s.out, Field{Location: loc, Name: name, Named: named, Value: value})
}

// pairs is Splitter._pairs: the parts of a text split by sep, each
// "name=value" or kept whole when it has no "=". Cookies are
// percent-decoded and their parts stripped; the others form-decoded.
func (s *splitter) pairs(textStr, loc string, t text, sep string, percent, strip bool) {
	decode := t.formDecode
	if percent {
		decode = t.percentDecode
	}
	for _, part := range strings.Split(textStr, sep) {
		if strip {
			part = pytext.Strip(part)
		}
		if part == "" {
			continue
		}
		rawName, rawValue, ok := strings.Cut(part, "=")
		if !ok {
			s.emit(loc, "", false, decode(part))
			continue
		}
		s.emit(loc, decode(rawName), true, decode(rawValue))
	}
}

var urlWithScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// referer is Splitter._referer: a URL with a scheme gives its host, its
// path and its query's parts; anything else is one value.
func (s *splitter) referer(t text) {
	if urlWithScheme.MatchString(t.s) {
		if u, ok := urlsplit(t.s); ok {
			s.emit(LocRefererHost, "", false, u.netloc)
			s.emit(LocRefererPath, "", false, t.percentDecode(u.path))
			if u.query != "" {
				s.pairs(u.query, LocRefererQuery, t, "&", false, false)
			}
			return
		}
	}
	s.emit(LocReferer, "", false, t.s)
}

// bodyKind is common_format.body_kind: "empty", "form", "json" (with the
// parsed document) or "raw".
func bodyKind(contentType *string, body string) (string, *jsonValue) {
	if body == "" {
		return "empty", nil
	}
	ct := ""
	if contentType != nil {
		ct, _, _ = strings.Cut(*contentType, ";")
		ct = pytext.Lower(pytext.Strip(ct))
	}
	if ct == "application/x-www-form-urlencoded" {
		return "form", nil
	}
	tryJSON := ct == "" || ct == "text/plain"
	if strings.Contains(ct, "json") || tryJSON {
		if doc, ok := parseJSON(body); ok && (doc.kind == jsonObject || doc.kind == jsonArray) {
			return "json", doc
		}
	}
	if tryJSON && looksLikeForm(body) {
		return "form", nil
	}
	return "raw", nil
}

// looksLikeForm is _looks_like_form: name=value[&...] with no white space.
func looksLikeForm(body string) bool {
	for _, r := range body {
		if pytext.IsSpace(r) {
			return false
		}
	}
	first, _, _ := strings.Cut(body, "&")
	return strings.Contains(first, "=") && !strings.HasPrefix(first, "=")
}

// jsonLeaves is Splitter._json_leaves: each leaf in document order, named
// by its dotted path; null is left out; a number or true or false is its
// JSON text as Python's json.dumps writes it.
func (s *splitter) jsonLeaves(doc *jsonValue) {
	var walk func(path string, v *jsonValue)
	walk = func(path string, v *jsonValue) {
		switch v.kind {
		case jsonObject:
			for i, k := range v.keys {
				p := k
				if path != "" {
					p = path + "." + k
				}
				walk(p, v.items[i])
			}
		case jsonArray:
			for i, item := range v.items {
				walk(path+"["+strconv.Itoa(i)+"]", item)
			}
		case jsonNull:
		default:
			s.emit(LocBodyJSON, path, path != "", v.text)
		}
	}
	walk("", doc)
}

// urlParts are the parts of urlsplit that the splitter uses.
type urlParts struct{ netloc, path, query string }

const c0OrSpace = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f "

// urlsplit is CPython 3.14's urllib.parse.urlsplit, for a URL that starts
// with a scheme; ok is false where Python raises ValueError.
func urlsplit(url string) (urlParts, bool) {
	url = strings.TrimLeft(url, c0OrSpace)
	url = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(url)
	if i := strings.IndexByte(url, ':'); i > 0 && isASCIILetter(url[0]) {
		scheme := true
		for j := 0; j < i; j++ {
			c := url[j]
			if !(isASCIILetter(c) || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.') {
				scheme = false
				break
			}
		}
		if scheme {
			url = url[i+1:]
		}
	}
	var u urlParts
	if strings.HasPrefix(url, "//") {
		end := len(url)
		for _, d := range "/?#" {
			if k := strings.IndexRune(url[2:], d); k >= 0 && k+2 < end {
				end = k + 2
			}
		}
		u.netloc, url = url[2:end], url[end:]
		open, close := strings.Contains(u.netloc, "["), strings.Contains(u.netloc, "]")
		if open != close {
			return u, false
		}
		if open && !bracketedNetlocOK(u.netloc) {
			return u, false
		}
	}
	url, _, _ = strings.Cut(url, "#")
	u.path, u.query, _ = strings.Cut(url, "?")
	if !netlocOK(u.netloc) {
		return u, false
	}
	return u, true
}

func isASCIILetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// netlocOK is _checknetloc: a netloc with a character that NFKC turns into
// one of / ? # @ : is refused.
func netlocOK(netloc string) bool {
	for _, r := range netloc {
		if r != '@' && r != ':' && r != '#' && r != '?' && pytext.NFKCDelimiter(r) {
			return false
		}
	}
	return true
}

var ipvFuture = regexp.MustCompile(`^v[a-fA-F0-9]+\..+$`)

// bracketedNetlocOK is _check_bracketed_netloc with _check_bracketed_host.
func bracketedNetlocOK(netloc string) bool {
	hostPort := netloc
	if i := strings.LastIndexByte(netloc, '@'); i >= 0 {
		hostPort = netloc[i+1:]
	}
	var host string
	if before, bracketed, ok := strings.Cut(hostPort, "["); ok {
		if before != "" {
			return false
		}
		var port string
		host, port, _ = strings.Cut(bracketed, "]")
		if port != "" && !strings.HasPrefix(port, ":") {
			return false
		}
	} else {
		host, _, _ = strings.Cut(hostPort, ":")
	}
	if strings.HasPrefix(host, "v") {
		return ipvFuture.MatchString(host) && !strings.Contains(host, "\n")
	}
	return isIPv6(host)
}
