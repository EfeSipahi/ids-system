package offline

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
)

// Raw HTTP text is how a person writes a request in the dashboard's test
// tab (decision S3, docs/dashboard/development-plan-test-tab.md): the request line,
// the headers, an empty line, and the body.
//
//	POST /login HTTP/1.1
//	Host: shop.example.com
//	Content-Type: application/x-www-form-urlencoded
//
//	user=admin&pwd=1' OR '1'='1
//
// A browser's text box gives line ends as "\n" and turns "\r\n" into "\n",
// so the text carries the body's line ends apart: bodyCRLF true means each
// "\n" of the body stands for "\r\n", as a multipart body needs. The line
// ends of the request line and the headers do not reach the engine, so
// both "\r\n" and "\n" are accepted there.

// MaxRawLine is the longest request line or header line ParseRaw reads,
// in bytes. The whole text is limited by its caller.
const MaxRawLine = 1 << 20

// ParseRaw reads a request written as raw HTTP text. The request line is
// the method, the target and the version, separated by single spaces; a
// line without a version is HTTP/0.9. Empty lines before it are skipped.
// Each header is "Name: value" on its own line; the spaces and tabs around
// the value are not part of it, as HTTP servers read it (RFC 9112, section
// 5). The headers end at the first empty line, and everything after it is
// the body. Text without an empty line has no body. Nothing is added or
// corrected: a wrong Content-Length stays wrong, as a client may send it.
func ParseRaw(text string, bodyCRLF bool) (httpmodel.Received, error) {
	var rec httpmodel.Received
	lines := &rawLines{rest: text}
	line, ok := lines.first()
	if !ok {
		return rec, errors.New("the request is empty: write a request line such as GET / HTTP/1.1")
	}
	if len(line) > MaxRawLine {
		return rec, fmt.Errorf("line %d is longer than %d bytes", lines.n, MaxRawLine)
	}
	parts := strings.Split(line, " ")
	if (len(parts) != 2 && len(parts) != 3) || slices.Contains(parts, "") {
		return rec, fmt.Errorf("line %d: a request line is a method, a target and a version, separated by single spaces, such as GET /search?q=1 HTTP/1.1", lines.n)
	}
	rec.Method, rec.Target = parts[0], parts[1]
	if len(parts) == 3 {
		rec.Version = parts[2]
	}
	var err error
	if rec.Headers, err = lines.headers(); err != nil {
		return rec, err
	}
	if lines.body {
		body := lines.rest
		if bodyCRLF {
			body = toCRLF(body)
		}
		rec.Body = []byte(body)
	}
	return rec, nil
}

// rawLines reads raw HTTP text line by line.
type rawLines struct {
	rest string
	n    int // the number of the line read last
	// body is true when the headers ended with an empty line and text
	// follows it.
	body bool
}

// next returns the next line without its line end, and whether the text
// had one more line.
func (l *rawLines) next() (string, bool) {
	if l.rest == "" {
		return "", false
	}
	l.n++
	line := l.rest
	if i := strings.IndexByte(l.rest, '\n'); i >= 0 {
		line, l.rest = l.rest[:i], l.rest[i+1:]
	} else {
		l.rest = ""
	}
	return strings.TrimSuffix(line, "\r"), true
}

// first returns the first line that is not empty.
func (l *rawLines) first() (string, bool) {
	line, ok := l.next()
	for ok && line == "" {
		line, ok = l.next()
	}
	return line, ok
}

// headers reads the header lines up to the first empty line. Each is
// "Name: value"; the spaces and tabs around the value are not part of it,
// as HTTP servers read it (RFC 9112, section 5).
func (l *rawLines) headers() ([]httpmodel.Header, error) {
	var headers []httpmodel.Header
	for {
		line, ok := l.next()
		if !ok {
			return headers, nil
		}
		if line == "" {
			l.body = l.rest != ""
			return headers, nil
		}
		if len(line) > MaxRawLine {
			return nil, fmt.Errorf("line %d is longer than %d bytes", l.n, MaxRawLine)
		}
		colon := strings.IndexByte(line, ':')
		switch {
		case colon < 0:
			return nil, fmt.Errorf("line %d: a header is a name, a colon and a value, such as Accept: */*; an empty line ends the headers", l.n)
		case colon == 0:
			return nil, fmt.Errorf("line %d: the header has no name before its colon", l.n)
		case strings.ContainsAny(line[:colon], " \t"):
			return nil, fmt.Errorf("line %d: a header name can't contain spaces or tabs", l.n)
		}
		headers = append(headers, httpmodel.Header{Name: line[:colon], Value: strings.Trim(line[colon+1:], " \t")})
	}
}

// ParseRawResponse reads a response written as raw HTTP text, as the
// dashboard's Test tab and Sandbox take it beside a request
// (docs/engine/development-plan-response-rules.md, B10):
//
//	HTTP/1.1 500 Internal Server Error
//	Content-Type: text/html
//
//	<p>ORA-00933: SQL command not properly ended</p>
//
// The status line is the version and a status code of three digits; the
// reason phrase after it is not read. The headers and the body are as for
// a request; the body is taken as written. A body that is compressed can't
// be written as text.
func ParseRawResponse(text string) (httpmodel.ReceivedResponse, error) {
	var rec httpmodel.ReceivedResponse
	lines := &rawLines{rest: text}
	line, ok := lines.first()
	if !ok {
		return rec, errors.New("the response is empty: write a status line such as HTTP/1.1 200 OK")
	}
	version, rest, _ := strings.Cut(line, " ")
	code, _, _ := strings.Cut(rest, " ")
	status, err := strconv.Atoi(code)
	if !strings.HasPrefix(version, "HTTP/") || len(code) != 3 || err != nil || status < 100 {
		return rec, fmt.Errorf("line %d: a status line is a version and a status code of three digits, such as HTTP/1.1 500 Internal Server Error", lines.n)
	}
	rec.Protocol, rec.Status = version, status
	if rec.Headers, err = lines.headers(); err != nil {
		return rec, err
	}
	if lines.body {
		rec.Body = []byte(lines.rest)
	}
	return rec, nil
}

// RawResponse writes a response as raw HTTP text, the way ParseRawResponse
// reads it back, with "\n" line ends and the status's reason phrase. ok is
// false when the text can't hold the response exactly: a header that Raw
// could not write, or a body that is not UTF-8 text or holds a "\r", such
// as a compressed one.
func RawResponse(rec httpmodel.ReceivedResponse) (text string, ok bool) {
	var b strings.Builder
	version := rec.Protocol
	if version == "" {
		version = "HTTP/1.1"
	}
	if strings.ContainsAny(version, " \r\n") {
		return "", false
	}
	b.WriteString(version + " " + strconv.Itoa(rec.Status))
	if reason := http.StatusText(rec.Status); reason != "" {
		b.WriteString(" " + reason)
	}
	b.WriteByte('\n')
	for _, h := range rec.Headers {
		if h.Name == "" || strings.ContainsAny(h.Name, ": \t\r\n") || strings.ContainsAny(h.Value, "\r\n") ||
			strings.TrimLeft(h.Value, " \t") != h.Value || strings.TrimRight(h.Value, " \t") != h.Value {
			return "", false
		}
		b.WriteString(h.Name + ": " + h.Value + "\n")
	}
	body := string(rec.Body)
	if !utf8.ValidString(body) || strings.Contains(body, "\r") {
		return "", false
	}
	if body != "" {
		b.WriteByte('\n')
		b.WriteString(body)
	}
	return b.String(), true
}

// Raw writes the request line, the headers and the body of rec as raw
// HTTP text, the way ParseRaw reads it back, with "\n" line ends. bodyCRLF
// says whether the body's line ends are "\r\n". ok is false when the text
// can't hold the request exactly:
//   - a part of the request line is empty or holds a space or a line
//     break;
//   - a header name is empty or holds a colon, a space, a tab or a line
//     break; a header value holds a line break, or starts or ends with a
//     space or a tab;
//   - the body is not UTF-8 text, or mixes "\r\n" with a lone "\n" or
//     "\r".
//
// The client's and the server's addresses are not part of the text.
func Raw(rec httpmodel.Received) (text string, bodyCRLF bool, ok bool) {
	var b strings.Builder
	line := []string{rec.Method, rec.Target}
	if rec.Version != "" {
		line = append(line, rec.Version)
	}
	for _, p := range line {
		if p == "" || strings.ContainsAny(p, " \r\n") {
			return "", false, false
		}
	}
	b.WriteString(strings.Join(line, " "))
	b.WriteByte('\n')
	for _, h := range rec.Headers {
		if h.Name == "" || strings.ContainsAny(h.Name, ": \t\r\n") || strings.ContainsAny(h.Value, "\r\n") ||
			strings.TrimLeft(h.Value, " \t") != h.Value || strings.TrimRight(h.Value, " \t") != h.Value {
			return "", false, false
		}
		b.WriteString(h.Name + ": " + h.Value + "\n")
	}
	body := string(rec.Body)
	if !utf8.ValidString(body) {
		return "", false, false
	}
	if strings.Contains(body, "\r") {
		plain := strings.ReplaceAll(body, "\r\n", "\n")
		if strings.Contains(plain, "\r") || toCRLF(plain) != body {
			return "", false, false
		}
		body, bodyCRLF = plain, true
	}
	if body != "" {
		b.WriteByte('\n')
		b.WriteString(body)
	}
	return b.String(), bodyCRLF, true
}

// toCRLF turns every "\n" that has no "\r" before it into "\r\n".
func toCRLF(s string) string {
	if !strings.Contains(s, "\n") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + strings.Count(s, "\n"))
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' && (i == 0 || s[i-1] != '\r') {
			b.WriteByte('\r')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
