// Package offline is the input adapter for requests stored in a file (M01).
// It reads a JSON list of example requests and turns each one into the
// common request of package httpmodel.
//
// The field names follow the CRS regression tests (uri, headers,
// expect_ids, no_expect_ids) so those tests can be converted directly.
package offline

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"time"

	"github.com/EfeSipahi/ids-system/internal/httpmodel"
)

// Example is one request from a file, with what a test expects from it.
type Example struct {
	Name    string
	Request *httpmodel.Request

	// Time is when the request reached the server, as the file says; zero
	// when the file gives none. Only a replay (ids-offline -replay) uses
	// it: the records then carry this time instead of the moment of the
	// analysis. No rule reads it.
	Time time.Time

	// ExpectIDs are rule IDs that must match the request; NoExpectIDs are
	// rule IDs that must not. Both may be empty.
	ExpectIDs   []int
	NoExpectIDs []int

	// ExpectLog is a pattern that the log line of at least one match must
	// contain; NoExpectLog is one that no log line may contain. Either may
	// be nil. A log line names the rule and carries its message and data;
	// see engine.Match.LogLine.
	ExpectLog   *regexp.Regexp
	NoExpectLog *regexp.Regexp
}

// HasExpectation reports whether the example expects anything.
func (ex Example) HasExpectation() bool {
	return len(ex.ExpectIDs) > 0 || len(ex.NoExpectIDs) > 0 || ex.ExpectLog != nil || ex.NoExpectLog != nil
}

// fileExample is the JSON form of one example.
type fileExample struct {
	Name   string `json:"name"`
	Method string `json:"method"`
	URI    string `json:"uri"`
	// Version left out means HTTP/1.1. An empty text means a request line
	// without a version, as an HTTP/0.9 client sends it.
	Version *string `json:"version"`

	// Headers is a list of [name, value] pairs. A list keeps the order and
	// lets the same header appear twice; a JSON object could do neither.
	Headers [][]string `json:"headers"`

	// Body is the body as text. BodyBase64 is for a body that is not
	// UTF-8 text, which JSON cannot hold: the same bytes in base64. Only
	// one of the two may be set.
	Body       string `json:"body"`
	BodyBase64 string `json:"body_base64"`

	// RemoteAddr and RemotePort are the address of the client, ServerAddr
	// and ServerPort the address the request was sent to. Each may be left
	// out.
	// Time is when the request reached the server, RFC 3339, such as
	// "2026-11-18T14:02:31Z". Optional.
	Time        string `json:"time"`
	RemoteAddr  string `json:"remote_addr"`
	RemotePort  int    `json:"remote_port"`
	ServerAddr  string `json:"server_addr"`
	ServerPort  int    `json:"server_port"`
	ExpectIDs   []int  `json:"expect_ids"`
	NoExpectIDs []int  `json:"no_expect_ids"`
	ExpectLog   string `json:"expect_log"`
	NoExpectLog string `json:"no_expect_log"`

	// Response is the application's answer, when the example gives one
	// (B3 of docs/engine/development-plan-response-rules.md): the rules of
	// phases 3 and 4 then run on it.
	Response *fileResponse `json:"response"`
}

// fileResponse is the JSON form of a response.
type fileResponse struct {
	// Status left out means 200.
	Status int `json:"status"`
	// Version left out means the request's.
	Version string `json:"version"`
	// Headers, Body and BodyBase64 are as for the request. A body may be
	// compressed, with its Content-Encoding header: the rules read it
	// unzipped.
	Headers    [][]string `json:"headers"`
	Body       string     `json:"body"`
	BodyBase64 string     `json:"body_base64"`
}

const defaultVersion = "HTTP/1.1"

// LoadFile reads the examples in the file at path.
func LoadFile(path string) ([]Example, error) {
	return LoadFileWith(path, httpmodel.Options{})
}

// LoadFileWith is LoadFile with the options for reading each request.
func LoadFileWith(path string, opt httpmodel.Options) ([]Example, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	examples, err := LoadWith(f, opt)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return examples, nil
}

// Load reads a JSON list of examples from r. A field it does not know is an
// error, so a misspelled name cannot quietly change what is tested.
func Load(r io.Reader) ([]Example, error) {
	return LoadWith(r, httpmodel.Options{})
}

// LoadWith is Load with the options for reading each request.
func LoadWith(r io.Reader, opt httpmodel.Options) ([]Example, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()

	var raw []fileExample
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("invalid JSON: unexpected content after the list")
	}

	examples := make([]Example, 0, len(raw))
	for i, fe := range raw {
		ex, err := fe.toExample(opt)
		if err != nil {
			return nil, fmt.Errorf("example %d (%q): %w", i+1, fe.Name, err)
		}
		examples = append(examples, ex)
	}
	return examples, nil
}

func (fe fileExample) toExample(opt httpmodel.Options) (Example, error) {
	if fe.Method == "" {
		return Example{}, errors.New("method is missing")
	}
	if fe.URI == "" {
		return Example{}, errors.New("uri is missing")
	}

	rec := httpmodel.Received{
		Method:     fe.Method,
		Target:     fe.URI,
		Version:    defaultVersion,
		RemoteAddr: fe.RemoteAddr,
		RemotePort: fe.RemotePort,
		LocalAddr:  fe.ServerAddr,
		LocalPort:  fe.ServerPort,
	}
	for _, addr := range []struct {
		field, ip, portField string
		port                 int
	}{
		{"remote_addr", fe.RemoteAddr, "remote_port", fe.RemotePort},
		{"server_addr", fe.ServerAddr, "server_port", fe.ServerPort},
	} {
		if addr.ip != "" {
			if _, err := netip.ParseAddr(addr.ip); err != nil {
				return Example{}, fmt.Errorf("%s: %w", addr.field, err)
			}
		}
		if addr.port < 0 || addr.port > 65535 {
			return Example{}, fmt.Errorf("%s %d is not a port number", addr.portField, addr.port)
		}
	}
	if fe.Version != nil {
		rec.Version = *fe.Version
	}
	for i, h := range fe.Headers {
		if len(h) != 2 {
			return Example{}, fmt.Errorf("header %d must be a [name, value] pair, found %d items", i+1, len(h))
		}
		if h[0] == "" {
			return Example{}, fmt.Errorf("header %d has an empty name", i+1)
		}
		rec.Headers = append(rec.Headers, httpmodel.Header{Name: h[0], Value: h[1]})
	}
	switch {
	case fe.Body != "" && fe.BodyBase64 != "":
		return Example{}, errors.New("body and body_base64 are both set")
	case fe.Body != "":
		rec.Body = []byte(fe.Body)
	case fe.BodyBase64 != "":
		body, err := base64.StdEncoding.DecodeString(fe.BodyBase64)
		if err != nil {
			return Example{}, fmt.Errorf("body_base64: %w", err)
		}
		rec.Body = body
	}

	ex := Example{
		Name:        fe.Name,
		Request:     httpmodel.NewWith(rec, opt),
		ExpectIDs:   fe.ExpectIDs,
		NoExpectIDs: fe.NoExpectIDs,
	}
	if fe.Response != nil {
		resp, err := fe.Response.toResponse(rec.Version)
		if err != nil {
			return Example{}, fmt.Errorf("response: %w", err)
		}
		ex.Request.Response = resp
	}
	var err error
	if fe.Time != "" {
		if ex.Time, err = time.Parse(time.RFC3339Nano, fe.Time); err != nil {
			return Example{}, fmt.Errorf("time %q is not an RFC 3339 time, such as 2026-11-18T14:02:31Z", fe.Time)
		}
		ex.Time = ex.Time.UTC()
	}
	if fe.ExpectLog != "" {
		if ex.ExpectLog, err = regexp.Compile(fe.ExpectLog); err != nil {
			return Example{}, fmt.Errorf("expect_log: %w", err)
		}
	}
	if fe.NoExpectLog != "" {
		if ex.NoExpectLog, err = regexp.Compile(fe.NoExpectLog); err != nil {
			return Example{}, fmt.Errorf("no_expect_log: %w", err)
		}
	}
	return ex, nil
}

func (fr fileResponse) toResponse(requestVersion string) (*httpmodel.Response, error) {
	rec := httpmodel.ReceivedResponse{Status: fr.Status, Protocol: fr.Version}
	if rec.Status == 0 {
		rec.Status = 200
	}
	if rec.Status < 100 || rec.Status > 999 {
		return nil, fmt.Errorf("status %d is not a status code from 100 to 999", rec.Status)
	}
	if rec.Protocol == "" {
		rec.Protocol = requestVersion
	}
	for i, h := range fr.Headers {
		if len(h) != 2 {
			return nil, fmt.Errorf("header %d must be a [name, value] pair, found %d items", i+1, len(h))
		}
		if h[0] == "" {
			return nil, fmt.Errorf("header %d has an empty name", i+1)
		}
		rec.Headers = append(rec.Headers, httpmodel.Header{Name: h[0], Value: h[1]})
	}
	switch {
	case fr.Body != "" && fr.BodyBase64 != "":
		return nil, errors.New("body and body_base64 are both set")
	case fr.Body != "":
		rec.Body = []byte(fr.Body)
	case fr.BodyBase64 != "":
		body, err := base64.StdEncoding.DecodeString(fr.BodyBase64)
		if err != nil {
			return nil, fmt.Errorf("body_base64: %w", err)
		}
		rec.Body = body
	}
	return httpmodel.NewResponse(rec, httpmodel.ResponseOptions{}), nil
}
