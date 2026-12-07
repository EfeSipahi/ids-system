package httpmodel

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// compress applies one content coding, as an application would.
func compress(t *testing.T, coding string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w io.WriteCloser
	switch coding {
	case "gzip":
		w = gzip.NewWriter(&buf)
	case "deflate":
		w = zlib.NewWriter(&buf)
	case "raw-deflate":
		fw, err := flate.NewWriter(&buf, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
		w = fw
	case "br":
		w = brotli.NewWriter(&buf)
	case "zstd":
		zw, err := zstd.NewWriter(&buf)
		if err != nil {
			t.Fatal(err)
		}
		w = zw
	default:
		t.Fatalf("no coding %s", coding)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const leak = "<html><body>Warning: mysql_fetch_array() expects parameter 1 to be resource</body></html>"

func headersWith(encoding string) []Header {
	h := []Header{{Name: "Content-Type", Value: "text/html"}, {Name: "Content-Length", Value: "99"}}
	if encoding != "" {
		h = append(h, Header{Name: "Content-Encoding", Value: encoding})
	}
	return h
}

func hasHeader(headers []Header, name string) bool {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return true
		}
	}
	return false
}

func TestResponsePlain(t *testing.T) {
	r := NewResponse(ReceivedResponse{Status: 200, Protocol: "HTTP/1.1", Headers: headersWith(""), Body: []byte(leak)}, ResponseOptions{})
	if r.Body != leak || r.Status.Body != BodyInspected || r.Status.Unreadable || len(r.Decoded) != 0 {
		t.Fatalf("%+v", r)
	}
	if !hasHeader(r.Headers, "Content-Length") {
		t.Error("a plain body keeps its Content-Length")
	}
}

func TestResponseUnzips(t *testing.T) {
	for _, tt := range []struct{ coding, header string }{
		{"gzip", "gzip"},
		{"gzip", "x-gzip"},
		{"gzip", "GZIP"},
		{"deflate", "deflate"},
		{"raw-deflate", "deflate"},
		{"br", "br"},
		{"zstd", "zstd"},
	} {
		t.Run(tt.coding+" as "+tt.header, func(t *testing.T) {
			r := NewResponse(ReceivedResponse{Status: 200, Headers: headersWith(tt.header), Body: compress(t, tt.coding, []byte(leak))}, ResponseOptions{})
			if r.Body != leak || r.Status.Body != BodyInspected || r.Status.Unreadable {
				t.Fatalf("body %q, status %+v", r.Body, r.Status)
			}
			if hasHeader(r.Headers, "Content-Encoding") || hasHeader(r.Headers, "Content-Length") {
				t.Errorf("an unzipped body is read without Content-Encoding and Content-Length: %v", r.Headers)
			}
			if !hasHeader(r.Received.Headers, "Content-Encoding") {
				t.Error("the received headers changed")
			}
			if len(r.Decoded) != 1 || r.Decoded[0] != strings.ToLower(tt.header) {
				t.Errorf("decoded %v", r.Decoded)
			}
		})
	}
}

func TestResponseTwoCodings(t *testing.T) {
	// gzip applied first, then br: the header lists them in that order.
	body := compress(t, "br", compress(t, "gzip", []byte(leak)))
	r := NewResponse(ReceivedResponse{Status: 200, Headers: headersWith("gzip, br"), Body: body}, ResponseOptions{})
	if r.Body != leak || r.Status.Body != BodyInspected || strings.Join(r.Decoded, ",") != "gzip,br" {
		t.Fatalf("body %q, status %+v, decoded %v", r.Body, r.Status, r.Decoded)
	}
	r = NewResponse(ReceivedResponse{Status: 200, Headers: headersWith("identity"), Body: []byte(leak)}, ResponseOptions{})
	if r.Body != leak || len(r.Decoded) != 0 || !hasHeader(r.Headers, "Content-Encoding") {
		t.Fatalf("identity: %+v", r)
	}
}

func TestResponseCutCopy(t *testing.T) {
	// A long body the copier cut: what came before the cut is read.
	text := []byte(strings.Repeat("row of a listing<br>\n", 4000) + leak)
	for _, coding := range []string{"gzip", "br", "zstd", "deflate"} {
		t.Run(coding, func(t *testing.T) {
			full := compress(t, coding, text)
			cut := full[:len(full)/2]
			r := NewResponse(ReceivedResponse{Status: 200, Headers: headersWith(coding), Body: cut, BodyLength: int64(len(full))}, ResponseOptions{})
			if r.Status.Body != BodyPartlyInspected || r.Status.Unreadable || !strings.Contains(r.Status.Reason, "first") {
				t.Fatalf("status %+v", r.Status)
			}
			if !strings.HasPrefix(string(text), r.Body) {
				t.Error("the body read is not the start of the text")
			}
		})
	}
	r := NewResponse(ReceivedResponse{Status: 200, Headers: headersWith(""), Body: []byte(leak[:20]), BodyUnfinished: true}, ResponseOptions{})
	if r.Status.Body != BodyPartlyInspected || r.Body != leak[:20] || !strings.Contains(r.Status.Reason, "not ended") {
		t.Fatalf("unfinished: %+v", r.Status)
	}
}

func TestResponseUnreadable(t *testing.T) {
	broken := compress(t, "gzip", []byte(leak))
	broken[len(broken)-5] ^= 0xff // the checksum no longer fits
	for name, rec := range map[string]ReceivedResponse{
		"broken gzip":      {Headers: headersWith("gzip"), Body: broken},
		"not gzip at all":  {Headers: headersWith("gzip"), Body: []byte(leak)},
		"an unknown one":   {Headers: headersWith("compress"), Body: []byte("\x1f\x9d\x90")},
		"a cut-off header": {Headers: headersWith("zstd"), Body: []byte{0x28, 0xb5}},
	} {
		t.Run(name, func(t *testing.T) {
			rec.Status = 200
			r := NewResponse(rec, ResponseOptions{})
			if r.Status.Body != BodyNotInspected || !r.Status.Unreadable || r.Body != "" {
				t.Fatalf("status %+v, body %q", r.Status, r.Body)
			}
			if !hasHeader(r.Headers, "Content-Encoding") {
				t.Error("an unread body keeps its Content-Encoding, so CRS's rule 950020 skips it")
			}
		})
	}
}

func TestResponseLimit(t *testing.T) {
	long := []byte(strings.Repeat("a", 2000))
	r := NewResponse(ReceivedResponse{Status: 200, Headers: headersWith(""), Body: long}, ResponseOptions{BodyLimit: 1000})
	if len(r.Body) != 1000 || r.Status.Body != BodyPartlyInspected || r.Status.Unreadable {
		t.Fatalf("plain: %d bytes, %+v", len(r.Body), r.Status)
	}

	// A small compressed body that would grow to 64 MiB is read only up
	// to the limit.
	bomb := compress(t, "gzip", make([]byte, 64<<20))
	r = NewResponse(ReceivedResponse{Status: 200, Headers: headersWith("gzip"), Body: bomb}, ResponseOptions{})
	if len(r.Body) != DefaultResponseBodyLimit || r.Status.Body != BodyPartlyInspected || !strings.Contains(r.Status.Reason, "limit") {
		t.Fatalf("bomb of %d bytes: %d read, %+v", len(bomb), len(r.Body), r.Status)
	}
}

func TestResponseWithoutBody(t *testing.T) {
	for name, tt := range map[string]struct {
		rec        ReceivedResponse
		state      BodyState
		reasonPart string
	}{
		"no body":          {ReceivedResponse{Status: 204}, BodyEmpty, ""},
		"type not copied":  {ReceivedResponse{Status: 200, BodyLength: 5000, NotCopied: "type not copied"}, BodyNotInspected, "not copied: type not copied"},
		"left out":         {ReceivedResponse{Status: 200, BodyLength: 5000}, BodyNotInspected, "5000 bytes was not copied"},
		"nothing sent yet": {ReceivedResponse{Status: 200, BodyUnfinished: true}, BodyNotInspected, "had not sent"},
	} {
		t.Run(name, func(t *testing.T) {
			r := NewResponse(tt.rec, ResponseOptions{})
			if r.Status.Body != tt.state || r.Status.Unreadable || !strings.Contains(r.Status.Reason, tt.reasonPart) {
				t.Fatalf("%+v", r.Status)
			}
		})
	}
}

func TestWithBodyFormatKeepsResponse(t *testing.T) {
	req := New(Received{Method: "POST", Target: "/", Version: "HTTP/1.1", Body: []byte("a=1")})
	req.Response = NewResponse(ReceivedResponse{Status: 200, Body: []byte(leak)}, ResponseOptions{})
	if req.WithBodyFormat("json").Response != req.Response {
		t.Error("the response was lost")
	}
}
