package httpmodel

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// DefaultResponseBodyLimit is the largest part of a response body the rules
// read when ResponseOptions leave it out: 524,288 bytes (512 KiB), Coraza's
// SecResponseBodyLimit and the copier's default (T4). A longer body is read
// up to the limit, as SecResponseBodyLimitAction ProcessPartial does.
const DefaultResponseBodyLimit = 524288

// zstdMaxWindow is the largest window a zstd body may ask for: 8 MiB, the
// most RFC 9659 lets an HTTP sender use, so a body can't make the decoder
// take more memory than that.
const zstdMaxWindow = 8 << 20

// ResponseOptions are the settings for reading a response.
type ResponseOptions struct {
	// BodyLimit is the most bytes of plain body the rules read, after
	// unzipping. 0 means DefaultResponseBodyLimit.
	BodyLimit int
}

// ReceivedResponse is the application's response as it was given to the
// IDS, before any unzipping.
type ReceivedResponse struct {
	// Status is the status code, such as 200.
	Status int
	// Protocol is the protocol of the status line, such as "HTTP/1.1".
	Protocol string
	// Headers are the response headers in the order received.
	Headers []Header
	// Body is the body as received: compressed when the application
	// compressed it, and only its first part when the copier cut it.
	Body []byte
	// BodyLength is how many body bytes the application sent, when that is
	// more than Body holds. It is 0 when Body is the whole body.
	BodyLength int64
	// BodyUnfinished is true when the response had not ended when it was
	// copied.
	BodyUnfinished bool
	// NotCopied says why the body is missing although the application sent
	// one, such as "type not copied": it was left out on purpose (T4).
	NotCopied string
}

// Response is the response with the view the rules of phases 3 and 4 read
// (B3 and B4 of docs/engine/development-plan-response-rules.md). It is built
// once by NewResponse and read-only afterwards.
type Response struct {
	Received ReceivedResponse

	// Headers are the headers the rules read. When the body was unzipped,
	// Content-Encoding and Content-Length are left out, as a client that
	// does not accept compression gets the response from Caddy, so CRS's
	// rule 950020 skips only a body the IDS could not unzip.
	Headers []Header
	// Body is the plain body the rules read, up to the limit.
	Body string
	// Decoded are the content codings that were undone, in the order the
	// application applied them, such as ["gzip"].
	Decoded []string

	Status ResponseStatus
}

// ResponseStatus says how far a response body was inspected (M05, B8).
type ResponseStatus struct {
	// Body is BodyEmpty, BodyInspected, BodyPartlyInspected or
	// BodyNotInspected, as for a request.
	Body   BodyState
	Reason string
	// Cause is Reason in a few words, without its numbers, for counting:
	// one of the Cause constants; "" for a body read whole or none.
	Cause string
	// Unreadable is true when a body the rules should have read could not
	// be: an encoding the IDS does not know, or broken compressed data. A
	// body left out on purpose, or cut at a limit, is not unreadable.
	Unreadable bool
}

// The causes of a response body that was not read whole.
const (
	CauseNotCopied       = "not copied"       // left out by the copier; NotCopied says why
	CauseNotSent         = "not sent yet"     // copied before the application sent a body
	CauseUnknownEncoding = "unknown encoding" // an encoding the IDS can't unzip
	CauseBroken          = "broken data"      // compressed data that can't be read
	CauseCut             = "cut by the copier"
	CauseUnfinished      = "not finished"
	CauseLimit           = "over the limit"
)

// NewResponse reads a received response: it unzips the body (gzip,
// deflate, br and zstd), cuts it at the limit and says how far it got.
// It never fails; what it can't read is reported in Status.
func NewResponse(rec ReceivedResponse, opt ResponseOptions) *Response {
	limit := opt.BodyLimit
	if limit <= 0 {
		limit = DefaultResponseBodyLimit
	}
	r := &Response{Received: rec, Headers: rec.Headers}
	cut := rec.BodyLength > int64(len(rec.Body)) || rec.BodyUnfinished

	if len(rec.Body) == 0 {
		switch {
		case rec.NotCopied != "":
			r.Status = ResponseStatus{Body: BodyNotInspected, Reason: "not copied: " + rec.NotCopied, Cause: rec.NotCopied}
		case rec.BodyLength > 0:
			r.Status = ResponseStatus{Body: BodyNotInspected, Reason: fmt.Sprintf("the body of %d bytes was not copied", rec.BodyLength), Cause: CauseNotCopied}
		case rec.BodyUnfinished:
			r.Status = ResponseStatus{Body: BodyNotInspected, Reason: "the response had not sent its body when it was copied", Cause: CauseNotSent}
		default:
			r.Status = ResponseStatus{Body: BodyEmpty}
		}
		return r
	}

	codings := contentCodings(rec.Headers)
	plain := rec.Body
	for i := len(codings) - 1; i >= 0; i-- {
		out, err := decode(codings[i], plain, limit)
		switch {
		case errors.Is(err, errUnknownCoding):
			r.Status = ResponseStatus{Body: BodyNotInspected, Reason: fmt.Sprintf("the encoding %q is not one the IDS can unzip", codings[i]), Cause: CauseUnknownEncoding, Unreadable: true}
			return r
		case err != nil && cut:
			// A stream cut by the copier ends early; what came before the
			// cut is read.
			plain = out
			r.Status = cutStatus(rec)
		case err != nil:
			r.Status = ResponseStatus{Body: BodyNotInspected, Reason: fmt.Sprintf("the %s data is broken: %v", codings[i], err), Cause: CauseBroken, Unreadable: true}
			return r
		default:
			plain = out
		}
	}
	if len(codings) > 0 {
		r.Decoded = codings
		r.Headers = withoutHeaders(rec.Headers, "Content-Encoding", "Content-Length")
	}

	switch {
	case len(plain) > limit:
		plain = plain[:limit]
		r.Status = ResponseStatus{Body: BodyPartlyInspected, Reason: fmt.Sprintf("the body is longer than the limit of %d bytes; the first %d were read", limit, limit), Cause: CauseLimit}
	case r.Status.Body == BodyPartlyInspected:
		// set by a cut stream above
	case cut:
		r.Status = cutStatus(rec)
	default:
		r.Status = ResponseStatus{Body: BodyInspected}
	}
	r.Body = string(plain)
	return r
}

// cutStatus says why a copied body is not the whole body.
func cutStatus(rec ReceivedResponse) ResponseStatus {
	if rec.BodyUnfinished {
		return ResponseStatus{Body: BodyPartlyInspected, Reason: "the response had not ended when it was copied", Cause: CauseUnfinished}
	}
	return ResponseStatus{Body: BodyPartlyInspected, Reason: fmt.Sprintf("the copy holds the first %d of %d bytes", len(rec.Body), rec.BodyLength), Cause: CauseCut}
}

// contentCodings returns the codings of every Content-Encoding header, in
// the order they were applied, in lower case. "identity" changes nothing
// and is left out.
func contentCodings(headers []Header) []string {
	var codings []string
	for _, h := range headers {
		if !strings.EqualFold(h.Name, "Content-Encoding") {
			continue
		}
		for _, c := range strings.Split(h.Value, ",") {
			if c = strings.ToLower(strings.TrimSpace(c)); c != "" && c != "identity" {
				codings = append(codings, c)
			}
		}
	}
	return codings
}

// withoutHeaders returns the headers without those of the given names.
func withoutHeaders(headers []Header, names ...string) []Header {
	out := make([]Header, 0, len(headers))
	for _, h := range headers {
		drop := false
		for _, name := range names {
			drop = drop || strings.EqualFold(h.Name, name)
		}
		if !drop {
			out = append(out, h)
		}
	}
	return out
}

var errUnknownCoding = errors.New("unknown content coding")

// decode undoes one content coding. It reads at most limit+1 bytes, so that
// a small compressed body can't grow without end; the caller sees from the
// length that there was more. On an error it returns what it read before.
func decode(coding string, data []byte, limit int) ([]byte, error) {
	var r io.Reader
	switch coding {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		r = zr
	case "deflate":
		// HTTP's deflate is a zlib stream (RFC 9110, section 8.4.1.2), but
		// some servers send a bare deflate stream: when the zlib reading
		// fails, the bare one is tried.
		if zr, err := zlib.NewReader(bytes.NewReader(data)); err == nil {
			if out, err := readLimited(zr, limit); err == nil {
				return out, nil
			}
		}
		r = flate.NewReader(bytes.NewReader(data))
	case "br":
		r = brotli.NewReader(bytes.NewReader(data))
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(data), zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxWindow(zstdMaxWindow))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		r = zr
	default:
		return nil, errUnknownCoding
	}
	return readLimited(r, limit)
}

// readLimited reads at most limit+1 bytes of r.
func readLimited(r io.Reader, limit int) ([]byte, error) {
	var out bytes.Buffer
	_, err := io.Copy(&out, io.LimitReader(r, int64(limit)+1))
	return out.Bytes(), err
}
