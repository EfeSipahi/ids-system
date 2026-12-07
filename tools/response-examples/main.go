// Command response-examples writes testdata/requests/responses.json:
// requests with a response that leaks, plain and in every encoding the IDS
// unzips (B4 of docs/engine/development-plan-response-rules.md), and ones
// that must not be read or must not match. CRS's own response tests are all
// plain text, so these are what show that unzipping works, offline and
// live.
//
//	go run ./tools/response-examples > testdata/requests/responses.json
//
// The compressed bodies are written in base64. The same program gives the
// same file: every encoder is deterministic.
package main

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"os"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

type response struct {
	Status     int         `json:"status,omitempty"`
	Headers    [][2]string `json:"headers,omitempty"`
	Body       string      `json:"body,omitempty"`
	BodyBase64 string      `json:"body_base64,omitempty"`
}

type example struct {
	Name        string      `json:"name"`
	Method      string      `json:"method"`
	URI         string      `json:"uri"`
	Headers     [][2]string `json:"headers"`
	ExpectIDs   []int       `json:"expect_ids,omitempty"`
	NoExpectIDs []int       `json:"no_expect_ids,omitempty"`
	Response    response    `json:"response"`
}

// The leaks, each a text a CRS response rule finds.
const (
	oracle  = "<html><body><h1>Error</h1><p>java.sql.SQLException: ORA-00933: SQL command not properly ended</p></body></html>"
	listing = "<html><head><title>Index of /backup</title></head><body><h1>Index of /backup</h1><a href=\"db.sql\">db.sql</a></body></html>"
	normal  = "<html><head><title>Shop</title></head><body><p>Welcome to the shop.</p></body></html>"
)

func compress(coding string, data []byte) []byte {
	var buf bytes.Buffer
	var w io.WriteCloser
	var err error
	switch coding {
	case "gzip":
		w = gzip.NewWriter(&buf)
	case "deflate":
		w = zlib.NewWriter(&buf)
	case "br":
		w = brotli.NewWriter(&buf)
	case "zstd":
		w, err = zstd.NewWriter(&buf, zstd.WithEncoderConcurrency(1))
	}
	if err == nil {
		_, err = w.Write(data)
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		log.Fatal(err)
	}
	return buf.Bytes()
}

func main() {
	host := [2]string{"Host", "shop.example.com"}
	html := [2]string{"Content-Type", "text/html; charset=utf-8"}
	get := func(name, uri string, resp response) example {
		return example{Name: name, Method: "GET", URI: uri, Headers: [][2]string{host, {"Accept-Encoding", "gzip, deflate, br, zstd"}}, Response: resp}
	}
	encoded := func(coding, text string) response {
		return response{Headers: [][2]string{html, {"Content-Encoding", coding}}, BodyBase64: base64.StdEncoding.EncodeToString(compress(coding, []byte(text)))}
	}

	var out []example
	ex := get("An Oracle error in a plain page", "/item?id=1", response{Status: 500, Headers: [][2]string{html}, Body: oracle})
	ex.ExpectIDs = []int{951120, 959100}
	out = append(out, ex)
	for _, coding := range []string{"gzip", "deflate", "br", "zstd"} {
		ex := get("An Oracle error, "+coding, "/item?id=1", encoded(coding, oracle))
		ex.ExpectIDs = []int{951120, 959100}
		out = append(out, ex)
		ex = get("A directory listing, "+coding, "/backup/", encoded(coding, listing))
		ex.ExpectIDs = []int{950130}
		out = append(out, ex)
		ex = get("A normal page, "+coding, "/", encoded(coding, normal))
		ex.NoExpectIDs = []int{951120, 950130, 959100}
		out = append(out, ex)
	}

	// A body the IDS can't read is not read: CRS's rule 950020 skips the
	// response rules, as it does for any compressed body.
	ex = get("An Oracle error in an encoding the IDS does not know", "/item?id=1", response{Headers: [][2]string{html, {"Content-Encoding", "compress"}}, Body: oracle})
	ex.NoExpectIDs = []int{951120, 959100}
	out = append(out, ex)
	ex = get("An Oracle error said to be gzip, but not", "/item?id=1", response{Headers: [][2]string{html, {"Content-Encoding", "gzip"}}, Body: oracle})
	ex.NoExpectIDs = []int{951120, 959100}
	out = append(out, ex)

	// A leak past the limit of 512 KiB is not read; one before it is.
	filler := strings.Repeat("<p>a row of the listing</p>\n", 20000)
	ex = get("An Oracle error after 560,000 bytes, gzip", "/report", encoded("gzip", filler+oracle))
	ex.NoExpectIDs = []int{951120}
	out = append(out, ex)
	ex = get("An Oracle error before 560,000 bytes, gzip", "/report", encoded("gzip", oracle+filler))
	ex.ExpectIDs = []int{951120}
	out = append(out, ex)

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		log.Fatal(err)
	}
}
