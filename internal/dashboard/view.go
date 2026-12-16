package dashboard

// The view for access tokens (MC6 of docs/mcp/development-plan-mcp.md): an
// answer to a token never has a record's full request, cuts the texts that
// can be long, and shows each address as a pseudonym unless the token was
// made to show addresses. A program such as ids-mcp hands what it reads to
// an AI model, often another company's service; this keeps what leaves
// down to what correcting false positives needs.

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/alerts"
)

// PseudonymKeyFile is the file in the state folder that holds the key of
// the addresses' pseudonyms: 32 random bytes, made at the first start.
const PseudonymKeyFile = "pseudonym.key"

// viewCut is the most bytes of body_reason, and of each issue's part and
// message, a token sees: as ids-alerts cuts them.
const viewCut = 256

// pseudonymPrefix starts every pseudonym, so that it is never taken for
// an address.
const pseudonymPrefix = "c-"

// pseudonyms turns addresses into pseudonyms: "c-" and 10 hex digits of
// HMAC-SHA256 with the state folder's key. The same address gives the
// same pseudonym on this dashboard, so the requests of one client can be
// followed; another dashboard, or a new key, gives others.
type pseudonyms struct {
	key []byte
}

// openPseudonyms reads the key, or makes it when there is none.
func openPseudonyms(stateDir string) (*pseudonyms, error) {
	path := filepath.Join(stateDir, PseudonymKeyFile)
	key, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key = make([]byte, 32)
		rand.Read(key)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		_, err = f.Write(key)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(path)
			return nil, err
		}
		return &pseudonyms{key: key}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("%s has %d bytes, not 32: remove it, and a new key is made (the pseudonyms change)", path, len(key))
	}
	return &pseudonyms{key: key}, nil
}

// of returns the pseudonym of an address, or "" when s is not an address.
func (p *pseudonyms) of(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	mac := hmac.New(sha256.New, p.key)
	mac.Write([]byte(a.Unmap().WithZone("").String()))
	return pseudonymPrefix + hex.EncodeToString(mac.Sum(nil))[:10]
}

// view changes an answer in JSON as a token sees it: no "full", body_reason
// and the issues cut, and, when pseudo is not nil, every address, as a
// value or as a key, replaced by its pseudonym. It works on the JSON
// itself rather than on each answer's type, so that an address a new
// answer adds is hidden too.
func view(data []byte, pseudo *pseudonyms) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	v = viewValue(v, pseudo)
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func viewValue(v any, pseudo *pseudonyms) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			switch k {
			case "full":
				continue
			case "body_reason":
				if s, ok := val.(string); ok {
					out[k] = alerts.Cut(s, viewCut)
					continue
				}
			case "issues":
				if list, ok := val.([]any); ok {
					for _, it := range list {
						if m, ok := it.(map[string]any); ok {
							for _, f := range []string{"part", "message"} {
								if s, ok := m[f].(string); ok {
									m[f] = alerts.Cut(s, viewCut)
								}
							}
						}
					}
				}
			}
			if pseudo != nil {
				if p := pseudo.of(k); p != "" {
					k = p
				}
			}
			out[k] = viewValue(val, pseudo)
		}
		return out
	case []any:
		for i := range x {
			x[i] = viewValue(x[i], pseudo)
		}
		return x
	case string:
		if pseudo != nil {
			if p := pseudo.of(x); p != "" {
				return p
			}
		}
	}
	return v
}

// viewWriter keeps an answer so that the view can change it before it is
// sent.
type viewWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (vw *viewWriter) Header() http.Header { return vw.header }

func (vw *viewWriter) WriteHeader(status int) {
	if vw.status == 0 {
		vw.status = status
	}
}

func (vw *viewWriter) Write(b []byte) (int, error) {
	if vw.status == 0 {
		vw.status = http.StatusOK
	}
	return vw.body.Write(b)
}

// serveView runs h for a token's request and sends its answer as the
// token sees it (view). An answer that is not JSON is sent as it is; one
// that can't be read as JSON is not sent at all.
func (s *Server) serveView(w http.ResponseWriter, r *http.Request, q requester, h func(http.ResponseWriter, *http.Request)) {
	var pseudo *pseudonyms
	if !q.Token.Addresses {
		pseudo = s.pseudo
	}
	if !s.viewQuery(w, r, !q.Token.Addresses) {
		return
	}
	vw := &viewWriter{header: http.Header{}}
	h(vw, r)
	body := vw.body.Bytes()
	if strings.HasPrefix(vw.header.Get("Content-Type"), "application/json") && len(body) > 0 {
		out, err := view(body, pseudo)
		if err != nil {
			s.log.Printf("the view of %s for a token: %v", r.URL.Path, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "the answer could not be prepared for an access token"})
			return
		}
		body = out
	}
	for k, v := range vw.header {
		w.Header()[k] = v
	}
	w.Header().Del("Content-Length")
	if vw.status == 0 {
		vw.status = http.StatusOK
	}
	w.WriteHeader(vw.status)
	io.Copy(w, bytes.NewReader(body))
}

// viewQuery turns a pseudonym in the ip filter of a request, or in the
// path of one client (part 2's stage 2), back into the address it stands
// for, among the addresses of the records. When hidden, an address itself
// is refused, so that a token that sees pseudonyms can't test which
// addresses the records hold; a token that sees addresses may give either.
// It answers and returns false on a refusal.
func (s *Server) viewQuery(w http.ResponseWriter, r *http.Request, hidden bool) bool {
	if p := r.PathValue("ip"); p != "" && (hidden || strings.HasPrefix(p, pseudonymPrefix)) {
		if !strings.HasPrefix(p, pseudonymPrefix) {
			badRequest(w, errors.New("this token sees clients as pseudonyms (c-…); give the pseudonym, not an address"))
			return false
		}
		a := s.addressOf(p)
		if a == "" {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "no client of the records has this pseudonym"})
			return false
		}
		r.SetPathValue("ip", a)
	}
	q := r.URL.Query()
	ip := strings.TrimSpace(q.Get("ip"))
	if ip == "" || !hidden && !strings.HasPrefix(ip, pseudonymPrefix) {
		return true
	}
	if !strings.HasPrefix(ip, pseudonymPrefix) {
		badRequest(w, errors.New("this token sees clients as pseudonyms (c-…); give the pseudonym in ip, not an address"))
		return false
	}
	if a := s.addressOf(ip); a != "" {
		q.Set("ip", a)
		r.URL.RawQuery = q.Encode()
	}
	// A pseudonym of no address in the records stays as it is, and
	// matches no record.
	return true
}

// addressOf returns the address of the records whose pseudonym is p, or "".
func (s *Server) addressOf(p string) string {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()
	seen := map[string]bool{}
	for _, e := range s.store.entries {
		if e.ip == "" || seen[e.ip] {
			continue
		}
		seen[e.ip] = true
		if s.pseudo.of(e.ip) == p {
			return e.ip
		}
	}
	return ""
}
