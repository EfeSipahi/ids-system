// Command alertsink receives what ids-alerts sends, for the lab's alerts
// scenario (docs/alerts/development-plan-alerts-out.md, section 13, item 6):
// syslog over TLS, TCP and UDP, webhooks over HTTP, and a listener that
// takes connections and never reads, as a SIEM that hangs. Each message is
// written to -out as one JSON line: when it came, how, its size, whether it
// parses as the event format says, and the fields the lab's checks need.
//
//	alertsink -out got.jsonl -tls 127.0.0.1:16514 -ca-out ca.pem -tcp 127.0.0.1:16515 \
//	    -udp 127.0.0.1:16516 -hang 127.0.0.1:16517 -http 127.0.0.1:18090 -secret whsec_...
//
// It is a lab tool: it trusts what it gets as far as it parses it.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/EfeSipahi/ids-system/internal/alerts"
)

// got is one message received, a line of -out.
type got struct {
	At      time.Time `json:"at"`
	Via     string    `json:"via"`            // tls, tcp, udp or http
	Path    string    `json:"path,omitempty"` // a webhook's path
	Size    int       `json:"size"`           // the syslog message or the webhook body, in bytes
	Valid   bool      `json:"valid"`
	Problem string    `json:"problem,omitempty"`
	Sig     string    `json:"sig,omitempty"` // a webhook's signature: ok, bad or none
	Seq     int       `json:"seq,omitempty"` // syslog's sequenceId
	Format  string    `json:"format"`        // json or cef
	// The event's fields that the checks read.
	Type        string `json:"type"`
	ID          string `json:"id"`
	Time        string `json:"time,omitempty"`
	Form        string `json:"form,omitempty"`
	Shortened   string `json:"shortened,omitempty"`
	Alerts      int    `json:"alerts,omitempty"`
	From        string `json:"from,omitempty"`
	To          string `json:"to,omitempty"`
	Check       string `json:"check,omitempty"`
	State       string `json:"state,omitempty"`
	Destination string `json:"destination,omitempty"`
	NotSent     int    `json:"not_sent,omitempty"`
	Late        int    `json:"late,omitempty"`
	Message     string `json:"message,omitempty"`
}

type sink struct {
	mu  sync.Mutex
	out *os.File
	key []byte // the webhook's signing key; nil: not checked
}

func (s *sink) write(g got) {
	b, _ := json.Marshal(g)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.out.Write(append(b, '\n'))
}

func main() {
	out := flag.String("out", "", "the `file` the messages are appended to, one JSON line each")
	tlsAddr := flag.String("tls", "", "syslog over TLS on this `address`")
	caOut := flag.String("ca-out", "", "write the TLS listener's self-signed certificate to this `file`, for ca_file")
	tcpAddr := flag.String("tcp", "", "syslog over TCP on this `address`")
	udpAddr := flag.String("udp", "", "syslog over UDP on this `address`")
	udpBuffer := flag.Int("udp-buffer", 0, "the UDP socket's receive buffer, in `bytes` (the system's net.core.rmem_max bounds it); 0: the system's default")
	hangAddr := flag.String("hang", "", "take connections on this `address` and never read them")
	httpAddr := flag.String("http", "", "webhooks on this `address`, any path")
	secret := flag.String("secret", "", "the webhooks' signing `secret` (whsec_...); every request must be signed with it")
	flag.Parse()
	if *out == "" {
		log.Fatal("alertsink: -out is required")
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		log.Fatal(err)
	}
	s := &sink{out: f}
	if *secret != "" {
		if s.key, err = alerts.SigningKey(*secret); err != nil {
			log.Fatal(err)
		}
	}
	if *tlsAddr != "" {
		cert, err := selfSigned(*caOut)
		if err != nil {
			log.Fatal(err)
		}
		ln, err := tls.Listen("tcp", *tlsAddr, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		if err != nil {
			log.Fatal(err)
		}
		go s.stream(ln, "tls")
	}
	if *tcpAddr != "" {
		ln, err := net.Listen("tcp", *tcpAddr)
		if err != nil {
			log.Fatal(err)
		}
		go s.stream(ln, "tcp")
	}
	if *udpAddr != "" {
		pc, err := net.ListenPacket("udp", *udpAddr)
		if err != nil {
			log.Fatal(err)
		}
		if *udpBuffer > 0 {
			if err := pc.(*net.UDPConn).SetReadBuffer(*udpBuffer); err != nil {
				log.Fatal(err)
			}
		}
		go s.datagrams(pc)
	}
	if *hangAddr != "" {
		ln, err := net.Listen("tcp", *hangAddr)
		if err != nil {
			log.Fatal(err)
		}
		go hang(ln)
	}
	if *httpAddr != "" {
		ln, err := net.Listen("tcp", *httpAddr)
		if err != nil {
			log.Fatal(err)
		}
		go http.Serve(ln, http.HandlerFunc(s.webhook))
	}
	fmt.Println("alertsink: listening")
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	<-stop
}

// selfSigned makes a certificate for localhost and 127.0.0.1 that is its
// own CA, and writes it to path.
func selfSigned(path string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "alertsink"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	if path != "" {
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
			return tls.Certificate{}, err
		}
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// stream reads syslog over TCP or TLS: each message has its length in
// front of it (octet counting, RFC 6587).
func (s *sink) stream(ln net.Listener, via string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			r := bufio.NewReaderSize(c, 1<<16)
			for {
				n, err := r.ReadString(' ')
				if err != nil {
					return
				}
				size, err := strconv.Atoi(strings.TrimSuffix(n, " "))
				if err != nil || size < 1 || size > 1<<21 {
					s.write(got{At: time.Now().UTC(), Via: via, Problem: fmt.Sprintf("bad frame length %q", n)})
					return
				}
				msg := make([]byte, size)
				if _, err := io.ReadFull(r, msg); err != nil {
					return
				}
				s.write(syslogMessage(msg, via))
			}
		}()
	}
}

func (s *sink) datagrams(pc net.PacketConn) {
	buf := make([]byte, 65536)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		s.write(syslogMessage(append([]byte(nil), buf[:n]...), "udp"))
	}
}

// hang takes connections and never reads: the sender's writes fill the
// socket's buffers, then wait.
func hang(ln net.Listener) {
	var held []net.Conn
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		held = append(held, c)
	}
}

// header5424 is the header of an RFC 5424 message: PRI, VERSION, TIMESTAMP,
// HOSTNAME, APP-NAME, PROCID, MSGID.
var header5424 = regexp.MustCompile(`^<([0-9]{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) `)

func syslogMessage(msg []byte, via string) got {
	g := got{At: time.Now().UTC(), Via: via, Size: len(msg)}
	m := header5424.FindSubmatch(msg)
	if m == nil {
		g.Problem = "not an RFC 5424 header"
		return g
	}
	if pri, _ := strconv.Atoi(string(m[1])); pri > 191 {
		g.Problem = "PRI over 191"
		return g
	}
	if _, err := time.Parse(time.RFC3339Nano, string(m[2])); err != nil {
		g.Problem = "bad TIMESTAMP"
		return g
	}
	rest := msg[len(m[0]):]
	sd, body, err := structuredData(rest)
	if err != nil {
		g.Problem = err.Error()
		return g
	}
	if v := regexp.MustCompile(`sequenceId="([0-9]+)"`).FindSubmatch(sd); v != nil {
		g.Seq, _ = strconv.Atoi(string(v[1]))
	}
	if bytes.HasPrefix(body, []byte("CEF:")) {
		g.Format = "cef"
		cefEvent(&g, string(body))
	} else {
		g.Format = "json"
		jsonEvent(&g, body)
	}
	if g.Valid && g.Type != string(m[6]) {
		g.Valid, g.Problem = false, fmt.Sprintf("MSGID %s for an event of type %s", m[6], g.Type)
	}
	return g
}

// structuredData splits STRUCTURED-DATA from the MSG after it.
func structuredData(b []byte) (sd, msg []byte, err error) {
	if bytes.HasPrefix(b, []byte("- ")) {
		return nil, b[2:], nil
	}
	i := 0
	for i < len(b) && b[i] == '[' {
		inQuote := false
		for i++; i < len(b); i++ {
			c := b[i]
			if inQuote && c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inQuote = !inQuote
			} else if c == ']' && !inQuote {
				i++
				break
			}
		}
	}
	if i == 0 || i >= len(b) || b[i] != ' ' {
		return nil, nil, errors.New("bad STRUCTURED-DATA")
	}
	return b[:i], b[i+1:], nil
}

// jsonEvent reads an event's JSON (alerts-format.md, sections 1 and 2).
func jsonEvent(g *got, body []byte) {
	var ev struct {
		Schema      int             `json:"schema"`
		Type        string          `json:"type"`
		ID          string          `json:"id"`
		Time        string          `json:"time"`
		Host        string          `json:"host"`
		Form        string          `json:"form"`
		Shortened   string          `json:"shortened"`
		Alerts      int             `json:"alerts"`
		From        string          `json:"from"`
		To          string          `json:"to"`
		Check       string          `json:"check"`
		State       string          `json:"state"`
		Destination string          `json:"destination"`
		NotSent     int             `json:"not_sent"`
		Late        int             `json:"late"`
		Message     string          `json:"message"`
		Record      json.RawMessage `json:"record"`
	}
	for _, c := range body {
		if c >= 0x80 {
			g.Problem = "a byte that is not ASCII"
			return
		}
	}
	if err := json.Unmarshal(body, &ev); err != nil {
		g.Problem = "not JSON: " + err.Error()
		return
	}
	if ev.Schema != 1 || ev.Type == "" || ev.ID == "" || ev.Time == "" || ev.Host == "" {
		g.Problem = "schema, type, id, time or host missing"
		return
	}
	g.Valid = true
	g.Type, g.ID, g.Time, g.Form, g.Shortened = ev.Type, ev.ID, ev.Time, ev.Form, ev.Shortened
	g.Alerts, g.From, g.To, g.Check, g.State, g.Destination = ev.Alerts, ev.From, ev.To, ev.Check, ev.State, ev.Destination
	g.NotSent, g.Late, g.Message = ev.NotSent, ev.Late, ev.Message
	if ev.Type == "alert" && ev.Form == "record" && len(ev.Record) == 0 {
		g.Valid, g.Problem = false, "a record-form alert without its record"
	}
}

// cefKeys are the extension keys the CEF line of ids-alerts may have.
var cefKeys = map[string]bool{}

func init() {
	for _, k := range strings.Fields(`rt src c6a2 c6a2Label spt dhost requestMethod request app act cs1 cs1Label cn1 cn1Label
		cn2 cn2Label cs2 cs2Label msg requestClientApplication cs4 cs4Label cnt start end cs5 cs5Label cs6 cs6Label externalId cs3 cs3Label
		destinationServiceName`) {
		cefKeys[k] = true
	}
}

var cefKey = regexp.MustCompile(`(?:^| )([A-Za-z0-9]+)=`)

// cefEvent reads a CEF line: seven header fields with '|' and '\' escaped,
// then key=value pairs with '=' and '\' escaped.
func cefEvent(g *got, line string) {
	var fields []string
	var cur strings.Builder
	i := 0
	for ; i < len(line) && len(fields) < 7; i++ {
		switch c := line[i]; c {
		case '\\':
			if i+1 < len(line) && (line[i+1] == '\\' || line[i+1] == '|') {
				cur.WriteByte(line[i+1])
				i++
			} else {
				g.Problem = "a '\\' in the header that escapes nothing"
				return
			}
		case '|':
			fields = append(fields, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	if len(fields) < 7 || fields[0] != "CEF:0" {
		g.Problem = "not seven CEF header fields"
		return
	}
	ext := line[i:]
	locs := cefKey.FindAllStringSubmatchIndex(ext, -1)
	values := map[string]string{}
	for n, loc := range locs {
		key := ext[loc[2]:loc[3]]
		end := len(ext)
		if n+1 < len(locs) {
			end = locs[n+1][0]
		}
		if !cefKeys[key] {
			g.Problem = "an extension key that is not ids-alerts's: " + key
			return
		}
		v, err := cefUnescape(ext[loc[1]:end])
		if err != nil {
			g.Problem = key + ": " + err.Error()
			return
		}
		values[key] = v
	}
	if len(locs) == 0 || locs[0][0] != 0 {
		g.Problem = "the extension does not start with a key"
		return
	}
	g.ID = values["externalId"]
	if g.ID == "" {
		g.Problem = "no externalId"
		return
	}
	g.Valid = true
	// The signature ID tells the type: the type itself, "health:" and the
	// check, or a rule's number or "profile:..." for an alert.
	switch sig := fields[4]; {
	case sig == "summary":
		g.Type = "summary"
		g.Alerts, _ = strconv.Atoi(values["cnt"])
	case sig == "heartbeat" || sig == "test":
		g.Type = sig
	case strings.HasPrefix(sig, "health:"):
		g.Type = "health"
		g.Check, g.State, g.Destination = values["cs5"], values["cs6"], values["destinationServiceName"]
		if g.Check == "not_sent" {
			g.NotSent, _ = strconv.Atoi(values["cnt"])
		}
	case values["act"] == "alert":
		g.Type = "alert"
	default:
		g.Valid, g.Problem = false, "a signature ID of no type: "+sig
	}
	if ms, err := strconv.ParseInt(values["rt"], 10, 64); err == nil {
		g.Time = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
	}
	g.Message = values["msg"]
}

func cefUnescape(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '=' {
			return "", errors.New("an '=' not escaped")
		}
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		if i+1 == len(s) {
			return "", errors.New("a '\\' at the end")
		}
		i++
		switch s[i] {
		case '\\', '=':
			b.WriteByte(s[i])
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		default:
			return "", fmt.Errorf("'\\%c' is not an escape", s[i])
		}
	}
	return b.String(), nil
}

// webhook takes a POST: its body is an event's JSON; with -secret its
// Standard Webhooks signature must be right, or it is answered 401.
func (s *sink) webhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	g := got{At: time.Now().UTC(), Via: "http", Path: r.URL.Path, Size: len(body)}
	if err != nil || r.Method != http.MethodPost {
		g.Problem = "not a POST with a body"
		s.write(g)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	g.Format = "json"
	jsonEvent(&g, body)
	g.Sig = "none"
	if s.key != nil {
		g.Sig = "bad"
		id, ts := r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp")
		mac := hmac.New(sha256.New, s.key)
		fmt.Fprintf(mac, "%s.%s.", id, ts)
		mac.Write(body)
		want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
		for _, sig := range strings.Fields(r.Header.Get("webhook-signature")) {
			if hmac.Equal([]byte(sig), []byte(want)) {
				g.Sig = "ok"
			}
		}
		if g.Sig == "ok" && id != g.ID {
			g.Sig, g.Problem = "bad", "webhook-id is not the event's id"
		}
		if sec, err := strconv.ParseInt(ts, 10, 64); g.Sig == "ok" && (err != nil || time.Since(time.Unix(sec, 0)).Abs() > 5*time.Minute) {
			g.Sig, g.Problem = "bad", "webhook-timestamp more than 5 minutes from now"
		}
	}
	s.write(g)
	if g.Sig == "bad" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
