package alerts

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var testSyslog = Syslog{Facility: Facilities["local0"], Host: "ids-1", Format: FormatJSON}

// TestSyslogGolden pins the messages of section 6 of the plan: an alert in
// both forms, as JSON and as CEF, and a health event.
func TestSyslogGolden(t *testing.T) {
	rec := testRecord(t)
	var out []byte
	seq := 0
	for _, format := range []string{FormatJSON, FormatCEF} {
		s := testSyslog
		s.Format = format
		for _, form := range []string{FormSummary, FormRecord} {
			seq++
			b, err := s.Message(testSource.FromRecord(rec, form), seq)
			if err != nil {
				t.Fatal(err)
			}
			out = append(append(out, b...), '\n')
		}
	}
	c := newClock()
	h := NewHealth(testSource, nil)
	h.Now = c.now
	h.Begin(CheckDestinationFailing, "chat", c.t.Add(-5*time.Minute), "Sending to chat has failed for 5 minutes: 503 Service Unavailable.")
	for _, format := range []string{FormatJSON, FormatCEF} {
		s := testSyslog
		s.Format = format
		ev := h.Events()
		if len(ev) == 0 {
			h.End(CheckDestinationFailing, "chat", "Sending to chat works again.")
			ev = h.Events()
		}
		seq++
		ev[0].ID = "fixedhealthid0000000000000"
		b, err := s.Message(ev[0], seq)
		if err != nil {
			t.Fatal(err)
		}
		out = append(append(out, b...), '\n')
	}
	golden(t, "syslog.txt", out)
}

// header5424 checks the header of an RFC 5424 message and returns its
// structured data and message.
var header5424 = regexp.MustCompile(`^<(\d{1,3})>1 (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z) ([!-~]{1,255}) ids - ([!-~]{1,32}) (\[origin software="ids-alerts" swVersion="(?:[^"\\\]]|\\["\\\]])*"\]\[meta sequenceId="\d+"\]) (.*)$`)

func TestSyslogHeader(t *testing.T) {
	ev := testSource.FromRecord(testRecord(t), FormSummary)
	for _, host := range []string{"ids-1", "", "a b\tc", strings.Repeat("h", 300), "é"} {
		s := testSyslog
		s.Host = host
		b, _ := s.Message(ev, 7)
		m := header5424.FindSubmatch(b)
		if m == nil {
			t.Fatalf("host %q: not RFC 5424: %s", host, b)
		}
		if pri, _ := strconv.Atoi(string(m[1])); pri != 16*8+4 {
			t.Errorf("PRI %d", pri)
		}
	}
	for _, tt := range []struct {
		ev   Event
		want int
	}{
		{Event{Type: TypeHealth, State: StateBegan}, 3},
		{Event{Type: TypeHealth, State: StateContinues}, 3},
		{Event{Type: TypeHealth, State: StateEnded}, 5},
		{Event{Type: TypeHealth, Check: CheckGap}, 4},
		{Event{Type: TypeSummary}, 4},
		{Event{Type: TypeHeartbeat}, 6},
		{Event{Type: TypeTest}, 6},
	} {
		if got := severity(tt.ev); got != tt.want {
			t.Errorf("%+v: severity %d, want %d", tt.ev, got, tt.want)
		}
	}
}

// parseCEF reads a CEF line back: the seven header fields and the
// extension's keys and values, undoing the escapes.
func parseCEF(line string) (header []string, ext map[string]string, err error) {
	if !strings.HasPrefix(line, "CEF:") {
		return nil, nil, errors.New("no CEF: prefix")
	}
	rest := line[4:]
	var field strings.Builder
	for len(header) < 7 {
		if rest == "" {
			return nil, nil, errors.New("too few header fields")
		}
		switch c := rest[0]; {
		case c == '\\' && len(rest) > 1 && (rest[1] == '\\' || rest[1] == '|'):
			field.WriteByte(rest[1])
			rest = rest[2:]
		case c == '\\':
			return nil, nil, errors.New("a lone backslash in the header")
		case c == '|':
			header = append(header, field.String())
			field.Reset()
			rest = rest[1:]
		default:
			field.WriteByte(c)
			rest = rest[1:]
		}
	}
	ext = map[string]string{}
	keyAt := regexp.MustCompile(`(?:^| )([A-Za-z0-9]+)=`)
	locs := keyAt.FindAllStringSubmatchIndex(rest, -1)
	// A key starts only where the '=' is not escaped: the value before it
	// ends in an even number of backslashes.
	var keys [][]int
	for _, l := range locs {
		eq := l[1] - 1
		n := 0
		for i := eq - 1; i >= 0 && rest[i] == '\\'; i-- {
			n++
		}
		if n%2 == 0 {
			keys = append(keys, l)
		}
	}
	for i, l := range keys {
		end := len(rest)
		if i+1 < len(keys) {
			end = keys[i+1][0]
		}
		raw := rest[l[1]:end]
		var v strings.Builder
		for j := 0; j < len(raw); j++ {
			if raw[j] != '\\' {
				if raw[j] == '=' {
					return nil, nil, errors.New("an unescaped = in a value")
				}
				v.WriteByte(raw[j])
				continue
			}
			if j+1 == len(raw) {
				return nil, nil, errors.New("a lone backslash in a value")
			}
			j++
			switch raw[j] {
			case '\\', '=':
				v.WriteByte(raw[j])
			case 'n':
				v.WriteByte('\n')
			case 'r':
				v.WriteByte('\r')
			default:
				return nil, nil, errors.New("an unknown escape in a value")
			}
		}
		ext[rest[l[2]:l[3]]] = v.String()
	}
	return header, ext, nil
}

func TestCEFFields(t *testing.T) {
	rec := testRecord(t)
	h, ext, err := parseCEF(CEF(testSource.FromRecord(rec, FormRecord)))
	if err != nil {
		t.Fatal(err)
	}
	if h[0] != "0" || h[1] != "ids-system" || h[2] != "ids" || h[4] != "932240" || h[6] != "9" {
		t.Errorf("header %q", h)
	}
	for k, want := range map[string]string{
		"src": "203.0.113.9", "spt": "47930", "dhost": "shop.example.org", "requestMethod": "GET",
		"request": "https://shop.example.org/tienda1/publico/pagar.jsp?modo=insertar&precio=5607&B1=%27OR%27a%3D%27a",
		"cs2":     "932240 942130", "externalId": rec.ID, "cn1": "10", "cn2": "5", "cs1": "csic-shop",
		"cs4": "'OR'a='a; a", "rt": "1796737492162",
	} {
		if ext[k] != want {
			t.Errorf("%s = %q, want %q", k, ext[k], want)
		}
	}
	// A health event names its destination, and counts what it lost.
	for _, c := range []struct {
		ev   Event
		want map[string]string
	}{
		{Event{Type: TypeHealth, Check: CheckNotSent, Destination: "chat", NotSent: 7}, map[string]string{"cs5": "not_sent", "destinationServiceName": "chat", "cnt": "7"}},
		{Event{Type: TypeHealth, Check: CheckGap, Missed: map[string]int{"queue full": 3, "IDS stopped": 2}}, map[string]string{"cs5": "gap", "destinationServiceName": "", "cnt": "5"}},
		{Event{Type: TypeHealth, Check: CheckDestinationFailing, State: StateBegan, Destination: "siem"}, map[string]string{"cs6": "began", "destinationServiceName": "siem", "cnt": ""}},
	} {
		c.ev.Schema, c.ev.ID, c.ev.Time = 1, "x", time.Unix(0, 0)
		_, ext, err := parseCEF(CEF(c.ev))
		if err != nil {
			t.Fatal(err)
		}
		for k, want := range c.want {
			if ext[k] != want {
				t.Errorf("%s: %s = %q, want %q", c.ev.Check, k, ext[k], want)
			}
		}
	}
	// IPv6 goes in c6a2.
	rec.Client.IP = "2001:db8::7"
	_, ext, _ = parseCEF(CEF(testSource.FromRecord(rec, FormSummary)))
	if ext["c6a2"] != "2001:db8::7" || ext["src"] != "" || ext["requestClientApplication"] != "" || ext["cs4"] != "" {
		t.Errorf("IPv6 summary: %v", ext)
	}
}

// FuzzCEF: any text in a field comes back the same through the parser,
// but for control characters other than new lines, which become spaces;
// the line has no new line and no unescaped '|' in its header.
func FuzzCEF(f *testing.F) {
	f.Add("GET", "/a|b\\c=d", "msg\nline", "shop.example.org")
	f.Add("=", "\\", "|||", "\r\n")
	f.Fuzz(func(t *testing.T, method, path, message, host string) {
		ev := Event{Schema: 1, Type: TypeAlert, ID: "x", Time: time.Unix(0, 0),
			Request: &Request{Scheme: "https", Method: method, Path: path},
			Server:  &Server{Host: host}, Score: &Score{}, Rules: []Rule{{ID: 1, Message: message}}}
		line := CEF(ev)
		if strings.ContainsAny(line, "\n\r") {
			t.Fatalf("a new line in %q", line)
		}
		h, ext, err := parseCEF(line)
		if err != nil {
			t.Fatalf("%v: %q", err, line)
		}
		clean := func(s string, lines bool) string { return noControls(s, lines) }
		if h[5] != clean(message, false) {
			t.Errorf("name %q, want %q", h[5], clean(message, false))
		}
		if want := Cut(clean(method, true), 1020); ext["requestMethod"] != want {
			t.Errorf("method %q, want %q", ext["requestMethod"], want)
		}
		if want := Cut(clean("https://"+host+path, true), 1020); ext["request"] != want {
			t.Errorf("request %q, want %q", ext["request"], want)
		}
	})
}

// receiver is a syslog server for the tests: it gives each message it
// reads, unframed.
type receiver struct {
	addr string
	got  chan string
	stop func()
}

func listenUDP(t *testing.T) *receiver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &receiver{addr: pc.LocalAddr().String(), got: make(chan string, 100), stop: func() { pc.Close() }}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			r.got <- string(buf[:n])
		}
	}()
	t.Cleanup(r.stop)
	return r
}

// listenStream reads octet-counted messages over TCP, or TLS with cfg.
func listenStream(t *testing.T, cfg *tls.Config) *receiver {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if cfg != nil {
		l = tls.NewListener(l, cfg)
	}
	r := &receiver{addr: l.Addr().String(), got: make(chan string, 100), stop: func() { l.Close() }}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					n, err := br.ReadString(' ')
					if err != nil {
						return
					}
					size, err := strconv.Atoi(strings.TrimSuffix(n, " "))
					if err != nil {
						r.got <- "bad frame: " + n
						return
					}
					msg := make([]byte, size)
					if _, err := io.ReadFull(br, msg); err != nil {
						return
					}
					r.got <- string(msg)
				}
			}()
		}
	}()
	t.Cleanup(r.stop)
	return r
}

func (r *receiver) next(t *testing.T) string {
	t.Helper()
	select {
	case m := <-r.got:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("nothing received")
		return ""
	}
}

// testCA makes a CA and a server certificate for 127.0.0.1 and localhost,
// and a client certificate, in dir.
func testCA(t *testing.T, dir string) (server tls.Certificate, pool *x509.CertPool, caFile, clientCert string, clientKey []byte) {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey := newKey()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	pool = x509.NewCertPool()
	pool.AddCert(ca)
	caFile = filepath.Join(dir, "ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)

	leaf := func(serial int64, usage x509.ExtKeyUsage) ([]byte, []byte) {
		k := newKey()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{usage}, KeyUsage: x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		kb, _ := x509.MarshalECPrivateKey(k)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	}
	sc, sk := leaf(2, x509.ExtKeyUsageServerAuth)
	server, err = tls.X509KeyPair(sc, sk)
	if err != nil {
		t.Fatal(err)
	}
	cc, ck := leaf(3, x509.ExtKeyUsageClientAuth)
	clientCert = filepath.Join(dir, "client.pem")
	os.WriteFile(clientCert, cc, 0o600)
	return server, pool, caFile, clientCert, ck
}

// TestSyslogTransports sends over UDP, TCP and TLS with a client
// certificate, to receivers on this machine.
func TestSyslogTransports(t *testing.T) {
	ev := testSource.FromRecord(testRecord(t), FormSummary)
	msg, _ := testSyslog.Message(ev, 1)

	udp := listenUDP(t)
	s := &SyslogSender{Transport: TransportUDP, Address: udp.addr}
	if err := s.Send(msg); err != nil {
		t.Fatal(err)
	}
	if got := udp.next(t); got != string(msg) {
		t.Errorf("UDP got %q", got)
	}

	tcp := listenStream(t, nil)
	s = &SyslogSender{Transport: TransportTCP, Address: tcp.addr}
	for range 2 {
		if err := s.Send(msg); err != nil {
			t.Fatal(err)
		}
		if got := tcp.next(t); got != string(msg) {
			t.Errorf("TCP got %q", got)
		}
	}

	dir := t.TempDir()
	server, pool, caFile, clientCert, clientKey := testCA(t, dir)
	tlsr := listenStream(t, &tls.Config{Certificates: []tls.Certificate{server}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12})
	cfg, err := TLSConfig("", caFile, clientCert, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	s = &SyslogSender{Transport: TransportTLS, Address: tlsr.addr, TLS: cfg}
	if err := s.Send(msg); err != nil {
		t.Fatal(err)
	}
	if got := tlsr.next(t); got != string(msg) {
		t.Errorf("TLS got %q", got)
	}
	s.Close()

	// Without the CA the server's certificate is refused.
	s = &SyslogSender{Transport: TransportTLS, Address: tlsr.addr}
	var unknown x509.UnknownAuthorityError
	if err := s.Send(msg); !errors.As(err, &unknown) {
		t.Errorf("without the CA: %v", err)
	}
}

// TestAddresses checks AO11 and AO15 on the addresses themselves.
func TestAddresses(t *testing.T) {
	for _, tt := range []struct {
		ip              string
		plain, insecure bool
		ok              bool
	}{
		{"127.0.0.1", true, false, true},
		{"::1", true, false, true},
		{"192.0.2.10", false, false, true},
		{"10.1.2.3", false, false, true},
		{"10.1.2.3", true, false, false},
		{"10.1.2.3", true, true, true},
		{"169.254.169.254", false, false, false},
		{"169.254.169.254", true, true, false},
		{"fe80::1", false, false, false},
		{"::ffff:169.254.169.254", false, false, false},
		{"224.0.0.1", false, true, false},
		{"0.0.0.0", false, true, false},
		{"::", false, true, false},
	} {
		err := checkAddress(netip.MustParseAddr(tt.ip), tt.plain, tt.insecure)
		if (err == nil) != tt.ok || (err != nil && !errors.Is(err, ErrAddressRefused)) {
			t.Errorf("%s plain %v insecure %v: %v", tt.ip, tt.plain, tt.insecure, err)
		}
	}
	// Through a dial: a name that resolves to a refused address.
	s := &SyslogSender{Transport: TransportTCP, Address: "169.254.169.254:514", Timeout: time.Second}
	if err := s.Send([]byte("x")); !errors.Is(err, ErrAddressRefused) {
		t.Errorf("dial to the metadata address: %v", err)
	}
}

// FuzzSyslog: any host name and any text in an event give a message whose
// header is RFC 5424's and whose message reads back as the same event.
func FuzzSyslog(f *testing.F) {
	f.Add("ids-1", "msg", "/p")
	f.Add("a b]\"\\", "\x00\n]\"", "é😀")
	f.Fuzz(func(t *testing.T, host, message, path string) {
		s := testSyslog
		s.Host = host
		ev := Event{Schema: 1, Type: TypeAlert, ID: "x", Time: time.Unix(0, 0).UTC(), Host: host,
			Request: &Request{Scheme: "https", Method: "GET", Path: path}, Score: &Score{}, Rules: []Rule{{ID: 1, Message: message}}}
		b, err := s.Message(ev, 1)
		if err != nil {
			t.Fatal(err)
		}
		m := header5424.FindSubmatch(b)
		if m == nil {
			t.Fatalf("not RFC 5424: %q", b)
		}
		var back Event
		if err := json.Unmarshal(m[6], &back); err != nil {
			t.Fatalf("%v: %q", err, m[6])
		}
		// JSON writes each byte that isn't UTF-8 as U+FFFD, as a conversion
		// to runes does.
		want := string([]rune(message))
		if back.Rules[0].Message != want || back.Request.Path != string([]rune(path)) {
			t.Errorf("read back %q %q, want %q %q", back.Rules[0].Message, back.Request.Path, want, path)
		}
	})
}
