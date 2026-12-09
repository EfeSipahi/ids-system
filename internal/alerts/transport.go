package alerts

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"
)

// The syslog transports (AO4).
const (
	TransportUDP = "udp"
	TransportTCP = "tcp"
	TransportTLS = "tls"
)

// ErrAddressRefused is the error of a connection to an address that a
// destination may not use (AO11, AO15).
var ErrAddressRefused = errors.New("address refused")

// checkAddress says whether a connection may go to ip (AO15, B): never to a
// link-local address, which holds a cloud's metadata address, to
// multicast or to the unspecified address. A connection without TLS may go
// only to this machine (loopback), unless the destination says insecure
// (AO11, A).
func checkAddress(ip netip.Addr, plain, insecure bool) error {
	ip = ip.Unmap()
	switch {
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast(), ip.IsInterfaceLocalMulticast():
		return fmt.Errorf("%w: %s is link-local", ErrAddressRefused, ip)
	case ip.IsMulticast():
		return fmt.Errorf("%w: %s is multicast", ErrAddressRefused, ip)
	case ip.IsUnspecified():
		return fmt.Errorf("%w: %s is unspecified", ErrAddressRefused, ip)
	case plain && !insecure && !ip.IsLoopback():
		return fmt.Errorf("%w: %s is not this machine, and the connection has no TLS; set \"insecure\": true to allow it", ErrAddressRefused, ip)
	}
	return nil
}

// CheckAddress is checkAddress for the dashboard's preview: whether
// ids-alerts would connect to ip.
func CheckAddress(ip netip.Addr, plain, insecure bool) error {
	return checkAddress(ip, plain, insecure)
}

// dialer returns a dialer that checks every address it connects to, after
// the name was resolved, so a name can't lead around the rules.
func dialer(timeout time.Duration, plain, insecure bool) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("%w: %s", ErrAddressRefused, address)
			}
			return checkAddress(ap.Addr(), plain, insecure)
		},
	}
}

// TLSConfig returns the TLS settings of a destination: at least TLS 1.2,
// the server's certificate checked against the system's CAs or caFile,
// and a client certificate when one is given (its key comes from the
// secrets file). There is no setting to skip the check.
func TLSConfig(serverName, caFile, certFile string, keyPEM []byte) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no certificate in it", caFile)
		}
		c.RootCAs = pool
	}
	if certFile != "" {
		certPEM, err := os.ReadFile(certFile)
		if err != nil {
			return nil, err
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("the client certificate %s and its key: %w", certFile, err)
		}
		c.Certificates = []tls.Certificate{cert}
	}
	return c, nil
}

// SyslogSender sends messages to one syslog server. It connects when it
// first sends and again after an error. It is not safe for use by several
// goroutines at once.
type SyslogSender struct {
	Transport string
	Address   string // host:port
	TLS       *tls.Config
	Insecure  bool
	// Timeout limits a connection and a write.
	Timeout time.Duration

	conn net.Conn
}

// Send sends one message: over TCP and TLS with its length in front
// (octet counting, RFC 5425 and RFC 6587), over UDP as one datagram (RFC
// 5426). A message the server took over TCP or TLS can still be lost if the
// connection breaks before the server reads it: syslog has no answer.
func (s *SyslogSender) Send(msg []byte) error {
	if s.conn == nil {
		if err := s.dial(); err != nil {
			return err
		}
	}
	s.conn.SetWriteDeadline(time.Now().Add(s.timeout()))
	var err error
	if s.Transport == TransportUDP {
		_, err = s.conn.Write(msg)
	} else {
		frame := make([]byte, 0, len(msg)+8)
		frame = strconv.AppendInt(frame, int64(len(msg)), 10)
		frame = append(frame, ' ')
		_, err = s.conn.Write(append(frame, msg...))
	}
	if err != nil {
		s.Close()
	}
	return err
}

func (s *SyslogSender) timeout() time.Duration {
	if s.Timeout > 0 {
		return s.Timeout
	}
	return 10 * time.Second
}

func (s *SyslogSender) dial() error {
	d := dialer(s.timeout(), s.Transport != TransportTLS, s.Insecure)
	switch s.Transport {
	case TransportUDP, TransportTCP:
		c, err := d.Dial(s.Transport, s.Address)
		if err != nil {
			return err
		}
		s.conn = c
	case TransportTLS:
		cfg := s.TLS
		if cfg == nil {
			cfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if cfg.ServerName == "" {
			cfg = cfg.Clone()
			cfg.ServerName, _, _ = net.SplitHostPort(s.Address)
		}
		ctx, cancel := context.WithTimeout(context.Background(), s.timeout())
		defer cancel()
		c, err := (&tls.Dialer{NetDialer: d, Config: cfg}).DialContext(ctx, "tcp", s.Address)
		if err != nil {
			return err
		}
		s.conn = c
	default:
		return fmt.Errorf("unknown transport %q", s.Transport)
	}
	return nil
}

// Close closes the connection; the next Send connects again.
func (s *SyslogSender) Close() error {
	if s.conn == nil {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	return err
}
