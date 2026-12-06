package dial

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// Dialer makes one connection to a server being probed.
type Dialer struct {
	Addr     netip.AddrPort
	StartTLS string        // "" or "smtp"
	Timeout  time.Duration // whole-connection budget
	EHLOName string        // "" means os.Hostname(), falling back to "localhost"
}

// StartTLSError reports a failed STARTTLS dialogue. Transcript holds the
// lines exchanged up to the failure.
type StartTLSError struct {
	Transcript string
	Err        error
}

func (e *StartTLSError) Error() string { return "starttls: " + e.Err.Error() }
func (e *StartTLSError) Unwrap() error { return e.Err }

// Dial connects and, for "smtp", runs the STARTTLS dialogue. On success
// the returned conn is plain TCP positioned for a ClientHello, with
// SetDeadline(start+Timeout) already applied, so the deadline covers
// connect, STARTTLS and the TLS reply together.
func (d Dialer) Dial(ctx context.Context) (net.Conn, error) {
	deadline := time.Now().Add(d.Timeout)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	var nd net.Dialer
	conn, err := nd.DialContext(ctx, "tcp", d.Addr.String())
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}
	switch d.StartTLS {
	case "":
	case "smtp":
		if err := doSMTP(conn, d.EHLOName); err != nil {
			conn.Close()
			return nil, err
		}
	default:
		conn.Close()
		return nil, fmt.Errorf("unknown STARTTLS protocol %q", d.StartTLS)
	}
	return conn, nil
}
