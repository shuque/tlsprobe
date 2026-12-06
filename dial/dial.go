package dial

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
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

// maxQuotedReply caps the server line quoted in StartTLSError.Error.
const maxQuotedReply = 200

// Error includes the last line the server sent, if any (quoted, with
// non-printable and non-ASCII bytes escaped, and capped in length): the
// reply text, such as "421 4.7.0 too many connections", is often what
// explains the failure.
func (e *StartTLSError) Error() string {
	s := "starttls: " + e.Err.Error()
	if line, ok := lastReceived(e.Transcript); ok {
		cut := ""
		if len(line) > maxQuotedReply {
			line, cut = line[:maxQuotedReply], "..."
		}
		s += "; server said " + strconv.QuoteToASCII(line) + cut
	}
	return s
}

func (e *StartTLSError) Unwrap() error { return e.Err }

// lastReceived returns the last "recv: " line of a transcript.
func lastReceived(transcript string) (string, bool) {
	lines := strings.Split(strings.TrimSuffix(transcript, "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if line, ok := strings.CutPrefix(lines[i], "recv: "); ok {
			return line, true
		}
	}
	return "", false
}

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
