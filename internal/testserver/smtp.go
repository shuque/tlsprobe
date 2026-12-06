package testserver

import (
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// SMTPOptions selects deviations from a well-behaved STARTTLS server.
type SMTPOptions struct {
	NoSTARTTLS        bool // EHLO reply does not advertise STARTTLS
	RejectSTARTTLS    bool // answer the STARTTLS command with 454
	MultiLineGreeting bool // greeting is a multi-line 220 reply
}

// StartSMTP runs an SMTP server that, after the dialogue, speaks TLS
// with cfg on the same connection (unless the options make it fail
// first), writes "ok\n" and closes.
func StartSMTP(t testing.TB, cfg *tls.Config, opt SMTPOptions) netip.AddrPort {
	t.Helper()
	return StartRaw(t, func(c net.Conn) {
		w := func(s string) { c.Write([]byte(s)) }
		if opt.MultiLineGreeting {
			w("220-mx.example ESMTP test\r\n220-second line\r\n220 last line\r\n")
		} else {
			w("220 mx.example ESMTP test\r\n")
		}
		// Read one byte at a time so nothing of the client's TLS
		// ClientHello is consumed.
		for {
			line, err := readLine(c)
			if err != nil {
				return
			}
			cmd := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(cmd, "EHLO"):
				if opt.NoSTARTTLS {
					w("250-mx.example\r\n250 8BITMIME\r\n")
				} else {
					w("250-mx.example\r\n250-8BITMIME\r\n250 STARTTLS\r\n")
				}
			case cmd == "STARTTLS":
				if opt.RejectSTARTTLS || opt.NoSTARTTLS {
					w("454 TLS not available\r\n")
					continue
				}
				w("220 Ready to start TLS\r\n")
				tc := tls.Server(c, cfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				tc.Write([]byte("ok\n"))
				tc.Close()
				return
			case cmd == "QUIT":
				w("221 bye\r\n")
				return
			default:
				w("502 unrecognized\r\n")
			}
		}
	})
}

// readLine reads up to and including '\n' one byte at a time, so that
// no bytes beyond the line are consumed.
func readLine(r io.Reader) (string, error) {
	var sb strings.Builder
	b := make([]byte, 1)
	for {
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		sb.WriteByte(b[0])
		if b[0] == '\n' {
			return sb.String(), nil
		}
	}
}
