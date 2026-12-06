package dial

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/shuque/tlsprobe/internal/testserver"
)

func TestDialPlain(t *testing.T) {
	addr := testserver.StartRaw(t, func(c net.Conn) { c.Write([]byte("hi")) })
	conn, err := Dialer{Addr: addr, Timeout: 2 * time.Second}.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, 2)
	if _, err := conn.Read(buf); err != nil || string(buf) != "hi" {
		t.Fatalf("read = %q, %v", buf, err)
	}
}

func TestDialDeadlineApplied(t *testing.T) {
	addr := testserver.StartRaw(t, func(c net.Conn) { io.Copy(io.Discard, c) })
	conn, err := Dialer{Addr: addr, Timeout: 200 * time.Millisecond}.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	_, err = conn.Read(make([]byte, 1))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("err = %v, want timeout", err)
	}
	if time.Since(start) > time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}

func smtpTLS(t *testing.T, opt testserver.SMTPOptions) (*testserver.CA, Dialer) {
	ca := testserver.NewCA(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{ca.Leaf(t, "ecdsa-p256", "mx.example")}}
	addr := testserver.StartSMTP(t, cfg, opt)
	return ca, Dialer{Addr: addr, StartTLS: "smtp", Timeout: 3 * time.Second, EHLOName: "client.example"}
}

func TestDialSMTPThenTLS(t *testing.T) {
	ca, d := smtpTLS(t, testserver.SMTPOptions{MultiLineGreeting: true})
	conn, err := d.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tc := tls.Client(conn, &tls.Config{RootCAs: ca.Pool(), ServerName: "mx.example"})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
}

func TestDialSMTPNoSTARTTLS(t *testing.T) {
	_, d := smtpTLS(t, testserver.SMTPOptions{NoSTARTTLS: true})
	_, err := d.Dial(context.Background())
	var se *StartTLSError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v, want *StartTLSError", err)
	}
	if !strings.Contains(se.Err.Error(), "STARTTLS") || !strings.Contains(se.Transcript, "EHLO") {
		t.Errorf("err = %v, transcript = %q", se.Err, se.Transcript)
	}
}

func TestDialSMTPRejected(t *testing.T) {
	_, d := smtpTLS(t, testserver.SMTPOptions{RejectSTARTTLS: true})
	_, err := d.Dial(context.Background())
	var se *StartTLSError
	if !errors.As(err, &se) || !strings.Contains(se.Err.Error(), "454") {
		t.Fatalf("err = %v, want *StartTLSError containing 454", err)
	}
}

func TestDialSMTPStall(t *testing.T) {
	addr := testserver.StartRaw(t, func(c net.Conn) {
		c.Write([]byte("220 hi\r\n"))
		io.Copy(io.Discard, c)
	})
	start := time.Now()
	_, err := Dialer{Addr: addr, StartTLS: "smtp", Timeout: 200 * time.Millisecond}.Dial(context.Background())
	if err == nil {
		t.Fatal("want error")
	}
	if time.Since(start) > time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}

func TestDialSMTPShortLine(t *testing.T) {
	addr := testserver.StartRaw(t, func(c net.Conn) {
		c.Write([]byte("22\r\n"))
		io.Copy(io.Discard, c)
	})
	_, err := Dialer{Addr: addr, StartTLS: "smtp", Timeout: 2 * time.Second}.Dial(context.Background())
	var se *StartTLSError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v, want *StartTLSError", err)
	}
}

func TestDialRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().(*net.TCPAddr).AddrPort()
	ln.Close()
	if _, err := (Dialer{Addr: closed, Timeout: time.Second}).Dial(context.Background()); err == nil {
		t.Fatal("want error")
	}
}

func TestStartTLSErrorQuotesLastReply(t *testing.T) {
	addr := testserver.StartRaw(t, func(c net.Conn) {
		c.Write([]byte("421 4.7.0 too many connections\x1b[2J\r\n"))
		io.Copy(io.Discard, c)
	})
	_, err := Dialer{Addr: addr, StartTLS: "smtp", Timeout: 2 * time.Second}.Dial(context.Background())
	var se *StartTLSError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v, want *StartTLSError", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "(421)") || !strings.Contains(msg, `server said "421 4.7.0 too many connections\x1b[2J"`) {
		t.Errorf("Error() = %q", msg)
	}
	if strings.ContainsRune(msg, 0x1b) {
		t.Errorf("raw control character in %q", msg)
	}
}

func TestStartTLSErrorFormat(t *testing.T) {
	long := strings.Repeat("x", 300)
	cases := []struct {
		transcript, want string
	}{
		{"", "starttls: boom"},
		{"recv: 220 hi\nsend: EHLO a\nrecv: 250-a\nrecv: 250 8BITMIME\n", `starttls: boom; server said "250 8BITMIME"`},
		{"recv: 220 hi\nsend: EHLO a\n", `starttls: boom; server said "220 hi"`},
		{"recv: 554 café\n", `starttls: boom; server said "554 caf\u00e9"`},
		{"recv: " + long + "\n", `starttls: boom; server said "` + long[:200] + `"...`},
	}
	for _, c := range cases {
		if got := (&StartTLSError{Transcript: c.transcript, Err: errors.New("boom")}).Error(); got != c.want {
			t.Errorf("transcript %q: Error() = %q, want %q", c.transcript, got, c.want)
		}
	}
}
