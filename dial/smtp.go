package dial

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
)

// Adapted from github.com/shuque/dane (starttls.go, DoSMTP), MIT licence, Copyright (c) 2020 Shumon Huque.

// parseSMTPLine parses one SMTP reply line ("250-text" or "250 text"). It
// returns the reply code, the text after the separator, and whether this
// is the last line of the reply. Lines too short to hold a code and a
// separator are errors.
func parseSMTPLine(line string) (code int, text string, last bool, err error) {
	if len(line) < 3 {
		return 0, "", false, fmt.Errorf("short SMTP reply line: %q", line)
	}
	code, err = strconv.Atoi(line[:3])
	if err != nil {
		return 0, "", false, fmt.Errorf("invalid reply code: %q", line)
	}
	if len(line) == 3 {
		return code, "", true, nil // bare "250" is a legal final line
	}
	switch line[3] {
	case '-':
		return code, line[4:], false, nil
	case ' ':
		return code, line[4:], true, nil
	}
	return 0, "", false, fmt.Errorf("invalid reply separator: %q", line)
}

// smtpConn reads lines from a connection one byte at a time, so that no
// bytes beyond the final "220" line (the start of the server's TLS reply)
// are ever consumed.
type smtpConn struct {
	conn       net.Conn
	transcript strings.Builder
}

func (s *smtpConn) readLine() (string, error) {
	var sb strings.Builder
	b := make([]byte, 1)
	for {
		if _, err := io.ReadFull(s.conn, b); err != nil {
			return "", err
		}
		if b[0] == '\n' {
			break
		}
		sb.WriteByte(b[0])
		if sb.Len() > 4096 {
			return "", errors.New("SMTP reply line too long")
		}
	}
	line := strings.TrimRight(sb.String(), "\r")
	fmt.Fprintf(&s.transcript, "recv: %s\n", line)
	return line, nil
}

// readReply reads a possibly multi-line reply and returns its code and
// the text of each line.
func (s *smtpConn) readReply() (int, []string, error) {
	var texts []string
	for {
		line, err := s.readLine()
		if err != nil {
			return 0, nil, err
		}
		code, text, last, err := parseSMTPLine(line)
		if err != nil {
			return 0, nil, err
		}
		texts = append(texts, text)
		if last {
			return code, texts, nil
		}
	}
}

func (s *smtpConn) send(cmd string) error {
	fmt.Fprintf(&s.transcript, "send: %s\n", cmd)
	_, err := s.conn.Write([]byte(cmd + "\r\n"))
	return err
}

// doSMTP runs the SMTP STARTTLS dialogue on conn, leaving it ready for a
// TLS ClientHello. Failures are returned as *StartTLSError.
func doSMTP(conn net.Conn, ehloName string) error {
	s := &smtpConn{conn: conn}
	fail := func(err error) error {
		return &StartTLSError{Transcript: s.transcript.String(), Err: err}
	}

	code, _, err := s.readReply()
	if err != nil {
		return fail(err)
	}
	if code != 220 {
		return fail(fmt.Errorf("invalid reply code (%d) in SMTP greeting", code))
	}

	if ehloName == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			ehloName = h
		} else {
			ehloName = "localhost"
		}
	}
	if err := s.send("EHLO " + ehloName); err != nil {
		return fail(err)
	}
	code, texts, err := s.readReply()
	if err != nil {
		return fail(err)
	}
	if code != 250 {
		return fail(fmt.Errorf("invalid reply code (%d) in EHLO response", code))
	}
	gotSTARTTLS := false
	for _, t := range texts {
		if strings.EqualFold(strings.TrimSpace(t), "STARTTLS") {
			gotSTARTTLS = true
		}
	}
	if !gotSTARTTLS {
		return fail(errors.New("SMTP STARTTLS support not detected"))
	}

	if err := s.send("STARTTLS"); err != nil {
		return fail(err)
	}
	code, _, err = s.readReply()
	if err != nil {
		return fail(err)
	}
	if code != 220 {
		return fail(fmt.Errorf("invalid reply code (%d) to STARTTLS command", code))
	}
	return nil
}
