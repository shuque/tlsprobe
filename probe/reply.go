package probe

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/shuque/tlsprobe/groups"
)

// ReplyKind says what the server's first flight turned out to be.
type ReplyKind int

const (
	ReplyError ReplyKind = iota // the zero value, so an unset Reply never reads as a success
	ReplyHRR
	ReplyServerHello13
	ReplyServerHello12
	ReplyAlert
)

func (k ReplyKind) String() string {
	switch k {
	case ReplyHRR:
		return "hrr"
	case ReplyServerHello13:
		return "serverhello-tls13"
	case ReplyServerHello12:
		return "serverhello-tls12"
	case ReplyAlert:
		return "alert"
	}
	return "error"
}

// Reply is the parsed first flight of a server's answer to a ClientHello.
type Reply struct {
	Kind        ReplyKind
	Version     uint16 // 0x0304 for HRR/SH13 (from supported_versions); legacy_version for SH12
	CipherSuite uint16
	Group       uint16 // HRR selected_group, or SH13 key_share group
	Curve       uint16 // TLS 1.2 ServerKeyExchange named curve
	HasCurve    bool
	Downgrade   bool // SH12 random ends in 44 4F 57 4E 47 52 44 01
	AlertLevel  uint8
	AlertDesc   uint8
	Err         error   // set iff Kind == ReplyError
	Warnings    []uint8 // descriptions of warning alerts skipped before the verdict, in order
}

const (
	maxReplyBytes = 65536 // cap on record payload bytes read
	maxRecords    = 4096  // cap on records read (bounds floods of empty records)
	maxRecordLen  = 16384 + 256
)

var (
	hrrRandom = []byte{
		0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
		0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C}
	downgradeSentinel = []byte{0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01}
)

const (
	hsServerHello       = 2
	hsCertificate       = 11
	hsServerKeyExchange = 12
	hsServerHelloDone   = 14
	hsCertStatus        = 22

	extKeyShare          = 51
	extSupportedVersions = 43
)

func errReply(format string, a ...any) Reply {
	return Reply{Kind: ReplyError, Err: fmt.Errorf(format, a...)}
}

// plausibleHeader reports whether the (possibly partial) bytes so far could
// begin a TLS record header: type 20-23, major version 3.
func plausibleHeader(h []byte) bool {
	if len(h) >= 1 && (h[0] < 20 || h[0] > 23) {
		return false
	}
	return len(h) < 2 || h[1] == 3
}

// ReadReply reads records from r until the first flight yields a verdict
// (HRR, TLS 1.3 ServerHello, TLS 1.2 ServerKeyExchange or ServerHelloDone,
// or an alert), and parses them. Anything malformed or ambiguous is
// ReplyError. It never reads past the record holding the verdict.
func ReadReply(r io.Reader) Reply {
	var warnings []uint8
	rep := readReply(r, &warnings)
	rep.Warnings = warnings
	return rep
}

func readReply(r io.Reader, warnings *[]uint8) Reply {
	var (
		hs    []byte // unconsumed handshake bytes
		total int    // record payload bytes read
		sh    *Reply // TLS 1.2 ServerHello seen, awaiting its key exchange
	)
	for n := 0; ; n++ {
		if n >= maxRecords {
			return errReply("reply exceeds %d records", maxRecords)
		}
		var hdr [5]byte
		got, err := io.ReadFull(r, hdr[:])
		if !plausibleHeader(hdr[:got]) {
			return nonTLS(r, hdr[:got], n == 0)
		}
		if err != nil {
			if got == 0 && n == 0 && errors.Is(err, io.EOF) {
				return errReply("connection closed with no reply: %w", err)
			}
			return errReply("reading record header: %w", err)
		}
		typ, length := hdr[0], int(hdr[3])<<8|int(hdr[4])
		if length > maxRecordLen {
			return errReply("record length %d too large", length)
		}
		if total+length > maxReplyBytes {
			return errReply("reply exceeds %d-byte cap", maxReplyBytes)
		}
		total += length
		body := make([]byte, length)
		if _, err := io.ReadFull(r, body); err != nil {
			return errReply("reading record body: %w", err)
		}
		switch typ {
		case 21:
			if length != 2 {
				return errReply("alert record of %d bytes", length)
			}
			level, desc := body[0], body[1]
			if isSkippedWarning(level, desc) {
				*warnings = append(*warnings, desc)
				continue
			}
			return Reply{Kind: ReplyAlert, AlertLevel: level, AlertDesc: desc}
		case 22:
			hs = append(hs, body...)
		default:
			return errReply("unexpected record type %d", typ)
		}
		for len(hs) >= 4 {
			mlen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if mlen+4 > maxReplyBytes {
				return errReply("handshake message length %d exceeds %d-byte cap", mlen, maxReplyBytes)
			}
			if len(hs) < 4+mlen {
				break
			}
			mtyp, msg := hs[0], hs[4:4+mlen]
			hs = hs[4+mlen:]
			if sh == nil {
				if mtyp != hsServerHello {
					return errReply("first handshake message is type %d, not ServerHello", mtyp)
				}
				rep, tls12 := parseServerHello(msg)
				if !tls12 {
					return rep
				}
				sh = &rep
				continue
			}
			switch mtyp {
			case hsCertificate, hsCertStatus:
			case hsServerKeyExchange:
				// named_curve is curve_type 3. Anything else (explicit curves,
				// DHE) stops with no curve rather than guessing.
				if len(msg) >= 1 && msg[0] == 3 {
					if len(msg) < 3 {
						return errReply("truncated ServerKeyExchange")
					}
					sh.Curve = uint16(msg[1])<<8 | uint16(msg[2])
					sh.HasCurve = true
				}
				return *sh
			case hsServerHelloDone:
				return *sh
			default:
				return errReply("unexpected handshake message type %d after ServerHello", mtyp)
			}
		}
	}
}

// nonTLS builds the error for bytes that can't be a TLS record header. It
// makes one more read so that it can quote up to 16 bytes of the reply.
func nonTLS(r io.Reader, head []byte, first bool) Reply {
	b := append([]byte(nil), head...)
	if len(b) < 16 {
		extra := make([]byte, 16-len(b))
		n, _ := r.Read(extra)
		b = append(b, extra[:n]...)
	}
	if first {
		return errReply("non-TLS reply: %q", b)
	}
	return errReply("invalid TLS record header: %q", b)
}

// cursor is a bounds-checked reader over a byte slice. Once any read runs
// out of data, bad is set and every later read returns nothing.
type cursor struct {
	b   []byte
	bad bool
}

func (c *cursor) take(n int) []byte {
	if c.bad || n < 0 || n > len(c.b) {
		c.bad = true
		return nil
	}
	p := c.b[:n]
	c.b = c.b[n:]
	return p
}

func (c *cursor) u8() int {
	if p := c.take(1); p != nil {
		return int(p[0])
	}
	return 0
}

func (c *cursor) u16() int {
	if p := c.take(2); p != nil {
		return int(p[0])<<8 | int(p[1])
	}
	return 0
}

// parseServerHello parses a ServerHello body. For a TLS 1.2 ServerHello it
// returns (partial reply, true): the caller must go on to the key exchange.
// Otherwise the returned reply is final.
func parseServerHello(msg []byte) (Reply, bool) {
	c := &cursor{b: msg}
	legacy := c.u16()
	random := c.take(32)
	c.take(c.u8()) // session id
	suite := c.u16()
	c.u8() // compression method
	if c.bad {
		return errReply("truncated ServerHello"), false
	}
	var extData []byte
	if len(c.b) > 0 {
		extData = c.take(c.u16())
		if c.bad || len(c.b) != 0 {
			return errReply("bad ServerHello extensions length"), false
		}
	}
	var (
		version      int
		keyShare     []byte
		haveKeyShare bool
		haveVersions bool
	)
	ec := &cursor{b: extData}
	for len(ec.b) > 0 {
		typ := ec.u16()
		data := ec.take(ec.u16())
		if ec.bad {
			return errReply("truncated ServerHello extension"), false
		}
		switch typ {
		case extSupportedVersions:
			if len(data) != 2 {
				return errReply("bad supported_versions in ServerHello"), false
			}
			version, haveVersions = int(data[0])<<8|int(data[1]), true
		case extKeyShare:
			keyShare, haveKeyShare = data, true
		}
	}
	isHRR := bytes.Equal(random, hrrRandom)
	if !haveVersions {
		if isHRR {
			return errReply("HelloRetryRequest without supported_versions"), false
		}
		// No supported_versions: TLS 1.2 (or earlier) semantics.
		return Reply{
			Kind:        ReplyServerHello12,
			Version:     uint16(legacy),
			CipherSuite: uint16(suite),
			Downgrade:   bytes.Equal(random[24:], downgradeSentinel),
		}, true
	}
	if version != 0x0304 {
		return errReply("ServerHello supported_versions is 0x%04x", version), false
	}
	if !haveKeyShare {
		return errReply("TLS 1.3 ServerHello without key_share"), false
	}
	rep := Reply{Version: 0x0304, CipherSuite: uint16(suite)}
	if isHRR {
		if len(keyShare) != 2 {
			return errReply("HelloRetryRequest key_share is %d bytes, want 2", len(keyShare)), false
		}
		rep.Kind = ReplyHRR
		rep.Group = uint16(keyShare[0])<<8 | uint16(keyShare[1])
		return rep, false
	}
	k := &cursor{b: keyShare}
	g := k.u16()
	k.take(k.u16())
	if k.bad || len(k.b) != 0 {
		return errReply("bad ServerHello key_share"), false
	}
	rep.Kind = ReplyServerHello13
	rep.Group = uint16(g)
	return rep, false
}

// isSkippedWarning reports whether an alert is one that doesn't end the
// handshake: a warning (for example unrecognized_name before the
// ServerHello) other than close_notify and user_canceled, which do end
// the exchange. Such alerts are noted and reading goes on.
func isSkippedWarning(level, desc uint8) bool {
	return level == 1 && desc != 0 && desc != 90
}

// isTLS12 reports whether r is a TLS 1.2 ServerHello. A ServerHello with
// no supported_versions whose legacy_version is TLS 1.0 or 1.1 is not.
func (r Reply) isTLS12() bool {
	return r.Kind == ReplyServerHello12 && r.Version == 0x0303
}

// isRefusal reports whether r is a handshake_failure or
// insufficient_security alert.
func (r Reply) isRefusal() bool {
	return r.Kind == ReplyAlert && isRefusal(r.AlertDesc)
}

// Summary is a one-line raw observation.
func (r Reply) Summary() string {
	s := r.summary()
	if len(r.Warnings) > 0 {
		s += warningsSummary(r.Warnings)
	}
	return s
}

// warningsSummary formats skipped warning alerts as " warnings=a(n),b(m)".
func warningsSummary(ws []uint8) string {
	names := make([]string, len(ws))
	for i, d := range ws {
		names[i] = fmt.Sprintf("%s(%d)", AlertName(d), d)
	}
	return " warnings=" + strings.Join(names, ",")
}

func (r Reply) summary() string {
	switch r.Kind {
	case ReplyHRR:
		return "hrr group=" + groups.Name(r.Group)
	case ReplyServerHello13:
		return fmt.Sprintf("serverhello-tls13 suite=0x%04x group=%s", r.CipherSuite, groups.Name(r.Group))
	case ReplyServerHello12:
		s := fmt.Sprintf("serverhello-tls12 suite=0x%04x", r.CipherSuite)
		if r.Version != 0x0303 {
			s += fmt.Sprintf(" version=0x%04x", r.Version)
		}
		if r.HasCurve {
			s += " curve=" + groups.Name(r.Curve)
		}
		if r.Downgrade {
			s += " downgrade"
		}
		return s
	case ReplyAlert:
		level := fmt.Sprintf("level(%d)", r.AlertLevel)
		switch r.AlertLevel {
		case 1:
			level = "warning"
		case 2:
			level = "fatal"
		}
		return fmt.Sprintf("alert %s %s(%d)", level, AlertName(r.AlertDesc), r.AlertDesc)
	}
	if r.Err == nil {
		return "error (no reply)"
	}
	var ne net.Error
	if errors.As(r.Err, &ne) && ne.Timeout() {
		return "error: timeout: " + r.Err.Error()
	}
	return fmt.Sprintf("error: %v", r.Err)
}

var alertNames = map[uint8]string{
	0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
	40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
	44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
	47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied", 50: "decode_error",
	51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security",
	80: "internal_error", 86: "inappropriate_fallback", 90: "user_canceled",
	109: "missing_extension", 110: "unsupported_extension", 112: "unrecognized_name",
	113: "bad_certificate_status_response", 115: "unknown_psk_identity",
	116: "certificate_required", 120: "no_application_protocol",
}

// AlertName returns the RFC 8446 section 6 name of an alert description.
func AlertName(desc uint8) string {
	if n, ok := alertNames[desc]; ok {
		return n
	}
	return fmt.Sprintf("alert(%d)", desc)
}
