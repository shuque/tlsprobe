package probe

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func load(t testing.TB, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name+".hex"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// handshakeBytes strips record headers from the leading handshake records.
func handshakeBytes(t testing.TB, b []byte) []byte {
	t.Helper()
	var out []byte
	for len(b) >= 5 && b[0] == 22 {
		n := int(b[3])<<8 | int(b[4])
		out = append(out, b[5:5+n]...)
		b = b[5+n:]
	}
	return out
}

func records(hs []byte, size int) []byte {
	var out []byte
	for len(hs) > 0 {
		n := min(size, len(hs))
		out = append(out, 22, 3, 3, byte(n>>8), byte(n))
		out = append(out, hs[:n]...)
		hs = hs[n:]
	}
	return out
}

func TestReplyHRR(t *testing.T) {
	r := ReadReply(bytes.NewReader(load(t, "hrr_x25519mlkem768")))
	if r.Kind != ReplyHRR || r.Version != 0x0304 || r.Group != 4588 {
		t.Fatalf("got %+v", r)
	}
	if r.Summary() != "hrr group=X25519MLKEM768" {
		t.Errorf("summary %q", r.Summary())
	}
}

func TestReplySH13(t *testing.T) {
	r := ReadReply(bytes.NewReader(load(t, "sh13_x25519")))
	if r.Kind != ReplyServerHello13 || r.Group != 29 || r.Version != 0x0304 {
		t.Fatalf("got %+v", r)
	}
	if s := r.CipherSuite; s != 0x1301 && s != 0x1302 && s != 0x1303 {
		t.Errorf("suite 0x%04x", s)
	}
}

func checkSH12(t *testing.T, r Reply) {
	t.Helper()
	if r.Kind != ReplyServerHello12 || r.Version != 0x0303 || !r.HasCurve || r.Curve != 23 || r.Downgrade {
		t.Fatalf("got %+v (%s)", r, r.Summary())
	}
}

func TestReplySH12(t *testing.T) {
	r := ReadReply(bytes.NewReader(load(t, "sh12_p256")))
	checkSH12(t, r)
	if !strings.Contains(r.Summary(), "curve=secp256r1") {
		t.Errorf("summary %q", r.Summary())
	}
}

func TestReplyAlert(t *testing.T) {
	r := ReadReply(bytes.NewReader(load(t, "alert_handshake_failure")))
	if r.Kind != ReplyAlert || r.AlertLevel != 2 || r.AlertDesc != 40 {
		t.Fatalf("got %+v", r)
	}
	if !strings.Contains(r.Summary(), "handshake_failure") {
		t.Errorf("summary %q", r.Summary())
	}
}

func TestReplyFragmented(t *testing.T) {
	hs := handshakeBytes(t, load(t, "sh12_p256"))
	checkSH12(t, ReadReply(bytes.NewReader(records(hs, 7))))
}

func TestReplyCoalesced(t *testing.T) {
	hs := handshakeBytes(t, load(t, "sh12_p256"))
	checkSH12(t, ReadReply(bytes.NewReader(records(hs, len(hs)))))
}

func TestReplyDowngrade(t *testing.T) {
	hs := handshakeBytes(t, load(t, "sh12_p256"))
	// handshake header (4) + legacy_version (2) + random[24:32]
	copy(hs[4+2+24:], []byte{0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01})
	r := ReadReply(bytes.NewReader(records(hs, len(hs))))
	if r.Kind != ReplyServerHello12 || !r.Downgrade {
		t.Fatalf("got %+v", r)
	}
	if !strings.Contains(r.Summary(), "downgrade") {
		t.Errorf("summary %q", r.Summary())
	}
}

// sh12Body builds a ServerHello body with no extensions.
func sh12Body(suite uint16) []byte {
	b := []byte{3, 3}
	b = append(b, make([]byte, 32)...)
	b = append(b, 0, byte(suite>>8), byte(suite), 0)
	return b
}

func hsMsg(typ byte, body []byte) []byte {
	return append([]byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

func TestReplyNoSKE(t *testing.T) {
	hs := append(hsMsg(2, sh12Body(0xc02f)), hsMsg(14, nil)...)
	r := ReadReply(bytes.NewReader(records(hs, len(hs))))
	if r.Kind != ReplyServerHello12 || r.HasCurve || r.CipherSuite != 0xc02f {
		t.Fatalf("got %+v", r)
	}
}

func TestReplySKENotNamedCurve(t *testing.T) {
	hs := append(hsMsg(2, sh12Body(0xc02f)), hsMsg(12, []byte{1, 0, 0, 0})...)
	r := ReadReply(bytes.NewReader(records(hs, len(hs))))
	if r.Kind != ReplyServerHello12 || r.HasCurve {
		t.Fatalf("got %+v", r)
	}
	hs = append(hsMsg(2, sh12Body(0xc02f)), hsMsg(12, []byte{3, 0})...)
	if r := ReadReply(bytes.NewReader(records(hs, len(hs)))); r.Kind != ReplyError {
		t.Fatalf("truncated named_curve SKE: %+v", r)
	}
}

func TestReplyTruncated(t *testing.T) {
	for _, name := range []string{"hrr_x25519mlkem768", "sh13_x25519", "sh12_p256", "alert_handshake_failure"} {
		full := load(t, name)
		for n := 1; n < len(full); n++ {
			r := ReadReply(bytes.NewReader(full[:n]))
			// The HRR fixture is the HRR record followed by a compatibility
			// change_cipher_spec; the verdict is reached at the end of the first.
			if first := 5 + int(full[3])<<8 + int(full[4]); name == "hrr_x25519mlkem768" && (r.Kind == ReplyError) != (n < first) {
				t.Fatalf("%s prefix %d (first record %d): %+v", name, n, first, r)
			}
			if r.Kind == ReplyError && r.Err == nil {
				t.Fatalf("%s prefix %d: error without Err", name, n)
			}
		}
	}
}

// A deterministic byte-flip loop: nothing may panic, and errors carry Err.
func TestReplyMutated(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for _, name := range []string{"hrr_x25519mlkem768", "sh13_x25519", "sh12_p256", "alert_handshake_failure"} {
		full := load(t, name)
		for i := 0; i < 500; i++ {
			b := append([]byte(nil), full...)
			for j := 0; j < 1+rng.Intn(3); j++ {
				b[rng.Intn(len(b))] = byte(rng.Intn(256))
			}
			r := ReadReply(bytes.NewReader(b))
			if r.Kind == ReplyError && r.Err == nil {
				t.Fatalf("%s: error without Err", name)
			}
			_ = r.Summary()
		}
	}
}

func TestReplyExtensionOrder(t *testing.T) {
	// SH13 with key_share before supported_versions, plus an unknown extension.
	ks := []byte{0, 51, 0, 6, 0, 29, 0, 2, 9, 9}
	sv := []byte{0, 43, 0, 2, 3, 4}
	unk := []byte{0xaa, 0xaa, 0, 1, 7}
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, 0x13, 0x01, 0)
	exts := append(append(append([]byte{}, unk...), ks...), sv...)
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	hs := hsMsg(2, body)
	r := ReadReply(bytes.NewReader(records(hs, len(hs))))
	if r.Kind != ReplyServerHello13 || r.Group != 29 {
		t.Fatalf("got %+v", r)
	}
}

func TestReplyNonTLS(t *testing.T) {
	for _, in := range []string{"HTTP/1.1 400 Bad Request\r\n", "500 5.5.1 error\r\n", "no\n"} {
		r := ReadReply(strings.NewReader(in))
		if r.Kind != ReplyError || !strings.Contains(r.Err.Error(), "non-TLS") {
			t.Fatalf("%q: %+v", in, r)
		}
		if strings.HasPrefix(in, "HTTP") && !strings.Contains(r.Err.Error(), `HTTP/1.1 400 Ba`) {
			t.Errorf("err %q", r.Err)
		}
		if strings.Contains(r.Err.Error(), "Request") {
			t.Errorf("quoted more than 16 bytes: %q", r.Err)
		}
	}
}

func TestReplyEmpty(t *testing.T) {
	r := ReadReply(bytes.NewReader(nil))
	if r.Kind != ReplyError || r.Err == nil {
		t.Fatalf("got %+v", r)
	}
}

type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestReplyAbsurdLengths(t *testing.T) {
	r := ReadReply(bytes.NewReader(append([]byte{0x16, 3, 3, 0xff, 0xff}, make([]byte, 10)...)))
	if r.Kind != ReplyError {
		t.Fatalf("got %+v", r)
	}

	// Handshake header claiming 0xffffff bytes, then lots of record data.
	in := []byte{0x16, 3, 3, 0, 4, 2, 0xff, 0xff, 0xff}
	for i := 0; i < 20; i++ {
		in = append(in, 0x16, 3, 3, 0x0e, 0xa6) // 3750 bytes each, 75000 total
		in = append(in, make([]byte, 3750)...)
	}
	cr := &countReader{r: bytes.NewReader(in)}
	r = ReadReply(cr)
	if r.Kind != ReplyError || !strings.Contains(r.Err.Error(), "cap") {
		t.Fatalf("got %+v", r)
	}
	if cr.n > maxReplyBytes+5*25 {
		t.Errorf("read %d bytes", cr.n)
	}

	// Many small records of an unfinished message hit the byte cap too.
	var many []byte
	many = append(many, records(hsMsg(2, make([]byte, 60000))[:50000], 100)...)
	many = append(many, records(make([]byte, 30000), 100)...)
	cr = &countReader{r: bytes.NewReader(many)}
	if r := ReadReply(cr); r.Kind != ReplyError || cr.n > maxReplyBytes+5*maxRecords {
		t.Fatalf("got %+v after %d bytes", r, cr.n)
	}
}

func TestReplyTimeout(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	c1.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	r := ReadReply(c1)
	if r.Kind != ReplyError || !strings.Contains(r.Summary(), "timeout") {
		t.Fatalf("got %+v (%s)", r, r.Summary())
	}
	var ne net.Error
	if !errors.As(r.Err, &ne) {
		t.Errorf("net.Error not preserved: %v", r.Err)
	}
}

func TestReplyBadServerHello(t *testing.T) {
	// HRR random with no supported_versions; TLS 1.3 SH without key_share.
	body := []byte{3, 3}
	body = append(body, hrrRandom...)
	body = append(body, 0, 0x13, 0x01, 0)
	hs := hsMsg(2, body)
	if r := ReadReply(bytes.NewReader(records(hs, len(hs)))); r.Kind != ReplyError {
		t.Errorf("HRR without supported_versions: %+v", r)
	}
	body = append(sh12Body(0x1301), 0, 6, 0, 43, 0, 2, 3, 4)
	hs = hsMsg(2, body)
	if r := ReadReply(bytes.NewReader(records(hs, len(hs)))); r.Kind != ReplyError {
		t.Errorf("SH13 without key_share: %+v", r)
	}
	hs = hsMsg(11, nil)
	if r := ReadReply(bytes.NewReader(records(hs, len(hs)))); r.Kind != ReplyError {
		t.Errorf("Certificate first: %+v", r)
	}
}

func TestAlertName(t *testing.T) {
	for d, want := range map[uint8]string{40: "handshake_failure", 47: "illegal_parameter",
		70: "protocol_version", 71: "insufficient_security", 200: "alert(200)"} {
		if got := AlertName(d); got != want {
			t.Errorf("AlertName(%d) = %q, want %q", d, got, want)
		}
	}
}

func alertRec(level, desc byte) []byte { return []byte{21, 3, 3, 0, 2, level, desc} }

func TestReplyWarningAlerts(t *testing.T) {
	warn := alertRec(1, 112)
	r := ReadReply(bytes.NewReader(append(append([]byte{}, warn...), load(t, "sh12_p256")...)))
	checkSH12(t, r)
	if len(r.Warnings) != 1 || r.Warnings[0] != 112 || !strings.Contains(r.Summary(), "warnings=unrecognized_name(112)") {
		t.Errorf("warnings %v, summary %q", r.Warnings, r.Summary())
	}

	r = ReadReply(bytes.NewReader(append(append([]byte{}, warn...), load(t, "hrr_x25519mlkem768")...)))
	if r.Kind != ReplyHRR || r.Group != 4588 {
		t.Errorf("hrr after warning: %+v", r)
	}

	r = ReadReply(bytes.NewReader(append(append([]byte{}, warn...), alertRec(1, 100)...)))
	if r.Kind != ReplyError || len(r.Warnings) != 2 || !strings.Contains(r.Summary(), "warnings=unrecognized_name(112),alert(100)") {
		t.Errorf("warnings then EOF: %+v (%s)", r, r.Summary())
	}

	r = ReadReply(bytes.NewReader(alertRec(1, 0)))
	if r.Kind != ReplyAlert || r.AlertLevel != 1 || r.AlertDesc != 0 || len(r.Warnings) != 0 {
		t.Errorf("close_notify warning: %+v", r)
	}
	r = ReadReply(bytes.NewReader(alertRec(1, 90)))
	if r.Kind != ReplyAlert || r.AlertDesc != 90 {
		t.Errorf("user_canceled warning: %+v", r)
	}
	r = ReadReply(bytes.NewReader(append(append([]byte{}, warn...), alertRec(2, 40)...)))
	if r.Kind != ReplyAlert || r.AlertDesc != 40 || len(r.Warnings) != 1 {
		t.Errorf("fatal after warning: %+v", r)
	}
	if r := ReadReply(bytes.NewReader([]byte{21, 3, 3, 0, 3, 1, 112, 0})); r.Kind != ReplyError {
		t.Errorf("3-byte alert: %+v", r)
	}
}

func TestReplyZeroValue(t *testing.T) {
	var r Reply
	if r.Kind != ReplyError {
		t.Fatalf("zero Kind = %v", r.Kind)
	}
	if s := r.Summary(); !strings.Contains(s, "error") {
		t.Errorf("summary %q", s)
	}
}
