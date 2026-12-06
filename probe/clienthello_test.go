package probe

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/shuque/tlsprobe/groups"
	"github.com/shuque/tlsprobe/internal/testserver"
)

type ext struct {
	typ  uint16
	data []byte
}

func seq(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

func hexb(t *testing.T, parts ...[]byte) []byte {
	t.Helper()
	return bytes.Join(parts, nil)
}

// parseHello checks the framing of a ClientHello record and returns its parts.
func parseHello(t *testing.T, rec []byte) (random, sessionID []byte, suites []uint16, exts []ext) {
	t.Helper()
	if len(rec) < 5 || rec[0] != 22 || rec[1] != 3 || rec[2] != 1 {
		t.Fatalf("bad record header: % x", rec[:min(5, len(rec))])
	}
	if int(binary.BigEndian.Uint16(rec[3:5])) != len(rec)-5 {
		t.Fatalf("record length %d, have %d bytes", binary.BigEndian.Uint16(rec[3:5]), len(rec)-5)
	}
	hs := rec[5:]
	if hs[0] != 1 {
		t.Fatalf("handshake type %d", hs[0])
	}
	if n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]); n != len(hs)-4 {
		t.Fatalf("handshake length %d, have %d", n, len(hs)-4)
	}
	b := hs[4:]
	if b[0] != 3 || b[1] != 3 {
		t.Fatalf("legacy_version % x", b[:2])
	}
	random = b[2:34]
	b = b[34:]
	sl := int(b[0])
	sessionID = b[1 : 1+sl]
	b = b[1+sl:]
	cl := int(binary.BigEndian.Uint16(b))
	for i := 0; i < cl; i += 2 {
		suites = append(suites, binary.BigEndian.Uint16(b[2+i:]))
	}
	b = b[2+cl:]
	if !bytes.Equal(b[:2], []byte{1, 0}) {
		t.Fatalf("compression % x", b[:2])
	}
	b = b[2:]
	el := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	if el != len(b) {
		t.Fatalf("extensions length %d, have %d (trailing data?)", el, len(b))
	}
	for len(b) > 0 {
		typ := binary.BigEndian.Uint16(b)
		n := int(binary.BigEndian.Uint16(b[2:]))
		exts = append(exts, ext{typ, b[4 : 4+n]})
		b = b[4+n:]
	}
	return
}

func extTypes(exts []ext) []uint16 {
	var out []uint16
	for _, e := range exts {
		out = append(out, e.typ)
	}
	return out
}

func eqU16(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func findExt(t *testing.T, exts []ext, typ uint16) []byte {
	t.Helper()
	for _, e := range exts {
		if e.typ == typ {
			return e.data
		}
	}
	t.Fatalf("extension %d missing", typ)
	return nil
}

func TestHelloFixedFields(t *testing.T) {
	rnd := bytes.NewReader(seq(64))
	rec, err := BuildClientHello(HelloParams{SNI: "example.com", Groups: []uint16{4588}, ALPN: []string{"h2", "http/1.1"}, Rand: rnd})
	if err != nil {
		t.Fatal(err)
	}
	random, sid, suites, exts := parseHello(t, rec)
	if !bytes.Equal(random, seq(64)[:32]) || !bytes.Equal(sid, seq(64)[32:]) {
		t.Errorf("random/session id wrong: % x / % x", random, sid)
	}
	wantSuites := []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014}
	if !eqU16(suites, wantSuites) {
		t.Errorf("suites = %x", suites)
	}
	if got, want := extTypes(exts), []uint16{0, 10, 11, 13, 16, 23, 43, 45, 51, 0xff01}; !eqU16(got, want) {
		t.Fatalf("ext types = %v", got)
	}
	sigalgs := []byte{0x00, 0x26,
		0x09, 0x04, 0x09, 0x05, 0x09, 0x06, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03,
		0x08, 0x07, 0x08, 0x08, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x08, 0x09,
		0x08, 0x0a, 0x08, 0x0b, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x02, 0x03, 0x02, 0x01}
	want := map[uint16][]byte{
		0:      hexb(t, []byte{0x00, 0x0e, 0x00, 0x00, 0x0b}, []byte("example.com")),
		10:     {0x00, 0x02, 0x11, 0xec},
		11:     {0x01, 0x00},
		13:     sigalgs,
		16:     hexb(t, []byte{0x00, 0x0c, 0x02}, []byte("h2"), []byte{0x08}, []byte("http/1.1")),
		23:     {},
		43:     {0x04, 0x03, 0x04, 0x03, 0x03},
		45:     {0x01, 0x01},
		51:     {0x00, 0x00},
		0xff01: {0x00},
	}
	for _, e := range exts {
		if !bytes.Equal(e.data, want[e.typ]) {
			t.Errorf("ext %d = % x, want % x", e.typ, e.data, want[e.typ])
		}
	}
}

func TestHelloNoSNINoALPN(t *testing.T) {
	rec, err := BuildClientHello(HelloParams{Groups: []uint16{29}})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, exts := parseHello(t, rec)
	if got, want := extTypes(exts), []uint16{10, 11, 13, 23, 43, 45, 51, 0xff01}; !eqU16(got, want) {
		t.Errorf("ext types = %v", got)
	}
}

func TestHelloKeyShare(t *testing.T) {
	rec, err := BuildClientHello(HelloParams{Groups: []uint16{29}, KeyShares: []KeyShare{{Group: 29, Data: bytes.Repeat([]byte{0xAA}, 32)}}})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, exts := parseHello(t, rec)
	want := append([]byte{0x00, 0x24, 0x00, 0x1d, 0x00, 0x20}, bytes.Repeat([]byte{0xAA}, 32)...)
	if got := findExt(t, exts, 51); !bytes.Equal(got, want) {
		t.Errorf("key_share = % x", got)
	}
}

func TestHelloManyGroups(t *testing.T) {
	var ids []uint16
	for _, g := range groups.All() {
		ids = append(ids, g.ID)
	}
	rec, err := BuildClientHello(HelloParams{Groups: ids})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, exts := parseHello(t, rec)
	d := findExt(t, exts, 10)
	if int(binary.BigEndian.Uint16(d)) != 2*len(ids) || len(d) != 2+2*len(ids) {
		t.Errorf("supported_groups length prefix %d, data %d, groups %d", binary.BigEndian.Uint16(d), len(d), len(ids))
	}
}

func TestHelloErrors(t *testing.T) {
	if _, err := BuildClientHello(HelloParams{}); err == nil {
		t.Error("no groups: expected error")
	}
	if _, err := BuildClientHello(HelloParams{Groups: []uint16{29}, Rand: bytes.NewReader(seq(63))}); err == nil {
		t.Error("short Rand: expected error")
	}
}

func TestHelloAcceptedByGoServer(t *testing.T) {
	cert := testserver.NewCA(t).Leaf(t, "ecdsa-p256", "example.com")
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	addr := testserver.StartRaw(t, func(c net.Conn) {
		c.SetDeadline(time.Now().Add(5 * time.Second))
		tls.Server(c, cfg).Handshake()
	})
	c, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	rec, err := BuildClientHello(HelloParams{SNI: "example.com", Groups: []uint16{4588}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(rec); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		t.Fatal(err)
	}
	if hdr[0] != 22 {
		t.Errorf("first reply record type %d, want 22 (HRR); an alert is 21", hdr[0])
	}
}
