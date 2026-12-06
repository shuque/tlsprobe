package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shuque/tlsprobe/dial"
	"github.com/shuque/tlsprobe/groups"
	"github.com/shuque/tlsprobe/internal/testserver"
)

func dialTo(addr netip.AddrPort) func(context.Context) (net.Conn, error) {
	return dial.Dialer{Addr: addr, Timeout: 2 * time.Second}.Dial
}

func serverCfg(t *testing.T, mut func(*tls.Config)) *tls.Config {
	t.Helper()
	ca := testserver.NewCA(t)
	c := &tls.Config{Certificates: []tls.Certificate{ca.Leaf(t, "ecdsa-p256", "example.com")}}
	mut(c)
	return c
}

func byName(t *testing.T, r Result, name string) GroupResult {
	t.Helper()
	for _, g := range r.Groups {
		if g.Group.Name == name {
			return g
		}
	}
	t.Fatalf("no result for %s", name)
	return GroupResult{}
}

func want(t *testing.T, r Result, name string, m Method, o Outcome) {
	t.Helper()
	g := byName(t, r, name)
	if g.Method != m || g.Outcome != o {
		t.Errorf("%s: method=%s outcome=%s (%s), want %s %s", name, g.Method, g.Outcome, g.Detail, m, o)
	}
	if g.Detail == "" {
		t.Errorf("%s: empty detail", name)
	}
}

func TestRunHybridOnlyServer(t *testing.T) {
	addr := testserver.StartTLS(t, serverCfg(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		c.MinVersion = tls.VersionTLS13
	}))
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: groups.All()})
	if r.Status != StatusOK || r.Mode != MethodEmptyShare || len(r.Baseline) != 1 {
		t.Fatalf("status=%s mode=%s baseline=%v", r.Status, r.Mode, r.Baseline)
	}
	want(t, r, "X25519MLKEM768", MethodEmptyShare, Supported)
	want(t, r, "MLKEM512", MethodEmptyShare, NotSupported)
	want(t, r, "x25519", MethodEmptyShare, NotSupported)
	want(t, r, "X25519Kyber768Draft00", MethodEmptyShare, NotSupported)
	for _, g := range r.Groups {
		if g.Method != MethodEmptyShare {
			t.Errorf("%s method %s", g.Group.Name, g.Method)
		}
	}
}

func TestRunTLS12OnlyServer(t *testing.T) {
	addr := testserver.StartTLS(t, serverCfg(t, func(c *tls.Config) {
		c.MaxVersion = tls.VersionTLS12
		c.CurvePreferences = []tls.CurveID{tls.CurveP256, tls.CurveP384}
	}))
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: groups.All()})
	if r.Status != StatusOK || r.Mode != MethodEmptyShare {
		t.Fatalf("status=%s mode=%s baseline=%v", r.Status, r.Mode, r.Baseline)
	}
	want(t, r, "secp256r1", MethodEmptyShare, SupportedTLS12)
	want(t, r, "secp384r1", MethodEmptyShare, SupportedTLS12)
	want(t, r, "X25519MLKEM768", MethodEmptyShare, NotSupported)
	want(t, r, "x25519", MethodEmptyShare, NotSupported)
}

func TestRunNoCommonGroup(t *testing.T) {
	// The server supports neither the probe set nor any anchor group, so
	// both baselines are refused: no supported group, per-group probes
	// skipped.
	addr := testserver.StartTLS(t, serverCfg(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.CurveP521}
		c.MinVersion = tls.VersionTLS13
	}))
	gs := []groups.Group{grp(t, 512), grp(t, 513)}
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: gs})
	if r.Status != StatusNoSupportedGroup || r.Mode != "" || len(r.Groups) != 0 || len(r.Baseline) != 2 {
		t.Fatalf("status=%s groups=%d baseline=%v", r.Status, len(r.Groups), r.Baseline)
	}
	for _, o := range r.Baseline {
		if !strings.Contains(o.Reply, "handshake_failure") {
			t.Errorf("baseline reply %q", o.Reply)
		}
	}
}

func TestRunPQOnlyProbeSetAgainstClassicalServer(t *testing.T) {
	// A probe set the server shares nothing with still settles empty-share
	// mode, through the anchor groups the baseline adds, so the PQ groups
	// come out conclusively not-supported rather than inconclusive. The
	// anchors are recorded in the baseline but not probed or reported.
	for _, curve := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384} {
		t.Run(curve.String(), func(t *testing.T) {
			addr := testserver.StartTLS(t, serverCfg(t, func(c *tls.Config) {
				c.CurvePreferences = []tls.CurveID{curve}
				c.MinVersion = tls.VersionTLS13
			}))
			gs, err := groups.Parse("pq")
			if err != nil {
				t.Fatal(err)
			}
			r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: gs})
			if r.Status != StatusOK || r.Mode != MethodEmptyShare || len(r.Baseline) != 1 {
				t.Fatalf("status=%s mode=%s baseline=%v", r.Status, r.Mode, r.Baseline)
			}
			if b := r.Baseline[0]; !strings.Contains(b.Reply, "group="+groups.Name(uint16(curve))) ||
				strings.Join(b.Added, ",") != "x25519,secp256r1,secp384r1" {
				t.Errorf("baseline %+v", b)
			}
			if len(r.Groups) != len(gs) {
				t.Errorf("%d group results, want %d", len(r.Groups), len(gs))
			}
			for i, g := range r.Groups {
				if g.Group.ID != gs[i].ID || g.Method != MethodEmptyShare || g.Outcome != NotSupported {
					t.Errorf("%s: method=%s outcome=%s (%s)", g.Group.Name, g.Method, g.Outcome, g.Detail)
				}
			}
		})
	}
}

func TestRunBaselineAddsOnlyMissingAnchors(t *testing.T) {
	addr := testserver.StartTLS(t, serverCfg(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.CurveP256}
		c.MinVersion = tls.VersionTLS13
	}))
	gs := []groups.Group{grp(t, 4588), grp(t, 23)}
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: gs})
	if r.Status != StatusOK || r.Mode != MethodEmptyShare {
		t.Fatalf("status=%s mode=%s baseline=%v", r.Status, r.Mode, r.Baseline)
	}
	if got := strings.Join(r.Baseline[0].Added, ","); got != "x25519,secp384r1" {
		t.Errorf("added %q", got)
	}
	want(t, r, "secp256r1", MethodEmptyShare, Supported)
	want(t, r, "X25519MLKEM768", MethodEmptyShare, NotSupported)

	r = Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: groups.All()})
	if r.Baseline[0].Added != nil {
		t.Errorf("whole table: added %v", r.Baseline[0].Added)
	}
}

// emptyShareSplitter runs a server that answers a hello with an empty
// key_share (which ends in 00 33 00 02 00 00) with emptyReply, and hands
// any other hello to a crypto/tls server.
func emptyShareSplitter(t *testing.T, srv *tls.Config, emptyReply []byte) netip.AddrPort {
	return testserver.StartRaw(t, func(c net.Conn) {
		buf := make([]byte, 4096)
		n, _ := c.Read(buf)
		if strings.Contains(string(buf[:n]), "\x00\x33\x00\x02\x00\x00") {
			c.Write(emptyReply)
			return
		}
		tc := tls.Server(&prefixConn{Conn: c, pre: buf[:n]}, srv)
		tc.Handshake()
		tc.Close()
	})
}

func TestRunEmptyShareRefusedSelectsX25519Mode(t *testing.T) {
	// A server that answers an empty key_share with handshake_failure
	// instead of an HRR, but negotiates normally with a real share.
	srv := serverCfg(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
		c.MinVersion = tls.VersionTLS13
	})
	addr := emptyShareSplitter(t, srv, []byte{21, 3, 3, 0, 2, 2, 40})
	gs := []groups.Group{grp(t, 4588), grp(t, 512)}
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: gs})
	if r.Status != StatusOK || r.Mode != MethodX25519Share || len(r.Baseline) != 2 {
		t.Fatalf("status=%s mode=%s baseline=%v", r.Status, r.Mode, r.Baseline)
	}
	if !strings.Contains(r.Baseline[0].Reply, "handshake_failure") {
		t.Errorf("baseline 1 %q", r.Baseline[0].Reply)
	}
	want(t, r, "X25519MLKEM768", MethodHandshake, Supported)
	want(t, r, "MLKEM512", MethodX25519Share, Inconclusive)
}

// sh12Fixture returns the captured TLS 1.2 ServerHello flight (P-256),
// with the legacy_version set to version and, if downgrade, the random
// ending in the DOWNGRD\x01 sentinel. The ServerHello is in the first
// record: 5-byte record header, 4-byte handshake header, then
// legacy_version and random.
func sh12Fixture(t *testing.T, version uint16, downgrade bool) []byte {
	b := load(t, "sh12_p256")
	b[9], b[10] = byte(version>>8), byte(version)
	if downgrade {
		copy(b[11+24:], []byte{0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01})
	}
	return b
}

func TestRunDowngradeBaselineThenTLS13(t *testing.T) {
	// TLS 1.2 with the downgrade sentinel for an empty share, TLS 1.3 for a
	// real one: baseline 2 decides, and the mode is x25519-share.
	srv := serverCfg(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	})
	addr := emptyShareSplitter(t, srv, sh12Fixture(t, 0x0303, true))
	gs := []groups.Group{grp(t, 4588), grp(t, 29)}
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: gs})
	if r.Status != StatusOK || r.Mode != MethodX25519Share || len(r.Baseline) != 2 {
		t.Fatalf("status=%s mode=%s baseline=%v", r.Status, r.Mode, r.Baseline)
	}
	if !strings.Contains(r.Baseline[0].Reply, "downgrade") {
		t.Errorf("baseline 1 %q", r.Baseline[0].Reply)
	}
	want(t, r, "X25519MLKEM768", MethodHandshake, Supported)
	want(t, r, "x25519", MethodHandshake, Supported)
}

func TestRunDowngradeBaselineBothTLS12(t *testing.T) {
	// TLS 1.2 with the sentinel to every hello: baseline 2 is run, and is
	// TLS 1.2 too, so empty-share mode stands with both answers recorded.
	fix := sh12Fixture(t, 0x0303, true)
	addr := testserver.StartRaw(t, func(c net.Conn) {
		c.Read(make([]byte, 4096))
		c.Write(fix)
	})
	gs := []groups.Group{grp(t, 23), grp(t, 4588)}
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: gs})
	if r.Status != StatusOK || r.Mode != MethodEmptyShare || len(r.Baseline) != 2 {
		t.Fatalf("status=%s mode=%s baseline=%v", r.Status, r.Mode, r.Baseline)
	}
	for _, o := range r.Baseline {
		if !strings.Contains(o.Reply, "serverhello-tls12") || !strings.Contains(o.Reply, "downgrade") {
			t.Errorf("baseline %s: %q", o.Method, o.Reply)
		}
	}
	want(t, r, "secp256r1", MethodEmptyShare, SupportedTLS12)
	want(t, r, "X25519MLKEM768", MethodEmptyShare, TLS12Fallback)
}

func TestRunTLS10Server(t *testing.T) {
	// A TLS 1.0 ServerHello is not a TLS 1.2 answer: neither baseline
	// accepts it, and the address is unprobeable.
	fix := sh12Fixture(t, 0x0301, false)
	addr := testserver.StartRaw(t, func(c net.Conn) {
		c.Read(make([]byte, 4096))
		c.Write(fix)
	})
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: []groups.Group{grp(t, 23)}})
	if r.Status != StatusUnprobeable || len(r.Baseline) != 2 || len(r.Groups) != 0 {
		t.Fatalf("status=%s mode=%s baseline=%v", r.Status, r.Mode, r.Baseline)
	}
	for _, o := range r.Baseline {
		if !strings.Contains(o.Reply, "version=0x0301") {
			t.Errorf("baseline %s: %q", o.Method, o.Reply)
		}
	}
}

func TestRunForcedX25519Mode(t *testing.T) {
	addr := testserver.StartTLS(t, serverCfg(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	}))
	gs := []groups.Group{grp(t, 4588), grp(t, 29), grp(t, 512)}
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: gs, forceMode: MethodX25519Share})
	if r.Status != StatusOK || r.Mode != MethodX25519Share {
		t.Fatalf("status=%s mode=%s", r.Status, r.Mode)
	}
	want(t, r, "X25519MLKEM768", MethodHandshake, Supported)
	want(t, r, "x25519", MethodHandshake, Supported)
	want(t, r, "MLKEM512", MethodX25519Share, Inconclusive)
}

func TestRunForcedX25519ModeRefusal(t *testing.T) {
	addr := testserver.StartTLS(t, serverCfg(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519}
		c.MinVersion = tls.VersionTLS13
	}))
	gs := []groups.Group{grp(t, 4588), grp(t, 24), grp(t, 29)}
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: gs, forceMode: MethodX25519Share})
	want(t, r, "X25519MLKEM768", MethodHandshake, NotSupported)
	want(t, r, "secp384r1", MethodHandshake, NotSupported)
	want(t, r, "x25519", MethodHandshake, Supported)
	if d := byName(t, r, "secp384r1").Detail; !strings.Contains(d, "alert fatal handshake_failure(40)") {
		t.Errorf("detail lacks raw alert: %q", d)
	}
}

func TestRunX25519BaselineSelectsMode(t *testing.T) {
	// A server that sends a TLS alert (illegal_parameter) to any hello with
	// an empty key_share, but handles a real share, selects x25519-share mode.
	srv := serverCfg(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519}
		c.MinVersion = tls.VersionTLS13
	})
	addr := testserver.StartRaw(t, func(c net.Conn) {
		// Peek the hello: an empty key_share ends with 00 33 00 02 00 00.
		buf := make([]byte, 4096)
		n, _ := c.Read(buf)
		if strings.Contains(string(buf[:n]), "\x00\x33\x00\x02\x00\x00") {
			c.Write([]byte{21, 3, 3, 0, 2, 2, 47})
			return
		}
		tc := tls.Server(&prefixConn{Conn: c, pre: buf[:n]}, srv)
		tc.Handshake()
		tc.Close()
	})
	gs := []groups.Group{grp(t, 29), grp(t, 513)}
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: gs})
	if r.Status != StatusOK || r.Mode != MethodX25519Share || len(r.Baseline) != 2 {
		t.Fatalf("status=%s mode=%s baseline=%v", r.Status, r.Mode, r.Baseline)
	}
	want(t, r, "x25519", MethodHandshake, Supported)
	want(t, r, "MLKEM768", MethodX25519Share, Inconclusive)
}

type prefixConn struct {
	net.Conn
	pre []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.pre) > 0 {
		n := copy(b, p.pre)
		p.pre = p.pre[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func TestRunUnprobeable(t *testing.T) {
	addr := testserver.StartRaw(t, func(c net.Conn) {
		buf := make([]byte, 4096)
		c.Read(buf)
	})
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: []groups.Group{grp(t, 29)}})
	if r.Status != StatusUnprobeable || len(r.Baseline) != 2 || len(r.Groups) != 0 {
		t.Fatalf("status=%s baseline=%v", r.Status, r.Baseline)
	}
	for _, o := range r.Baseline {
		if !strings.Contains(o.Reply, "EOF") && !strings.Contains(o.Reply, "reset") {
			t.Errorf("reply %q", o.Reply)
		}
	}
	if r.Baseline[0].Method != MethodEmptyShare || r.Baseline[1].Method != MethodX25519Share {
		t.Errorf("baseline methods %v", r.Baseline)
	}
}

func TestRunSilentServer(t *testing.T) {
	addr := testserver.StartRaw(t, func(c net.Conn) {
		buf := make([]byte, 4096)
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
		}
	})
	d := dial.Dialer{Addr: addr, Timeout: 300 * time.Millisecond}
	start := time.Now()
	r := Run(context.Background(), Config{Dial: d.Dial, SNI: "example.com", Groups: []groups.Group{grp(t, 29)}})
	if el := time.Since(start); el > 3*time.Second {
		t.Errorf("took %v", el)
	}
	if r.Status != StatusUnprobeable || len(r.Baseline) != 2 {
		t.Fatalf("status=%s baseline=%v", r.Status, r.Baseline)
	}
	for _, o := range r.Baseline {
		if !strings.Contains(o.Reply, "timeout") {
			t.Errorf("reply %q", o.Reply)
		}
	}
}

func TestRunNonTLSServer(t *testing.T) {
	addr := testserver.StartRaw(t, func(c net.Conn) {
		buf := make([]byte, 4096)
		c.Read(buf)
		c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	})
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: []groups.Group{grp(t, 29)}})
	if r.Status != StatusUnprobeable || !strings.Contains(r.Baseline[0].Reply, "non-TLS") {
		t.Fatalf("status=%s baseline=%v", r.Status, r.Baseline)
	}
}

func TestRunDialError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	ln.Close()
	r := Run(context.Background(), Config{Dial: dialTo(addr), Groups: []groups.Group{grp(t, 29)}})
	if r.Status != StatusUnprobeable || !strings.HasPrefix(r.Baseline[0].Reply, "dial: ") {
		t.Fatalf("status=%s baseline=%v", r.Status, r.Baseline)
	}
}

func TestRunOverSMTP(t *testing.T) {
	cfg := serverCfg(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	})
	addr := testserver.StartSMTP(t, cfg, testserver.SMTPOptions{})
	d := dial.Dialer{Addr: addr, StartTLS: "smtp", Timeout: 2 * time.Second, EHLOName: "client.example.net"}
	gs := []groups.Group{grp(t, 4588), grp(t, 512)}
	r := Run(context.Background(), Config{Dial: d.Dial, SNI: "example.com", Groups: gs})
	if r.Status != StatusOK {
		t.Fatalf("status=%s baseline=%v", r.Status, r.Baseline)
	}
	want(t, r, "X25519MLKEM768", r.Mode, Supported)
	want(t, r, "MLKEM512", r.Mode, NotSupported)
}

var opensslVer = regexp.MustCompile(`^OpenSSL (\d+)\.(\d+)`)

func TestRunOpenSSLServer(t *testing.T) {
	path, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("no openssl")
	}
	out, err := exec.Command(path, "version").Output()
	if err != nil {
		t.Skip("openssl version failed")
	}
	m := opensslVer.FindStringSubmatch(string(out))
	if m == nil {
		t.Skipf("not OpenSSL: %q", out)
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major < 3 || (major == 3 && minor < 5) {
		t.Skipf("OpenSSL %d.%d is older than 3.5", major, minor)
	}

	ca := testserver.NewCA(t)
	leaf := ca.Leaf(t, "ecdsa-p256", "example.com")
	keyDER, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certFile, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	ln.Close()

	cmd := exec.Command(path, "s_server", "-accept", addr.String(), "-cert", certFile, "-key", keyFile,
		"-groups", "MLKEM768:SecP256r1MLKEM768", "-quiet")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start s_server: %v", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })

	up := false
	for i := 0; i < 50; i++ {
		c, err := net.DialTimeout("tcp", addr.String(), 200*time.Millisecond)
		if err == nil {
			c.Close()
			up = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !up {
		t.Fatal("s_server did not start listening")
	}

	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: groups.All()})
	if r.Status != StatusOK {
		t.Fatalf("status=%s baseline=%v", r.Status, r.Baseline)
	}
	want(t, r, "MLKEM768", r.Mode, Supported)
	want(t, r, "SecP256r1MLKEM768", r.Mode, Supported)
	want(t, r, "X25519MLKEM768", r.Mode, NotSupported)
	want(t, r, "x25519", r.Mode, NotSupported)
}

func TestRunWarningThenFatalAlert(t *testing.T) {
	// A server that answers every hello with a warning unrecognized_name
	// followed by a fatal handshake_failure. Both engine-1 methods must
	// skip the warning and classify on the fatal alert.
	addr := testserver.StartRaw(t, func(c net.Conn) {
		c.Read(make([]byte, 4096))
		c.Write([]byte{21, 3, 3, 0, 2, 1, 112, 21, 3, 3, 0, 2, 2, 40})
	})
	gs := []groups.Group{grp(t, 29), grp(t, 513)}
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: gs, forceMode: MethodX25519Share})
	want(t, r, "x25519", MethodHandshake, NotSupported)
	want(t, r, "MLKEM768", MethodX25519Share, NotSupported)
	for _, name := range []string{"x25519", "MLKEM768"} {
		d := byName(t, r, name).Detail
		if !strings.Contains(d, "alert fatal handshake_failure(40)") || !strings.Contains(d, "warnings=unrecognized_name(112)") {
			t.Errorf("%s detail = %q", name, d)
		}
	}
}

func TestRunStopsWhenCancelled(t *testing.T) {
	// The context is cancelled while the third connection (the second group
	// probe) is open. Run must stop there and keep only the probes that
	// finished before the cancellation: none built from its own errors.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := serverCfg(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		c.MinVersion = tls.VersionTLS13
	})
	var conns atomic.Int32
	addr := testserver.StartRaw(t, func(c net.Conn) {
		if conns.Add(1) == 3 {
			cancel()
			io.Copy(io.Discard, c)
			return
		}
		tls.Server(c, cfg).Handshake()
	})
	all := groups.All()
	r := Run(ctx, Config{Dial: dialTo(addr), SNI: "example.com", Groups: all})
	if len(r.Groups) != 1 {
		t.Errorf("got %d group results after cancellation, want 1: %+v", len(r.Groups), r.Groups)
	}
	for _, g := range r.Groups {
		if strings.Contains(g.Detail, "canceled") || strings.Contains(g.Detail, "closed network connection") {
			t.Errorf("%s: result built from the cancellation: %s", g.Group.Name, g.Detail)
		}
	}
	if n := conns.Load(); n != 3 {
		t.Errorf("%d connections, want 3", n)
	}
}

func TestRunCancelledBeforeStart(t *testing.T) {
	var conns atomic.Int32
	addr := testserver.StartRaw(t, func(c net.Conn) { conns.Add(1) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := Run(ctx, Config{Dial: dialTo(addr), SNI: "example.com", Groups: []groups.Group{grp(t, 29)}})
	if len(r.Baseline) != 0 || len(r.Groups) != 0 || conns.Load() != 0 {
		t.Errorf("result %+v, %d connections; want nothing", r, conns.Load())
	}
}
