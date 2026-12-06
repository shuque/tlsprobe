package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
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
	addr := testserver.StartTLS(t, serverCfg(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519}
		c.MinVersion = tls.VersionTLS13
	}))
	gs := []groups.Group{grp(t, 512), grp(t, 513)}
	r := Run(context.Background(), Config{Dial: dialTo(addr), SNI: "example.com", Groups: gs})
	if r.Status != StatusNoSupportedGroup || len(r.Groups) != 0 || len(r.Baseline) != 1 {
		t.Fatalf("status=%s groups=%d baseline=%v", r.Status, len(r.Groups), r.Baseline)
	}
	if !strings.Contains(r.Baseline[0].Reply, "handshake_failure") {
		t.Errorf("baseline reply %q", r.Baseline[0].Reply)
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
