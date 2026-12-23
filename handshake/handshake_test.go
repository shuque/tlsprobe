package handshake

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shuque/tlsprobe/dial"
	"github.com/shuque/tlsprobe/internal/testserver"
)

func dialer(addr netip.AddrPort) func(context.Context) (net.Conn, error) {
	return dial.Dialer{Addr: addr, Timeout: 2 * time.Second}.Dial
}

func run(t *testing.T, srv *tls.Config, cfg Config) Result {
	t.Helper()
	cfg.Dial = dialer(testserver.StartTLS(t, srv))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return Run(ctx, cfg)
}

func TestRunVerified(t *testing.T) {
	ca := testserver.NewCA(t)
	leaf := ca.Leaf(t, "ecdsa-p256", "www.example.com")
	r := run(t, &tls.Config{
		Certificates:     []tls.Certificate{leaf},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}, Config{SNI: "www.example.com", VerifyName: "www.example.com", Roots: ca.Pool()})
	if r.Error != "" {
		t.Fatalf("Error = %q", r.Error)
	}
	if r.Version != "TLS 1.3" || r.Group != "X25519MLKEM768" || r.HRR == nil || *r.HRR {
		t.Errorf("version %q group %q hrr %v", r.Version, r.Group, r.HRR)
	}
	if r.CipherSuite == "" {
		t.Error("empty cipher")
	}
	if len(r.Sent) != 2 || len(r.Verified) != 2 {
		t.Fatalf("sent %d verified %d", len(r.Sent), len(r.Verified))
	}
	if !strings.Contains(r.Verified[1].Subject, "tlsprobe test root") {
		t.Errorf("root subject %q", r.Verified[1].Subject)
	}
	if r.Verified[0].Key != "ECDSA-P256" {
		t.Errorf("leaf key %q", r.Verified[0].Key)
	}
	if r.VerifyError != "" || r.VerifyName != "www.example.com" {
		t.Errorf("verify error %q name %q", r.VerifyError, r.VerifyName)
	}
}

func TestRunSAN(t *testing.T) {
	ca := testserver.NewCA(t)
	srv := &tls.Config{Certificates: []tls.Certificate{ca.Leaf(t, "ecdsa-p256", "www.example.com", "example.com", "192.0.2.1")}}
	cfg := Config{SNI: "www.example.com", VerifyName: "www.example.com", Roots: ca.Pool()}

	r := run(t, srv, cfg)
	for _, c := range append(r.Sent, r.Verified...) {
		if c.SAN != nil {
			t.Errorf("SAN recorded without Config.SAN: %+v", c)
		}
	}

	cfg.SAN = true
	r = run(t, srv, cfg)
	if len(r.Sent) == 0 || len(r.Verified) < 2 {
		t.Fatalf("sent %d verified %d (%s)", len(r.Sent), len(r.Verified), r.VerifyError)
	}
	want := SAN{DNS: []string{"www.example.com", "example.com"}, IP: []string{"192.0.2.1"}}
	for _, c := range []CertInfo{r.Sent[0], r.Verified[0]} {
		if c.SAN == nil || !reflect.DeepEqual(*c.SAN, want) {
			t.Errorf("leaf SAN %+v, want %+v", c.SAN, want)
		}
	}
	if root := r.Verified[len(r.Verified)-1]; root.SAN != nil {
		t.Errorf("root SAN %+v, want none", root.SAN)
	}
}

func TestRunHRR(t *testing.T) {
	ca := testserver.NewCA(t)
	leaf := ca.Leaf(t, "ecdsa-p256", "www.example.com")
	r := run(t, &tls.Config{
		Certificates:     []tls.Certificate{leaf},
		CurvePreferences: []tls.CurveID{tls.CurveP384},
	}, Config{SNI: "www.example.com", VerifyName: "www.example.com", Roots: ca.Pool()})
	if r.Error != "" {
		t.Fatalf("Error = %q", r.Error)
	}
	if r.Group != "secp384r1" || r.HRR == nil || !*r.HRR {
		t.Errorf("group %q hrr %v", r.Group, r.HRR)
	}
}

func TestRunVerifyFails(t *testing.T) {
	ca := testserver.NewCA(t)
	leaf := ca.Leaf(t, "ecdsa-p256", "www.example.com")
	r := run(t, &tls.Config{Certificates: []tls.Certificate{leaf}},
		Config{SNI: "www.example.com", VerifyName: "www.example.com", Roots: x509.NewCertPool()})
	if r.Error != "" || r.VerifyError == "" {
		t.Errorf("Error %q VerifyError %q", r.Error, r.VerifyError)
	}
	if len(r.Sent) == 0 || len(r.Verified) != 0 {
		t.Errorf("sent %d verified %d", len(r.Sent), len(r.Verified))
	}
}

func TestRunWrongName(t *testing.T) {
	ca := testserver.NewCA(t)
	leaf := ca.Leaf(t, "ecdsa-p256", "www.example.com")
	r := run(t, &tls.Config{Certificates: []tls.Certificate{leaf}},
		Config{SNI: "www.example.com", VerifyName: "other.example", Roots: ca.Pool()})
	if !strings.Contains(r.VerifyError, "other.example") {
		t.Errorf("VerifyError = %q", r.VerifyError)
	}
	if r.VerifyName != "other.example" {
		t.Errorf("VerifyName = %q", r.VerifyName)
	}
}

func TestRunIPLiteral(t *testing.T) {
	ca := testserver.NewCA(t)
	leaf := ca.Leaf(t, "ecdsa-p256", "127.0.0.1")
	r := run(t, &tls.Config{Certificates: []tls.Certificate{leaf}},
		Config{SNI: "", VerifyName: "127.0.0.1", Roots: ca.Pool()})
	if r.Error != "" || r.VerifyError != "" || r.VerifyName != "127.0.0.1" {
		t.Errorf("Error %q VerifyError %q VerifyName %q", r.Error, r.VerifyError, r.VerifyName)
	}
}

func TestRunMLDSALeaf(t *testing.T) {
	ca := testserver.NewCA(t)
	leaf := ca.Leaf(t, "mldsa65", "www.example.com")
	r := run(t, &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS13},
		Config{SNI: "www.example.com", VerifyName: "www.example.com", Roots: ca.Pool()})
	if r.Error != "" {
		t.Fatalf("Error = %q", r.Error)
	}
	if len(r.Sent) == 0 || r.Sent[0].Key != "ML-DSA-65" {
		t.Errorf("Sent = %+v", r.Sent)
	}
	if r.VerifyError != "" {
		t.Errorf("VerifyError = %q", r.VerifyError)
	}
}

func TestRunMLDSALeafTLS12(t *testing.T) {
	ca := testserver.NewCA(t)
	leaf := ca.Leaf(t, "mldsa65", "www.example.com")
	r := run(t, &tls.Config{Certificates: []tls.Certificate{leaf}, MaxVersion: tls.VersionTLS12},
		Config{SNI: "www.example.com", VerifyName: "www.example.com", Roots: ca.Pool()})
	// The server aborts: it cannot sign a TLS 1.2 ServerKeyExchange with an
	// ML-DSA key and sends an alert. The client records it as
	// "remote error: tls: internal error".
	if r.Error == "" {
		t.Fatalf("handshake succeeded: %+v", r)
	}
	if !strings.Contains(r.Error, "remote error") {
		t.Errorf("Error = %q, want a remote (server-side) abort", r.Error)
	}
	if r.HRR != nil {
		t.Errorf("HRR = %v on a failed handshake, want nil (not observed)", *r.HRR)
	}
}

func TestRunTLS12(t *testing.T) {
	ca := testserver.NewCA(t)
	leaf := ca.Leaf(t, "ecdsa-p256", "www.example.com")
	r := run(t, &tls.Config{Certificates: []tls.Certificate{leaf}, MaxVersion: tls.VersionTLS12},
		Config{SNI: "www.example.com", VerifyName: "www.example.com", Roots: ca.Pool()})
	if r.Error != "" {
		t.Fatalf("Error = %q", r.Error)
	}
	if r.Version != "TLS 1.2" || r.CipherSuite == "" || r.Group == "" {
		t.Errorf("version %q cipher %q group %q", r.Version, r.CipherSuite, r.Group)
	}
}

func TestRunDialError(t *testing.T) {
	boom := errors.New("boom refused")
	r := Run(context.Background(), Config{Dial: func(context.Context) (net.Conn, error) { return nil, boom }})
	if !strings.HasPrefix(r.Error, "dial: ") || !strings.Contains(r.Error, "boom refused") {
		t.Errorf("Error = %q", r.Error)
	}
	if r.Version != "" || r.HRR != nil || r.Sent != nil || r.Verified != nil || r.VerifyError != "" || r.VerifyName != "" {
		t.Errorf("other fields set: %+v", r)
	}
}

func TestLoadRoots(t *testing.T) {
	ca := testserver.NewCA(t)
	pool, err := LoadRoots(ca.WritePEM(t))
	if err != nil {
		t.Fatal(err)
	}
	l := ca.Leaf(t, "ecdsa-p256", "www.example.com")
	c, _ := x509.ParseCertificate(l.Certificate[0])
	if _, err := c.Verify(x509.VerifyOptions{Roots: pool, DNSName: "www.example.com"}); err != nil {
		t.Errorf("verify: %v", err)
	}
	empty := t.TempDir() + "/empty.pem"
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRoots(empty); err == nil {
		t.Error("empty file: want error")
	}
}
