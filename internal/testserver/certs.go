package testserver

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// CA is a self-signed test certificate authority.
type CA struct {
	Cert *x509.Certificate
	key  crypto.Signer
}

func genKey(t testing.TB, keyType string) crypto.Signer {
	t.Helper()
	var (
		k   crypto.Signer
		err error
	)
	switch keyType {
	case "ecdsa-p256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "rsa-2048":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ed25519":
		_, k, err = ed25519.GenerateKey(rand.Reader)
	case "mldsa65":
		k, err = mldsa.GenerateKey(mldsa.MLDSA65())
	default:
		t.Fatalf("testserver: unknown key type %q", keyType)
	}
	if err != nil {
		t.Fatalf("testserver: generate %s key: %v", keyType, err)
	}
	return k
}

func serial(t testing.TB) *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatalf("testserver: serial: %v", err)
	}
	return n
}

// NewCA returns an ECDSA P-256 self-signed root, CN "tlsprobe test root".
func NewCA(t testing.TB) *CA {
	t.Helper()
	return NewCAWithKey(t, "ecdsa-p256")
}

// NewCAWithKey is NewCA with the given key type: "ecdsa-p256",
// "rsa-2048", "ed25519" or "mldsa65".
func NewCAWithKey(t testing.TB, keyType string) *CA {
	t.Helper()
	key := genKey(t, keyType)
	tmpl := &x509.Certificate{
		SerialNumber:          serial(t),
		Subject:               pkix.Name{CommonName: "tlsprobe test root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("testserver: create CA certificate (%s): %v", keyType, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("testserver: parse CA certificate: %v", err)
	}
	return &CA{Cert: cert, key: key}
}

// Leaf issues a leaf certificate with a key of keyType. names may hold
// DNS names and IP literals. The returned chain is the leaf followed by
// the CA certificate; Leaf[0] is the leaf.
func (ca *CA) Leaf(t testing.TB, keyType string, names ...string) tls.Certificate {
	t.Helper()
	key := genKey(t, keyType)
	tmpl := &x509.Certificate{
		SerialNumber: serial(t),
		Subject:      pkix.Name{CommonName: "tlsprobe test leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.key)
	if err != nil {
		t.Fatalf("testserver: create %s leaf: %v", keyType, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("testserver: parse %s leaf: %v", keyType, err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der, ca.Cert.Raw},
		PrivateKey:  key,
		Leaf:        leaf,
	}
}

// Pool returns a pool containing only the CA certificate.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// WritePEM writes the CA certificate to a PEM file in t.TempDir() and
// returns its path.
func (ca *CA) WritePEM(t testing.TB) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("testserver: write PEM: %v", err)
	}
	return path
}
