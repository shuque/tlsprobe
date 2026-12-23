package handshake

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net"
	"net/url"
	"reflect"
	"testing"

	"github.com/shuque/tlsprobe/internal/testserver"
)

func parsedLeaf(t *testing.T, ca *testserver.CA, keyType string) *x509.Certificate {
	t.Helper()
	l := ca.Leaf(t, keyType, "www.example.com")
	c, err := x509.ParseCertificate(l.Certificate[0])
	if err != nil {
		t.Fatalf("parse %s leaf: %v", keyType, err)
	}
	return c
}

func TestKeyString(t *testing.T) {
	ca := testserver.NewCA(t)
	for kt, want := range map[string]string{
		"rsa-2048":   "RSA-2048",
		"ecdsa-p256": "ECDSA-P256",
		"ed25519":    "Ed25519",
		"mldsa65":    "ML-DSA-65",
	} {
		if got := KeyString(parsedLeaf(t, ca, kt)); got != want {
			t.Errorf("KeyString(%s) = %q, want %q", kt, got, want)
		}
	}
}

func TestKeyStringUnknownOID(t *testing.T) {
	ca := testserver.NewCA(t)
	c := parsedLeaf(t, ca, "ecdsa-p256")
	spki, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 9999, 1, 2}},
		PublicKey: asn1.BitString{Bytes: []byte{1, 2, 3}, BitLength: 24},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.PublicKeyAlgorithm = x509.UnknownPublicKeyAlgorithm
	c.RawSubjectPublicKeyInfo = spki
	if got := KeyString(c); got != "1.3.9999.1.2" {
		t.Errorf("KeyString = %q, want 1.3.9999.1.2", got)
	}
}

func TestSigAlgString(t *testing.T) {
	ca := testserver.NewCA(t)
	c := parsedLeaf(t, ca, "ecdsa-p256")
	if got := SigAlgString(c); got != "ECDSA-SHA256" {
		t.Errorf("SigAlgString = %q, want ECDSA-SHA256", got)
	}
	raw, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 9999, 3}})
	if err != nil {
		t.Fatal(err)
	}
	c.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	c.RawSignatureAlgorithm = raw
	if got := SigAlgString(c); got != "1.3.9999.3" {
		t.Errorf("SigAlgString = %q, want 1.3.9999.3", got)
	}
}

func TestSANOf(t *testing.T) {
	if s := SANOf(&x509.Certificate{}); s != nil {
		t.Errorf("no SAN: got %+v, want nil", s)
	}
	u, _ := url.Parse("spiffe://example.com/svc")
	c := &x509.Certificate{
		DNSNames:       []string{"example.com"},
		IPAddresses:    []net.IP{net.ParseIP("2001:db8::1"), net.ParseIP("192.0.2.1")},
		EmailAddresses: []string{"admin@example.com"},
		URIs:           []*url.URL{u},
	}
	want := SAN{
		DNS:   []string{"example.com"},
		IP:    []string{"2001:db8::1", "192.0.2.1"},
		Email: []string{"admin@example.com"},
		URI:   []string{"spiffe://example.com/svc"},
	}
	if s := SANOf(c); s == nil || !reflect.DeepEqual(*s, want) {
		t.Errorf("got %+v, want %+v", s, want)
	}
}
