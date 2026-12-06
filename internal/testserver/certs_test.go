package testserver

import (
	"crypto/x509"
	"testing"
)

func TestLeafKinds(t *testing.T) {
	ca := NewCA(t)
	want := map[string]x509.PublicKeyAlgorithm{
		"ecdsa-p256": x509.ECDSA,
		"rsa-2048":   x509.RSA,
		"ed25519":    x509.Ed25519,
		"mldsa65":    x509.MLDSA,
	}
	for kt, alg := range want {
		t.Run(kt, func(t *testing.T) {
			c := ca.Leaf(t, kt, "mx.example", "127.0.0.1")
			leaf, err := x509.ParseCertificate(c.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			if leaf.PublicKeyAlgorithm != alg {
				t.Errorf("PublicKeyAlgorithm = %v, want %v", leaf.PublicKeyAlgorithm, alg)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.Pool(), DNSName: "mx.example"}); err != nil {
				t.Errorf("verify: %v", err)
			}
		})
	}
}

func TestMLDSALeafParses(t *testing.T) {
	c := NewCA(t).Leaf(t, "mldsa65", "mx.example")
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.PublicKeyAlgorithm != x509.MLDSA {
		t.Errorf("PublicKeyAlgorithm = %v, want MLDSA", leaf.PublicKeyAlgorithm)
	}
}

func TestOtherCAKeyTypes(t *testing.T) {
	for _, kt := range []string{"rsa-2048", "ed25519", "mldsa65"} {
		ca := NewCAWithKey(t, kt)
		c := ca.Leaf(t, "ecdsa-p256", "mx.example")
		leaf, _ := x509.ParseCertificate(c.Certificate[0])
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.Pool(), DNSName: "mx.example"}); err != nil {
			t.Errorf("CA %s: %v", kt, err)
		}
	}
}
