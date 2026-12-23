package handshake

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"os"
	"time"
)

// CertInfo describes one certificate.
type CertInfo struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	Key       string    `json:"key"`     // KeyString
	SigAlg    string    `json:"sig_alg"` // SigAlgString
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	SAN       *SAN      `json:"san,omitempty"` // only with Config.SAN, and only if the certificate has one
}

// SAN is a certificate's subject alternative names, by type, in the order
// the certificate lists them. Only the types crypto/x509 parses are kept.
type SAN struct {
	DNS   []string `json:"dns,omitempty"`
	IP    []string `json:"ip,omitempty"`
	Email []string `json:"email,omitempty"`
	URI   []string `json:"uri,omitempty"`
}

// SANOf returns c's subject alternative names, or nil if it has none.
func SANOf(c *x509.Certificate) *SAN {
	s := SAN{DNS: c.DNSNames, Email: c.EmailAddresses}
	for _, ip := range c.IPAddresses {
		s.IP = append(s.IP, ip.String())
	}
	for _, u := range c.URIs {
		s.URI = append(s.URI, u.String())
	}
	if len(s.DNS)+len(s.IP)+len(s.Email)+len(s.URI) == 0 {
		return nil
	}
	return &s
}

// Describe summarizes c.
func Describe(c *x509.Certificate) CertInfo {
	return CertInfo{
		Subject:   c.Subject.String(),
		Issuer:    c.Issuer.String(),
		Key:       KeyString(c),
		SigAlg:    SigAlgString(c),
		NotBefore: c.NotBefore,
		NotAfter:  c.NotAfter,
	}
}

var (
	oidMLDSA44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

// KeyString names the certificate's public key: RSA-<bits>,
// ECDSA-<P256|P384|P521>, Ed25519, ML-DSA-44|65|87, or the dotted
// SubjectPublicKeyInfo algorithm OID for anything else.
func KeyString(c *x509.Certificate) string {
	var pk any
	if c.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
		pk = c.PublicKey
	}
	switch pub := pk.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", pub.N.BitLen())
	case *ecdsa.PublicKey:
		switch pub.Curve.Params().BitSize {
		case 256:
			return "ECDSA-P256"
		case 384:
			return "ECDSA-P384"
		case 521:
			return "ECDSA-P521"
		}
	case ed25519.PublicKey:
		return "Ed25519"
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil {
		return "unknown"
	}
	switch {
	case spki.Algorithm.Algorithm.Equal(oidMLDSA44):
		return "ML-DSA-44"
	case spki.Algorithm.Algorithm.Equal(oidMLDSA65):
		return "ML-DSA-65"
	case spki.Algorithm.Algorithm.Equal(oidMLDSA87):
		return "ML-DSA-87"
	}
	return spki.Algorithm.Algorithm.String()
}

// SigAlgString names the certificate's signature algorithm, or gives
// the dotted OID when Go doesn't know it.
func SigAlgString(c *x509.Certificate) string {
	if c.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return c.SignatureAlgorithm.String()
	}
	var ai pkix.AlgorithmIdentifier
	if _, err := asn1.Unmarshal(c.RawSignatureAlgorithm, &ai); err != nil {
		return "unknown"
	}
	return ai.Algorithm.String()
}

// LoadRoots reads a PEM file of CA certificates. It is an error if the
// file holds none.
func LoadRoots(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("no certificates found in " + path)
	}
	return pool, nil
}
