// Package handshake is engine 2: a browser-like crypto/tls handshake
// that records the negotiated parameters and describes the certificate
// chains.
package handshake

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"

	"github.com/shuque/tlsprobe/groups"
)

// Result is what engine 2 observed.
type Result struct {
	Version     string     `json:"tls_version,omitempty"`
	CipherSuite string     `json:"cipher,omitempty"`
	Group       string     `json:"negotiated_group,omitempty"`
	HRR         *bool      `json:"hrr,omitempty"` // nil unless the handshake completed
	ALPN        string     `json:"alpn,omitempty"`
	Sent        []CertInfo `json:"sent_chain,omitempty"`
	Verified    []CertInfo `json:"verified_chain,omitempty"` // leaf .. root
	VerifyName  string     `json:"verify_name,omitempty"`
	VerifyError string     `json:"verify_error,omitempty"`
	Error       string     `json:"error,omitempty"` // handshake/dial failure
}

// Config says how to run the handshake.
type Config struct {
	Dial       func(ctx context.Context) (net.Conn, error)
	SNI        string // ServerName; "" sends none
	VerifyName string // SNI, or the IP literal when SNI is ""
	ALPN       []string
	Roots      *x509.CertPool // nil -> system roots
	SAN        bool           // also record each certificate's subject alternative names
}

// Run dials, handshakes with InsecureSkipVerify (so the chain is seen
// even when it is bad), then verifies the chain by hand.
func Run(ctx context.Context, cfg Config) Result {
	var res Result
	conn, err := cfg.Dial(ctx)
	if err != nil {
		res.Error = "dial: " + err.Error() // as engine 1 records it
		return res
	}
	defer conn.Close()

	tc := tls.Client(conn, &tls.Config{
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384,
		},
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // verified manually below
		ServerName:         cfg.SNI,
		NextProtos:         cfg.ALPN,
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		res.Error = err.Error()
		return res
	}
	cs := tc.ConnectionState()
	res.Version = tls.VersionName(cs.Version)
	res.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	if cs.CurveID != 0 {
		res.Group = groups.Name(uint16(cs.CurveID))
	}
	hrr := cs.HelloRetryRequest
	res.HRR = &hrr
	res.ALPN = cs.NegotiatedProtocol

	for _, c := range cs.PeerCertificates {
		res.Sent = append(res.Sent, cfg.describe(c))
	}
	res.VerifyName = cfg.VerifyName
	if len(cs.PeerCertificates) == 0 {
		res.VerifyError = "server sent no certificates"
		return res
	}
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	chains, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
		Roots:         cfg.Roots,
		Intermediates: inter,
		DNSName:       cfg.VerifyName,
	})
	if err != nil {
		res.VerifyError = err.Error()
		return res
	}
	for _, c := range chains[0] {
		res.Verified = append(res.Verified, cfg.describe(c))
	}
	return res
}

func (cfg Config) describe(c *x509.Certificate) CertInfo {
	d := Describe(c)
	if cfg.SAN {
		d.SAN = SANOf(c)
	}
	return d
}
