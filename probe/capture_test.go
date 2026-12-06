package probe

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shuque/tlsprobe/internal/testserver"
)

var update = flag.Bool("update", false, "rewrite testdata fixtures")

// TestCapture regenerates probe/testdata/*.hex from loopback crypto/tls
// servers. Run: go test ./probe/ -run TestCapture -update
func TestCapture(t *testing.T) {
	if !*update {
		t.Skip("set -update to rewrite testdata fixtures")
	}
	ca := testserver.NewCA(t)
	leaf := ca.Leaf(t, "ecdsa-p256", "localhost")
	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		cfg   *tls.Config
		hello HelloParams
	}{
		{"hrr_x25519mlkem768",
			&tls.Config{Certificates: []tls.Certificate{leaf}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}},
			HelloParams{Groups: []uint16{4588}}},
		{"sh13_x25519",
			&tls.Config{Certificates: []tls.Certificate{leaf}, CurvePreferences: []tls.CurveID{tls.X25519}},
			HelloParams{Groups: []uint16{29}, KeyShares: []KeyShare{{Group: 29, Data: x25519.PublicKey().Bytes()}}}},
		{"sh12_p256",
			&tls.Config{Certificates: []tls.Certificate{leaf}, MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP256}},
			HelloParams{Groups: []uint16{23}}},
		{"alert_handshake_failure",
			&tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}},
			HelloParams{Groups: []uint16{512}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := testserver.StartRaw(t, func(c net.Conn) {
				c.SetDeadline(time.Now().Add(3 * time.Second))
				tls.Server(c, tc.cfg).Handshake()
			})
			hello, err := BuildClientHello(tc.hello)
			if err != nil {
				t.Fatal(err)
			}
			c, err := net.Dial("tcp", addr.String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := c.Write(hello); err != nil {
				t.Fatal(err)
			}
			var got []byte
			buf := make([]byte, 4096)
			for {
				// Stop at 1s of silence, EOF, or the 2s overall deadline.
				c.SetReadDeadline(time.Now().Add(time.Second))
				n, err := c.Read(buf)
				got = append(got, buf[:n]...)
				if err != nil {
					break
				}
			}
			if len(got) == 0 {
				t.Fatal("no bytes captured")
			}
			var sb strings.Builder
			h := hex.EncodeToString(got)
			for i := 0; i < len(h); i += 64 {
				sb.WriteString(h[i:min(i+64, len(h))])
				sb.WriteByte('\n')
			}
			if err := os.WriteFile(filepath.Join("testdata", tc.name+".hex"), []byte(sb.String()), 0o644); err != nil {
				t.Fatal(err)
			}
		})
	}
}
