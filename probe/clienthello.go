// Package probe implements the group prober: it builds raw TLS ClientHello
// messages, parses the server's reply, and classifies what the server did.
package probe

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// KeyShare is one client_shares entry.
type KeyShare struct {
	Group uint16
	Data  []byte
}

// HelloParams describes the ClientHello to build.
type HelloParams struct {
	SNI       string     // "" omits server_name
	Groups    []uint16   // supported_groups, in order
	KeyShares []KeyShare // nil or empty -> key_share with an empty client_shares vector
	ALPN      []string   // nil omits the extension
	Rand      io.Reader  // nil -> crypto/rand.Reader; 32 bytes random, then 32 bytes session id
}

var cipherSuites = []uint16{
	0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
	0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014,
}

var signatureAlgorithms = []uint16{
	0x0904, 0x0905, 0x0906, 0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805,
	0x0806, 0x0809, 0x080a, 0x080b, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
}

// builder is a byte buffer with length-prefixed sections.
type builder struct {
	b   []byte
	err error
}

func (w *builder) u8(v uint8)   { w.b = append(w.b, v) }
func (w *builder) u16(v uint16) { w.b = append(w.b, byte(v>>8), byte(v)) }
func (w *builder) bytes(p []byte) {
	w.b = append(w.b, p...)
}

// prefixed writes a section whose length is encoded in n bytes (1, 2 or 3)
// before the contents produced by fill.
func (w *builder) prefixed(n int, fill func()) {
	start := len(w.b)
	w.b = append(w.b, make([]byte, n)...)
	fill()
	l := len(w.b) - start - n
	if l >= 1<<(8*n) {
		w.err = errors.New("clienthello: section too long")
		return
	}
	for i := 0; i < n; i++ {
		w.b[start+i] = byte(l >> (8 * (n - 1 - i)))
	}
}

func (w *builder) extension(typ uint16, fill func()) {
	w.u16(typ)
	w.prefixed(2, fill)
}

// BuildClientHello returns one TLS record (type 22, record version 0x0301) holding the ClientHello.
func BuildClientHello(p HelloParams) ([]byte, error) {
	if len(p.Groups) == 0 {
		return nil, errors.New("clienthello: no groups")
	}
	r := p.Rand
	if r == nil {
		r = rand.Reader
	}
	rnd := make([]byte, 64)
	if _, err := io.ReadFull(r, rnd); err != nil {
		return nil, fmt.Errorf("clienthello: reading random: %w", err)
	}

	w := &builder{}
	w.u8(22) // handshake record
	w.u16(0x0301)
	w.prefixed(2, func() {
		w.u8(1) // client_hello
		w.prefixed(3, func() {
			w.u16(0x0303)
			w.bytes(rnd[:32])
			w.prefixed(1, func() { w.bytes(rnd[32:]) })
			w.prefixed(2, func() {
				for _, s := range cipherSuites {
					w.u16(s)
				}
			})
			w.prefixed(1, func() { w.u8(0) })
			w.prefixed(2, func() {
				if p.SNI != "" {
					w.extension(0, func() {
						w.prefixed(2, func() {
							w.u8(0) // host_name
							w.prefixed(2, func() { w.bytes([]byte(p.SNI)) })
						})
					})
				}
				w.extension(10, func() {
					w.prefixed(2, func() {
						for _, g := range p.Groups {
							w.u16(g)
						}
					})
				})
				w.extension(11, func() { w.prefixed(1, func() { w.u8(0) }) })
				w.extension(13, func() {
					w.prefixed(2, func() {
						for _, s := range signatureAlgorithms {
							w.u16(s)
						}
					})
				})
				if p.ALPN != nil {
					w.extension(16, func() {
						w.prefixed(2, func() {
							for _, proto := range p.ALPN {
								w.prefixed(1, func() { w.bytes([]byte(proto)) })
							}
						})
					})
				}
				w.extension(23, func() {})
				w.extension(43, func() {
					w.prefixed(1, func() { w.u16(0x0304); w.u16(0x0303) })
				})
				w.extension(45, func() { w.prefixed(1, func() { w.u8(1) }) })
				w.extension(51, func() {
					w.prefixed(2, func() {
						for _, ks := range p.KeyShares {
							w.u16(ks.Group)
							w.prefixed(2, func() { w.bytes(ks.Data) })
						}
					})
				})
				w.extension(0xff01, func() { w.prefixed(1, func() {}) })
			})
		})
	})
	if w.err != nil {
		return nil, w.err
	}
	return w.b, nil
}
