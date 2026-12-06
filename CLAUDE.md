# CLAUDE.md

tlsprobe is a command-line tool that checks a TLS server's support for post-quantum and hybrid key
exchange, and reports the key and signature algorithms of its certificate chain. `DESIGN.md` is
the design brief: read it first, and keep it current as the design changes. If
`CLAUDE.local.md` exists, read it too. It holds private working notes and is not committed.

## Build and test

- Go 1.27 (the minimum Go version may be lower; set it in `go.mod` to the lowest that provides the
  `crypto/tls` features used).
- `go build ./cmd/tlsprobe`, `go test ./...`, `go vet ./...`.
- Static Linux build: `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o tlsprobe-linux-amd64 ./cmd/tlsprobe`.

## Conventions

- Standard library only, unless a dependency clearly earns its place.
- Keep the table of groups (names, codepoints, notes) in one place, and check codepoints against
  the IANA TLS Supported Groups registry.
- Every probe result records how it was obtained (empty key share, X25519 share, or full
  handshake), so results can be interpreted later.
- Binaries and scan results are not committed (see `.gitignore`).

## Related repositories

- github.com/shuque/gotls: an existing TLS/DANE diagnostic by the same author. It is getting a few
  small PQ-related additions in parallel (see `CLAUDE.local.md`). tlsprobe may adapt its STARTTLS
  and chain-printing code.
- github.com/shuque/dane: the DANE library gotls uses to set up its TLS connections.
