# tlsprobe

tlsprobe is a command-line tool that checks a TLS server's support for post-quantum and hybrid
key exchange, and reports the key and signature algorithms of its certificate chain. For each
address a target resolves to, it probes every group in a table of TLS supported groups (hybrids
such as X25519MLKEM768, pure ML-KEM, classical groups and obsolete draft codepoints) and then
makes a browser-like handshake to record the negotiated parameters and the certificates. Every
per-group result records how it was obtained (empty key share, X25519 share, or single-group
handshake). It speaks plain TLS and SMTP STARTTLS, and writes text, JSON Lines or CSV.

## Build

    go build ./cmd/tlsprobe

Static Linux build:

    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o tlsprobe-linux-amd64 ./cmd/tlsprobe

The version can be set with `-ldflags "-X main.version=..."`.

## Usage

    tlsprobe [flags] [target ...]

Flags must precede the targets. A target is `host[:port]`; IPv6 literals may be bracketed. In a
`-f` file, each line is `host[:port] [sni]`; blank lines and lines starting with `#` are skipped.
At least one target is required, from the arguments, `-f`, or both.

| Flag | Default | Meaning |
|---|---|---|
| `-f file` | | read targets from `file` |
| `-p port` | 443 | default port |
| `-sni name` | | server name to send, for targets without an explicit one |
| `-starttls proto` | | use STARTTLS; only `smtp` is supported |
| `-4`, `-6` | | use only IPv4 or only IPv6 addresses (not both) |
| `-groups list` | the whole table | comma-separated group names or numbers to probe |
| `-nochain` | | skip the full handshake and chain description |
| `-cafile file` | system roots | PEM file of CA certificates to verify against |
| `-json`, `-csv` | text | write JSON Lines or CSV (not both) |
| `-c n` | 4 | number of concurrent workers |
| `-timeout secs` | 10 | per-connection timeout, in seconds |
| `-version` | | print the version and exit |

A target without an explicit SNI uses its host name as the SNI; an IP literal sends none, and the
certificate is then verified against the IP address. Results are written in input order (target
order, then address order). Usage errors exit with status 2.

## Examples

    tlsprobe example.com

    tlsprobe -starttls smtp -p 25 -json mx.example.com

## Vantage point

Results are only meaningful from a vantage point with no TLS-intercepting proxy in the path. A
proxy terminates the connection, so the tool would measure the proxy rather than the server.
Run it from an uninspected host, and treat results from behind a corporate proxy with suspicion.
Each result records the host it was taken from.
