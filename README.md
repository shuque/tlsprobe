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
certificate is then verified against the IP address. The SNI, whether from the host, the line or
`-sni`, is normalized the way Go's `crypto/tls` does it, so that every probe sends the same
`server_name`: one trailing dot is removed (`mx.example.com.` sends `mx.example.com`), and an IP
literal sends no `server_name` but is still the name the certificate is verified against. The
record's `sni` field is what was sent; `target` is the host as written. Results are written in
input order (target order, then address order).

Exit status: 0 when the run completes, whatever the results; 2 for usage errors; 1 if the output
could not be written (the remaining probes are then abandoned); 130 if the run was interrupted
(Ctrl-C). An interrupted run writes records only for the addresses it finished. Addresses that
were not started, or were cut short, get no record, and a note on stderr says how many.

## Examples

    tlsprobe example.com

    tlsprobe -starttls smtp -p 25 -json mx.example.com

## Reading the results

Each record is one (target, address) pair. Engine 1 (the group prober) gives the `probe` part;
engine 2 (a browser-like `crypto/tls` handshake) gives the `handshake` part, unless `-nochain`.

**Status** of an address (`probe.status`; in CSV, the `mode` column holds the status when it
isn't `ok`):

- `ok`: a baseline chose a mode, and every group was probed.
- `no-supported-group`: both baselines were refused with `handshake_failure` or
  `insufficient_security`, so the server accepts none of the probe set (nor x25519). The
  per-group probes were skipped.
- `unprobeable`: no baseline got a well-formed TLS answer (for example a reset, a timeout, a
  non-TLS reply, or a TLS 1.0/1.1 ServerHello). Both raw observations are recorded, and the
  per-group probes were skipped.

A record whose name could not be resolved has no `probe` part; its top-level `error` says why.

**Mode and method.** The mode (`probe.mode`, CSV `mode`) is chosen per address. The method
(`method` in each JSON group result, and a column in the text table outside empty-share mode)
says how each group's result was obtained:

- `empty-share`: a ClientHello offering only the group, with an empty `key_share`. A server that
  supports the group must answer with a HelloRetryRequest (HRR) naming it.
- `x25519-share`: a ClientHello offering the group and x25519, with only an X25519 key share.
  Used in x25519-share mode for groups Go doesn't implement.
- `single-group-handshake`: a full `crypto/tls` handshake offering only the group. Used in
  x25519-share mode for groups Go implements, and conclusive.

Mode selection: baseline 1 offers the whole probe set with an empty `key_share`. An HRR, or a TLS
1.2 ServerHello without the downgrade sentinel, selects empty-share mode. Anything else (including
a refusal, and TLS 1.2 with the sentinel) leads to baseline 2, which adds x25519 and sends a real
X25519 share. If baseline 1 was TLS 1.2 with the sentinel, a TLS 1.3 answer to baseline 2 selects
x25519-share mode and anything else keeps empty-share mode. If both baselines were refused, the
address has no supported group. Otherwise a well-formed baseline 2 (HRR, ServerHello, refusal)
selects x25519-share mode, and anything else makes the address unprobeable. Both baselines' raw
replies are kept in `probe.baseline`.

**Outcome** of a group (`outcome`, and the CSV group columns):

- `supported`: an HRR selected the group, or the single-group handshake negotiated it in TLS 1.3.
- `supported-tls12`: a TLS 1.2 ServerHello whose ServerKeyExchange uses the group (classical
  ECDHE curves only), or a single-group handshake that negotiated it in TLS 1.2.
- `not-supported`: a `handshake_failure` or `insufficient_security` alert.
- `tls12-fallback`: the server answered with TLS 1.2 using another curve (or none), so the group
  wasn't accepted in TLS 1.3. The detail names the curve. ffdhe groups aren't tested in TLS 1.2.
- `inconclusive`: x25519-share method only. The server accepted the X25519 share, which says
  nothing about the group.
- `error`: anything else, such as another alert, a protocol violation, a TLS 1.0/1.1
  ServerHello, a reset or a timeout.

Every group result's `detail` starts with the raw observation (the parsed reply, or the error), so
an outcome can be checked later. Warning alerts the server sent before its answer are listed as
`warnings=...`.

**Handshake fields.** `hrr` and `verified` are only claimed for a handshake that completed: with
`-nochain` or a failed handshake, the CSV columns are empty and JSON has no `hrr`. `chain_keys`
(CSV) is the verified chain, leaf to root, when verification succeeded (`verified=true`), and
otherwise the chain as the server sent it, which usually lacks the root. JSON has both chains,
`sent_chain` and `verified_chain`, and `verify_name` is the name the chain was checked against.
Dial and STARTTLS failures read `dial: ...` in both engines; a STARTTLS failure quotes the
server's last reply line.

## Vantage point

Results are only meaningful from a vantage point with no TLS-intercepting proxy in the path. A
proxy terminates the connection, so the tool would measure the proxy rather than the server.
Run it from an uninspected host, and treat results from behind a corporate proxy with suspicion.
Each result records the host it was taken from.
