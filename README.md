# tlsprobe

tlsprobe is a command-line tool that checks a TLS server's support for post-quantum and hybrid
key exchange, and reports the key and signature algorithms of its certificate chain. For each
address a target resolves to, it probes every group in a table of TLS supported groups (hybrids
such as X25519MLKEM768, pure ML-KEM, classical groups and obsolete draft codepoints) and then
makes a browser-like handshake to record the negotiated parameters and the certificates. Every
per-group result records how it was obtained (empty key share, X25519 share, or single-group
handshake). It speaks plain TLS and SMTP STARTTLS, and writes text, JSON Lines or CSV.

## Requirements

Go 1.27 or later, to build. tlsprobe uses only the standard library, so there are no other
dependencies. Go 1.27 is needed because its `crypto/tls` offers ML-DSA signature schemes, without
which a server would never send an ML-DSA certificate. The binary itself has no runtime
requirements.

## Build and install

From a clone of the repository:

    go build ./cmd/tlsprobe

Or install the latest version into `$(go env GOPATH)/bin` without cloning:

    go install github.com/shuque/tlsprobe/cmd/tlsprobe@latest

The version can be set with `-ldflags "-X main.version=..."`.

To build a static binary for another platform, set `GOOS` and `GOARCH`. For example, for 64-bit
x86 Linux:

    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o tlsprobe-linux-amd64 ./cmd/tlsprobe

With `CGO_ENABLED=0` the binary has no library dependencies, so it can be copied to and run on any
host of that operating system and architecture.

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
| `-groups list` | the whole table | groups to probe: comma-separated names, codepoints or shorthands (see [Groups](#groups)) |
| `-nochain` | | skip the full handshake and chain description |
| `-san` | | with `-json`, include each certificate's subject alternative names |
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

Probe an HTTPS server, with human-readable output:

    tlsprobe example.com

Probe a mail server's SMTP STARTTLS service, writing JSON Lines:

    tlsprobe -starttls smtp -p 25 -json mx.example.com

Probe only a few groups, by name or codepoint, over IPv4 only:

    tlsprobe -4 -groups X25519MLKEM768,SecP256r1MLKEM768,0x6399 example.com

Probe only the post-quantum groups (pure ML-KEM, hybrid and obsolete), or only the hybrids plus
pure ML-KEM-768:

    tlsprobe -groups pq example.com
    tlsprobe -groups hybrid,MLKEM768 example.com

Probe a list of targets from a file, eight addresses at a time, writing CSV:

    tlsprobe -f targets.txt -c 8 -csv > results.csv

where `targets.txt` looks like:

    # host[:port] [sni]
    example.com
    example.net:8443
    192.0.2.10 www.example.com
    [2001:db8::10]:443 www.example.com

Include the certificates' subject alternative names in JSON output:

    tlsprobe -json -san example.com

Skip the full handshake and verify against a private CA:

    tlsprobe -nochain example.com
    tlsprobe -cafile my-ca.pem internal.example.net

### Sample output

Text output for a server that supports X25519MLKEM768, x25519 and secp256r1. It is abridged (the
rows for most unsupported groups are left out), and the names and addresses are illustrative:

    == example.com port 443  sni=example.com  address=192.0.2.10  starttls=-
       2026-12-06 21:54:02Z from probe-host.example.net, tlsprobe 0.1.0-dev
    probe mode: empty-share
      baseline empty-share: hrr group=secp256r1
      secp256r1                 0x0017  supported      hrr group=secp256r1
      secp384r1                 0x0018  not-supported  alert fatal handshake_failure(40)
      x25519                    0x001D  supported      hrr group=x25519
      MLKEM768                  0x0201  not-supported  alert fatal handshake_failure(40)
      SecP256r1MLKEM768         0x11EB  not-supported  alert fatal handshake_failure(40)
      X25519MLKEM768            0x11EC  supported      hrr group=X25519MLKEM768
      SecP384r1MLKEM1024        0x11ED  not-supported  alert fatal handshake_failure(40)
      X25519Kyber768Draft00     0x6399  not-supported  alert fatal handshake_failure(40)
    handshake: TLS 1.3  TLS_AES_128_GCM_SHA256  group=X25519MLKEM768  hrr=false  alpn=h2
    Sent chain:
      ECDSA-P256 | ECDSA-SHA256 | CN=example.com | CN=Example CA | 2027-01-05
    Verified chain:
      ECDSA-P256 | ECDSA-SHA256 | CN=example.com | CN=Example CA | 2027-01-05
      ECDSA-P384 | ECDSA-SHA384 | CN=Example CA | CN=Example CA | 2036-01-01
    verify example.com: ok

Each certificate line is: key, signature algorithm, subject, issuer, expiry date.

## Groups

By default every group in this table is probed. `-groups` takes a comma-separated list of these
names (case-insensitive) or of codepoints, in decimal or `0x` hex. Codepoints not in the table
are probed too, and reported as `0xNNNN`. The list may also use these shorthands
(case-insensitive), alone or mixed with names and codepoints:

| Shorthand | Groups |
|---|---|
| `pq` | every group that isn't classical: pure ML-KEM, hybrid and obsolete (12 groups) |
| `hybrid` | the hybrids, not counting the obsolete Kyber drafts (4585–4591) |
| `classical` | the classical groups (10 groups) |

A shorthand expands to its groups in table order. A group named twice is probed once, in its
first position.

| Group | Codepoint | Kind |
|---|---|---|
| secp256r1, secp384r1, secp521r1 | 23, 24, 25 | classical |
| x25519, x448 | 29, 30 | classical |
| ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 | 256–260 | classical |
| MLKEM512, MLKEM768, MLKEM1024 | 512, 513, 514 | pure ML-KEM |
| SecP256r1MLKEM512 | 4585 | hybrid (draft) |
| MLKEM512X25519 | 4586 | hybrid (draft) |
| SecP256r1MLKEM768 | 4587 | hybrid |
| X25519MLKEM768 | 4588 | hybrid (the browser default) |
| SecP384r1MLKEM1024 | 4589 | hybrid |
| curveSM2MLKEM768 | 4590 | hybrid (draft) |
| MLKEM1024X448 | 4591 | hybrid (draft) |
| X25519Kyber768Draft00 | 25497 (0x6399) | obsolete pre-standard hybrid |
| SecP256r1Kyber768Draft00 | 25498 (0x639A) | obsolete pre-standard hybrid |

The codepoints are from the IANA TLS Supported Groups registry. The table lives in
`groups/groups.go`.

Only the listed groups are probed and reported, but the baselines that choose the probe mode
(see [Reading the results](#reading-the-results)) also offer the anchor groups x25519, secp256r1
and secp384r1, whichever the list lacks. A server that supports none of the listed groups still
answers the baseline, so the listed groups get conclusive results instead of inconclusive ones.

## Reading the results

Each record is one (target, address) pair. Engine 1 (the group prober) gives the `probe` part;
engine 2 (a browser-like `crypto/tls` handshake) gives the `handshake` part, unless `-nochain`.

**Status** of an address (`probe.status`; in CSV, the `mode` column holds the status when it
isn't `ok`):

- `ok`: a baseline chose a mode, and every group was probed.
- `no-supported-group`: both baselines were refused with `handshake_failure` or
  `insufficient_security`, so the server accepts none of the probe set, nor any of the anchor
  groups. The per-group probes were skipped.
- `unprobeable`: baseline 1 didn't settle the mode, and baseline 2 got no well-formed TLS answer
  (for example a reset, a timeout, a non-TLS reply, or a TLS 1.0/1.1 ServerHello). Both raw
  observations are recorded, and the per-group probes were skipped.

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

Mode selection: both baselines offer the whole probe set, plus whichever of the anchor groups
x25519, secp256r1 and secp384r1 it lacks. Baseline 1 sends an empty `key_share`. An HRR, or a TLS
1.2 ServerHello without the downgrade sentinel, selects empty-share mode. Anything else (including
a refusal, and TLS 1.2 with the sentinel) leads to baseline 2, which sends a real X25519 share. If
baseline 1 was TLS 1.2 with the sentinel, a TLS 1.3 answer to baseline 2 selects x25519-share mode
and anything else keeps empty-share mode. If both baselines were refused, the address has no
supported group. Otherwise a well-formed baseline 2 (HRR, ServerHello, refusal) selects
x25519-share mode, and anything else makes the address unprobeable. The baselines' raw replies are
kept in `probe.baseline`, each with `added`, the anchor groups it offered besides the probe set
(the text output shows them as `anchors added: ...`). A baseline reply may therefore name an
anchor group that isn't in the per-group results: it says only that the server answered, not that
it supports a listed group.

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

**Subject alternative names.** With `-san`, each certificate in both chains also has a `san` object holding its subject
alternative names by type, in certificate order, each type present only if used:

    "san": {"dns": ["example.com", "www.example.com"], "ip": ["192.0.2.10"]}

The types are `dns`, `ip`, `email` and `uri`; rarer name types are not reported. A certificate
with no subject alternative names, as is usual for CA certificates, has no `san`. `-san` is off by
default because some certificates, such as shared CDN and hosting certificates, list dozens or
hundreds of names. It needs `-json`, and can't be combined with `-nochain`.

## Scripts

`scripts/` holds wrappers that run tlsprobe and summarize its JSON output. They need `jq`, and
find tlsprobe on `PATH` unless `TLSPROBE` names the binary. Each script's header comment
describes its usage and output in full.

- `p256-certscan.sh` reports, per address, whether the certificate chain holds an ECDSA P-256
  key, as tab-separated lines with the chain positions and subjects of those certificates. It
  examines the verified chain, or, when verification fails, the chain the server sent, and says
  which. A sent chain usually lacks the root, so a "no" there is not conclusive. It takes
  tlsprobe's flags and targets, plus its own `-p256only`, which prints only the addresses where
  a P-256 key was found:

      scripts/p256-certscan.sh -f targets.txt > p256.tsv
      scripts/p256-certscan.sh -p256only -f targets.txt

## Testing

    go test ./...
    go vet ./...

Add `-race` to `go test` to run with the race detector, and `-v` to list each test.

The tests need no network access: every test server runs on the loopback interface, and no test
contacts a real host. They cover the ClientHello encoder byte for byte, the reply parser against
captured fixtures, and both engines against in-process Go TLS servers set up to accept only
chosen groups, including a TLS 1.2-only server, a fake SMTP server with STARTTLS, and an ML-DSA
certificate from a test CA. The command's own tests run the whole tool end to end.

One test also runs against `openssl s_server`. It uses the first `openssl` on `PATH`, and is
skipped unless that is OpenSSL 3.5 or later (LibreSSL, as shipped with macOS, is skipped).

The reply parser's fixtures in `probe/testdata/` are captured from local Go servers. To
regenerate them after changing the capture code:

    go test ./probe/ -run TestCapture -update

## Vantage point

Results are only meaningful from a vantage point with no TLS-intercepting proxy in the path. A
proxy terminates the connection, so the tool would measure the proxy rather than the server.
Run it from an uninspected host, and treat results from behind a corporate proxy with suspicion.
Each result records the host it was taken from.
