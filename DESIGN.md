# tlsprobe: design brief

tlsprobe checks what a TLS server supports for post-quantum (PQ) and hybrid key exchange. It also
reports the key and signature algorithms of the server's certificate chain, from the leaf up to the
root. It is meant both for quick checks of one server and for surveys of many.

This brief records the requirements and the intended approach. It is a starting point, not a
contract: revise it as the implementation teaches us things.

## Why a new tool

Existing options, and why they fall short:

- **`openssl s_client` (OpenSSL 3.5 or later)** covers one-off checks well:
  - `-groups G` with a single group tests whether the server supports G.
  - The `Negotiated TLS1.3 group:` line shows the group, and `Peer signature type:` shows the
    server's signature scheme.
  - The certificate chain section gives each sent certificate's key and signature algorithm.
  - `-trace` shows HelloRetryRequests, and `-starttls smtp` handles SMTP.

  Its limits: it tests one group per run, its output must be scraped, and it can only probe groups
  OpenSSL implements. It also needs OpenSSL 3.5 or later on the host it runs on, which many
  long-term-support Linux distributions don't yet ship.
- **testssl.sh** (3.2 and later) checks the ML-KEM groups and several draft hybrids, and reports
  certificates. It is thorough but slow (a minute or more per host), and its output isn't shaped
  for this purpose.
- **Go's `crypto/tls`** can only offer the groups it implements. In Go 1.27 those are
  X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 and MLKEM1024, plus the classical curves. A
  client built only on it can't probe pure ML-KEM-512 or -768, draft codepoints, or future groups.
  `tls.ConnectionState` reports the negotiated group (`CurveID`) and whether a HelloRetryRequest
  happened. It does not report the server's signature scheme.

## Approach: two engines

### 1. Group prober (raw ClientHello)

Build the ClientHello ourselves and read only the server's first reply. No key exchange is
completed, so no KEM needs to be implemented, and any codepoint can be probed.

- **ClientHello contents:**
  - `supported_versions`: TLS 1.3 and 1.2
  - `supported_groups`: the groups under test
  - `key_share`: empty, so a server that supports an offered group must answer with a
    HelloRetryRequest (HRR) naming it
  - `signature_algorithms`: a broad list, including ML-DSA, ECDSA, RSA-PSS, RSA PKCS#1 and
    Ed25519
  - SNI, `psk_key_exchange_modes`, and optionally ALPN
  - realistic cipher suites, both the TLS 1.3 suites and common TLS 1.2 ECDHE suites
- **Reading the reply:**
  - An HRR (a ServerHello whose random is the fixed HRR value from RFC 8446 §4.1.3) carries the
    selected group in its `key_share` extension.
  - A `handshake_failure` alert means the server supports none of the offered groups.
  - A TLS 1.2 ServerHello means the server negotiated TLS 1.2. For ECDHE suites, the curve is
    visible in the ServerKeyExchange, which is in cleartext in TLS 1.2.
  - Anything else (a reset, a timeout, other alerts) is recorded as-is.
- **Per-group support:** offer each candidate group alone.
- **Server preference order:** offer all the supported groups, record the choice, remove it, and
  repeat.
  - Caveat: many servers prefer a group the client already sent a key share for over their own
    order. The order seen with an empty `key_share` can therefore differ from what a browser gets,
    which is why engine 2 also runs.
- **Mode selection:** per address, a baseline offers the whole probe set with an empty `key_share`,
  together with the anchor groups x25519, secp256r1 and secp384r1, whichever the probe set lacks.
  An HRR, or a TLS 1.2 ServerHello without the downgrade sentinel, means empty-share mode works.
  Anything else, including a `handshake_failure` or `insufficient_security` alert and a TLS 1.2
  ServerHello with the sentinel, triggers a second baseline: the same offer with a real X25519
  share. Then:
  - after a TLS 1.2-with-sentinel first baseline, a TLS 1.3 answer selects X25519-share mode, and
    anything else keeps empty-share mode on the strength of the first answer
  - if both baselines are refused (`handshake_failure` or `insufficient_security`), the address
    supports none of the groups or anchors, and the per-group probes are skipped
  - otherwise a well-formed answer (HRR, ServerHello, refusal) selects X25519-share mode, and
    anything else (including a TLS 1.0/1.1 ServerHello) makes the address unprobeable.

  A refusal of an empty `key_share` alone is not proof: some servers refuse an empty share but
  negotiate normally with a real one. Engine 2 runs in every case.

  The anchors are there for restricted probe sets. Without them, a PQ-only set (`-groups pq`)
  against a classical-only server would have its first baseline refused and fall into
  X25519-share mode, where groups Go doesn't implement can only be inconclusive. With them, the
  server answers the first baseline with an HRR for an anchor, empty-share mode is chosen, and
  each PQ group gets a conclusive result. The anchors are offered only in the baselines: they are
  not probed or reported per group, and each baseline records which ones it added, so a baseline
  reply naming an anchor isn't mistaken for support of a requested group.
- **Robustness:**
  - Some servers or middleboxes may mishandle an empty `key_share`. If so, fall back to sending a
    real X25519 share (generated with `crypto/ecdh`) alongside the groups under test.
  - Record which mode produced each result.

### 2. Full handshake (Go `crypto/tls`)

Complete a normal handshake with a browser-like offer: X25519MLKEM768 and X25519 key shares, then
the other groups Go supports. It records:

- the TLS version, cipher suite, negotiated group, and whether an HRR occurred
- for each certificate the server sends: subject, issuer, key algorithm and size or curve,
  signature algorithm, and validity dates; and, with `-san` (JSON only), its subject alternative
  names by type (DNS, IP, email, URI). These are optional because shared CDN and hosting
  certificates can list hundreds of names.
- the verified chain up to the root, using the system trust store or a given CA file, so that the
  root's key algorithm is known even though servers don't usually send the root
- keys whose algorithm Go's `crypto/x509` doesn't recognize (ML-DSA, SLH-DSA, composite
  signatures). Report these by object identifier (OID), read from the raw SubjectPublicKeyInfo,
  with a table mapping known OIDs to names.
- whether the chain looks like a TLS-intercepting proxy's: an issuer matching known inspection
  products, or a chain that verifies only against a locally added root. Such results show the
  proxy, not the server, so they must be flagged loudly.
- whether a PQ-sized ClientHello (over one packet) fails where a classical one succeeds. This is
  a known middlebox failure mode, and worth detecting.

Go ignores the order of `CurvePreferences`. It sends key shares for its top group
(X25519MLKEM768) and that group's ECDH fallback (X25519), the same offer as Chrome.

The server's TLS 1.3 signature scheme isn't available from Go. The leaf key mostly determines it.
If it's needed exactly, it would have to come from a TLS 1.2 probe or from OpenSSL.

## Groups to probe

Check every codepoint against the IANA TLS Supported Groups registry before relying on it.

| Group | Codepoint | Notes |
|---|---|---|
| secp256r1, secp384r1, secp521r1 | 23, 24, 25 | classical |
| x25519, x448 | 29, 30 | classical |
| ffdhe2048 … ffdhe8192 | 256–260 | classical, rarely used |
| MLKEM512, MLKEM768, MLKEM1024 | 512, 513, 514 | pure ML-KEM |
| SecP256r1MLKEM512 | 4585 | hybrid (draft) |
| MLKEM512X25519 | 4586 | hybrid (draft) |
| SecP256r1MLKEM768 | 4587 | hybrid |
| X25519MLKEM768 | 4588 | hybrid, the browser default |
| SecP384r1MLKEM1024 | 4589 | hybrid |
| curveSM2MLKEM768 | 4590 | hybrid (draft) |
| MLKEM1024X448 | 4591 | hybrid (draft) |
| X25519Kyber768Draft00 | 25497 (0x6399) | obsolete pre-standard hybrid; shows stale deployments |
| SecP256r1Kyber768Draft00 | 25498 (0x639A) | obsolete pre-standard hybrid |

Keep the table in one place in the code so it can be extended. Accept raw numeric codepoints on
the command line too.

## Interface sketch

```
tlsprobe [options] host[:port] ...
  -f file          read targets from a file (one per line; host[:port] [sni])
  -p port          default port (443)
  -sni name        server name, if different from the host
  -starttls proto  smtp first; then imap, pop3, xmpp
  -4 / -6          address family; default: probe each address the name resolves to
  -groups list     groups to probe (names, numbers, or the shorthands pq, hybrid,
                   classical); default: the table above
  -noenum          skip the preference-order probe
  -nochain         skip the full handshake
  -san             include certificates' subject alternative names (JSON only)
  -cafile file     trust anchors for chain verification
  -json / -csv     machine-readable output (default: human-readable)
  -c n             concurrency for multiple targets
  -timeout secs
```

Results are per address, not per name, because CDNs and load balancers can differ by address.

## Implementation notes

- Go 1.27 or later, standard library only if practical. The floor is 1.27 because that release adds
  ML-DSA signature schemes to `crypto/tls`, which engine 2 needs in order to be sent a PQ
  certificate (`CurveID` arrived in 1.25, and `HelloRetryRequest` and the SecP hybrids in 1.26). It
  only matters for building: the measurement host gets a static binary. Build with
  `CGO_ENABLED=0`, so that a single static binary can be cross-compiled for Linux
  (`GOOS=linux GOARCH=amd64`) and copied to a measurement host.
- Structure:
  - a `groups` package: the one table of groups, and parsing of `-groups`
  - a `dial` package: resolving targets, the TCP connection and the STARTTLS dialogue
  - a `probe` package: ClientHello encoding, and ServerHello/HRR/alert parsing
  - a `handshake` package: the full handshake and chain analysis
  - a `report` package: output formats
  - the command in `cmd/tlsprobe`
  - `internal/testserver`: loopback servers for the tests.
- Tests:
  - Unit tests for ClientHello encoding and reply parsing, using captured byte fixtures.
  - Integration tests against local servers: Go `tls.Server` with chosen group preferences, and
    `openssl s_server -groups ...` where available.
- The SMTP STARTTLS dialogue is adapted from the `dane` package's `DoSMTP`
  (github.com/shuque/dane, MIT licence), with attribution in the source. Nothing is taken from
  gotls, and `dane` is not imported.

## Measurement caveat

Results are only meaningful from a vantage point with no TLS-intercepting proxy in the path. A
proxy terminates the connection, so the tool would be measuring the proxy. The interception check
above exists to catch this, but the main safeguard is running the tool from an uninspected host.
