// Package dial parses target lines, resolves names and (in other files)
// makes connections to the servers being probed.
package dial

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Target is one server to probe.
type Target struct {
	Host string // as written, without brackets; may be an IP literal
	Port int
	// SNI is the server_name both engines send, normalized as crypto/tls
	// does (see ParseTarget); "" means send none.
	SNI string
	// VerifyName is the name the certificate is verified against: the SNI,
	// or an IP literal given as the SNI. "" means the probed address.
	VerifyName string
}

// String returns "host:port", with brackets around an IPv6 host.
func (t Target) String() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

// ParseTarget parses one target line: "host[:port] [sni]". Bracketed
// and bare IPv6 literals are accepted. The SNI is the explicit second
// field if present, else sniOverride if non-empty, else Host unless
// Host is an IP literal (then "").
//
// The SNI is then normalized the way crypto/tls normalizes ServerName, so
// that the raw probes and the crypto/tls handshakes put the same
// server_name on the wire: an IP literal (optionally bracketed, with an
// optional zone) sends no server_name, and is kept as VerifyName; a single
// trailing dot is removed. A name that is empty or still ends in a dot
// after that is an error.
func ParseTarget(s string, defaultPort int, sniOverride string) (Target, error) {
	fields := strings.Fields(s)
	switch {
	case len(fields) == 0:
		return Target{}, fmt.Errorf("empty target")
	case len(fields) > 2:
		return Target{}, fmt.Errorf("too many fields in %q (want host[:port] [sni])", s)
	}
	host, port, err := splitHostPort(fields[0], defaultPort)
	if err != nil {
		return Target{}, err
	}
	t := Target{Host: host, Port: port}
	var name string
	switch {
	case len(fields) == 2:
		name = fields[1]
	case sniOverride != "":
		name = sniOverride
	default:
		if _, err := netip.ParseAddr(host); err != nil {
			name = host
		}
	}
	if name != "" {
		if t.SNI, t.VerifyName, err = normalizeSNI(name); err != nil {
			return Target{}, err
		}
	}
	return t, nil
}

// normalizeSNI returns the server_name to send for name and the name to
// verify the certificate against. It follows crypto/tls's hostnameInSNI:
// an IP literal, with or without brackets or a zone, sends no server_name.
// crypto/tls strips every trailing dot; one is removed here and more are
// rejected, so the two engines can never disagree.
func normalizeSNI(name string) (sni, verify string, err error) {
	h := name
	if len(h) > 0 && h[0] == '[' && h[len(h)-1] == ']' {
		h = h[1 : len(h)-1]
	}
	if i := strings.LastIndex(h, "%"); i > 0 {
		h = h[:i]
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return "", a.String(), nil
	}
	sni = strings.TrimSuffix(name, ".")
	if sni == "" || strings.HasSuffix(sni, ".") {
		return "", "", fmt.Errorf("bad server name %q", name)
	}
	return sni, sni, nil
}

func splitHostPort(hp string, defaultPort int) (string, int, error) {
	// A bare IP literal (including unbracketed IPv6) has no port.
	if _, err := netip.ParseAddr(hp); err == nil {
		return hp, defaultPort, nil
	}
	host, portStr := hp, ""
	switch {
	case strings.HasPrefix(hp, "["):
		if strings.HasSuffix(hp, "]") {
			host = hp[1 : len(hp)-1]
		} else {
			h, p, err := net.SplitHostPort(hp)
			if err != nil {
				return "", 0, fmt.Errorf("bad target %q: %w", hp, err)
			}
			host, portStr = h, p
		}
	case strings.Contains(hp, ":"):
		h, p, err := net.SplitHostPort(hp)
		if err != nil {
			return "", 0, fmt.Errorf("bad target %q: %w", hp, err)
		}
		host, portStr = h, p
	}
	if host == "" {
		return "", 0, fmt.Errorf("bad target %q: empty host", hp)
	}
	port := defaultPort
	if portStr != "" {
		n, err := strconv.Atoi(portStr)
		if err != nil || n < 1 || n > 65535 {
			return "", 0, fmt.Errorf("bad target %q: invalid port %q", hp, portStr)
		}
		port = n
	}
	return host, port, nil
}

// ReadTargets reads one target per line. Blank lines and lines whose
// first non-space character is '#' are skipped. Errors are prefixed
// with the line number.
func ReadTargets(r io.Reader, defaultPort int, sniOverride string) ([]Target, error) {
	var targets []Target
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		t, err := ParseTarget(line, defaultPort, sniOverride)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		targets = append(targets, t)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return targets, nil
}

// Family restricts which address families Resolve returns.
type Family int

const (
	AnyFamily Family = iota
	IPv4Only
	IPv6Only
)

func (f Family) allows(a netip.Addr) bool {
	switch f {
	case IPv4Only:
		return a.Is4()
	case IPv6Only:
		return a.Is6()
	}
	return true
}

// Resolve returns the addresses of host, filtered by fam, with 4-in-6
// addresses unmapped and duplicates removed (resolver order kept). An
// IP literal returns itself. It is an error if no address remains.
func Resolve(ctx context.Context, host string, fam Family) ([]netip.Addr, error) {
	var raw []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		raw = []netip.Addr{a}
	} else {
		raw, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
	}
	seen := make(map[netip.Addr]bool)
	var out []netip.Addr
	for _, a := range raw {
		a = a.Unmap()
		if seen[a] || !fam.allows(a) {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no suitable addresses for %s", host)
	}
	return out, nil
}
