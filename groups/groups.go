// Package groups holds the one table of TLS supported groups used by tlsprobe,
// and the parsing of group lists given on the command line.
package groups

import (
	"fmt"
	"strconv"
	"strings"
)

// Kind classifies a group.
type Kind int

const (
	Classical Kind = iota
	Hybrid
	PurePQ
	Obsolete
	Unknown
)

func (k Kind) String() string {
	switch k {
	case Classical:
		return "classical"
	case Hybrid:
		return "hybrid"
	case PurePQ:
		return "pure-pq"
	case Obsolete:
		return "obsolete"
	default:
		return "unknown"
	}
}

// MarshalText makes a Kind marshal as its String() in JSON.
func (k Kind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// Group is one entry of the TLS Supported Groups registry.
type Group struct {
	Name          string `json:"name"`
	ID            uint16 `json:"codepoint"`
	Kind          Kind   `json:"kind"`
	Draft         bool   `json:"draft,omitempty"`
	GoImplemented bool   `json:"-"` // crypto/tls in Go 1.27 can negotiate it
}

// IsFFDHE reports whether the group is a finite-field DH group.
func (g Group) IsFFDHE() bool { return g.ID >= 256 && g.ID <= 260 }

// IsECDHE reports whether the group is a classical elliptic-curve group.
func (g Group) IsECDHE() bool {
	switch g.ID {
	case 23, 24, 25, 29, 30:
		return true
	}
	return false
}

// table is checked against the IANA TLS Supported Groups registry (2026-12-06).
var table = []Group{
	{Name: "secp256r1", ID: 23, Kind: Classical, GoImplemented: true},
	{Name: "secp384r1", ID: 24, Kind: Classical, GoImplemented: true},
	{Name: "secp521r1", ID: 25, Kind: Classical, GoImplemented: true},
	{Name: "x25519", ID: 29, Kind: Classical, GoImplemented: true},
	{Name: "x448", ID: 30, Kind: Classical},
	{Name: "ffdhe2048", ID: 256, Kind: Classical},
	{Name: "ffdhe3072", ID: 257, Kind: Classical},
	{Name: "ffdhe4096", ID: 258, Kind: Classical},
	{Name: "ffdhe6144", ID: 259, Kind: Classical},
	{Name: "ffdhe8192", ID: 260, Kind: Classical},
	{Name: "MLKEM512", ID: 512, Kind: PurePQ},
	{Name: "MLKEM768", ID: 513, Kind: PurePQ},
	{Name: "MLKEM1024", ID: 514, Kind: PurePQ, GoImplemented: true},
	{Name: "SecP256r1MLKEM512", ID: 4585, Kind: Hybrid, Draft: true},
	{Name: "MLKEM512X25519", ID: 4586, Kind: Hybrid, Draft: true},
	{Name: "SecP256r1MLKEM768", ID: 4587, Kind: Hybrid, GoImplemented: true},
	{Name: "X25519MLKEM768", ID: 4588, Kind: Hybrid, GoImplemented: true},
	{Name: "SecP384r1MLKEM1024", ID: 4589, Kind: Hybrid, GoImplemented: true},
	{Name: "curveSM2MLKEM768", ID: 4590, Kind: Hybrid, Draft: true},
	{Name: "MLKEM1024X448", ID: 4591, Kind: Hybrid, Draft: true},
	{Name: "X25519Kyber768Draft00", ID: 0x6399, Kind: Obsolete},
	{Name: "SecP256r1Kyber768Draft00", ID: 0x639A, Kind: Obsolete},
}

// All returns a copy of the table, in table order.
func All() []Group {
	return append([]Group(nil), table...)
}

// ByID looks a group up by codepoint.
func ByID(id uint16) (Group, bool) {
	for _, g := range table {
		if g.ID == id {
			return g, true
		}
	}
	return Group{}, false
}

// Name returns the table name for id, or "0xNNNN" if it is not in the table.
func Name(id uint16) string {
	if g, ok := ByID(id); ok {
		return g.Name
	}
	return fmt.Sprintf("0x%04X", id)
}

// Shorthands name sets of table groups that Parse accepts as list items.
var shorthands = map[string]func(Group) bool{
	"pq":        func(g Group) bool { return g.Kind == PurePQ || g.Kind == Hybrid || g.Kind == Obsolete },
	"hybrid":    func(g Group) bool { return g.Kind == Hybrid },
	"classical": func(g Group) bool { return g.Kind == Classical },
}

// Parse parses a comma-separated list of group names (case-insensitive),
// numbers (decimal or 0x hex) and shorthands (case-insensitive): "pq" is
// every group that isn't classical (pure ML-KEM, hybrid and obsolete),
// "hybrid" is the hybrids that aren't obsolete, and "classical" is the
// classical groups, each in table order. Duplicates are dropped, keeping
// the first.
func Parse(list string) ([]Group, error) {
	var out []Group
	seen := make(map[uint16]bool)
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			if strings.TrimSpace(list) == "" {
				return nil, fmt.Errorf("empty group list")
			}
			return nil, fmt.Errorf("empty item in group list %q", list)
		}
		var items []Group
		if in, ok := shorthands[strings.ToLower(item)]; ok {
			for _, g := range table {
				if in(g) {
					items = append(items, g)
				}
			}
		} else {
			g, err := parseItem(item)
			if err != nil {
				return nil, err
			}
			items = []Group{g}
		}
		for _, g := range items {
			if !seen[g.ID] {
				seen[g.ID] = true
				out = append(out, g)
			}
		}
	}
	return out, nil
}

func parseItem(item string) (Group, error) {
	for _, g := range table {
		if strings.EqualFold(g.Name, item) {
			return g, nil
		}
	}
	digits, base := item, 10
	if len(item) > 2 && (item[:2] == "0x" || item[:2] == "0X") {
		digits, base = item[2:], 16
	}
	n, err := strconv.ParseUint(digits, base, 32)
	if err != nil {
		if ne, ok := err.(*strconv.NumError); ok && ne.Err == strconv.ErrRange {
			return Group{}, fmt.Errorf("group number %q out of range (max 65535)", item)
		}
		return Group{}, fmt.Errorf("unknown group %q", item)
	}
	if n > 0xFFFF {
		return Group{}, fmt.Errorf("group number %q out of range (max 65535)", item)
	}
	if g, ok := ByID(uint16(n)); ok {
		return g, nil
	}
	return Group{Name: Name(uint16(n)), ID: uint16(n), Kind: Unknown}, nil
}
