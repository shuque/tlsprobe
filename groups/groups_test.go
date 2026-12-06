package groups

import (
	"crypto/tls"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestTableCodepoints(t *testing.T) {
	want := map[string]uint16{
		"secp256r1": 23, "secp384r1": 24, "secp521r1": 25, "x25519": 29, "x448": 30,
		"ffdhe2048": 256, "ffdhe3072": 257, "ffdhe4096": 258, "ffdhe6144": 259, "ffdhe8192": 260,
		"MLKEM512": 512, "MLKEM768": 513, "MLKEM1024": 514,
		"SecP256r1MLKEM512": 4585, "MLKEM512X25519": 4586, "SecP256r1MLKEM768": 4587,
		"X25519MLKEM768": 4588, "SecP384r1MLKEM1024": 4589, "curveSM2MLKEM768": 4590,
		"MLKEM1024X448": 4591, "X25519Kyber768Draft00": 0x6399, "SecP256r1Kyber768Draft00": 0x639A,
	}
	all := All()
	if len(all) != len(want) {
		t.Fatalf("len(All()) = %d, want %d", len(all), len(want))
	}
	for _, g := range all {
		id, ok := want[g.Name]
		if !ok {
			t.Errorf("unexpected group %q", g.Name)
			continue
		}
		if g.ID != id {
			t.Errorf("%s: codepoint %d, want %d", g.Name, g.ID, id)
		}
	}
	// All returns a copy.
	all[0].Name = "changed"
	if All()[0].Name == "changed" {
		t.Error("All() exposes the internal table")
	}
}

func TestKindsAndFlags(t *testing.T) {
	kinds := map[uint16]Kind{
		23: Classical, 260: Classical, 512: PurePQ, 514: PurePQ,
		4585: Hybrid, 4588: Hybrid, 4591: Hybrid, 0x6399: Obsolete, 0x639A: Obsolete,
	}
	for id, k := range kinds {
		g, ok := ByID(id)
		if !ok || g.Kind != k {
			t.Errorf("ByID(%d) = %+v, %v; want kind %v", id, g, ok, k)
		}
	}
	for _, g := range All() {
		wantDraft := g.ID == 4585 || g.ID == 4586 || g.ID == 4590 || g.ID == 4591
		if g.Draft != wantDraft {
			t.Errorf("%s: Draft = %v", g.Name, g.Draft)
		}
		if g.IsFFDHE() != (g.ID >= 256 && g.ID <= 260) {
			t.Errorf("%s: IsFFDHE = %v", g.Name, g.IsFFDHE())
		}
		switch g.ID {
		case 23, 24, 25, 29, 30:
			if !g.IsECDHE() {
				t.Errorf("%s: IsECDHE = false", g.Name)
			}
		default:
			if g.IsECDHE() {
				t.Errorf("%s: IsECDHE = true", g.Name)
			}
		}
	}
	if _, ok := ByID(1); ok {
		t.Error("ByID(1) found a group")
	}
}

func TestGoImplementedMatchesCryptoTLS(t *testing.T) {
	var ids []int
	for _, g := range All() {
		known := !strings.HasPrefix(tls.CurveID(g.ID).String(), "CurveID(")
		if g.GoImplemented && !known {
			t.Errorf("%s marked GoImplemented but crypto/tls does not know it", g.Name)
		}
		if g.GoImplemented {
			ids = append(ids, int(g.ID))
		}
	}
	sort.Ints(ids)
	want := []int{23, 24, 25, 29, 514, 4587, 4588, 4589}
	if !reflect.DeepEqual(ids, want) {
		t.Errorf("GoImplemented IDs = %v, want %v", ids, want)
	}
}

func TestParse(t *testing.T) {
	ids := func(gs []Group) []uint16 {
		var out []uint16
		for _, g := range gs {
			out = append(out, g.ID)
		}
		return out
	}
	gs, err := Parse("x25519mlkem768, 23,0x0200")
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint16{4588, 23, 512}; !reflect.DeepEqual(ids(gs), want) {
		t.Errorf("got %v, want %v", ids(gs), want)
	}

	gs, err = Parse("0x1234")
	if err != nil {
		t.Fatal(err)
	}
	if want := (Group{Name: "0x1234", ID: 0x1234, Kind: Unknown}); len(gs) != 1 || gs[0] != want {
		t.Errorf("got %+v, want %+v", gs, want)
	}

	gs, err = Parse("x25519,X25519")
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint16{29}; !reflect.DeepEqual(ids(gs), want) {
		t.Errorf("got %v, want %v", ids(gs), want)
	}

	for _, tc := range []struct {
		list string
		want []uint16
	}{
		{"pq", []uint16{512, 513, 514, 4585, 4586, 4587, 4588, 4589, 4590, 4591, 0x6399, 0x639A}},
		{"Hybrid", []uint16{4585, 4586, 4587, 4588, 4589, 4590, 4591}},
		{"CLASSICAL", []uint16{23, 24, 25, 29, 30, 256, 257, 258, 259, 260}},
		{"MLKEM768,hybrid,X25519MLKEM768", []uint16{513, 4585, 4586, 4587, 4588, 4589, 4590, 4591}},
		{"hybrid,pq", []uint16{4585, 4586, 4587, 4588, 4589, 4590, 4591, 512, 513, 514, 0x6399, 0x639A}},
	} {
		gs, err := Parse(tc.list)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.list, err)
		}
		if !reflect.DeepEqual(ids(gs), tc.want) {
			t.Errorf("Parse(%q) = %v, want %v", tc.list, ids(gs), tc.want)
		}
	}
	gs, err = Parse("pq,classical")
	if err != nil || len(gs) != len(All()) {
		t.Errorf("pq,classical: %d groups (%v), want the whole table (%d)", len(gs), err, len(All()))
	}

	for _, bad := range []string{"", "nosuchgroup", "70000", "pq,"} {
		_, err := Parse(bad)
		if err == nil {
			t.Errorf("Parse(%q): no error", bad)
		} else if bad != "" && !strings.Contains(err.Error(), bad) {
			t.Errorf("Parse(%q) error %q does not name the item", bad, err)
		}
	}
}

func TestName(t *testing.T) {
	if got := Name(4588); got != "X25519MLKEM768" {
		t.Errorf("Name(4588) = %q", got)
	}
	if got := Name(0xabcd); got != "0xABCD" {
		t.Errorf("Name(0xabcd) = %q", got)
	}
}

func TestKindJSON(t *testing.T) {
	b, err := json.Marshal(Group{Name: "X25519MLKEM768", ID: 4588, Kind: Hybrid})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"kind":"hybrid"`) {
		t.Errorf("got %s", b)
	}
	if strings.Contains(string(b), "draft") {
		t.Errorf("draft should be omitted: %s", b)
	}
}
