package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shuque/tlsprobe/dial"
	"github.com/shuque/tlsprobe/groups"
	"github.com/shuque/tlsprobe/internal/testserver"
)

func runArgs(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func jsonLines(t *testing.T, s string) []map[string]any {
	t.Helper()
	var recs []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad JSON line %q: %v", line, err)
		}
		recs = append(recs, m)
	}
	return recs
}

// outcomes maps group name to outcome from a record's probe.groups.
func outcomes(t *testing.T, rec map[string]any) map[string]string {
	t.Helper()
	p, _ := rec["probe"].(map[string]any)
	gl, _ := p["groups"].([]any)
	m := make(map[string]string)
	for _, e := range gl {
		gr := e.(map[string]any)
		name := gr["group"].(map[string]any)["name"].(string)
		m[name] = gr["outcome"].(string)
	}
	return m
}

func hybridConfig(t testing.TB, ca *testserver.CA) *tls.Config {
	return &tls.Config{
		Certificates:     []tls.Certificate{ca.Leaf(t, "ecdsa-p256", "127.0.0.1")},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
}

func TestUsageErrors(t *testing.T) {
	cases := [][]string{
		{},
		{"-json", "-csv", "x"},
		{"-4", "-6", "x"},
		{"-starttls", "imap", "x"},
		{"-groups", "bogus", "x"},
		{"-c", "0", "x"},
		{"-timeout", "0", "x"},
		{"-p", "0", "x"},
		{"-p", "70000", "x"},
		{"-p", "-1", "x"},
		{"-cafile", "/nonexistent", "x"},
		{"-bogusflag", "x"},
		{"-f", "/nonexistent"},
		{"host:notaport"},
		{"-san", "x"},
		{"-san", "-csv", "x"},
		{"-san", "-json", "-nochain", "x"},
	}
	for _, args := range cases {
		code, out, errs := runArgs(t, args...)
		if code != 2 || errs == "" || out != "" {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q; want 2, empty, non-empty", args, code, out, errs)
		}
	}
}

func TestVersion(t *testing.T) {
	code, out, _ := runArgs(t, "-version")
	if code != 0 || out != "tlsprobe 0.1.0-dev\n" {
		t.Errorf("got %d, %q", code, out)
	}
}

func TestTargetFlagWiring(t *testing.T) {
	file := filepath.Join(t.TempDir(), "targets")
	os.WriteFile(file, []byte("# c\nc.example.net\nd.example.net:7 own.example.net\n"), 0o644)
	opt, code := parseArgs([]string{"-p", "8443", "-sni", "front.example.com", "-4", "-f", file,
		"a.example.net", "b.example.net:99"}, &bytes.Buffer{}, &bytes.Buffer{})
	if opt == nil {
		t.Fatalf("parseArgs failed with %d", code)
	}
	want := []dial.Target{
		{Host: "a.example.net", Port: 8443, SNI: "front.example.com", VerifyName: "front.example.com"},
		{Host: "b.example.net", Port: 99, SNI: "front.example.com", VerifyName: "front.example.com"},
		{Host: "c.example.net", Port: 8443, SNI: "front.example.com", VerifyName: "front.example.com"},
		{Host: "d.example.net", Port: 7, SNI: "own.example.net", VerifyName: "own.example.net"},
	}
	if len(opt.targets) != len(want) {
		t.Fatalf("targets = %v", opt.targets)
	}
	for i := range want {
		if opt.targets[i] != want[i] {
			t.Errorf("target %d = %+v, want %+v", i, opt.targets[i], want[i])
		}
	}
	if opt.family != dial.IPv4Only {
		t.Errorf("family = %v, want IPv4Only", opt.family)
	}
}

func TestEndToEndJSON(t *testing.T) {
	ca := testserver.NewCA(t)
	addr := testserver.StartTLS(t, hybridConfig(t, ca))
	code, out, errs := runArgs(t, "-json", "-cafile", ca.WritePEM(t),
		"-groups", "X25519MLKEM768,MLKEM512,x25519", "-timeout", "3", addr.String())
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	recs := jsonLines(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records: %s", len(recs), out)
	}
	rec := recs[0]
	if st := rec["probe"].(map[string]any)["status"]; st != "ok" {
		t.Errorf("probe status = %v", st)
	}
	oc := outcomes(t, rec)
	if oc["X25519MLKEM768"] != "supported" || oc["MLKEM512"] != "not-supported" || oc["x25519"] != "supported" {
		t.Errorf("outcomes = %v", oc)
	}
	hs := rec["handshake"].(map[string]any)
	if hs["negotiated_group"] != "X25519MLKEM768" {
		t.Errorf("negotiated_group = %v", hs["negotiated_group"])
	}
	if ve, _ := hs["verify_error"].(string); ve != "" {
		t.Errorf("verify_error = %q", ve)
	}
	if hs["verify_name"] != "127.0.0.1" {
		t.Errorf("verify_name = %v", hs["verify_name"])
	}
	if rec["sni"] != "" {
		t.Errorf("sni = %v, want empty", rec["sni"])
	}
	if rec["address"] != "127.0.0.1" {
		t.Errorf("address = %v", rec["address"])
	}
	if ts, _ := rec["time"].(string); !strings.HasSuffix(ts, "Z") {
		t.Errorf("time %q is not UTC", ts)
	}
}

func TestEndToEndSAN(t *testing.T) {
	ca := testserver.NewCA(t)
	addr := testserver.StartTLS(t, hybridConfig(t, ca))
	chainSAN := func(rec map[string]any, chain string) []any {
		hs, _ := rec["handshake"].(map[string]any)
		cl, _ := hs[chain].([]any)
		var out []any
		for _, c := range cl {
			out = append(out, c.(map[string]any)["san"])
		}
		return out
	}
	args := []string{"-json", "-cafile", ca.WritePEM(t), "-groups", "x25519", "-timeout", "3", addr.String()}

	code, out, errs := runArgs(t, args...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	if strings.Contains(out, `"san"`) {
		t.Errorf("san without -san: %s", out)
	}

	code, out, errs = runArgs(t, append([]string{"-san"}, args...)...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	rec := jsonLines(t, out)[0]
	for _, chain := range []string{"sent_chain", "verified_chain"} {
		sans := chainSAN(rec, chain)
		if len(sans) == 0 {
			t.Fatalf("%s: empty", chain)
		}
		leaf, _ := sans[0].(map[string]any)
		if ip, _ := leaf["ip"].([]any); len(ip) != 1 || ip[0] != "127.0.0.1" || leaf["dns"] != nil {
			t.Errorf("%s leaf san = %v", chain, sans[0])
		}
	}
	if v := chainSAN(rec, "verified_chain"); v[len(v)-1] != nil {
		t.Errorf("root has a san: %v", v[len(v)-1])
	}
}

func TestEndToEndSMTP(t *testing.T) {
	ca := testserver.NewCA(t)
	addr := testserver.StartSMTP(t, hybridConfig(t, ca), testserver.SMTPOptions{})
	code, out, errs := runArgs(t, "-starttls", "smtp", "-json", "-nochain",
		"-groups", "X25519MLKEM768", "-timeout", "3", addr.String())
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	recs := jsonLines(t, out)
	if len(recs) != 1 {
		t.Fatalf("got %d records: %s", len(recs), out)
	}
	if oc := outcomes(t, recs[0]); oc["X25519MLKEM768"] != "supported" {
		t.Errorf("outcomes = %v", oc)
	}
	if recs[0]["starttls"] != "smtp" {
		t.Errorf("starttls = %v", recs[0]["starttls"])
	}
	if _, ok := recs[0]["handshake"]; ok {
		t.Error("handshake present despite -nochain")
	}
}

func TestEndToEndCSVFile(t *testing.T) {
	ca := testserver.NewCA(t)
	a1 := testserver.StartTLS(t, hybridConfig(t, ca))
	a2 := testserver.StartTLS(t, hybridConfig(t, ca))
	file := filepath.Join(t.TempDir(), "targets")
	content := a1.String() + "\n# comment\n" + a2.String() + "\n"
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runArgs(t, "-csv", "-nochain", "-groups", "X25519MLKEM768", "-timeout", "3", "-f", file)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("got %d rows: %s", len(rows), out)
	}
	col := -1
	for i, h := range rows[0] {
		if h == "port" {
			col = i
		}
	}
	if col < 0 {
		t.Fatalf("no port column in %v", rows[0])
	}
	if rows[1][col] != strconv.Itoa(int(a1.Port())) || rows[2][col] != strconv.Itoa(int(a2.Port())) {
		t.Errorf("rows out of order: %v %v", rows[1], rows[2])
	}
}

func TestPQShorthandAgainstClassicalServer(t *testing.T) {
	// -groups pq against a server with only x25519: the anchor groups let
	// the baseline settle empty-share mode, every PQ group is conclusively
	// not-supported, and the anchors get no CSV columns.
	ca := testserver.NewCA(t)
	addr := testserver.StartTLS(t, &tls.Config{
		Certificates:     []tls.Certificate{ca.Leaf(t, "ecdsa-p256", "127.0.0.1")},
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	code, out, errs := runArgs(t, "-csv", "-nochain", "-groups", "pq", "-timeout", "3", addr.String())
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows: %s", len(rows), out)
	}
	pq, _ := groups.Parse("pq")
	cols := map[string]int{}
	for i, h := range rows[0] {
		cols[h] = i
	}
	for _, name := range []string{"x25519", "secp256r1", "secp384r1"} {
		if _, ok := cols[name]; ok {
			t.Errorf("anchor %s has a column: %v", name, rows[0])
		}
	}
	if m := rows[1][cols["mode"]]; m != "empty-share" {
		t.Errorf("mode = %q", m)
	}
	for _, g := range pq {
		i, ok := cols[g.Name]
		if !ok {
			t.Errorf("no column for %s", g.Name)
		} else if rows[1][i] != "not-supported" {
			t.Errorf("%s = %q", g.Name, rows[1][i])
		}
	}
}

func TestOrderPreservedUnderConcurrency(t *testing.T) {
	ca := testserver.NewCA(t)
	cfg := hybridConfig(t, ca)
	slow := testserver.StartRaw(t, func(c net.Conn) {
		time.Sleep(500 * time.Millisecond)
		tc := tls.Server(c, cfg)
		if tc.Handshake() == nil {
			tc.Close()
		}
	})
	args := []string{"-json", "-nochain", "-c", "6", "-groups", "x25519", "-timeout", "5", slow.String()}
	want := []string{slow.String()}
	for i := 0; i < 5; i++ {
		a := testserver.StartTLS(t, cfg)
		args = append(args, a.String())
		want = append(want, a.String())
	}
	code, out, errs := runArgs(t, args...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	recs := jsonLines(t, out)
	if len(recs) != len(want) {
		t.Fatalf("got %d records", len(recs))
	}
	for i, rec := range recs {
		got := net.JoinHostPort(rec["address"].(string), strconv.Itoa(int(rec["port"].(float64))))
		if got != want[i] {
			t.Errorf("record %d is %s, want %s", i, got, want[i])
		}
	}
}

func TestResolutionFailure(t *testing.T) {
	// "-4" with an IPv6 literal leaves no addresses: a resolution failure.
	code, out, _ := runArgs(t, "-json", "-4", "[::1]:9")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	recs := jsonLines(t, out)
	if len(recs) != 1 || recs[0]["error"] == nil || recs[0]["address"] != "" {
		t.Errorf("records = %v", recs)
	}
	if _, ok := recs[0]["probe"]; ok {
		t.Error("probe present on resolution failure")
	}
}

func TestPartialAddressFailure(t *testing.T) {
	addrs, err := dial.Resolve(context.Background(), "localhost", dial.AnyFamily)
	if err != nil {
		t.Skipf("cannot resolve localhost: %v", err)
	}
	has6, has4 := false, false
	for _, a := range addrs {
		has6 = has6 || a == netip.IPv6Loopback()
		has4 = has4 || a == netip.MustParseAddr("127.0.0.1")
	}
	if !has6 || !has4 {
		t.Skip("localhost lacks both 127.0.0.1 and ::1")
	}
	ca := testserver.NewCA(t)
	addr := testserver.StartTLS(t, hybridConfig(t, ca))
	code, out, errs := runArgs(t, "-json", "-nochain", "-groups", "x25519", "-timeout", "2",
		net.JoinHostPort("localhost", strconv.Itoa(int(addr.Port()))))
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	recs := jsonLines(t, out)
	if len(recs) != 2 {
		t.Fatalf("got %d records: %s", len(recs), out)
	}
	byAddr := map[string]map[string]any{}
	for _, r := range recs {
		byAddr[r["address"].(string)] = r
	}
	good, bad := byAddr["127.0.0.1"], byAddr["::1"]
	if good == nil || bad == nil {
		t.Fatalf("records for %v", byAddr)
	}
	if st := good["probe"].(map[string]any)["status"]; st != "ok" {
		t.Errorf("127.0.0.1 status = %v", st)
	}
	badp := bad["probe"].(map[string]any)
	if badp["status"] == "ok" {
		t.Errorf("::1 status is ok, want a failure: %v", badp)
	}
	if bad["error"] == nil && badp["baseline"] == nil {
		t.Error("::1 has no recorded error")
	}
}

func TestSameAddressProbesAreSerial(t *testing.T) {
	var cur, max atomic.Int32
	var mu sync.Mutex
	handle := func(c net.Conn) {
		n := cur.Add(1)
		mu.Lock()
		if n > max.Load() {
			max.Store(n)
		}
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		cur.Add(-1)
	}
	a1 := testserver.StartRaw(t, handle)
	a2 := testserver.StartRaw(t, handle)
	code, out, errs := runArgs(t, "-json", "-nochain", "-c", "2", "-groups", "x25519", "-timeout", "2",
		a1.String(), a2.String())
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	if n := len(jsonLines(t, out)); n != 2 {
		t.Fatalf("got %d records", n)
	}
	if m := max.Load(); m != 1 {
		t.Errorf("max concurrent connections to one address = %d, want 1", m)
	}
}

// sniServer runs a TLS server that records the server_name of every
// ClientHello it is sent (raw probes and crypto/tls handshakes alike), and
// counts connections.
func sniServer(t *testing.T, ca *testserver.CA) (netip.AddrPort, func() (names []string, conns int)) {
	var (
		mu    sync.Mutex
		names []string
		conns int
	)
	cfg := hybridConfig(t, ca)
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		names = append(names, h.ServerName)
		mu.Unlock()
		return nil, nil
	}
	addr := testserver.StartRaw(t, func(c net.Conn) {
		mu.Lock()
		conns++
		mu.Unlock()
		tc := tls.Server(c, cfg)
		if tc.Handshake() == nil {
			tc.Close()
		}
	})
	return addr, func() ([]string, int) {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), names...), conns
	}
}

func TestBothEnginesSendSameSNI(t *testing.T) {
	ca := testserver.NewCA(t)
	cases := []struct {
		field      string // the sni field of the -f line
		wantSNI    string // server_name every ClientHello must carry
		wantVerify string
	}{
		{"example.com.", "example.com", "example.com"},
		{"127.0.0.1", "", "127.0.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			addr, seen := sniServer(t, ca)
			file := filepath.Join(t.TempDir(), "targets")
			if err := os.WriteFile(file, []byte(addr.String()+" "+tc.field+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			code, out, errs := runArgs(t, "-json", "-groups", "x25519", "-timeout", "3", "-f", file)
			if code != 0 {
				t.Fatalf("exit %d, stderr %q", code, errs)
			}
			recs := jsonLines(t, out)
			if len(recs) != 1 {
				t.Fatalf("got %d records", len(recs))
			}
			rec := recs[0]
			if st := rec["probe"].(map[string]any)["status"]; st != "ok" {
				t.Errorf("probe status = %v", st)
			}
			if oc := outcomes(t, rec); oc["x25519"] != "supported" {
				t.Errorf("outcomes = %v", oc)
			}
			if rec["sni"] != tc.wantSNI {
				t.Errorf("record sni = %v, want %q", rec["sni"], tc.wantSNI)
			}
			if vn := rec["handshake"].(map[string]any)["verify_name"]; vn != tc.wantVerify {
				t.Errorf("verify_name = %v, want %q", vn, tc.wantVerify)
			}
			names, conns := seen()
			if len(names) != conns || conns < 3 {
				t.Errorf("server parsed %d hellos on %d connections: %q", len(names), conns, names)
			}
			for i, n := range names {
				if n != tc.wantSNI {
					t.Errorf("hello %d server_name = %q, want %q", i, n, tc.wantSNI)
				}
			}
		})
	}
}

// countingTLS runs a TLS server that counts its connections.
func countingTLS(t *testing.T, cfg *tls.Config, delay time.Duration) (netip.AddrPort, *atomic.Int32) {
	var n atomic.Int32
	addr := testserver.StartRaw(t, func(c net.Conn) {
		n.Add(1)
		time.Sleep(delay)
		tc := tls.Server(c, cfg)
		if tc.Handshake() == nil {
			tc.Close()
		}
	})
	return addr, &n
}

func TestInterruptWritesNoUnmeasuredRecords(t *testing.T) {
	ca := testserver.NewCA(t)
	cfg := hybridConfig(t, ca)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := testserver.StartTLS(t, cfg)
	// The second address cancels the run (as Ctrl-C would) on its first
	// connection and then holds the connection open.
	second := testserver.StartRaw(t, func(c net.Conn) {
		cancel()
		io.Copy(io.Discard, c)
	})
	third, thirdConns := countingTLS(t, cfg, 0)
	var out, errb bytes.Buffer
	code := runContext(ctx, []string{"-json", "-c", "1", "-groups", "x25519", "-timeout", "5",
		first.String(), second.String(), third.String()}, &out, &errb)
	if code != 130 {
		t.Errorf("exit %d, want 130; stderr %q", code, errb.String())
	}
	recs := jsonLines(t, out.String())
	if len(recs) != 1 {
		t.Fatalf("got %d records, want only the one measured before the interrupt: %s", len(recs), out.String())
	}
	if recs[0]["port"].(float64) != float64(first.Port()) {
		t.Errorf("record is for port %v, want %d", recs[0]["port"], first.Port())
	}
	if st := recs[0]["probe"].(map[string]any)["status"]; st != "ok" {
		t.Errorf("status = %v", st)
	}
	if n := thirdConns.Load(); n != 0 {
		t.Errorf("third address got %d connections after the interrupt", n)
	}
	if s := errb.String(); !strings.Contains(s, "interrupted") || !strings.Contains(s, "2 of 3 addresses not probed") {
		t.Errorf("stderr %q", s)
	}
}

type failWriter struct{ n atomic.Int32 }

func (f *failWriter) Write(p []byte) (int, error) {
	f.n.Add(1)
	return 0, errors.New("broken pipe")
}

func TestWriteErrorCancelsRemainingProbes(t *testing.T) {
	ca := testserver.NewCA(t)
	cfg := hybridConfig(t, ca)
	first := testserver.StartTLS(t, cfg)
	// Slow enough that the write of the first record fails while the
	// second address is still being probed.
	second, _ := countingTLS(t, cfg, 300*time.Millisecond)
	third, thirdConns := countingTLS(t, cfg, 0)
	var errb bytes.Buffer
	start := time.Now()
	code := runContext(context.Background(), []string{"-json", "-c", "1", "-groups", "x25519", "-timeout", "5",
		first.String(), second.String(), third.String()}, &failWriter{}, &errb)
	if code != 1 {
		t.Errorf("exit %d, want 1; stderr %q", code, errb.String())
	}
	if !strings.Contains(errb.String(), "broken pipe") {
		t.Errorf("stderr %q", errb.String())
	}
	if n := thirdConns.Load(); n != 0 {
		t.Errorf("third address got %d connections after the write error", n)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("took %v after the write error", el)
	}
}
