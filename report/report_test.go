package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/shuque/tlsprobe/groups"
	"github.com/shuque/tlsprobe/handshake"
	"github.com/shuque/tlsprobe/probe"
)

func mustGroup(t *testing.T, id uint16) groups.Group {
	t.Helper()
	g, ok := groups.ByID(id)
	if !ok {
		t.Fatalf("group %d not in table", id)
	}
	return g
}

func probed(t *testing.T) []groups.Group {
	return []groups.Group{mustGroup(t, 4588), mustGroup(t, 512)}
}

func fixture(t *testing.T) AddressResult {
	t0 := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	return AddressResult{
		SchemaVersion: SchemaVersion,
		ToolVersion:   "test",
		Vantage:       "host1",
		Time:          t0,
		Target:        "example.com",
		Port:          443,
		SNI:           "example.com",
		Address:       "192.0.2.1",
		Probe: &probe.Result{
			Status: probe.StatusOK,
			Mode:   probe.MethodEmptyShare,
			Baseline: []probe.Observation{
				{Method: probe.MethodEmptyShare, Reply: "HelloRetryRequest group=29"},
			},
			Groups: []probe.GroupResult{
				{Group: mustGroup(t, 4588), Method: probe.MethodEmptyShare, Outcome: probe.Supported, Detail: "HRR selected_group=4588"},
				{Group: mustGroup(t, 512), Method: probe.MethodX25519Share, Outcome: probe.Inconclusive, Detail: "ServerHello group=29"},
			},
		},
		Handshake: &handshake.Result{
			Version:     "TLS 1.3",
			CipherSuite: "TLS_AES_128_GCM_SHA256",
			Group:       "X25519MLKEM768",
			HRR:         new(bool),
			ALPN:        "h2",
			Sent: []handshake.CertInfo{
				{Subject: "CN=example.com", Issuer: "CN=Test CA", Key: "ECDSA-P256", SigAlg: "ECDSA-SHA384", NotAfter: t0.AddDate(1, 0, 0)},
			},
			Verified: []handshake.CertInfo{
				{Subject: "CN=example.com", Issuer: "CN=Test CA", Key: "ECDSA-P256", SigAlg: "ECDSA-SHA384", NotAfter: t0.AddDate(1, 0, 0)},
				{Subject: "CN=Test CA", Issuer: "CN=Test CA", Key: "ECDSA-P384", SigAlg: "ECDSA-SHA384", NotAfter: t0.AddDate(5, 0, 0)},
			},
			VerifyName: "example.com",
		},
	}
}

func errRecord() AddressResult {
	return AddressResult{
		SchemaVersion: SchemaVersion,
		Time:          time.Date(2026, 12, 6, 12, 0, 1, 0, time.UTC),
		Target:        "example.net",
		Port:          25,
		Error:         "lookup example.net: no such host",
	}
}

func TestJSONL(t *testing.T) {
	var buf bytes.Buffer
	w := NewJSONL(&buf)
	if err := w.Write(fixture(t)); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(errRecord()); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2", len(lines))
	}
	var recs []map[string]any
	for _, l := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("bad JSON %q: %v", l, err)
		}
		recs = append(recs, m)
	}
	if hrr, ok := recs[0]["handshake"].(map[string]any)["hrr"]; !ok || hrr != false {
		t.Errorf("hrr = %v (present %v), want false", hrr, ok)
	}
	if recs[0]["schema_version"] != float64(1) {
		t.Errorf("schema_version = %v", recs[0]["schema_version"])
	}
	g0 := recs[0]["probe"].(map[string]any)["groups"].([]any)[0].(map[string]any)["group"].(map[string]any)
	if g0["kind"] != "hybrid" {
		t.Errorf("kind = %v, want hybrid", g0["kind"])
	}
	re := regexp.MustCompile(`^[a-z0-9_]+$`)
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				if !re.MatchString(k) {
					t.Errorf("key %q is not snake_case", k)
				}
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	for _, r := range recs {
		walk(r)
	}
}

func TestJSONLNoHTMLEscape(t *testing.T) {
	var buf bytes.Buffer
	w := NewJSONL(&buf)
	r := errRecord()
	r.Error = "a<b&c>"
	if err := w.Write(r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "a<b&c>") {
		t.Errorf("HTML was escaped: %s", buf.String())
	}
}

func readCSV(t *testing.T, s string) [][]string {
	rows, err := csv.NewReader(strings.NewReader(s)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestCSV(t *testing.T) {
	var buf bytes.Buffer
	w := NewCSV(&buf, probed(t))
	if err := w.Write(fixture(t)); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(errRecord()); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	rows := readCSV(t, buf.String())
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want 3", len(rows))
	}
	want := append(append([]string(nil), csvFixedColumns...), "X25519MLKEM768", "MLKEM512")
	if strings.Join(rows[0], ",") != strings.Join(want, ",") {
		t.Fatalf("header = %v\nwant     %v", rows[0], want)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	r1, r2 := rows[1], rows[2]
	for _, row := range rows {
		if len(row) != len(want) {
			t.Fatalf("row has %d fields, want %d", len(row), len(want))
		}
	}
	checks := map[string]string{
		"time":             "2026-12-06T12:00:00Z",
		"mode":             "empty-share",
		"chain_keys":       "ECDSA-P256 > ECDSA-P384",
		"verified":         "true",
		"leaf_key":         "ECDSA-P256",
		"negotiated_group": "X25519MLKEM768",
		"X25519MLKEM768":   "supported",
		"MLKEM512":         "inconclusive",
	}
	for c, v := range checks {
		if r1[col[c]] != v {
			t.Errorf("row1 %s = %q, want %q", c, r1[col[c]], v)
		}
	}
	if r2[col["error"]] != errRecord().Error {
		t.Errorf("row2 error = %q", r2[col["error"]])
	}
	for _, c := range []string{"X25519MLKEM768", "MLKEM512", "mode", "verified", "tls_version", "chain_keys", "leaf_key"} {
		if r2[col[c]] != "" {
			t.Errorf("row2 %s = %q, want empty", c, r2[col[c]])
		}
	}
}

func TestCSVStatusAndSentChain(t *testing.T) {
	var buf bytes.Buffer
	w := NewCSV(&buf, probed(t))
	r := fixture(t)
	r.Probe.Status = probe.StatusNoSupportedGroup
	r.Probe.Mode = ""
	r.Probe.Groups = r.Probe.Groups[1:] // only MLKEM512: first column must stay empty
	r.Handshake.Verified = nil
	r.Handshake.VerifyError = "x509: unknown authority"
	if err := w.Write(r); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	rows := readCSV(t, buf.String())
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	row := rows[1]
	if row[col["mode"]] != "no-supported-group" {
		t.Errorf("mode = %q", row[col["mode"]])
	}
	if row[col["verified"]] != "false" {
		t.Errorf("verified = %q", row[col["verified"]])
	}
	if row[col["chain_keys"]] != "ECDSA-P256" {
		t.Errorf("chain_keys = %q", row[col["chain_keys"]])
	}
	if row[col["error"]] != "x509: unknown authority" {
		t.Errorf("error = %q", row[col["error"]])
	}
	if row[col["X25519MLKEM768"]] != "" || row[col["MLKEM512"]] != "inconclusive" {
		t.Errorf("group cells = %q, %q", row[col["X25519MLKEM768"]], row[col["MLKEM512"]])
	}
}

// failedHandshake is a record whose engine-2 handshake failed.
func failedHandshake(t *testing.T) AddressResult {
	r := fixture(t)
	r.Handshake = &handshake.Result{Error: "remote error: tls: handshake failure"}
	return r
}

func TestFailedHandshakeClaimsNothing(t *testing.T) {
	var buf bytes.Buffer
	w := NewCSV(&buf, probed(t))
	if err := w.Write(failedHandshake(t)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	rows := readCSV(t, buf.String())
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	row := rows[1]
	for _, c := range []string{"hrr", "verified", "tls_version", "chain_keys"} {
		if row[col[c]] != "" {
			t.Errorf("csv %s = %q, want empty for a failed handshake", c, row[col[c]])
		}
	}
	if row[col["error"]] != "remote error: tls: handshake failure" {
		t.Errorf("csv error = %q", row[col["error"]])
	}

	buf.Reset()
	j := NewJSONL(&buf)
	if err := j.Write(failedHandshake(t)); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	hs := m["handshake"].(map[string]any)
	if _, ok := hs["hrr"]; ok {
		t.Errorf("json hrr present for a failed handshake: %v", hs)
	}
	if m["schema_version"] != float64(1) {
		t.Errorf("schema_version = %v", m["schema_version"])
	}

	buf.Reset()
	tw := NewText(&buf)
	if err := tw.Write(failedHandshake(t)); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); strings.Contains(out, "hrr=") || !strings.Contains(out, "handshake error: remote error") {
		t.Errorf("text:\n%s", out)
	}
}

func TestCSVNoRows(t *testing.T) {
	var buf bytes.Buffer
	w := NewCSV(&buf, probed(t))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	rows := readCSV(t, buf.String())
	if len(rows) != 1 || rows[0][len(rows[0])-1] != "MLKEM512" {
		t.Errorf("rows = %v", rows)
	}
}

func TestText(t *testing.T) {
	var buf bytes.Buffer
	w := NewText(&buf)
	if err := w.Write(fixture(t)); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(fixture(t)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, s := range []string{"example.com", "192.0.2.1", "0x11EC", "supported", "Verified chain", "Sent chain", "ECDSA-P256", "2027-12-06"} {
		if !strings.Contains(out, s) {
			t.Errorf("output lacks %q:\n%s", s, out)
		}
	}
	if n := strings.Count(out, "Note: \"inconclusive\""); n != 1 {
		t.Errorf("inconclusive note appears %d times, want 1", n)
	}
}

func TestTextMethodColumn(t *testing.T) {
	var buf bytes.Buffer
	w := NewText(&buf)
	r := fixture(t)
	// Empty-share mode: the mode line says it all, no per-row method.
	if err := w.Write(r); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); strings.Contains(out, "single-group-handshake") || strings.Count(out, "x25519-share") != 0 {
		t.Errorf("method column in empty-share mode:\n%s", out)
	}
	buf.Reset()
	r.Probe.Mode = probe.MethodX25519Share
	r.Probe.Groups[0].Method = probe.MethodHandshake
	if err := w.Write(r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, s := range []string{"0x11EC  single-group-handshake  supported", "0x0200  x25519-share            inconclusive"} {
		if !strings.Contains(out, s) {
			t.Errorf("output lacks %q:\n%s", s, out)
		}
	}
}

func TestTextNonOKStatus(t *testing.T) {
	var buf bytes.Buffer
	w := NewText(&buf)
	r := fixture(t)
	r.Probe.Status = probe.StatusNoSupportedGroup
	r.Probe.Mode = ""
	if err := w.Write(r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "probe: no-supported-group") {
		t.Errorf("status not shown:\n%s", buf.String())
	}
}

func TestBaselineAnchors(t *testing.T) {
	r := fixture(t)
	r.Probe.Baseline[0].Added = []string{"secp256r1", "secp384r1"}
	var buf bytes.Buffer
	if err := NewText(&buf).Write(r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "baseline empty-share: HelloRetryRequest group=29  (anchors added: secp256r1,secp384r1)\n") {
		t.Errorf("anchors not shown:\n%s", buf.String())
	}
	buf.Reset()
	if err := NewJSONL(&buf).Write(r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"added":["secp256r1","secp384r1"]`) {
		t.Errorf("anchors not in JSON: %s", buf.String())
	}
	buf.Reset()
	if err := NewJSONL(&buf).Write(fixture(t)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), `"added"`) {
		t.Errorf("empty added not omitted: %s", buf.String())
	}
}

func TestTextErrorOnly(t *testing.T) {
	var buf bytes.Buffer
	w := NewText(&buf)
	if err := w.Write(errRecord()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, errRecord().Error) {
		t.Errorf("error missing:\n%s", out)
	}
	if strings.Contains(out, "Sent chain") {
		t.Errorf("unexpected chain:\n%s", out)
	}
}

func TestTextEscapesControlChars(t *testing.T) {
	var buf bytes.Buffer
	w := NewText(&buf)
	r := fixture(t)
	r.Handshake.Sent[0].Subject = "CN=\x1b[31mevil"
	r.Handshake.Verified[0].Issuer = "CN=\x07bell"
	r.Handshake.Error = "oops\x1b]0;title\x07"
	r.Probe.Baseline[0].Reply = "x\x1b[2Jy"
	r.Probe.Groups[0].Detail = "d\rE\xffF"
	r.Error = "e\x1b[0m"
	if err := w.Write(r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.ContainsRune(out, 0x1b) || strings.ContainsRune(out, 0x07) || strings.ContainsRune(out, '\r') {
		t.Errorf("raw control character in output:\n%q", out)
	}
	if !strings.Contains(out, `\x1b[31mevil`) {
		t.Errorf("escaped subject missing:\n%s", out)
	}
	if !strings.Contains(out, `\xff`) {
		t.Errorf("invalid byte not escaped:\n%s", out)
	}
}
