package dial

import (
	"context"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in, sni string
		want    Target
	}{
		{"example.com", "", Target{"example.com", 443, "example.com", "example.com"}},
		{"example.com:8443", "", Target{"example.com", 8443, "example.com", "example.com"}},
		{"example.com other.example.net", "", Target{"example.com", 443, "other.example.net", "other.example.net"}},
		{"192.0.2.1", "", Target{"192.0.2.1", 443, "", ""}},
		{"[2001:db8::1]:25", "", Target{"2001:db8::1", 25, "", ""}},
		{"2001:db8::1", "", Target{"2001:db8::1", 443, "", ""}},
		{"[2001:db8::1]", "", Target{"2001:db8::1", 443, "", ""}},
		{"192.0.2.1", "example.com", Target{"192.0.2.1", 443, "example.com", "example.com"}},
		{"example.com:443 a.example", "b.example", Target{"example.com", 443, "a.example", "a.example"}},
		{"example.com", "b.example", Target{"example.com", 443, "b.example", "b.example"}},
		// SNI normalization, as crypto/tls does it: one trailing dot is
		// removed; an IP literal sends no server_name but is verified.
		{"mx.example.com.", "", Target{"mx.example.com.", 443, "mx.example.com", "mx.example.com"}},
		{"mx.example.com.:25", "", Target{"mx.example.com.", 25, "mx.example.com", "mx.example.com"}},
		{"example.com sni.example.net.", "", Target{"example.com", 443, "sni.example.net", "sni.example.net"}},
		{"example.com", "front.example.net.", Target{"example.com", 443, "front.example.net", "front.example.net"}},
		{"example.com 192.0.2.7", "", Target{"example.com", 443, "", "192.0.2.7"}},
		{"example.com [2001:db8::7]", "", Target{"example.com", 443, "", "2001:db8::7"}},
		{"example.com 2001:db8::7", "", Target{"example.com", 443, "", "2001:db8::7"}},
		{"example.com fe80::1%eth0", "", Target{"example.com", 443, "", "fe80::1"}},
		{"example.com", "192.0.2.8", Target{"example.com", 443, "", "192.0.2.8"}},
		{"192.0.2.1", "192.0.2.8", Target{"192.0.2.1", 443, "", "192.0.2.8"}},
	}
	for _, c := range cases {
		got, err := ParseTarget(c.in, 443, c.sni)
		if err != nil {
			t.Errorf("ParseTarget(%q, sni %q): %v", c.in, c.sni, err)
			continue
		}
		if got != c.want {
			t.Errorf("ParseTarget(%q, sni %q) = %+v, want %+v", c.in, c.sni, got, c.want)
		}
	}
	for _, in := range []string{"example.com:0", "example.com:99999", "example.com:x", ":443", "a b c", "", "  ",
		"example.com..", "example.com .", "example.com a.example.."} {
		if got, err := ParseTarget(in, 443, ""); err == nil {
			t.Errorf("ParseTarget(%q) = %+v, want error", in, got)
		}
	}
	if got, err := ParseTarget("example.com", 443, "."); err == nil {
		t.Errorf("ParseTarget with -sni \".\" = %+v, want error", got)
	}
}

func TestTargetString(t *testing.T) {
	if got := (Target{Host: "example.com", Port: 443}).String(); got != "example.com:443" {
		t.Errorf("got %q", got)
	}
	if got := (Target{Host: "2001:db8::1", Port: 25}).String(); got != "[2001:db8::1]:25" {
		t.Errorf("got %q", got)
	}
}

func TestReadTargetsMessyFile(t *testing.T) {
	in := "# comment\r\n\r\n  example.com:443\tsni.example  \r\nexample.net\r\n   # indented comment\n"
	got, err := ReadTargets(strings.NewReader(in), 443, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []Target{
		{"example.com", 443, "sni.example", "sni.example"},
		{"example.net", 443, "example.net", "example.net"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestReadTargetsNormalizesSNI(t *testing.T) {
	in := "mx.example.com.:25\nexample.com 192.0.2.7\n"
	got, err := ReadTargets(strings.NewReader(in), 443, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []Target{
		{"mx.example.com.", 25, "mx.example.com", "mx.example.com"},
		{"example.com", 443, "", "192.0.2.7"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestReadTargetsLineNumberInError(t *testing.T) {
	_, err := ReadTargets(strings.NewReader("example.com\nexample.net:0\n"), 443, "")
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("err = %v, want it to contain \"line 2\"", err)
	}
}

func TestResolveLiteral(t *testing.T) {
	ctx := context.Background()
	got, err := Resolve(ctx, "192.0.2.1", AnyFamily)
	if err != nil || !reflect.DeepEqual(got, []netip.Addr{netip.MustParseAddr("192.0.2.1")}) {
		t.Errorf("got %v, %v", got, err)
	}
	if got, err := Resolve(ctx, "192.0.2.1", IPv6Only); err == nil {
		t.Errorf("IPv6Only on IPv4 literal = %v, want error", got)
	}
	got, err = Resolve(ctx, "::ffff:192.0.2.1", IPv4Only)
	if err != nil || !reflect.DeepEqual(got, []netip.Addr{netip.MustParseAddr("192.0.2.1")}) {
		t.Errorf("4-in-6: got %v, %v", got, err)
	}
}

func TestResolveLocalhost(t *testing.T) {
	got, err := Resolve(context.Background(), "localhost", IPv4Only)
	if err != nil {
		t.Fatal(err)
	}
	want := netip.MustParseAddr("127.0.0.1")
	for _, a := range got {
		if a == want {
			return
		}
	}
	t.Errorf("got %v, want it to contain %v", got, want)
}
