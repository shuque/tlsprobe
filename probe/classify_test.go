package probe

import (
	"crypto/tls"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/shuque/tlsprobe/groups"
)

func grp(t *testing.T, id uint16) groups.Group {
	t.Helper()
	g, ok := groups.ByID(id)
	if !ok {
		t.Fatalf("no group %d", id)
	}
	return g
}

func TestClassify(t *testing.T) {
	tests := []struct {
		name    string
		id      uint16
		method  Method
		offered []uint16
		reply   Reply
		want    Outcome
		detail  string
	}{
		{"hrr match", 4588, MethodEmptyShare, []uint16{4588}, Reply{Kind: ReplyHRR, Group: 4588}, Supported, "hrr group=X25519MLKEM768"},
		{"hrr other", 4590, MethodEmptyShare, []uint16{4590}, Reply{Kind: ReplyHRR, Group: 29}, Error, "unexpected group"},
		{"sh13 empty", 4588, MethodEmptyShare, []uint16{4588}, Reply{Kind: ReplyServerHello13, Group: 29}, Error, "without a client key share"},
		{"sh13 x25519 other group", 4590, MethodX25519Share, []uint16{4590, 29}, Reply{Kind: ReplyServerHello13, Group: 29}, Inconclusive, "serverhello-tls13"},
		{"sh13 x25519 odd group", 4590, MethodX25519Share, []uint16{4590, 29}, Reply{Kind: ReplyServerHello13, Group: 23}, Error, "serverhello-tls13"},
		{"sh12 same curve", 23, MethodEmptyShare, []uint16{23}, Reply{Kind: ReplyServerHello12, Version: 0x0303, HasCurve: true, Curve: 23}, SupportedTLS12, "curve=secp256r1"},
		{"sh12 other curve", 4588, MethodEmptyShare, []uint16{4588}, Reply{Kind: ReplyServerHello12, Version: 0x0303, HasCurve: true, Curve: 23}, TLS12Fallback, "secp256r1"},
		{"sh12 other curve not offered", 4588, MethodEmptyShare, []uint16{4588}, Reply{Kind: ReplyServerHello12, Version: 0x0303, HasCurve: true, Curve: 23}, TLS12Fallback, "not offered"},
		{"sh12 no curve", 4588, MethodEmptyShare, []uint16{4588}, Reply{Kind: ReplyServerHello12, Version: 0x0303}, TLS12Fallback, "no ServerKeyExchange"},
		{"sh12 ffdhe", 256, MethodEmptyShare, []uint16{256}, Reply{Kind: ReplyServerHello12, Version: 0x0303, HasCurve: true, Curve: 23}, TLS12Fallback, "ffdhe not tested"},
		{"alert 40", 4588, MethodEmptyShare, []uint16{4588}, Reply{Kind: ReplyAlert, AlertLevel: 2, AlertDesc: 40}, NotSupported, "handshake_failure(40)"},
		{"alert 71", 4588, MethodEmptyShare, []uint16{4588}, Reply{Kind: ReplyAlert, AlertLevel: 2, AlertDesc: 71}, NotSupported, "insufficient_security"},
		{"alert 47", 4588, MethodEmptyShare, []uint16{4588}, Reply{Kind: ReplyAlert, AlertLevel: 2, AlertDesc: 47}, Error, "illegal_parameter"},
		{"reply error", 4588, MethodEmptyShare, []uint16{4588}, Reply{Kind: ReplyError, Err: io.EOF}, Error, "EOF"},
		{"zero reply", 4588, MethodEmptyShare, []uint16{4588}, Reply{}, Error, "error"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, d := Classify(grp(t, tc.id), tc.method, tc.offered, tc.reply)
			if got != tc.want {
				t.Errorf("outcome = %s (%s), want %s", got, d, tc.want)
			}
			if !strings.HasPrefix(d, tc.reply.Summary()) {
				t.Errorf("detail %q does not start with summary %q", d, tc.reply.Summary())
			}
			if !strings.Contains(d, tc.detail) {
				t.Errorf("detail %q lacks %q", d, tc.detail)
			}
		})
	}
}

func TestClassifyHandshake(t *testing.T) {
	g := grp(t, 4588)
	if o, d := ClassifyHandshake(g, tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}, nil); o != Supported {
		t.Errorf("tls13 match = %s (%s)", o, d)
	}
	if o, d := ClassifyHandshake(grp(t, 23), tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.CurveP256}, nil); o != SupportedTLS12 {
		t.Errorf("tls12 match = %s (%s)", o, d)
	}
	if o, d := ClassifyHandshake(g, tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}, nil); o != Error {
		t.Errorf("mismatch = %s (%s)", o, d)
	}
	if o, d := ClassifyHandshake(g, tls.ConnectionState{}, tls.AlertError(40)); o != NotSupported {
		t.Errorf("alert 40 = %s (%s)", o, d)
	}
	if o, d := ClassifyHandshake(g, tls.ConnectionState{}, tls.AlertError(71)); o != NotSupported {
		t.Errorf("alert 71 = %s (%s)", o, d)
	}
	if o, d := ClassifyHandshake(g, tls.ConnectionState{}, tls.AlertError(47)); o != Error {
		t.Errorf("alert 47 = %s (%s)", o, d)
	}
	if o, d := ClassifyHandshake(g, tls.ConnectionState{}, io.EOF); o != Error || d != "EOF" {
		t.Errorf("EOF = %s (%s)", o, d)
	}
	if o, _ := ClassifyHandshake(g, tls.ConnectionState{}, errors.New("x")); o != Error {
		t.Errorf("generic error = %s", o)
	}
}
