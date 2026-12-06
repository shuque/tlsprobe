package probe

import (
	"crypto/tls"
	"errors"
	"fmt"

	"github.com/shuque/tlsprobe/groups"
)

// Method says how a result was obtained.
type Method string

const (
	MethodEmptyShare  Method = "empty-share"
	MethodX25519Share Method = "x25519-share"
	MethodHandshake   Method = "single-group-handshake"
)

// Outcome is the verdict for one group probe.
type Outcome string

const (
	Supported      Outcome = "supported"
	SupportedTLS12 Outcome = "supported-tls12"
	NotSupported   Outcome = "not-supported"
	TLS12Fallback  Outcome = "tls12-fallback"
	Inconclusive   Outcome = "inconclusive"
	Error          Outcome = "error"
)

// GroupResult is the result of probing one group. Detail always holds the
// raw observation.
type GroupResult struct {
	Group   groups.Group `json:"group"`
	Method  Method       `json:"method"`
	Outcome Outcome      `json:"outcome"`
	Detail  string       `json:"detail"`
}

const (
	alertHandshakeFailure     = 40
	alertInsufficientSecurity = 71
	idX25519                  = 29
)

func isRefusal(desc uint8) bool {
	return desc == alertHandshakeFailure || desc == alertInsufficientSecurity
}

// Classify turns a parsed reply to a raw hello probing g into an outcome.
// offered is the supported_groups list that was sent. The detail starts
// with the reply's raw summary.
func Classify(g groups.Group, method Method, offered []uint16, r Reply) (Outcome, string) {
	s := r.Summary()
	switch r.Kind {
	case ReplyHRR:
		if r.Group == g.ID {
			return Supported, s
		}
		return Error, s + ": HRR selected unexpected group"
	case ReplyServerHello13:
		if method == MethodX25519Share && r.Group == idX25519 && g.ID != idX25519 {
			return Inconclusive, s + ": server accepted the x25519 share; says nothing about " + g.Name
		}
		if method == MethodEmptyShare {
			return Error, s + ": ServerHello without a client key share"
		}
		return Error, s + ": unexpected ServerHello"
	case ReplyServerHello12:
		if !r.isTLS12() {
			if r.Version < 0x0303 {
				return Error, s + ": TLS 1.0/1.1 ServerHello, not TLS 1.2"
			}
			return Error, s + fmt.Sprintf(": ServerHello legacy_version 0x%04x without supported_versions", r.Version)
		}
		if r.HasCurve && r.Curve == g.ID && g.IsECDHE() {
			return SupportedTLS12, s
		}
		what := "no ServerKeyExchange"
		if r.HasCurve {
			what = "curve " + groups.Name(r.Curve)
			if !containsID(offered, r.Curve) {
				what += " (not offered)"
			}
		}
		d := s + ": TLS 1.2 with " + what
		if g.IsFFDHE() {
			d += "; TLS 1.2 ffdhe not tested (no DHE suites offered)"
		}
		return TLS12Fallback, d
	case ReplyAlert:
		if isRefusal(r.AlertDesc) {
			return NotSupported, s
		}
		return Error, s
	}
	return Error, s
}

func containsID(ids []uint16, id uint16) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

// ClassifyHandshake classifies a single-group crypto/tls handshake.
func ClassifyHandshake(g groups.Group, cs tls.ConnectionState, err error) (Outcome, string) {
	if err != nil {
		var ae tls.AlertError
		if errors.As(err, &ae) && isRefusal(uint8(ae)) {
			return NotSupported, err.Error()
		}
		return Error, err.Error()
	}
	d := fmt.Sprintf("handshake %s group=%s", tls.VersionName(cs.Version), groups.Name(uint16(cs.CurveID)))
	if cs.HelloRetryRequest {
		d += " hrr"
	}
	if uint16(cs.CurveID) != g.ID {
		return Error, d + ": negotiated group is not the one offered"
	}
	switch cs.Version {
	case tls.VersionTLS13:
		return Supported, d
	case tls.VersionTLS12:
		return SupportedTLS12, d
	}
	return Error, d + ": unexpected version"
}
