package probe

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"

	"github.com/shuque/tlsprobe/groups"
)

// Observation is one baseline probe: how it was made and what came back.
type Observation struct {
	Method Method   `json:"method"`
	Reply  string   `json:"reply"`           // Reply.Summary(), or "dial: ..." when no connection was made
	Added  []string `json:"added,omitempty"` // anchor groups offered besides the probe set
}

// Status is the verdict on an address as a whole.
type Status string

const (
	StatusOK               Status = "ok"
	StatusNoSupportedGroup Status = "no-supported-group"
	StatusUnprobeable      Status = "unprobeable"
)

// Result is the outcome of probing one address.
type Result struct {
	Status   Status        `json:"status"`
	Mode     Method        `json:"mode,omitempty"` // empty unless StatusOK
	Baseline []Observation `json:"baseline"`       // 1 or 2 entries, in order tried
	Groups   []GroupResult `json:"groups,omitempty"`
}

// Config configures Run.
type Config struct {
	Dial   func(ctx context.Context) (net.Conn, error) // fresh connection per probe
	SNI    string
	ALPN   []string
	Groups []groups.Group // probe set; the baselines offer it plus the anchor groups
	Rand   io.Reader      // nil -> crypto/rand

	forceMode Method // tests only: skip the baseline and use this mode
}

// Run probes one address: it picks a mode with the baseline probes, then
// probes each group in cfg.Groups order.
//
// If ctx is cancelled, Run stops before the next probe. A probe that was
// cut short by the cancellation is dropped, not recorded as an error, so
// Groups holds only the probes that finished; if the mode was not yet
// decided, the result is the zero Result. Callers should check ctx.Err()
// and treat such a result as incomplete.
func Run(ctx context.Context, cfg Config) Result {
	if ctx.Err() != nil {
		return Result{}
	}
	rnd := cfg.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	// Go 1.26+ ignores the reader for X25519 keys; it is passed for form.
	priv, err := ecdh.X25519().GenerateKey(rnd)
	if err != nil {
		return Result{Status: StatusUnprobeable, Baseline: []Observation{{Method: MethodX25519Share, Reply: "x25519 key generation: " + err.Error()}}}
	}
	share := []KeyShare{{Group: idX25519, Data: priv.PublicKey().Bytes()}}

	var res Result
	if cfg.forceMode != "" {
		res.Status, res.Mode = StatusOK, cfg.forceMode
	} else {
		var ok bool
		if res, ok = selectMode(ctx, cfg, rnd, share); !ok {
			return Result{}
		}
		if res.Status != StatusOK {
			return res
		}
	}

	for _, g := range cfg.Groups {
		if ctx.Err() != nil {
			break
		}
		gr := probeGroup(ctx, cfg, rnd, share, res.Mode, g)
		if ctx.Err() != nil {
			break // cut short: the outcome would be the tool's own doing
		}
		res.Groups = append(res.Groups, gr)
	}
	return res
}

// anchorIDs are the classical groups the baselines offer besides the probe
// set, so that a probe set the server shares nothing with (say, only PQ
// groups against a classical server) still gets an answer that settles the
// mode. In order: x25519 (which baseline 2 needs for its share), secp256r1,
// secp384r1. They are not probed or reported per group.
var anchorIDs = []uint16{idX25519, 23, 24}

// selectMode runs the baseline probes and decides the address's status
// and mode. Both baselines offer the probe set plus any anchor groups it
// lacks:
//
//   - Baseline 1 sends an empty key_share. An HRR, or a TLS 1.2
//     ServerHello without the downgrade sentinel, selects empty-share
//     mode. Anything else, including a handshake_failure or
//     insufficient_security refusal and a TLS 1.2 ServerHello with the
//     sentinel, goes on to baseline 2.
//   - Baseline 2 makes the same offer with a real X25519 share.
//   - After a TLS 1.2-with-sentinel baseline 1: a TLS 1.3 answer (HRR or
//     ServerHello) selects x25519-share mode; anything else keeps
//     empty-share mode, on the strength of baseline 1's TLS 1.2 answer.
//   - After a refusal in baseline 1: a refusal in baseline 2 too means no
//     supported group, neither in the probe set nor among the anchors; any
//     other well-formed answer selects x25519-share mode; anything else is
//     unprobeable.
//   - After any other baseline 1: a well-formed baseline 2 (HRR,
//     ServerHello, refusal) selects x25519-share mode; anything else is
//     unprobeable.
//
// It returns ok=false if ctx was cancelled before the decision was made.
func selectMode(ctx context.Context, cfg Config, rnd io.Reader, share []KeyShare) (res Result, ok bool) {
	ids := make([]uint16, 0, len(cfg.Groups)+len(anchorIDs))
	for _, g := range cfg.Groups {
		ids = append(ids, g.ID)
	}
	var added []string
	for _, id := range anchorIDs {
		if !containsID(ids, id) {
			ids = append(ids, id)
			added = append(added, groups.Name(id))
		}
	}
	r1, o1 := rawProbe(ctx, cfg, rnd, ids, nil)
	if ctx.Err() != nil {
		return Result{}, false
	}
	res.Baseline = append(res.Baseline, Observation{MethodEmptyShare, o1, added})
	if r1.Kind == ReplyHRR || (r1.isTLS12() && !r1.Downgrade) {
		res.Status, res.Mode = StatusOK, MethodEmptyShare
		return res, true
	}

	r2, o2 := rawProbe(ctx, cfg, rnd, ids, share)
	if ctx.Err() != nil {
		return Result{}, false
	}
	res.Baseline = append(res.Baseline, Observation{MethodX25519Share, o2, added})
	switch {
	case r1.isTLS12(): // with the downgrade sentinel
		res.Status, res.Mode = StatusOK, MethodEmptyShare
		if r2.Kind == ReplyHRR || r2.Kind == ReplyServerHello13 {
			res.Mode = MethodX25519Share
		}
	case r1.isRefusal() && r2.isRefusal():
		res.Status = StatusNoSupportedGroup
	case wellFormed(r2):
		res.Status, res.Mode = StatusOK, MethodX25519Share
	default:
		res.Status = StatusUnprobeable
	}
	return res, true
}

// wellFormed reports whether a baseline-2 reply counts as a real TLS answer.
func wellFormed(r Reply) bool {
	switch r.Kind {
	case ReplyHRR, ReplyServerHello13:
		return true
	case ReplyServerHello12:
		return r.isTLS12() // not a TLS 1.0 or 1.1 answer
	}
	return r.isRefusal()
}

// rawProbe sends one hello on a fresh connection and reads the reply. The
// string is the observation to record.
func rawProbe(ctx context.Context, cfg Config, rnd io.Reader, offered []uint16, shares []KeyShare) (Reply, string) {
	conn, err := cfg.Dial(ctx)
	if err != nil {
		return Reply{Kind: ReplyError, Err: err}, "dial: " + err.Error()
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	hello, err := BuildClientHello(HelloParams{SNI: cfg.SNI, Groups: offered, KeyShares: shares, ALPN: cfg.ALPN, Rand: rnd})
	if err != nil {
		r := Reply{Kind: ReplyError, Err: err}
		return r, r.Summary()
	}
	if _, err := conn.Write(hello); err != nil {
		r := Reply{Kind: ReplyError, Err: fmt.Errorf("writing ClientHello: %w", err)}
		return r, r.Summary()
	}
	r := ReadReply(conn)
	return r, r.Summary()
}

func probeGroup(ctx context.Context, cfg Config, rnd io.Reader, share []KeyShare, mode Method, g groups.Group) GroupResult {
	gr := GroupResult{Group: g, Method: mode}
	switch {
	case mode == MethodX25519Share && g.GoImplemented:
		gr.Method = MethodHandshake
		gr.Outcome, gr.Detail = handshakeProbe(ctx, cfg, g)
	case mode == MethodX25519Share:
		offered := []uint16{g.ID}
		if g.ID != idX25519 {
			offered = append(offered, idX25519)
		}
		r, obs := rawProbe(ctx, cfg, rnd, offered, share)
		if r.Kind == ReplyError {
			gr.Outcome, gr.Detail = Error, obs
		} else {
			gr.Outcome, gr.Detail = Classify(g, mode, offered, r)
		}
	default:
		offered := []uint16{g.ID}
		r, obs := rawProbe(ctx, cfg, rnd, offered, nil)
		if r.Kind == ReplyError {
			gr.Outcome, gr.Detail = Error, obs
		} else {
			gr.Outcome, gr.Detail = Classify(g, mode, offered, r)
		}
	}
	return gr
}

func handshakeProbe(ctx context.Context, cfg Config, g groups.Group) (Outcome, string) {
	conn, err := cfg.Dial(ctx)
	if err != nil {
		return Error, "dial: " + err.Error()
	}
	defer conn.Close()
	rec := &alertRecorder{Conn: conn}
	tc := tls.Client(rec, &tls.Config{
		CurvePreferences:   []tls.CurveID{tls.CurveID(g.ID)},
		InsecureSkipVerify: true,
		ServerName:         cfg.SNI,
		NextProtos:         cfg.ALPN,
	})
	err = tc.HandshakeContext(ctx)
	if err != nil && rec.seen {
		// crypto/tls hides a received alert's number behind an unexported
		// type; attach the wire value as a tls.AlertError. %.0w adds the
		// error to the chain without changing the message.
		err = fmt.Errorf("%w%.0w", err, tls.AlertError(rec.desc))
		o, d := ClassifyHandshake(g, tc.ConnectionState(), err)
		return o, d + "; " + Reply{Kind: ReplyAlert, AlertLevel: rec.level, AlertDesc: rec.desc, Warnings: rec.warnings}.Summary()
	}
	o, d := ClassifyHandshake(g, tc.ConnectionState(), err)
	if len(rec.warnings) > 0 {
		d += ";" + warningsSummary(rec.warnings)
	}
	return o, d
}

// maxRecordedWarnings bounds alertRecorder.warnings. crypto/tls itself
// gives up after a few useless records.
const maxRecordedWarnings = 16

// alertRecorder passes a connection's bytes through unchanged while
// parsing the server-to-client stream as TLS records. Like ReadReply (and
// crypto/tls before the ServerHello), it skips warning alerts other than
// close_notify and user_canceled, noting their descriptions, and records
// the first other plaintext alert (before any ChangeCipherSpec or
// application data record).
type alertRecorder struct {
	net.Conn
	seen         bool
	level, desc  uint8
	warnings     []uint8 // warning alerts skipped, in order
	done         bool
	hdr          [5]byte
	hdrN         int
	skip         int // body bytes left in the current record
	alertBody    []byte
	collectAlert bool
}

func (a *alertRecorder) Read(p []byte) (int, error) {
	n, err := a.Conn.Read(p)
	a.feed(p[:n])
	return n, err
}

func (a *alertRecorder) feed(b []byte) {
	for len(b) > 0 && !a.done {
		if a.skip > 0 {
			k := min(a.skip, len(b))
			if a.collectAlert {
				a.alertBody = append(a.alertBody, b[:k]...)
			}
			a.skip -= k
			b = b[k:]
			if a.skip == 0 && a.collectAlert {
				level, desc := a.alertBody[0], a.alertBody[1]
				a.collectAlert, a.alertBody = false, a.alertBody[:0]
				if isSkippedWarning(level, desc) {
					if len(a.warnings) < maxRecordedWarnings {
						a.warnings = append(a.warnings, desc)
					}
				} else {
					a.level, a.desc, a.seen, a.done = level, desc, true, true
				}
			}
			continue
		}
		k := min(5-a.hdrN, len(b))
		copy(a.hdr[a.hdrN:], b[:k])
		a.hdrN += k
		b = b[k:]
		if a.hdrN < 5 {
			continue
		}
		a.hdrN = 0
		typ, length := a.hdr[0], int(a.hdr[3])<<8|int(a.hdr[4])
		switch {
		case a.hdr[1] != 3 || (typ != 21 && typ != 22):
			a.done = true // ChangeCipherSpec, application data, or not TLS
		case typ == 21 && length == 2:
			a.collectAlert, a.skip = true, 2
		default:
			a.skip = length
		}
	}
}
