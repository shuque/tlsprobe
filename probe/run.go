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
	Method Method `json:"method"`
	Reply  string `json:"reply"` // Reply.Summary(), or "dial: ..." when no connection was made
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
	Groups []groups.Group // probe set; also the baseline offer
	Rand   io.Reader      // nil -> crypto/rand

	forceMode Method // tests only: skip the baseline and use this mode
}

// Run probes one address: it picks a mode with the baseline probes, then
// probes each group in cfg.Groups order.
func Run(ctx context.Context, cfg Config) Result {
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
		ids := make([]uint16, len(cfg.Groups))
		for i, g := range cfg.Groups {
			ids[i] = g.ID
		}
		// Baseline 1: the whole probe set, empty key_share.
		r1, o1 := rawProbe(ctx, cfg, rnd, ids, nil)
		res.Baseline = append(res.Baseline, Observation{MethodEmptyShare, o1})
		switch {
		case r1.Kind == ReplyHRR || r1.Kind == ReplyServerHello12:
			res.Status, res.Mode = StatusOK, MethodEmptyShare
		case r1.Kind == ReplyAlert && isRefusal(r1.AlertDesc):
			res.Status = StatusNoSupportedGroup
			return res
		default:
			// Baseline 2: add x25519 if absent and send a real share.
			ids2 := ids
			if !containsID(ids, idX25519) {
				ids2 = append(append([]uint16(nil), ids...), idX25519)
			}
			r2, o2 := rawProbe(ctx, cfg, rnd, ids2, share)
			res.Baseline = append(res.Baseline, Observation{MethodX25519Share, o2})
			if wellFormed(r2) {
				res.Status, res.Mode = StatusOK, MethodX25519Share
			} else {
				res.Status = StatusUnprobeable
				return res
			}
		}
	}

	for _, g := range cfg.Groups {
		res.Groups = append(res.Groups, probeGroup(ctx, cfg, rnd, share, res.Mode, g))
	}
	return res
}

// wellFormed reports whether a baseline-2 reply counts as a real TLS answer.
func wellFormed(r Reply) bool {
	switch r.Kind {
	case ReplyHRR, ReplyServerHello13, ReplyServerHello12:
		return true
	case ReplyAlert:
		return isRefusal(r.AlertDesc)
	}
	return false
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
		return o, d + "; " + Reply{Kind: ReplyAlert, AlertLevel: rec.level, AlertDesc: rec.desc}.Summary()
	}
	return ClassifyHandshake(g, tc.ConnectionState(), err)
}

// alertRecorder passes a connection's bytes through unchanged while
// parsing the server-to-client stream as TLS records. It notes the first
// plaintext alert (before any ChangeSpec or application data record).
type alertRecorder struct {
	net.Conn
	seen         bool
	level, desc  uint8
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
				a.level, a.desc, a.seen, a.done = a.alertBody[0], a.alertBody[1], true, true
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
