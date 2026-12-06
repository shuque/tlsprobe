package report

import (
	"encoding/csv"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/shuque/tlsprobe/groups"
	"github.com/shuque/tlsprobe/probe"
)

var csvFixedColumns = []string{
	"time", "vantage", "target", "port", "sni", "address", "starttls", "mode",
	"tls_version", "cipher", "negotiated_group", "hrr", "alpn",
	"leaf_key", "leaf_sig", "chain_keys", "verified", "error",
}

type csvWriter struct {
	cw      *csv.Writer
	probed  []groups.Group
	started bool
	err     error
}

// NewCSV returns a Writer that writes one row per record. After the fixed
// columns come one column per probed group, headed with the group's name.
// The header is written on the first Write, or on Close if there was none.
func NewCSV(w io.Writer, probed []groups.Group) Writer {
	return &csvWriter{cw: csv.NewWriter(w), probed: probed}
}

func (c *csvWriter) header() {
	if c.started {
		return
	}
	c.started = true
	h := append([]string(nil), csvFixedColumns...)
	for _, g := range c.probed {
		h = append(h, g.Name)
	}
	c.put(h)
}

func (c *csvWriter) put(row []string) {
	if c.err == nil {
		c.err = c.cw.Write(row)
	}
}

func (c *csvWriter) Write(r AddressResult) error {
	c.header()
	c.put(c.row(r))
	return c.err
}

func (c *csvWriter) Close() error {
	c.header()
	c.cw.Flush()
	if c.err == nil {
		c.err = c.cw.Error()
	}
	return c.err
}

func (c *csvWriter) row(r AddressResult) []string {
	var mode string
	if r.Probe != nil {
		mode = string(r.Probe.Mode)
		if r.Probe.Status != probe.StatusOK {
			mode = string(r.Probe.Status)
		}
	}
	errStr := r.Error
	// Handshake-derived columns stay empty when no handshake ran (-nochain).
	var version, cipher, group, hrr, alpn, leafKey, leafSig, chainKeys, verified string
	if h := r.Handshake; h != nil {
		version, cipher, group, alpn = h.Version, h.CipherSuite, h.Group, h.ALPN
		if h.HRR != nil {
			hrr = strconv.FormatBool(*h.HRR)
		}
		// chain_keys is the verified chain (leaf to root) when verification
		// succeeded, and the sent chain otherwise.
		chain := h.Verified
		if len(chain) == 0 {
			chain = h.Sent
		}
		if len(chain) > 0 {
			leafKey, leafSig = chain[0].Key, chain[0].SigAlg
		}
		keys := make([]string, len(chain))
		for i, ci := range chain {
			keys[i] = ci.Key
		}
		chainKeys = strings.Join(keys, " > ")
		// "false" only because a handshake completed and nothing verified.
		// With no handshake (-nochain), or a failed one, hrr and verified
		// stay empty, since "false" would overstate: nothing was observed.
		if h.Error == "" {
			verified = strconv.FormatBool(len(h.Verified) > 0)
		}
		if errStr == "" {
			errStr = h.Error
		}
		if errStr == "" {
			errStr = h.VerifyError
		}
	}
	row := []string{
		r.Time.UTC().Format(time.RFC3339), r.Vantage, r.Target, strconv.Itoa(r.Port),
		r.SNI, r.Address, r.StartTLS, mode,
		version, cipher, group, hrr, alpn,
		leafKey, leafSig, chainKeys, verified, errStr,
	}
	for _, g := range c.probed {
		row = append(row, c.outcome(r, g))
	}
	return row
}

// outcome finds the outcome recorded for g, or "" if there is none.
func (c *csvWriter) outcome(r AddressResult, g groups.Group) string {
	if r.Probe == nil {
		return ""
	}
	for _, gr := range r.Probe.Groups {
		if gr.Group.ID == g.ID {
			return string(gr.Outcome)
		}
	}
	return ""
}
