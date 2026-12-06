// Package report defines the per-address result record and the writers that
// render it as text, JSON Lines or CSV.
package report

import (
	"io"
	"time"

	"github.com/shuque/tlsprobe/handshake"
	"github.com/shuque/tlsprobe/probe"
)

// SchemaVersion is the version of the JSON record shape.
const SchemaVersion = 1

// AddressResult is everything learned about one (target, address) pair.
type AddressResult struct {
	SchemaVersion int               `json:"schema_version"`
	ToolVersion   string            `json:"tool_version"`
	Vantage       string            `json:"vantage"`
	Time          time.Time         `json:"time"`   // UTC
	Target        string            `json:"target"` // dial.Target.Host
	Port          int               `json:"port"`
	SNI           string            `json:"sni"`
	Address       string            `json:"address"`         // "" if resolution failed
	StartTLS      string            `json:"starttls"`        // "" or "smtp"
	Error         string            `json:"error,omitempty"` // resolution or connect error for the whole address
	Probe         *probe.Result     `json:"probe,omitempty"`
	Handshake     *handshake.Result `json:"handshake,omitempty"`
}

// Writer renders AddressResults. Writers are not safe for concurrent use:
// the caller serialises Write and Close calls. Write and Close return the
// first write error encountered. Close flushes buffered output; it does not
// close the underlying io.Writer.
type Writer interface {
	Write(AddressResult) error
	Close() error
}

// errWriter wraps an io.Writer and remembers the first error, so later
// writes become no-ops and callers can check once.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	if err != nil {
		e.err = err
	}
	return n, err
}
