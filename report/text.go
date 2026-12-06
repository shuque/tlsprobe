package report

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"unicode"
	"unicode/utf8"

	"github.com/shuque/tlsprobe/handshake"
	"github.com/shuque/tlsprobe/probe"
)

const inconclusiveNote = `Note: "inconclusive" means the server answered the X25519 key share the client sent, which says nothing about the probed group.`

type textWriter struct {
	w        errWriter
	noteDone bool
}

// NewText returns a Writer that writes one human-readable block per record.
func NewText(w io.Writer) Writer {
	return &textWriter{w: errWriter{w: w}}
}

func (t *textWriter) Close() error { return t.w.err }

// esc makes a server-controlled string safe to print: every non-printable
// rune (control characters, ESC, invalid UTF-8) is written as a Go-style
// escape, so a hostile certificate or reply cannot inject terminal sequences.
func esc(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == ' ' || unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			q := strconv.QuoteRune(r)
			b.WriteString(q[1 : len(q)-1])
		}
		i += size
	}
	return b.String()
}

func (t *textWriter) Write(r AddressResult) error {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	p("== %s port %d  sni=%s  address=%s  starttls=%s\n",
		esc(r.Target), r.Port, quoteEmpty(esc(r.SNI)), quoteEmpty(esc(r.Address)), quoteEmpty(esc(r.StartTLS)))
	if r.Vantage != "" || r.ToolVersion != "" {
		p("   %s from %s, tlsprobe %s\n", r.Time.UTC().Format("2006-01-02 15:04:05Z"), esc(r.Vantage), esc(r.ToolVersion))
	}
	if r.Error != "" {
		p("error: %s\n", esc(r.Error))
	}
	if r.Probe != nil {
		t.writeProbe(&b, r.Probe)
	}
	if r.Handshake != nil {
		writeHandshake(&b, r.Handshake)
	}
	b.WriteString("\n")
	_, err := t.w.Write([]byte(b.String()))
	return err
}

func quoteEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (t *textWriter) writeProbe(b *strings.Builder, pr *probe.Result) {
	if pr.Status != probe.StatusOK {
		fmt.Fprintf(b, "probe: %s\n", esc(string(pr.Status)))
	} else {
		fmt.Fprintf(b, "probe mode: %s\n", esc(string(pr.Mode)))
	}
	for _, o := range pr.Baseline {
		fmt.Fprintf(b, "  baseline %s: %s", esc(string(o.Method)), esc(o.Reply))
		if len(o.Added) > 0 {
			fmt.Fprintf(b, "  (anchors added: %s)", strings.Join(o.Added, ","))
		}
		b.WriteString("\n")
	}
	if len(pr.Groups) == 0 {
		return
	}
	tw := tabwriter.NewWriter(b, 0, 4, 2, ' ', 0)
	inconclusive := false
	// In empty-share mode every group is probed the same way, which the
	// mode line says. Otherwise (x25519-share mode) the method varies by
	// group, so each row shows it.
	showMethod := pr.Mode != probe.MethodEmptyShare
	for _, g := range pr.Groups {
		if g.Outcome == probe.Inconclusive {
			inconclusive = true
		}
		method := ""
		if showMethod {
			method = esc(string(g.Method)) + "\t"
		}
		fmt.Fprintf(tw, "  %s\t0x%04X\t%s%s\t%s\n",
			esc(g.Group.Name), g.Group.ID, method, esc(string(g.Outcome)), esc(g.Detail))
	}
	tw.Flush()
	if inconclusive && !t.noteDone {
		t.noteDone = true
		b.WriteString(inconclusiveNote + "\n")
	}
}

func writeHandshake(b *strings.Builder, h *handshake.Result) {
	if h.Error != "" {
		fmt.Fprintf(b, "handshake error: %s\n", esc(h.Error))
	}
	if h.Version != "" || h.CipherSuite != "" || h.Group != "" {
		hrr := "-"
		if h.HRR != nil {
			hrr = strconv.FormatBool(*h.HRR)
		}
		fmt.Fprintf(b, "handshake: %s  %s  group=%s  hrr=%s  alpn=%s\n",
			esc(h.Version), esc(h.CipherSuite), quoteEmpty(esc(h.Group)), hrr, quoteEmpty(esc(h.ALPN)))
	}
	writeChain(b, "Sent chain", h.Sent)
	writeChain(b, "Verified chain", h.Verified)
	switch {
	case h.VerifyError != "":
		fmt.Fprintf(b, "verify %s: FAILED: %s\n", esc(h.VerifyName), esc(h.VerifyError))
	case len(h.Verified) > 0:
		fmt.Fprintf(b, "verify %s: ok\n", esc(h.VerifyName))
	}
}

func writeChain(b *strings.Builder, title string, chain []handshake.CertInfo) {
	if len(chain) == 0 {
		return
	}
	fmt.Fprintf(b, "%s:\n", title)
	for _, c := range chain {
		fmt.Fprintf(b, "  %s | %s | %s | %s | %s\n",
			esc(c.Key), esc(c.SigAlg), esc(c.Subject), esc(c.Issuer), c.NotAfter.UTC().Format("2006-01-02"))
	}
}
