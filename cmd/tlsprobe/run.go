package main

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/shuque/tlsprobe/dial"
	"github.com/shuque/tlsprobe/groups"
	"github.com/shuque/tlsprobe/handshake"
	"github.com/shuque/tlsprobe/probe"
	"github.com/shuque/tlsprobe/report"
)

// options is the validated command line.
type options struct {
	targets  []dial.Target
	family   dial.Family
	startTLS string
	groups   []groups.Group
	noChain  bool
	san      bool
	roots    *x509.CertPool // nil -> system roots
	format   string         // "text", "json" or "csv"
	workers  int
	timeout  time.Duration
	vantage  string // this host's name
}

// run is runContext with a background context.
func run(args []string, stdout, stderr io.Writer) int {
	return runContext(context.Background(), args, stdout, stderr)
}

// runContext runs tlsprobe and returns the process exit status: 0 on
// success, 2 for usage errors, 1 if the output could not be written, and
// 130 if ctx was cancelled (Ctrl-C) before the run finished.
func runContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	opt, code := parseArgs(args, stdout, stderr)
	if opt == nil {
		return code
	}

	var w report.Writer
	switch opt.format {
	case "json":
		w = report.NewJSONL(stdout)
	case "csv":
		w = report.NewCSV(stdout, opt.groups)
	default:
		w = report.NewText(stdout)
	}

	st, werr := probeAll(ctx, opt, w)
	if err := w.Close(); werr == nil {
		werr = err
	}
	if werr != nil {
		fmt.Fprintf(stderr, "tlsprobe: writing output: %v\n", werr)
		return 1
	}
	if ctx.Err() != nil {
		msg := fmt.Sprintf("tlsprobe: interrupted: %d of %d addresses not probed", st.notProbed, st.addresses)
		if st.notResolved > 0 {
			msg += fmt.Sprintf("; %d targets not resolved", st.notResolved)
		}
		fmt.Fprintln(stderr, msg+" (no records written for them)")
		return 130
	}
	return 0
}

// parseArgs parses and validates the command line. It returns nil options
// and an exit status when the program should stop now.
func parseArgs(args []string, stdout, stderr io.Writer) (*options, int) {
	fs := flag.NewFlagSet("tlsprobe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: tlsprobe [flags] [target ...]   (flags must precede targets)")
		fmt.Fprintln(stderr, "  a target is host[:port]; see README.md for the flags")
		fs.PrintDefaults()
	}
	var (
		file     = fs.String("f", "", "read targets from `file`, one per line: host[:port] [sni]")
		port     = fs.Int("p", 443, "default `port`")
		sni      = fs.String("sni", "", "server name to send, for all targets without an explicit one")
		startTLS = fs.String("starttls", "", "use STARTTLS with `proto` (only smtp)")
		only4    = fs.Bool("4", false, "use IPv4 addresses only")
		only6    = fs.Bool("6", false, "use IPv6 addresses only")
		glist    = fs.String("groups", "", "comma-separated `list` of groups to probe: names, codepoints, or pq, hybrid, classical (default: the whole table)")
		noChain  = fs.Bool("nochain", false, "skip the full handshake and chain description")
		san      = fs.Bool("san", false, "include each certificate's subject alternative names (needs -json)")
		cafile   = fs.String("cafile", "", "PEM `file` of CA certificates to verify against (default: system roots)")
		asJSON   = fs.Bool("json", false, "write JSON Lines")
		asCSV    = fs.Bool("csv", false, "write CSV")
		conc     = fs.Int("c", 4, "number of concurrent `workers`")
		timeout  = fs.Int("timeout", 10, "per-connection timeout in `seconds`")
		showVer  = fs.Bool("version", false, "print the version and exit")
	)
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil, 0
		}
		return nil, 2
	}
	if *showVer {
		fmt.Fprintf(stdout, "tlsprobe %s\n", version)
		return nil, 0
	}
	usage := func(format string, a ...any) (*options, int) {
		fmt.Fprintf(stderr, "tlsprobe: "+format+"\n", a...)
		return nil, 2
	}

	switch {
	case *asJSON && *asCSV:
		return usage("-json and -csv are mutually exclusive")
	case *san && !*asJSON:
		return usage("-san needs -json")
	case *san && *noChain:
		return usage("-san and -nochain are mutually exclusive")
	case *only4 && *only6:
		return usage("-4 and -6 are mutually exclusive")
	case *startTLS != "" && *startTLS != "smtp":
		return usage("unsupported -starttls protocol %q (only smtp)", *startTLS)
	case *port < 1 || *port > 65535:
		return usage("-p must be between 1 and 65535")
	case *conc < 1:
		return usage("-c must be at least 1")
	case *timeout < 1:
		return usage("-timeout must be at least 1 second")
	}

	opt := &options{
		startTLS: *startTLS,
		noChain:  *noChain,
		san:      *san,
		format:   "text",
		workers:  *conc,
		timeout:  time.Duration(*timeout) * time.Second,
	}
	opt.vantage, _ = os.Hostname()
	switch {
	case *asJSON:
		opt.format = "json"
	case *asCSV:
		opt.format = "csv"
	}
	switch {
	case *only4:
		opt.family = dial.IPv4Only
	case *only6:
		opt.family = dial.IPv6Only
	}

	opt.groups = groups.All()
	if *glist != "" {
		gs, err := groups.Parse(*glist)
		if err != nil {
			return usage("-groups: %v", err)
		}
		opt.groups = gs
	}
	if *cafile != "" {
		pool, err := handshake.LoadRoots(*cafile)
		if err != nil {
			return usage("-cafile: %v", err)
		}
		opt.roots = pool
	}

	for _, arg := range fs.Args() {
		t, err := dial.ParseTarget(arg, *port, *sni)
		if err != nil {
			return usage("target %q: %v", arg, err)
		}
		opt.targets = append(opt.targets, t)
	}
	if *file != "" {
		f, err := os.Open(*file)
		if err != nil {
			return usage("-f: %v", err)
		}
		ts, err := dial.ReadTargets(f, *port, *sni)
		f.Close()
		if err != nil {
			return usage("-f %s: %v", *file, err)
		}
		opt.targets = append(opt.targets, ts...)
	}
	if len(opt.targets) == 0 {
		fs.Usage()
		return usage("no targets given")
	}
	return opt, 0
}

// job is one slot in the output: either a (target, address) pair to probe,
// or a ready-made resolution failure.
type job struct {
	target dial.Target
	addr   netip.Addr // invalid when the slot is a resolution failure
	result report.AddressResult
	// skip is set when the run was cancelled before the job started or
	// while it ran. Such a job gets no record: its errors would be the
	// tool's own doing, not the server's.
	skip bool
	done chan struct{}
}

// runStats counts what a cancelled run left out.
type runStats struct {
	addresses   int // (target, address) pairs resolved
	notProbed   int // of those, skipped because of cancellation
	notResolved int // targets whose resolution was cut short
}

// probeAll resolves every target, probes every address, and writes the
// results to w in input order. It returns the first write error. A write
// error cancels the rest of the run, as does cancelling ctx; jobs that
// were not started, or were interrupted, are not written.
func probeAll(ctx context.Context, opt *options, w report.Writer) (runStats, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := resolveAll(ctx, opt)
	for _, j := range jobs {
		j.done = make(chan struct{})
	}

	// Probes to one address run one after another, whatever the port or
	// target; concurrency is across addresses only.
	locks := make(map[netip.Addr]*sync.Mutex)
	for _, j := range jobs {
		if j.addr.IsValid() && locks[j.addr] == nil {
			locks[j.addr] = new(sync.Mutex)
		}
	}

	work := make(chan *job)
	var wg sync.WaitGroup
	for i := 0; i < opt.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range work {
				mu := locks[j.addr]
				mu.Lock()
				if ctx.Err() == nil {
					j.result = probeOne(ctx, opt, j.target, j.addr)
				}
				// Cancelled before it started, or while it ran.
				j.skip = ctx.Err() != nil
				mu.Unlock()
				close(j.done)
			}
		}()
	}
	go func() {
		defer close(work)
		for _, j := range jobs {
			if j.addr.IsValid() && ctx.Err() == nil {
				select {
				case work <- j:
					continue
				case <-ctx.Done():
				}
			}
			if j.addr.IsValid() {
				j.skip = true
			}
			close(j.done)
		}
	}()

	var (
		st   runStats
		werr error
	)
	for _, j := range jobs {
		<-j.done
		if j.addr.IsValid() {
			st.addresses++
		}
		if j.skip {
			if j.addr.IsValid() {
				st.notProbed++
			} else {
				st.notResolved++
			}
			continue
		}
		if werr == nil {
			if werr = w.Write(j.result); werr != nil {
				cancel() // nowhere to write: stop probing
			}
		}
	}
	wg.Wait()
	return st, werr
}

// resolveAll resolves the targets, up to opt.workers at a time, and
// returns one job per address in target order, or one failure job for a
// target that did not resolve.
func resolveAll(ctx context.Context, opt *options) []*job {
	type resolved struct {
		addrs []netip.Addr
		err   error
	}
	res := make([]resolved, len(opt.targets))
	sem := make(chan struct{}, opt.workers)
	var wg sync.WaitGroup
	for i, t := range opt.targets {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			res[i].addrs, res[i].err = dial.Resolve(ctx, t.Host, opt.family)
		}()
	}
	wg.Wait()

	var jobs []*job
	for i, t := range opt.targets {
		if res[i].err != nil {
			r := newResult(opt, t, netip.Addr{})
			r.Error = res[i].err.Error()
			// A lookup cut short by cancellation is not a resolution failure.
			jobs = append(jobs, &job{target: t, result: r, skip: ctx.Err() != nil})
			continue
		}
		for _, a := range res[i].addrs {
			jobs = append(jobs, &job{target: t, addr: a})
		}
	}
	return jobs
}

// newResult returns a record with the identifying fields filled in.
func newResult(opt *options, t dial.Target, a netip.Addr) report.AddressResult {
	r := report.AddressResult{
		SchemaVersion: report.SchemaVersion,
		ToolVersion:   version,
		Vantage:       opt.vantage,
		Time:          time.Now().UTC(),
		Target:        t.Host,
		Port:          t.Port,
		SNI:           t.SNI,
		StartTLS:      opt.startTLS,
	}
	if a.IsValid() {
		r.Address = a.String()
	}
	return r
}

// probeOne probes one address: the group probes, then the handshake.
func probeOne(ctx context.Context, opt *options, t dial.Target, a netip.Addr) report.AddressResult {
	r := newResult(opt, t, a)
	d := dial.Dialer{
		Addr:     netip.AddrPortFrom(a, uint16(t.Port)),
		StartTLS: opt.startTLS,
		Timeout:  opt.timeout,
	}
	var alpn []string
	if opt.startTLS == "" {
		alpn = []string{"h2", "http/1.1"}
	}
	pr := probe.Run(ctx, probe.Config{Dial: d.Dial, SNI: t.SNI, ALPN: alpn, Groups: opt.groups})
	r.Probe = &pr
	if !opt.noChain && ctx.Err() == nil {
		verifyName := t.VerifyName
		if verifyName == "" {
			verifyName = a.String()
		}
		hr := handshake.Run(ctx, handshake.Config{
			Dial: d.Dial, SNI: t.SNI, VerifyName: verifyName, ALPN: alpn, Roots: opt.roots,
			SAN: opt.san,
		})
		r.Handshake = &hr
	}
	return r
}
