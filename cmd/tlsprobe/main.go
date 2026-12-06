// Command tlsprobe checks TLS servers for post-quantum and hybrid key
// exchange support and describes their certificate chains.
package main

import (
	"context"
	"os"
	"os/signal"
)

var version = "0.1.0-dev" // overridable: -ldflags "-X main.version=..."

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := runContext(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
