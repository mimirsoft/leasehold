// SPDX-License-Identifier: Apache-2.0

// Command lhctl administers a local leaseholdd over its admin unix socket
// (docs/design/phase1-server.md §10.2). More commands arrive with later Phase 1 tasks.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"text/tabwriter"
	"time"

	adminv1 "github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha"
	"github.com/mimirsoft/leasehold/internal/server/adminclient"
	"github.com/mimirsoft/leasehold/internal/version"
)

const usage = `lhctl: administer a local leaseholdd

Usage:
  lhctl [--vendor <id> | --socket <path>] status
  lhctl version

With one leaseholdd running, --vendor can be omitted.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("lhctl", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	vendor := fl.String("vendor", "", "vendor whose daemon to talk to")
	socket := fl.String("socket", "", "admin socket path (overrides --vendor)")
	if err := fl.Parse(args); err != nil || fl.NArg() == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch fl.Arg(0) {
	case "status":
		err = status(stdout, *socket, *vendor)
	case "version":
		fmt.Fprintln(stdout, version.String("lhctl"))
	case "help":
		fmt.Fprint(stdout, usage)
	default:
		err = fmt.Errorf("unknown command %q", fl.Arg(0))
	}
	if err != nil {
		fmt.Fprintln(stderr, "lhctl:", err)
		return 1
	}
	return 0
}

func status(w io.Writer, socket, vendor string) error {
	path, err := adminclient.Find(socket, vendor)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := adminclient.New(path).Status(ctx, &adminv1.StatusRequest{})
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("%w (are you in the leasehold-admin group?)", err)
		}
		return fmt.Errorf("talking to %s: %w", path, err)
	}
	instance := st.GetInstanceKeyId()
	if instance == "" {
		instance = "(not activated yet)"
	}
	listen := st.GetListenAddress()
	if listen == "" {
		listen = "(client API not listening yet)"
	}
	started := st.GetStartedAt().AsTime()
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "vendor:\t%s\n", st.GetVendor())
	fmt.Fprintf(tw, "version:\t%s\n", st.GetVersion())
	fmt.Fprintf(tw, "started:\t%s (up %s)\n", started.Format(time.RFC3339), time.Since(started).Round(time.Second))
	fmt.Fprintf(tw, "instance key:\t%s\n", instance)
	fmt.Fprintf(tw, "client API:\t%s\n", listen)
	fmt.Fprintf(tw, "licenses installed:\t%d\n", st.GetLicensesInstalled())
	fmt.Fprintf(tw, "data dir:\t%s (schema %d)\n", st.GetDataDir(), st.GetSchemaVersion())
	return tw.Flush()
}
