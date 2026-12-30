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
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	adminv1 "github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha"
	"github.com/mimirsoft/leasehold/gen/leasehold/admin/v1alpha/adminv1alphaconnect"
	"github.com/mimirsoft/leasehold/internal/server/adminclient"
	"github.com/mimirsoft/leasehold/internal/version"
)

const usage = `lhctl: administer a local leaseholdd

Usage:
  lhctl [--vendor <id> | --socket <path>] <command>

Commands:
  status                                    daemon identity and health
  activation-request [--out <file>] [--force]
                                            write an activation request (.lhreq) for the vendor
  install <license.lic> [--vendor-key <lhpub1:...> | --vendor-key-file <file>]
                                            verify and install a license; the reference build
                                            needs the vendor key on the first install
  licenses                                  installed licenses and whether each is active
  integrity                                 fork, rollback and clone findings; verifies the event chain
  integrity ack --reason "<why>"            record an explanation for the unacknowledged findings
  version

With one leaseholdd running, --vendor can be omitted.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type cli struct {
	stdout, stderr io.Writer
	client         adminv1alphaconnect.AdminServiceClient
	socket         string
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
	cmd, rest := fl.Arg(0), fl.Args()[1:]
	switch cmd {
	case "version":
		fmt.Fprintln(stdout, version.String("lhctl"))
		return 0
	case "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	c := &cli{stdout: stdout, stderr: stderr}
	commands := map[string]func([]string) error{
		"status":             c.status,
		"activation-request": c.activationRequest,
		"install":            c.install,
		"licenses":           c.licenses,
		"integrity":          c.integrity,
	}
	f, ok := commands[cmd]
	if !ok {
		fmt.Fprintf(stderr, "lhctl: unknown command %q\n", cmd)
		return 2
	}
	path, err := adminclient.Find(*socket, *vendor)
	if err == nil {
		c.socket, c.client = path, adminclient.New(path)
		err = f(rest)
	}
	if err != nil {
		if errors.Is(err, os.ErrPermission) || strings.Contains(err.Error(), "permission denied") {
			err = fmt.Errorf("%w (are you in the leasehold-admin group?)", err)
		}
		fmt.Fprintln(stderr, "lhctl:", err)
		return 1
	}
	return 0
}

func ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 30*time.Second)
}

func noArgs(name string, args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("%s takes no arguments", name)
	}
	return nil
}

func (c *cli) status(args []string) error {
	if err := noArgs("status", args); err != nil {
		return err
	}
	cx, cancel := ctx()
	defer cancel()
	st, err := c.client.Status(cx, &adminv1.StatusRequest{})
	if err != nil {
		return fmt.Errorf("talking to %s: %w", c.socket, err)
	}
	listen := st.GetListenAddress()
	if listen == "" {
		listen = "(client API not listening yet)"
	}
	licenses := fmt.Sprint(st.GetLicensesInstalled())
	if st.GetLicensesInstalled() == 0 {
		licenses = "0 (run lhctl activation-request and send the file to the vendor)"
	}
	started := st.GetStartedAt().AsTime()
	tw := tabwriter.NewWriter(c.stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "vendor:\t%s\n", st.GetVendor())
	fmt.Fprintf(tw, "version:\t%s\n", st.GetVersion())
	fmt.Fprintf(tw, "started:\t%s (up %s)\n", started.Format(time.RFC3339), time.Since(started).Round(time.Second))
	key := st.GetInstanceKeyId()
	switch {
	case key == "":
		key = "none yet: " + st.GetInstanceKeyProblem()
	case st.GetInstanceKeyUnlocks():
		key += " (" + st.GetInstanceKeyStorage() + "; unlocks on this host)"
	default:
		key += " (" + st.GetInstanceKeyStorage() + "; DOES NOT UNLOCK: " + st.GetInstanceKeyProblem() + ")"
	}
	fmt.Fprintf(tw, "instance key:\t%s\n", key)
	sess := "none: " + st.GetSessionProblem()
	if st.GetSessionKeyId() != "" {
		sess = fmt.Sprintf("%s (certificate valid until %s)", st.GetSessionKeyId(), st.GetSessionNotAfter().AsTime().Format(time.RFC3339))
		if st.GetSessionProblem() != "" {
			sess += "; last rotation failed: " + st.GetSessionProblem()
		}
	}
	fmt.Fprintf(tw, "session key:\t%s\n", sess)
	fmt.Fprintf(tw, "memory protection:\t%s\n", st.GetMemoryProtection())
	fmt.Fprintf(tw, "client API:\t%s\n", listen)
	fmt.Fprintf(tw, "licenses installed:\t%s\n", licenses)
	fmt.Fprintf(tw, "leases active:\t%d\n", st.GetLeasesActive())
	integrity := "ok, no findings"
	if n := st.GetIntegrityViolations(); n > 0 {
		integrity = fmt.Sprintf("%d findings, %d unacknowledged (see lhctl integrity)", n, st.GetIntegrityUnacknowledged())
		if st.GetIntegrityUnacknowledged() > 0 {
			integrity = "WARNING: " + integrity
		}
	}
	fmt.Fprintf(tw, "integrity:\t%s\n", integrity)
	fmt.Fprintf(tw, "clock:\t%s\n", clockLine(st))
	if w := st.GetClockWarning(); w != "" {
		fmt.Fprintf(tw, "\tWARNING: %s\n", w)
	}
	fmt.Fprintf(tw, "event chain:\t%d events\n", st.GetChainSeq())
	fmt.Fprintf(tw, "LAN beacon:\t%s\n", st.GetBeacon())
	fmt.Fprintf(tw, "data dir:\t%s (schema %d)\n", st.GetDataDir(), st.GetSchemaVersion())
	return tw.Flush()
}

// clockLine summarizes the clock guard (design §9).
func clockLine(st *adminv1.StatusResponse) string {
	if p := st.GetClockProblem(); p != "" {
		return p
	}
	sys, ver := st.GetSystemTime().AsTime(), st.GetVerifiedTime().AsTime()
	if behind := ver.Sub(sys).Round(time.Second); behind > 0 {
		return fmt.Sprintf("ok; the system clock is %s behind the verified time %s, which leaseholdd uses",
			behind, ver.Format(time.RFC3339))
	}
	return "ok"
}

func (c *cli) activationRequest(args []string) error {
	fl := flag.NewFlagSet("activation-request", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	out := fl.String("out", "activation.lhreq", "output file")
	force := fl.Bool("force", false, "overwrite the output file")
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 {
		return errors.New("usage: lhctl activation-request [--out <file>] [--force]")
	}
	cx, cancel := ctx()
	defer cancel()
	resp, err := c.client.GenerateActivation(cx, &adminv1.GenerateActivationRequest{})
	if err != nil {
		return err
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if *force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(*out, flags, 0o644) //nolint:gosec // the request contains no secrets
	if err != nil {
		return err
	}
	if _, err := f.Write(resp.GetRequest()); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	kinds := make([]string, 0, len(resp.GetComponentKinds()))
	for k, n := range resp.GetComponentKinds() {
		kinds = append(kinds, fmt.Sprintf("%s×%d", k, n))
	}
	sort.Strings(kinds)
	fmt.Fprintf(c.stdout, "Wrote %s. Send it to your vendor; it contains no secrets.\n", *out)
	fmt.Fprintf(c.stdout, "  identifiers (hashed): %s\n", strings.Join(kinds, ", "))
	fmt.Fprintf(c.stdout, "  virtualization:       %s\n", resp.GetVirtualization())
	if !resp.GetPrivileged() {
		fmt.Fprintln(c.stdout, "  warning: root-only hardware IDs were unreadable; leaseholdd should run with CAP_DAC_READ_SEARCH")
	}
	for _, n := range resp.GetNotes() {
		fmt.Fprintf(c.stdout, "  note: %s\n", n)
	}
	return nil
}

func (c *cli) install(args []string) error {
	fl := flag.NewFlagSet("install", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	key := fl.String("vendor-key", "", "vendor public key to pin (reference build, first install)")
	keyFile := fl.String("vendor-key-file", "", "file containing the vendor public key")
	var file string
	for len(args) > 0 {
		if err := fl.Parse(args); err != nil {
			return err
		}
		args = fl.Args()
		if len(args) > 0 {
			if file != "" {
				return errors.New("usage: lhctl install <license.lic> [--vendor-key <key>]")
			}
			file, args = args[0], args[1:]
		}
	}
	if file == "" {
		return errors.New("usage: lhctl install <license.lic> [--vendor-key <key>]")
	}
	if *keyFile != "" {
		b, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		*key = strings.TrimSpace(string(b))
	}
	data, err := os.ReadFile(file) //nolint:gosec // operator-supplied path
	if err != nil {
		return err
	}
	cx, cancel := ctx()
	defer cancel()
	resp, err := c.client.InstallLicense(cx, &adminv1.InstallLicenseRequest{File: data, VendorKey: *key})
	if err != nil {
		return err
	}
	if resp.GetPinnedKeyId() != "" {
		fmt.Fprintf(c.stdout, "Pinned vendor key %s.\n", resp.GetPinnedKeyId())
	}
	for _, l := range resp.GetInstalled() {
		fmt.Fprintf(c.stdout, "Installed license %s (%s): %s\n", l.GetLicenseId(), l.GetProduct(), state(l))
	}
	return nil
}

func state(l *adminv1.LicenseStatus) string {
	if l.GetActive() {
		return "active"
	}
	return "INACTIVE: " + l.GetInactiveReason()
}

func (c *cli) licenses(args []string) error {
	if err := noArgs("licenses", args); err != nil {
		return err
	}
	cx, cancel := ctx()
	defer cancel()
	resp, err := c.client.ListLicenses(cx, &adminv1.ListLicensesRequest{})
	if err != nil {
		return err
	}
	if len(resp.GetLicenses()) == 0 {
		fmt.Fprintln(c.stdout, "No licenses installed.")
		return nil
	}
	tw := tabwriter.NewWriter(c.stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "LICENSE\tPRODUCT\tCUSTOMER\tEXPIRES\tHOST MATCH\tFEATURES\tSTATUS")
	for _, l := range resp.GetLicenses() {
		exp := "never"
		if l.GetNotAfter() != nil {
			exp = l.GetNotAfter().AsTime().Format(time.DateOnly)
		}
		var feats []string
		for _, f := range l.GetFeatures() {
			n := fmt.Sprint(f.GetCount())
			if f.GetCount() == 0 {
				n = "unlimited"
			}
			feats = append(feats, f.GetName()+"×"+n)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d/%d (min %d)\t%s\t%s\n", l.GetLicenseId(), l.GetProduct(), l.GetCustomerId(),
			exp, l.GetMatchScore(), l.GetMatchTotal(), l.GetMatchMin(), strings.Join(feats, ", "), state(l))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, l := range resp.GetLicenses() {
		for _, n := range l.GetNotes() {
			if !seen[n] {
				fmt.Fprintln(c.stdout, "note:", n)
				seen[n] = true
			}
		}
	}
	return nil
}

func (c *cli) integrity(args []string) error {
	if len(args) > 0 && args[0] == "ack" {
		return c.integrityAck(args[1:])
	}
	if err := noArgs("integrity", args); err != nil {
		return err
	}
	cx, cancel := ctx()
	defer cancel()
	resp, err := c.client.ListIntegrity(cx, &adminv1.ListIntegrityRequest{})
	if err != nil {
		return err
	}
	chain := fmt.Sprintf("event chain: %d events, head %x", resp.GetChainSeq(), resp.GetChainHead())
	if p := resp.GetChainProblem(); p != "" {
		chain += "; DOES NOT VERIFY: " + p
	} else {
		chain += ", verifies"
	}
	fmt.Fprintln(c.stdout, chain)
	if len(resp.GetEvents()) == 0 {
		fmt.Fprintln(c.stdout, "No fork, rollback or clone findings.")
		return nil
	}
	for _, e := range resp.GetEvents() {
		fmt.Fprintf(c.stdout, "\n#%d %s, detected %s (chain event %d)\n  %s\n", e.GetId(), strings.ToUpper(e.GetKind()),
			e.GetDetectedAt().AsTime().Format(time.RFC3339), e.GetChainSeq(), e.GetDetail())
		if e.GetAckedAt() != nil {
			fmt.Fprintf(c.stdout, "  acknowledged %s: %s\n", e.GetAckedAt().AsTime().Format(time.RFC3339), e.GetAckReason())
		} else {
			fmt.Fprintln(c.stdout, "  not acknowledged: if this is expected (a restored backup, a DR copy), run lhctl integrity ack --reason \"...\"")
		}
	}
	return nil
}

func (c *cli) integrityAck(args []string) error {
	fl := flag.NewFlagSet("integrity ack", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	reason := fl.String("reason", "", "why the findings are expected; recorded for the vendor")
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 || *reason == "" {
		return errors.New(`usage: lhctl integrity ack --reason "<why>"`)
	}
	cx, cancel := ctx()
	defer cancel()
	resp, err := c.client.AckIntegrity(cx, &adminv1.AckIntegrityRequest{Reason: *reason})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stdout, "Acknowledged %d finding(s); the acknowledgment is recorded in the event chain.\n", len(resp.GetAcknowledged()))
	fmt.Fprintln(c.stdout, "Licenses with on_fork: deny stay inactive until the vendor issues a new license.")
	return nil
}
