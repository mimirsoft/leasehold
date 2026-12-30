// SPDX-License-Identifier: Apache-2.0

// Command lh-vendor is the vendor's offline tool: it manages the per-customer keystore,
// exports build bundles, issues licenses from activation requests, and inspects and
// verifies license files. See docs/design/phase1-server.md §4 and ADR-0007.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"filippo.io/age"
	"golang.org/x/term"

	"github.com/mimirsoft/leasehold/internal/issue"
	"github.com/mimirsoft/leasehold/internal/secmem"
	"github.com/mimirsoft/leasehold/internal/version"
	"github.com/mimirsoft/leasehold/pkg/activation"
	"github.com/mimirsoft/leasehold/pkg/hostid"
	"github.com/mimirsoft/leasehold/pkg/jcs"
	"github.com/mimirsoft/leasehold/pkg/keystore"
	"github.com/mimirsoft/leasehold/pkg/license"
)

const usage = `lh-vendor: Leasehold vendor tool

Usage:
  lh-vendor keystore init --vendor <id> [--recipients-file <file>] [--shared-key]
  lh-vendor customer init <customer-id> [--bundle-dir <dir>] [--go-package <name>]
  lh-vendor customer list
  lh-vendor customer show <customer-id>
  lh-vendor customer export <customer-id> --bundle-dir <dir> [--go-package <name>]
  lh-vendor issue --customer <id> --spec <order.yaml> --request <server.lhreq> [--out <file>]
                  [--shared-key] [--allow-weak] [--force]
  lh-vendor issue --example
  lh-vendor inspect <file> [--json]
  lh-vendor verify <license.lic> (--customer <id> | --pub <lhpub1:...> | --pub-file <file>)
                  [--request <server.lhreq>] [--at <RFC 3339 time>]
  lh-vendor version

Keystore location: --keystore <dir>, or $LH_KEYSTORE, or ./keystore.
Passphrase: $LH_KEYSTORE_PASSPHRASE, --passphrase-file <file>, or an interactive prompt.
Recipients-mode keystores (keystore init --recipients-file) need post-quantum age1pq...
recipients, and decrypt with --identity-file <age identities file>.
`

func main() {
	// lh-vendor decrypts customers' signing keys: keep them out of core dumps.
	if err := secmem.HardenProcess(); err != nil {
		fmt.Fprintln(os.Stderr, "lh-vendor: warning: could not disable core dumps:", err)
	}
	os.Exit(newApp().run(os.Args[1:]))
}

type app struct {
	stdout, stderr io.Writer
	getenv         func(string) string
	now            func() time.Time
	// prompt reads a passphrase from the terminal; nil when there's no terminal.
	prompt func(string) (string, error)
	// workFactor overrides the scrypt cost for new key files (tests only).
	workFactor int
}

func newApp() *app {
	a := &app{stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv, now: time.Now}
	if term.IsTerminal(int(os.Stdin.Fd())) { //nolint:gosec // fd fits in int
		a.prompt = func(p string) (string, error) {
			fmt.Fprint(os.Stderr, p)
			b, err := term.ReadPassword(int(os.Stdin.Fd())) //nolint:gosec // fd fits in int
			fmt.Fprintln(os.Stderr)
			return string(b), err
		}
	}
	return a
}

// errUsage makes run print usage and exit 2.
var errUsage = errors.New("usage")

func (a *app) run(args []string) int {
	err := a.dispatch(args)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage), errors.Is(err, flag.ErrHelp):
		fmt.Fprint(a.stderr, usage)
		return 2
	default:
		fmt.Fprintln(a.stderr, "lh-vendor:", err)
		return 1
	}
}

func (a *app) dispatch(args []string) error {
	if len(args) == 0 {
		return errUsage
	}
	cmd, rest := args[0], args[1:]
	if len(rest) > 0 && (cmd == "keystore" || cmd == "customer") {
		cmd, rest = cmd+" "+rest[0], rest[1:]
	}
	switch cmd {
	case "keystore init":
		return a.keystoreInit(rest)
	case "customer init":
		return a.customerInit(rest)
	case "customer list":
		return a.customerList(rest)
	case "customer show":
		return a.customerShow(rest)
	case "customer export":
		return a.customerExport(rest)
	case "issue":
		return a.issue(rest)
	case "inspect":
		return a.inspect(rest)
	case "verify":
		return a.verify(rest)
	case "version":
		fmt.Fprintln(a.stdout, version.String("lh-vendor"))
		return nil
	case "help", "-h", "--help":
		return errUsage
	default:
		return fmt.Errorf("unknown command %q (run lh-vendor help)", strings.Join(args[:min(2, len(args))], " "))
	}
}

// common holds the flags shared by keystore-using commands.
type common struct {
	keystore, passphraseFile, identityFile string
}

func (a *app) flags(name string, c *common) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if c != nil {
		def := a.getenv("LH_KEYSTORE")
		if def == "" {
			def = "keystore"
		}
		fs.StringVar(&c.keystore, "keystore", def, "keystore directory")
		fs.StringVar(&c.passphraseFile, "passphrase-file", "", "file containing the keystore passphrase")
		fs.StringVar(&c.identityFile, "identity-file", "", "age identities file (recipients-mode keystores)")
	}
	return fs
}

// parse parses flags, allowing positional arguments before and after them.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, fmt.Errorf("%s: %w", fs.Name(), err)
		}
		args = fs.Args()
		if len(args) == 0 {
			return positional, nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

func (a *app) credentials(c common, ks *keystore.Keystore, confirm bool) (keystore.Credentials, error) {
	creds := keystore.Credentials{WorkFactor: a.workFactor}
	if ks.Encryption().Mode == keystore.ModeRecipients {
		if c.identityFile == "" {
			return creds, nil // enough for adding customers; signing will ask for it
		}
		f, err := os.Open(c.identityFile)
		if err != nil {
			return creds, err
		}
		defer f.Close() //nolint:errcheck // read-only
		ids, err := age.ParseIdentities(f)
		if err != nil {
			return creds, fmt.Errorf("identity file: %w", err)
		}
		creds.Identities = ids
		return creds, nil
	}
	switch {
	case c.passphraseFile != "":
		b, err := os.ReadFile(c.passphraseFile)
		if err != nil {
			return creds, err
		}
		creds.Passphrase = strings.TrimRight(string(b), "\r\n")
	case a.getenv("LH_KEYSTORE_PASSPHRASE") != "":
		creds.Passphrase = a.getenv("LH_KEYSTORE_PASSPHRASE")
	case a.prompt != nil:
		p, err := a.prompt("Keystore passphrase: ")
		if err != nil {
			return creds, err
		}
		if confirm {
			again, err := a.prompt("Repeat passphrase: ")
			if err != nil {
				return creds, err
			}
			if again != p {
				return creds, errors.New("passphrases don't match")
			}
		}
		creds.Passphrase = p
	default:
		return creds, errors.New("no passphrase: set LH_KEYSTORE_PASSPHRASE, use --passphrase-file, or run in a terminal")
	}
	if creds.Passphrase == "" {
		return creds, errors.New("empty passphrase")
	}
	return creds, nil
}

func (a *app) keystoreInit(args []string) error {
	var c common
	var vendor, recipientsFile string
	var shared bool
	fs := a.flags("keystore init", &c)
	fs.StringVar(&vendor, "vendor", "", "vendor id")
	fs.StringVar(&recipientsFile, "recipients-file", "", "encrypt to these age recipients instead of a passphrase")
	fs.BoolVar(&shared, "shared-key", false, "also create a shared key for shared-key mode")
	if pos, err := parse(fs, args); err != nil || len(pos) != 0 || vendor == "" {
		return errUsage
	}
	enc := keystore.Encryption{Mode: keystore.ModePassphrase}
	if recipientsFile != "" {
		data, err := os.ReadFile(recipientsFile)
		if err != nil {
			return err
		}
		enc = keystore.Encryption{Mode: keystore.ModeRecipients}
		for _, line := range strings.Split(string(data), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				enc.Recipients = append(enc.Recipients, line)
			}
		}
	}
	var creds keystore.Credentials
	ks, err := keystore.Init(c.keystore, vendor, enc)
	if err != nil {
		return err
	}
	if shared {
		if creds, err = a.credentials(c, ks, true); err != nil {
			return err
		}
		if _, err := ks.AddShared(creds); err != nil {
			return err
		}
	}
	fmt.Fprintf(a.stdout, "Created keystore for vendor %q in %s (%s encryption).\n", vendor, c.keystore, enc.Mode)
	fmt.Fprintln(a.stdout, "Keep it offline and back it up in two places: a lost customer key means a new build for that customer.")
	return nil
}

func (a *app) customerInit(args []string) error {
	var c common
	var bundleDir, goPkg string
	fs := a.flags("customer init", &c)
	fs.StringVar(&bundleDir, "bundle-dir", "", "also write the customer's build bundle under this directory")
	fs.StringVar(&goPkg, "go-package", "leaseholdkeys", "package name for the generated Go file")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		return errUsage
	}
	ks, err := keystore.Open(c.keystore)
	if err != nil {
		return err
	}
	creds, err := a.credentials(c, ks, true)
	if err != nil {
		return err
	}
	e, err := ks.AddCustomer(pos[0], creds)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Created keys for customer %q.\n  license key: %s (key-id %s)\n  renewal key: %s\n  sealing secret: stored (exported only into that customer's leaseholdd build)\n",
		e.ID, e.LicensePublicKey, e.LicenseKeyID, e.RenewalKey.ID())
	if bundleDir != "" {
		return a.writeBundle(ks, e, bundleDir, goPkg)
	}
	return nil
}

func (a *app) customerList(args []string) error {
	var c common
	if pos, err := parse(a.flags("customer list", &c), args); err != nil || len(pos) != 0 {
		return errUsage
	}
	ks, err := keystore.Open(c.keystore)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(a.stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CUSTOMER\tLICENSE KEY-ID\tCREATED")
	for _, id := range ks.Customers() {
		e, _ := ks.Entry(id)
		fmt.Fprintf(tw, "%s\t%s\t%s\n", id, e.LicenseKeyID, e.CreatedAt.Format(time.DateOnly))
	}
	return tw.Flush()
}

func (a *app) customerShow(args []string) error {
	var c common
	pos, err := parse(a.flags("customer show", &c), args)
	if err != nil || len(pos) != 1 {
		return errUsage
	}
	ks, err := keystore.Open(c.keystore)
	if err != nil {
		return err
	}
	e, err := ks.Entry(pos[0])
	if err != nil {
		return err
	}
	out, _ := json.MarshalIndent(struct {
		Vendor string `json:"vendor"`
		*keystore.Entry
	}{ks.Vendor(), e}, "", "  ")
	fmt.Fprintln(a.stdout, string(out))
	return nil
}

func (a *app) customerExport(args []string) error {
	var c common
	var bundleDir, goPkg string
	fs := a.flags("customer export", &c)
	fs.StringVar(&bundleDir, "bundle-dir", "", "directory to write the bundle under")
	fs.StringVar(&goPkg, "go-package", "leaseholdkeys", "package name for the generated Go file")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 || bundleDir == "" {
		return errUsage
	}
	ks, err := keystore.Open(c.keystore)
	if err != nil {
		return err
	}
	e, err := ks.Entry(pos[0])
	if err != nil {
		return err
	}
	return a.writeBundle(ks, e, bundleDir, goPkg)
}

// writeBundle writes the public build inputs for a customer's vendor-app build: the
// license public key as Go, C, and JSON. It contains no secrets.
func (a *app) writeBundle(ks *keystore.Keystore, e *keystore.Entry, dir, goPkg string) error {
	out := filepath.Join(dir, e.ID)
	if err := os.MkdirAll(out, 0o750); err != nil {
		return err
	}
	files := map[string]string{
		"leasehold_keys.go": fmt.Sprintf(`// Code generated by lh-vendor. DO NOT EDIT.

// Package %[1]s holds the Leasehold license public key for customer %[3]s.
package %[1]s

// Vendor is the Leasehold vendor id.
const Vendor = %[2]q

// Customer is the customer this build is for.
const Customer = %[3]q

// LicensePublicKey is the only key this build trusts to sign licenses.
const LicensePublicKey = %[4]q
`, goPkg, ks.Vendor(), e.ID, e.LicensePublicKey),
		"leasehold_keys.h": fmt.Sprintf(`/* Code generated by lh-vendor. DO NOT EDIT. */
#ifndef LEASEHOLD_KEYS_H
#define LEASEHOLD_KEYS_H
#define LEASEHOLD_VENDOR %[1]q
#define LEASEHOLD_CUSTOMER %[2]q
#define LEASEHOLD_LICENSE_PUBLIC_KEY %[3]q
#endif
`, ks.Vendor(), e.ID, e.LicensePublicKey),
	}
	j, _ := json.MarshalIndent(map[string]string{
		"vendor": ks.Vendor(), "customer": e.ID, "license_public_key": e.LicensePublicKey, "license_key_id": e.LicenseKeyID,
	}, "", "  ")
	files["leasehold_keys.json"] = string(j) + "\n"
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(out, name), []byte(content), 0o644); err != nil { //nolint:gosec // public data
			return err
		}
	}
	fmt.Fprintf(a.stdout, "Wrote build bundle for %q to %s\n", e.ID, out)
	return nil
}

func (a *app) issue(args []string) error {
	var c common
	var customer, specFile, reqFile, out string
	var shared, allowWeak, force, example bool
	fs := a.flags("issue", &c)
	fs.StringVar(&customer, "customer", "", "customer id")
	fs.StringVar(&specFile, "spec", "", "order spec (YAML)")
	fs.StringVar(&reqFile, "request", "", "activation request from the customer's leaseholdd")
	fs.StringVar(&out, "out", "", "output file (default <customer>-<license-id>.lic)")
	fs.BoolVar(&shared, "shared-key", false, "sign with the shared key instead of the customer's key")
	fs.BoolVar(&allowWeak, "allow-weak", false, "issue even if the server has no strong host component")
	fs.BoolVar(&force, "force", false, "overwrite --out if it exists")
	fs.BoolVar(&example, "example", false, "print an example spec and exit")
	if pos, err := parse(fs, args); err != nil || len(pos) != 0 {
		return errUsage
	}
	if example {
		_, err := a.stdout.Write(issue.Example())
		return err
	}
	if customer == "" || specFile == "" || reqFile == "" {
		return errUsage
	}

	ks, err := keystore.Open(c.keystore)
	if err != nil {
		return err
	}
	keyID := customer
	if shared {
		keyID = keystore.SharedID
	}
	entry, err := ks.Entry(keyID)
	if err != nil {
		return err
	}
	specData, err := os.ReadFile(specFile)
	if err != nil {
		return err
	}
	spec, err := issue.ParseSpec(bytes.NewReader(specData))
	if err != nil {
		return err
	}
	reqData, err := os.ReadFile(reqFile)
	if err != nil {
		return err
	}
	req, err := activation.Parse(reqData)
	if err != nil {
		return fmt.Errorf("activation request: %w", err)
	}
	lic, warnings, err := issue.Build(issue.Params{
		Vendor: ks.Vendor(), CustomerID: customer, Spec: spec, Request: req,
		RenewalKey: entry.RenewalKey, Now: a.now(), AllowWeak: allowWeak,
	})
	if err != nil {
		return err
	}

	creds, err := a.credentials(c, ks, false)
	if err != nil {
		return err
	}
	priv, err := ks.LicenseKey(keyID, creds)
	if err != nil {
		return err
	}
	data, err := license.Sign(lic, priv)
	clear(priv)
	if err != nil {
		return err
	}
	// Check the output the way the customer's build will.
	pub, err := license.ParsePublicKey(entry.LicensePublicKey)
	if err != nil {
		return err
	}
	if err := verifyAll(data, pub); err != nil {
		return fmt.Errorf("internal error: issued license does not verify: %w", err)
	}

	if out == "" {
		out = customer + "-" + lic.LicenseID + ".lic"
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(out, flags, 0o644) //nolint:gosec // licenses are not secret
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Fprintln(a.stderr, "warning:", w)
	}
	fmt.Fprintf(a.stdout, "Issued license %s for %s (%s) to %s\n", lic.LicenseID, customer, lic.Product, out)
	return nil
}

func verifyAll(data []byte, pub []byte) error {
	ring, err := license.NewKeyRing(pub)
	if err != nil {
		return err
	}
	blocks, err := license.ParseFile(data)
	if err != nil {
		return err
	}
	for _, b := range blocks {
		if _, err := license.Verify(b, ring); err != nil {
			return err
		}
	}
	return nil
}

func (a *app) inspect(args []string) error {
	var asJSON bool
	fs := a.flags("inspect", nil)
	fs.BoolVar(&asJSON, "json", false, "print the payload as JSON")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		return errUsage
	}
	data, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	switch {
	case bytes.Contains(data, []byte(license.BeginLicense)):
		blocks, err := license.ParseFile(data)
		if err != nil {
			return err
		}
		for i, b := range blocks {
			var l license.License
			canonical, err := jcs.Transform(b.Payload)
			if err == nil {
				err = json.Unmarshal(canonical, &l)
			}
			if err != nil {
				return fmt.Errorf("block %d: %w", i+1, err)
			}
			if asJSON {
				printJSON(a.stdout, canonical)
				continue
			}
			printLicense(a.stdout, &l, b.KeyID)
		}
		fmt.Fprintln(a.stderr, "note: inspect does not check signatures; use lh-vendor verify")
		return nil
	case bytes.Contains(data, []byte("BEGIN LEASEHOLD "+activation.Label)):
		req, err := activation.Parse(data)
		if err != nil {
			return err
		}
		if asJSON {
			j, _ := json.Marshal(req)
			printJSON(a.stdout, j)
			return nil
		}
		printRequest(a.stdout, req)
		return nil
	default:
		return errors.New("not a Leasehold license or activation request")
	}
}

func printJSON(w io.Writer, j []byte) {
	var buf bytes.Buffer
	_ = json.Indent(&buf, j, "", "  ")
	fmt.Fprintln(w, buf.String())
}

func printLicense(w io.Writer, l *license.License, keyID string) {
	window := "perpetual"
	switch {
	case l.NotAfter != nil && l.NotBefore != nil:
		window = l.NotBefore.Format(license.TimeLayout) + " to " + l.NotAfter.Format(license.TimeLayout)
	case l.NotAfter != nil:
		window = "until " + l.NotAfter.Format(license.TimeLayout)
	}
	renewal := "none (can't be revoked before expiry)"
	if l.Renewal != nil {
		renewal = fmt.Sprintf("every %d days, renewal key %s", l.Renewal.PeriodDays, l.Renewal.RenewalKey.ID())
	}
	h := l.Binding.HostID
	kinds := map[string]int{}
	for _, c := range h.Components {
		kinds[c.Kind]++
	}
	fmt.Fprintf(w, "License %s\n", l.LicenseID)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "  vendor / product:\t%s / %s\n", l.Vendor, l.Product)
	fmt.Fprintf(tw, "  customer:\t%s (%s)\n", l.Customer.ID, l.Customer.Name)
	fmt.Fprintf(tw, "  issued:\t%s\n", l.IssuedAt.Format(license.TimeLayout))
	fmt.Fprintf(tw, "  valid:\t%s\n", window)
	fmt.Fprintf(tw, "  renewal:\t%s\n", renewal)
	fmt.Fprintf(tw, "  signed by key-id:\t%s\n", keyID)
	fmt.Fprintf(tw, "  bound to instance:\t%s key %s\n", l.Binding.InstanceKey.Alg, l.Binding.InstanceKey.ID())
	fmt.Fprintf(tw, "  host components:\t%v (score >= %d, strong required: %v, VMs allowed: %v)\n",
		kinds, h.Policy.MinScore, h.Policy.RequireStrong, h.Policy.AllowVirtual)
	fmt.Fprintf(tw, "  on fork:\t%s\n", l.Binding.OnFork)
	_ = tw.Flush()
	fmt.Fprintln(w, "  features:")
	tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "    NAME\tCOUNT\tVERSION MAX\tEXPIRES\tSEAT GROUP\tATTRIBUTES")
	for _, f := range l.Features {
		count, exp, grp, vmax := fmt.Sprint(f.Count), "-", f.DupGroup, f.VersionMax
		if f.Count == 0 {
			count = "unlimited"
		}
		if f.NotAfter != nil {
			exp = f.NotAfter.Format(time.DateOnly)
		}
		if grp == "" {
			grp = "none"
		}
		if vmax == "" {
			vmax = "any"
		}
		fmt.Fprintf(tw, "    %s\t%s\t%s\t%s\t%s\t%v\n", f.Name, count, vmax, exp, grp, f.Attributes)
	}
	_ = tw.Flush()
}

func printRequest(w io.Writer, r *activation.Request) {
	kinds := map[string]int{}
	for _, c := range r.HostID.Components {
		kinds[c.Kind]++
	}
	p := r.Platform
	fmt.Fprintf(w, "Activation request %s (signature valid: proof of possession of the instance key)\n", r.RequestID)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "  vendor:\t%s\n", r.Vendor)
	fmt.Fprintf(tw, "  created:\t%s by %s\n", r.CreatedAt.Format(license.TimeLayout), r.Tool)
	fmt.Fprintf(tw, "  instance key:\t%s %s\n", r.InstanceKey.Alg, r.InstanceKey.ID())
	fmt.Fprintf(tw, "  host components:\t%v (default policy: score >= %d)\n", kinds, hostid.DefaultPolicy(r.HostID.Components).MinScore)
	fmt.Fprintf(tw, "  platform:\t%s, kernel %s, virtualization %s, container %q, privileged %v\n",
		p.Arch, p.Kernel, p.Virtualization, p.Container, p.Privileged)
	_ = tw.Flush()
}

func (a *app) verify(args []string) error {
	var c common
	var customer, pubStr, pubFile, reqFile, at string
	fs := a.flags("verify", &c)
	fs.StringVar(&customer, "customer", "", "trust this customer's license key from the keystore")
	fs.StringVar(&pubStr, "pub", "", "trust this public key (lhpub1:...)")
	fs.StringVar(&pubFile, "pub-file", "", "trust the public key in this file")
	fs.StringVar(&reqFile, "request", "", "also check the binding against this activation request")
	fs.StringVar(&at, "at", "", "check validity at this time instead of now (RFC 3339)")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		return errUsage
	}
	switch {
	case customer != "":
		ks, err := keystore.Open(c.keystore)
		if err != nil {
			return err
		}
		e, err := ks.Entry(customer)
		if err != nil {
			return err
		}
		pubStr = e.LicensePublicKey
	case pubFile != "":
		b, err := os.ReadFile(pubFile)
		if err != nil {
			return err
		}
		pubStr = string(b)
	case pubStr == "":
		return errUsage
	}
	pub, err := license.ParsePublicKey(pubStr)
	if err != nil {
		return err
	}
	ring, err := license.NewKeyRing(pub)
	if err != nil {
		return err
	}
	now := a.now()
	if at != "" {
		if now, err = time.Parse(time.RFC3339, at); err != nil {
			return fmt.Errorf("--at: %w", err)
		}
	}
	var req *activation.Request
	if reqFile != "" {
		data, err := os.ReadFile(reqFile)
		if err != nil {
			return err
		}
		if req, err = activation.Parse(data); err != nil {
			return fmt.Errorf("activation request: %w", err)
		}
	}
	data, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	blocks, err := license.ParseFile(data)
	if err != nil {
		return err
	}
	failed := false
	for _, b := range blocks {
		v, err := license.Verify(b, ring)
		if err != nil {
			fmt.Fprintf(a.stdout, "FAIL  %v\n", err)
			failed = true
			continue
		}
		l := v.License
		status := "OK  "
		var notes []string
		if err := l.CheckTime(now); err != nil {
			status, failed = "FAIL", true
			notes = append(notes, err.Error())
		}
		if l.Renewal != nil {
			notes = append(notes, fmt.Sprintf("needs a renewal certificate every %d days (not checked here)", l.Renewal.PeriodDays))
		}
		if req != nil {
			if !l.Binding.InstanceKey.Equal(req.InstanceKey) {
				status, failed = "FAIL", true
				notes = append(notes, "bound to a different instance key than the request")
			}
			m := hostid.Match(l.Binding.HostID, req.HostID.Components)
			if !m.OK {
				status, failed = "FAIL", true
			}
			notes = append(notes, fmt.Sprintf("host match vs request: score %d/%d (min %d), ok=%v", m.Score, m.Total, m.MinScore, m.OK))
		}
		fmt.Fprintf(a.stdout, "%s  license %s for %s/%s: signature valid (key-id %s)\n", status, l.LicenseID, l.Customer.ID, l.Product, v.KeyID)
		for _, n := range notes {
			fmt.Fprintf(a.stdout, "      %s\n", n)
		}
	}
	if failed {
		return errors.New("verification failed")
	}
	return nil
}
