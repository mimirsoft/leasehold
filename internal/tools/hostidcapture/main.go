// SPDX-License-Identifier: Apache-2.0

// Command hostidcapture snapshots the files that pkg/hostid reads on this machine and
// prints them as a sanitized fixture for testdata/hostid (see testdata/hostid/README.md).
//
// It runs the real collector through a recording filesystem, so the fixture contains
// exactly what the collector touches. Every identifier the collector accepted (serials,
// UUIDs, MACs, machine-id) is replaced with a fake value of the same shape, using a
// random key per run, so captures can't be traced back to the machine. Placeholder
// values that the collector rejects are kept, because they're what the tests need.
//
// Run it as root to include root-only files:
//
//	sudo ./bin/hostidcapture > testdata/hostid/my-machine.txt
package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/mimirsoft/leasehold/internal/hostidfixture"
	"github.com/mimirsoft/leasehold/pkg/hostid"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "hostidcapture:", err)
		os.Exit(1)
	}
}

func run() error {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	out, fp, files, err := capture(hostid.System(), key)
	if err != nil {
		return err
	}
	if _, err := os.Stdout.Write(out); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "captured %d paths; components by kind: %v\n", files, fp.Kinds())
	for _, n := range fp.Notes {
		fmt.Fprintln(os.Stderr, "note:", n)
	}
	if !fp.Platform.Privileged {
		fmt.Fprintln(os.Stderr, "warning: not running as root; root-only files are recorded without content")
	}
	return nil
}

// capture runs the collector on src and returns the sanitized fixture, the fingerprint
// it saw, and how many paths it touched. key seeds the fake identifiers.
func capture(src hostid.Source, key []byte) ([]byte, *hostid.Fingerprint, int, error) {
	rec := &recordingFS{fsys: src.FS, touched: map[string]access{}}
	src.FS = rec
	permAddrs := map[string]net.HardwareAddr{}
	if realPermAddr := src.PermAddr; realPermAddr != nil {
		src.PermAddr = func(name string) (net.HardwareAddr, error) {
			hw, err := realPermAddr(name)
			if err == nil {
				permAddrs[name] = hw
			}
			return hw, err
		}
	}
	env := map[string]bool{}
	if realGetenv := src.Getenv; realGetenv != nil {
		src.Getenv = func(name string) string {
			v := realGetenv(name)
			if v != "" {
				env[name] = true
			}
			return v
		}
	}

	fp, err := hostid.Collect(src)
	if err != nil {
		return nil, nil, 0, err
	}

	d := &dumper{fsys: rec.fsys, b: hostidfixture.NewBuilder()}
	for _, name := range slices.Sorted(maps.Keys(rec.touched)) {
		d.capture(name, rec.touched[name])
	}
	for name, hw := range permAddrs {
		d.b.File("ethtool/"+name+"/permaddr", []byte(hw.String()), false)
	}
	for name := range env {
		d.b.File("env/"+name, []byte("set"), false)
	}

	var values []string
	for _, c := range fp.Components {
		values = append(values, c.Value)
	}
	desc := fmt.Sprintf("Captured by hostidcapture on %s (%s, kernel %s, virtualization %s, privileged %v).\n"+
		"Identifiers were replaced with fake values. Review before committing, and describe the machine here.",
		time.Now().UTC().Format("2006-01-02"), fp.Platform.Arch, fp.Platform.Kernel, fp.Platform.Virtualization, fp.Platform.Privileged)
	return sanitize(d.b.Bytes(desc), values, key), fp, len(rec.touched), nil
}

type access int

const (
	accessRead access = iota + 1
	accessStat
	accessLink
	accessDir
)

// recordingFS remembers every path the collector touches, and how.
type recordingFS struct {
	fsys    fs.FS
	touched map[string]access
}

func (r *recordingFS) mark(name string, a access) {
	if r.touched[name] < a {
		r.touched[name] = a
	}
}

func (r *recordingFS) Open(name string) (fs.File, error) {
	r.mark(name, accessRead)
	return r.fsys.Open(name)
}

func (r *recordingFS) ReadFile(name string) ([]byte, error) {
	r.mark(name, accessRead)
	return fs.ReadFile(r.fsys, name)
}

func (r *recordingFS) Stat(name string) (fs.FileInfo, error) {
	r.mark(name, accessStat)
	return fs.Stat(r.fsys, name)
}

func (r *recordingFS) ReadDir(name string) ([]fs.DirEntry, error) {
	r.mark(name, accessDir)
	return fs.ReadDir(r.fsys, name)
}

func (r *recordingFS) ReadLink(name string) (string, error) {
	r.mark(name, accessLink)
	return fs.ReadLink(r.fsys, name)
}

func (r *recordingFS) Lstat(name string) (fs.FileInfo, error) {
	r.mark(name, accessLink)
	return fs.Lstat(r.fsys, name)
}

// dumper copies touched paths from the real filesystem into a fixture, recreating the
// symbolic links along the way so the fixture resolves paths the same way.
type dumper struct {
	fsys fs.FS
	b    *hostidfixture.Builder
}

func (d *dumper) capture(name string, a access) {
	switch a {
	case accessLink:
		dir, ok := d.resolve(path.Dir(name))
		if !ok {
			return
		}
		p := path.Join(dir, path.Base(name))
		if target, err := fs.ReadLink(d.fsys, p); err == nil {
			d.b.Link(p, target)
		}
	case accessDir:
		dir, ok := d.resolve(name)
		if !ok {
			return
		}
		entries, err := fs.ReadDir(d.fsys, dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			p := path.Join(dir, e.Name())
			switch {
			case e.Type()&fs.ModeSymlink != 0:
				if target, err := fs.ReadLink(d.fsys, p); err == nil {
					d.b.Link(p, target)
				}
			case e.IsDir():
				d.b.Dir(p)
			}
		}
	default:
		p, ok := d.resolve(name)
		if !ok {
			return
		}
		fi, err := fs.Stat(d.fsys, p)
		if err != nil {
			return
		}
		if fi.IsDir() {
			d.b.Dir(p)
			return
		}
		rootOnly := fi.Mode().Perm()&0o004 == 0
		data, err := fs.ReadFile(d.fsys, p)
		if err != nil {
			data = nil // unreadable without root: keep the file, without content
		}
		d.b.File(p, filterContent(p, data), rootOnly)
	}
}

// resolve follows symbolic links in name, adding each link it crosses to the fixture.
func (d *dumper) resolve(name string) (string, bool) {
	if name == "." {
		return ".", true
	}
	pending := strings.Split(name, "/")
	cur := "."
	for hops := 0; len(pending) > 0 && hops < 40; {
		comp := pending[0]
		pending = pending[1:]
		if comp == ".." {
			cur = path.Dir(cur)
			continue
		}
		next := path.Join(cur, comp)
		fi, err := fs.Lstat(d.fsys, next)
		if err != nil {
			return "", false
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			target, err := fs.ReadLink(d.fsys, next)
			if err != nil {
				return "", false
			}
			d.b.Link(next, target)
			hops++
			if strings.HasPrefix(target, "/") {
				cur, target = ".", strings.TrimPrefix(target, "/")
			}
			pending = append(strings.Split(target, "/"), pending...)
			continue
		}
		cur = next
	}
	return cur, true
}

// filterContent keeps only what the collector uses from large or sensitive files.
func filterContent(p string, data []byte) []byte {
	keep := func(match func(string) bool) []byte {
		var out []string
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		for sc.Scan() {
			if match(sc.Text()) {
				out = append(out, sc.Text())
			}
		}
		return []byte(strings.Join(out, "\n"))
	}
	switch {
	case p == "proc/self/mountinfo":
		return keep(func(l string) bool { f := strings.Fields(l); return len(f) > 4 && f[4] == "/" })
	case p == "proc/cpuinfo":
		seen := false
		return keep(func(l string) bool {
			if !seen && strings.HasPrefix(l, "flags") {
				seen = true
				return true
			}
			return false
		})
	case strings.HasPrefix(p, "run/udev/data/"):
		return keep(func(l string) bool {
			return strings.HasPrefix(l, "E:ID_SERIAL_SHORT=") || strings.HasPrefix(l, "E:ID_FS_UUID=")
		})
	}
	return data
}

var (
	macRe = regexp.MustCompile(`^(?i)[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
	hexRe = regexp.MustCompile(`^(?i)[0-9a-f-]+$`)
)

// sanitize replaces every occurrence of each accepted identifier, in contents and in
// path names, with a fake of the same shape. Matching ignores case and treats any run
// of whitespace as equal, because raw files differ from normalized values in both.
func sanitize(fixture []byte, values []string, key []byte) []byte {
	// Longest first, so a value that contains another is replaced whole.
	slices.SortFunc(values, func(a, b string) int { return len(b) - len(a) })
	out := string(fixture)
	for _, v := range values {
		parts := strings.Fields(v)
		for i := range parts {
			parts[i] = regexp.QuoteMeta(parts[i])
		}
		re := regexp.MustCompile(`(?i)` + strings.Join(parts, `\s+`))
		f := fakeFor(v, key)
		out = re.ReplaceAllStringFunc(out, func(m string) string { return matchCase(f, m) })
	}
	return []byte(out)
}

// fakeFor derives a fake identifier of the same shape as v from an HMAC of v.
func fakeFor(v string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(v))
	stream := hex.EncodeToString(mac.Sum(nil))
	stream += stream // 128 hex characters is longer than any identifier
	next := func(i int) byte { return stream[i%len(stream)] }

	if macRe.MatchString(v) {
		// Keep the vendor prefix (which also keeps the address globally administered).
		return strings.ToLower(v[:9]) + stream[0:2] + ":" + stream[2:4] + ":" + stream[4:6]
	}
	var b strings.Builder
	for i, r := range v {
		switch {
		case hexRe.MatchString(v) && r != '-':
			b.WriteByte(next(i))
		case unicode.IsDigit(r):
			b.WriteByte('0' + next(i)%10)
		case unicode.IsLetter(r):
			b.WriteByte('A' + next(i)%26)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// matchCase lowercases the fake if the matched raw text has no uppercase letters.
func matchCase(fake, raw string) string {
	if strings.ToLower(raw) == raw {
		return strings.ToLower(fake)
	}
	return strings.ToUpper(fake)
}
