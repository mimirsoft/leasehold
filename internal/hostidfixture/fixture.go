// SPDX-License-Identifier: Apache-2.0

// Package hostidfixture reads and writes host fingerprint fixtures: text snapshots of
// the parts of /sys, /proc, /etc, /dev, and /run/udev that pkg/hostid reads, so the
// collectors can be tested against many machines without that hardware.
//
// The format is txtar-like. Text before the first header is a free-form description.
//
//	-- path/to/file --         a regular file; the following lines are its content
//	-- !path/to/file --        a file readable only by root (or CAP_DAC_READ_SEARCH)
//	-- path/to/link -> target --  a symbolic link (relative or absolute target)
//	-- path/to/dir/ --         an empty directory
//
// Paths are relative to the filesystem root, without a leading slash. Two pseudo
// directories carry data that doesn't come from files: ethtool/<ifname>/permaddr holds
// the permanent MAC address reported by the ETHTOOL_GPERMADDR ioctl, and env/<NAME>
// holds environment variables.
package hostidfixture

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"path"
	"slices"
	"strings"
	"time"
)

type node struct {
	mode     fs.FileMode
	data     []byte
	target   string
	rootOnly bool
}

// FS is an in-memory filesystem built from a fixture. It resolves symbolic links in any
// path component, like the kernel does, and implements fs.FS, fs.ReadFileFS,
// fs.ReadDirFS, fs.StatFS, and fs.ReadLinkFS.
type FS struct {
	nodes map[string]*node
	// Privileged makes root-only files readable, as if running as root.
	Privileged bool
	// Description is the free text before the first header.
	Description string
}

// Parse parses a fixture.
func Parse(data []byte) (*FS, error) {
	f := &FS{nodes: map[string]*node{}}
	lines := strings.SplitAfter(string(data), "\n")
	var cur *node
	var desc strings.Builder
	for i, line := range lines {
		header, ok := parseHeader(line)
		if !ok {
			if cur == nil {
				desc.WriteString(line)
			} else {
				if cur.mode&fs.ModeSymlink != 0 || cur.mode.IsDir() {
					if strings.TrimSpace(line) != "" {
						return nil, fmt.Errorf("line %d: links and directories have no content", i+1)
					}
					continue
				}
				cur.data = append(cur.data, line...)
			}
			continue
		}
		n := &node{mode: 0o444}
		name := header
		if rest, ok := strings.CutPrefix(name, "!"); ok {
			name, n.rootOnly, n.mode = rest, true, 0o400
		}
		if link, target, ok := strings.Cut(name, " -> "); ok {
			name, n.target, n.mode = link, target, fs.ModeSymlink|0o777
		} else if dir, ok := strings.CutSuffix(name, "/"); ok {
			name, n.mode = dir, fs.ModeDir|0o555
		}
		if !fs.ValidPath(name) || name == "." {
			return nil, fmt.Errorf("line %d: invalid path %q", i+1, name)
		}
		if existing, dup := f.nodes[name]; dup {
			if existing.mode.IsDir() && n.mode.IsDir() {
				cur = existing
				continue
			}
			return nil, fmt.Errorf("line %d: duplicate path %q", i+1, name)
		}
		f.nodes[name] = n
		for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
			if existing, ok := f.nodes[dir]; ok {
				if !existing.mode.IsDir() {
					return nil, fmt.Errorf("line %d: %q is under non-directory %q", i+1, name, dir)
				}
				continue
			}
			f.nodes[dir] = &node{mode: fs.ModeDir | 0o555}
		}
		cur = n
	}
	f.Description = desc.String()
	return f, nil
}

func parseHeader(line string) (string, bool) {
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "-- ") || !strings.HasSuffix(line, " --") || len(line) < 7 {
		return "", false
	}
	return line[3 : len(line)-3], true
}

// resolve follows symbolic links in name and returns the resolved path and its node.
// The final component is followed only if followLast is set.
func (f *FS) resolve(op, name string, followLast bool) (string, *node, error) {
	if !fs.ValidPath(name) {
		return "", nil, &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return ".", &node{mode: fs.ModeDir | 0o555}, nil
	}
	pending := strings.Split(name, "/")
	cur := "."
	for hops := 0; len(pending) > 0; {
		comp := pending[0]
		pending = pending[1:]
		next := path.Join(cur, comp)
		if comp == ".." {
			cur = path.Dir(cur)
			continue
		}
		n, ok := f.nodes[next]
		if !ok {
			return "", nil, &fs.PathError{Op: op, Path: name, Err: fs.ErrNotExist}
		}
		if n.mode&fs.ModeSymlink != 0 && (len(pending) > 0 || followLast) {
			if hops++; hops > 40 {
				return "", nil, &fs.PathError{Op: op, Path: name, Err: errors.New("too many levels of symbolic links")}
			}
			target := n.target
			if strings.HasPrefix(target, "/") {
				cur, target = ".", strings.TrimPrefix(target, "/")
			}
			pending = append(strings.Split(target, "/"), pending...)
			continue
		}
		if len(pending) > 0 && !n.mode.IsDir() {
			return "", nil, &fs.PathError{Op: op, Path: name, Err: fs.ErrNotExist}
		}
		cur = next
	}
	if cur == "." {
		return ".", &node{mode: fs.ModeDir | 0o555}, nil
	}
	return cur, f.nodes[cur], nil
}

// Open implements fs.FS.
func (f *FS) Open(name string) (fs.File, error) {
	p, n, err := f.resolve("open", name, true)
	if err != nil {
		return nil, err
	}
	if n.rootOnly && !f.Privileged {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	of := &openFile{info: info{name: path.Base(p), node: n}}
	if n.mode.IsDir() {
		of.entries, _ = f.readDir(p)
	} else {
		of.r = bytes.NewReader(n.data)
	}
	return of, nil
}

// ReadFile implements fs.ReadFileFS.
func (f *FS) ReadFile(name string) ([]byte, error) {
	file, err := f.Open(name)
	if err != nil {
		return nil, err
	}
	of, _ := file.(*openFile)
	if of.r == nil {
		return nil, &fs.PathError{Op: "read", Path: name, Err: errors.New("is a directory")}
	}
	return slices.Clone(of.info.node.data), nil
}

// ReadDir implements fs.ReadDirFS.
func (f *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	p, n, err := f.resolve("readdir", name, true)
	if err != nil {
		return nil, err
	}
	if !n.mode.IsDir() {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: errors.New("not a directory")}
	}
	return f.readDir(p)
}

func (f *FS) readDir(dir string) ([]fs.DirEntry, error) {
	var out []fs.DirEntry
	for p, n := range f.nodes {
		if path.Dir(p) == dir && p != dir {
			out = append(out, fs.FileInfoToDirEntry(info{name: path.Base(p), node: n}))
		}
	}
	slices.SortFunc(out, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return out, nil
}

// Stat implements fs.StatFS, following symbolic links.
func (f *FS) Stat(name string) (fs.FileInfo, error) {
	p, n, err := f.resolve("stat", name, true)
	if err != nil {
		return nil, err
	}
	return info{name: path.Base(p), node: n}, nil
}

// Lstat implements fs.ReadLinkFS.
func (f *FS) Lstat(name string) (fs.FileInfo, error) {
	p, n, err := f.resolve("lstat", name, false)
	if err != nil {
		return nil, err
	}
	return info{name: path.Base(p), node: n}, nil
}

// ReadLink implements fs.ReadLinkFS.
func (f *FS) ReadLink(name string) (string, error) {
	_, n, err := f.resolve("readlink", name, false)
	if err != nil {
		return "", err
	}
	if n.mode&fs.ModeSymlink == 0 {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	return n.target, nil
}

// PermAddr returns the permanent MAC recorded in ethtool/<ifname>/permaddr, matching
// the signature of hostid.Source.PermAddr.
func (f *FS) PermAddr(ifname string) (net.HardwareAddr, error) {
	data, err := f.ReadFile("ethtool/" + ifname + "/permaddr")
	if err != nil {
		return nil, err
	}
	return net.ParseMAC(strings.TrimSpace(string(data)))
}

// Getenv returns the value recorded in env/<name>, matching os.Getenv.
func (f *FS) Getenv(name string) string {
	data, err := f.ReadFile("env/" + name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

type info struct {
	name string
	node *node
}

func (i info) Name() string       { return i.name }
func (i info) Size() int64        { return int64(len(i.node.data)) }
func (i info) Mode() fs.FileMode  { return i.node.mode }
func (i info) ModTime() time.Time { return time.Time{} }
func (i info) IsDir() bool        { return i.node.mode.IsDir() }
func (i info) Sys() any           { return nil }

type openFile struct {
	info    info
	r       *bytes.Reader
	entries []fs.DirEntry
}

func (o *openFile) Stat() (fs.FileInfo, error) { return o.info, nil }
func (o *openFile) Close() error               { return nil }

func (o *openFile) Read(b []byte) (int, error) {
	if o.r == nil {
		return 0, errors.New("is a directory")
	}
	return o.r.Read(b)
}

func (o *openFile) ReadDir(n int) ([]fs.DirEntry, error) {
	if o.r != nil {
		return nil, errors.New("not a directory")
	}
	if n <= 0 {
		out := o.entries
		o.entries = nil
		return out, nil
	}
	if len(o.entries) == 0 {
		return nil, io.EOF
	}
	n = min(n, len(o.entries))
	out := o.entries[:n]
	o.entries = o.entries[n:]
	return out, nil
}

// Builder accumulates fixture entries and renders them in a stable order.
type Builder struct {
	entries map[string]string // header text without "-- " and " --" -> content
}

// NewBuilder returns an empty Builder.
func NewBuilder() *Builder { return &Builder{entries: map[string]string{}} }

// File adds a regular file.
func (b *Builder) File(name string, data []byte, rootOnly bool) {
	h := name
	if rootOnly {
		h = "!" + name
	}
	content := string(data)
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	b.entries[name] = "-- " + h + " --\n" + content
}

// Link adds a symbolic link.
func (b *Builder) Link(name, target string) {
	b.entries[name] = "-- " + name + " -> " + target + " --\n"
}

// Dir adds an empty directory.
func (b *Builder) Dir(name string) {
	if _, ok := b.entries[name]; !ok {
		b.entries[name] = "-- " + name + "/ --\n"
	}
}

// Has reports whether name was already added.
func (b *Builder) Has(name string) bool {
	_, ok := b.entries[name]
	return ok
}

// Bytes renders the fixture with description first and entries sorted by path.
func (b *Builder) Bytes(description string) []byte {
	var out strings.Builder
	for _, line := range strings.Split(strings.TrimRight(description, "\n"), "\n") {
		out.WriteString("# " + line + "\n")
	}
	keys := make([]string, 0, len(b.entries))
	for k := range b.entries {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		out.WriteString(b.entries[k])
	}
	return []byte(out.String())
}
