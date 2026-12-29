// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package hosttools provides two general tools that act on the machine the
// broker runs on: files, which reads and writes inside folders an
// administrator named, and transfer, which copies a file into an outbound
// queue directory.
//
// Agents never see a real path. A folder is configured with a short name, and
// a file inside it is addressed as /name/rest/of/path. Every access goes
// through an os.Root, so a path cannot leave its folder by way of "..", an
// absolute path or a symbolic link. A link that stays inside its folder is
// followed, and the call is then also a call on what the link leads to: both
// names must be granted. The same goes for a name the disk spells another way
// and answers to all the same.
//
// Nothing here decides whether a call is allowed. The broker does that, from
// what Describe reports.
package hosttools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/policy"
	"github.com/bazylhorsey/trustcore-open/receipt"
)

// Limits. A read or a write is text an agent handles in one piece, so it is
// kept small. An export is copied as a stream and may be any size.
const (
	MaxRead  = 256 << 10 // bytes returned by one read
	MaxWrite = 1 << 20   // bytes accepted by one write
	MaxList  = 500       // names returned by one list
)

// Folder is a directory agents may be granted access to.
type Folder struct {
	Name  string `json:"name"`  // short name; files appear as /name/...
	Path  string `json:"path"`  // the real directory
	Write bool   `json:"write"` // whether anything may ever be written here, whatever a grant says
}

// Queue is a directory that stands for a way out of the machine: a transfer
// station's inbox, a mounted removable drive, a share another system collects from.
type Queue struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

type folder struct {
	Folder
	root *os.Root
}

// Host holds the open folders and queues.
type Host struct {
	folders map[string]folder
	queues  map[string]*os.Root
}

// Open opens every folder and queue. The directories must exist.
func Open(folders []Folder, queues []Queue) (*Host, error) {
	h := &Host{folders: map[string]folder{}, queues: map[string]*os.Root{}}
	fail := func(err error) (*Host, error) { h.Close(); return nil, err }
	for _, f := range folders {
		if !nameRE.MatchString(f.Name) {
			return fail(fmt.Errorf("hosttools: folder name %q must be lowercase letters, digits and hyphens", f.Name))
		}
		if _, dup := h.folders[f.Name]; dup {
			return fail(fmt.Errorf("hosttools: folder %q is listed twice", f.Name))
		}
		root, err := os.OpenRoot(f.Path)
		if err != nil {
			return fail(fmt.Errorf("hosttools: folder %q: %w", f.Name, err))
		}
		h.folders[f.Name] = folder{Folder: f, root: root}
	}
	for _, q := range queues {
		if !nameRE.MatchString(q.Name) {
			return fail(fmt.Errorf("hosttools: queue name %q must be lowercase letters, digits and hyphens", q.Name))
		}
		if _, dup := h.queues[q.Name]; dup {
			return fail(fmt.Errorf("hosttools: queue %q is listed twice", q.Name))
		}
		root, err := os.OpenRoot(q.Path)
		if err != nil {
			return fail(fmt.Errorf("hosttools: queue %q: %w", q.Name, err))
		}
		h.queues[q.Name] = root
	}
	return h, nil
}

// Close releases the open directories.
func (h *Host) Close() {
	for _, f := range h.folders {
		f.root.Close()
	}
	for _, q := range h.queues {
		q.Close()
	}
}

// Tools returns the two tools, ready to hand to a broker.
func (h *Host) Tools() []broker.Tool { return []broker.Tool{files{h}, transfer{h}} }

// Folders and Queues list the configured names, sorted.
func (h *Host) Folders() []Folder {
	out := make([]Folder, 0, len(h.folders))
	for _, f := range h.folders {
		out = append(out, f.Folder)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (h *Host) Queues() []string {
	out := make([]string, 0, len(h.queues))
	for name := range h.queues {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// split turns /name/rest into the folder and the path inside it. Only
// absolute, already-clean paths are accepted: a tool that quietly tidied
// "/runs/../compounds/x" would be doing an attacker's work for them.
func (h *Host) split(p string) (folder, string, error) {
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.ContainsAny(p, "\\\x00") || !utf8.ValidString(p) {
		return folder{}, "", fmt.Errorf("path %q must be absolute and contain no \".\", \"..\" or empty parts", p)
	}
	name, rest, _ := strings.Cut(p[1:], "/")
	f, ok := h.folders[name]
	if !ok {
		return folder{}, "", fmt.Errorf("there is no folder called %q", name)
	}
	if rest == "" {
		rest = "."
	}
	return f, rest, nil
}

// beyond is what a call on p touches under another name: what p leads to if a
// link is part of it, or the way the disk spells it if that is different. An
// action is judged by the names it is described with, so a file must not have
// a second name that nobody mentions.
//
// It is what the disk said when the call was described. Nothing an agent can
// do through these tools makes or moves a link.
func (h *Host) beyond(p, verb string) ([]broker.Access, error) {
	f, rest, err := h.split(p)
	if err != nil {
		return nil, err
	}
	real, err := follow(f.root, rest)
	if err != nil || real == rest {
		return nil, err
	}
	return []broker.Access{{Resource: "files:" + path.Join("/", f.Name, real), Verb: verb}}, nil
}

// Look says whether there is a file or folder at p now, and under which path
// the disk has it. The two differ when a link is part of p.
func (h *Host) Look(p string) (real string, there bool) {
	f, rest, err := h.split(p)
	if err != nil {
		return p, false
	}
	if rest, err = follow(f.root, rest); err != nil {
		return p, false
	}
	_, err = f.root.Lstat(rest)
	return path.Join("/", f.Name, rest), err == nil
}

// leadsTo shows a person the other name of the file they are asked about.
func leadsTo(also []broker.Access) []broker.Field {
	var out []broker.Field
	for _, a := range also {
		out = append(out, broker.Field{Label: "Leads to", Value: strings.TrimPrefix(a.Resource, "files:")})
	}
	return out
}

// follow returns the path name leads to: every link in it replaced by what it
// points at, and every part spelled as the disk has it. From the first part
// that cannot be looked at, usually because it does not exist yet, the rest
// is taken as it is written.
func follow(root *os.Root, name string) (string, error) {
	outside := errors.New("the path leads outside its folder")
	at := "."
	todo := strings.Split(name, "/")
	for links := 0; len(todo) > 0; {
		part := todo[0]
		todo = todo[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			if at == "." {
				return "", outside
			}
			at = path.Dir(at)
			continue
		}
		info, err := root.Lstat(path.Join(at, part))
		if err != nil {
			rest := path.Join(append([]string{at, part}, todo...)...)
			if rest == ".." || strings.HasPrefix(rest, "../") {
				return "", outside
			}
			return rest, nil
		}
		if part, err = spelled(root, at, part); err != nil {
			return "", err
		}
		next := path.Join(at, part)
		if info.Mode()&fs.ModeSymlink == 0 {
			at = next
			continue
		}
		if links++; links > 40 {
			return "", errors.New("there are too many links in the path")
		}
		to, err := root.Readlink(next)
		if err != nil {
			return "", plain(err)
		}
		if path.IsAbs(to) {
			return "", outside
		}
		todo = append(strings.Split(to, "/"), todo...)
	}
	return at, nil
}

// spelled returns the name a directory has for one of its entries. Some disks
// answer to "Payroll" when asked for "payroll", and to more than one way of
// writing an accent. Then a file that was not granted, or that a rule
// refuses, could be reached by writing its name differently.
func spelled(root *os.Root, dir, name string) (string, error) {
	if ascii := strings.IndexFunc(name, func(c rune) bool { return c > unicode.MaxASCII }) < 0; ascii {
		other := strings.ToUpper(name)
		if other == name {
			other = strings.ToLower(name)
		}
		if other == name {
			return name, nil // it has no letters
		}
		if _, err := root.Lstat(path.Join(dir, other)); err != nil {
			return name, nil // this disk tells the two apart
		}
	}
	d, err := root.Open(dir)
	if err != nil {
		return "", plain(err)
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return "", plain(err)
	}
	if slices.Contains(names, name) {
		return name, nil
	}
	for _, have := range names {
		if strings.EqualFold(have, name) {
			return have, nil
		}
	}
	return "", plain(fs.ErrNotExist)
}

// Digest returns the SHA-256 and size of a file, for a caller that is about
// to ask for it to be exported.
func (h *Host) Digest(p string) (sum string, size int64, err error) {
	f, rest, err := h.split(p)
	if err != nil {
		return "", 0, err
	}
	return digestIn(f.root, rest)
}

func digestIn(root *os.Root, name string) (string, int64, error) {
	file, err := root.Open(name)
	if err != nil {
		return "", 0, plain(err)
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return "", 0, errors.New("not a regular file")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, file)
	if err != nil {
		return "", 0, plain(err)
	}
	return hex.EncodeToString(hash.Sum(nil)), n, nil
}

// plain strips real paths out of an error, so that nothing about the
// machine's layout is told to an agent or written to the log.
func plain(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errors.New("no such file or folder")
	case errors.Is(err, fs.ErrExist):
		return errors.New("it already exists")
	case errors.Is(err, fs.ErrPermission):
		return errors.New("the broker's own account may not do that")
	}
	if strings.Contains(err.Error(), "escapes") {
		return errors.New("the path leads outside its folder")
	}
	return err
}

func str(args map[string]any, key string) (string, error) {
	s, ok := args[key].(string)
	if !ok || s == "" {
		return "", fmt.Errorf("%s must be a non-empty string", key)
	}
	return s, nil
}

// ---- files

type files struct{ h *Host }

func (files) Name() string { return "files" }

func (t files) Describe(verb string, args map[string]any) (broker.Action, error) {
	p, err := str(args, "path")
	if err != nil {
		return broker.Action{}, err
	}
	f, _, err := t.h.split(p)
	if err != nil {
		return broker.Action{}, err
	}
	also, err := t.h.beyond(p, verb)
	if err != nil {
		return broker.Action{}, err
	}
	switch verb {
	case "list", "read":
		title := map[string]string{"list": "List ", "read": "Read "}[verb] + p
		return broker.Action{Resource: "files:" + p, Effect: policy.Read, Also: also,
			Preview: broker.Preview{Title: title, Fields: leadsTo(also), Reversible: true}}, nil
	case "write":
		text, ok := args["text"].(string)
		if !ok {
			return broker.Action{}, errors.New("text must be a string")
		}
		if len(text) > MaxWrite {
			return broker.Action{}, fmt.Errorf("text is larger than %d bytes", MaxWrite)
		}
		if !f.Write {
			return broker.Action{}, fmt.Errorf("the folder %q is read-only on this machine", f.Name)
		}
		// A write stays on the machine. "text" carries content, not a destination.
		return broker.Action{Resource: "files:" + p, Effect: policy.Write, Also: also, Payload: []string{"text"},
			Preview: broker.Preview{Title: "Write " + p, Reversible: false,
				Fields: append(leadsTo(also), broker.Field{Label: "Text", Value: text})}}, nil
	}
	return broker.Action{}, fmt.Errorf("files has no verb %q", verb)
}

func (t files) Execute(_ context.Context, verb string, args map[string]any) (broker.Result, error) {
	p, _ := args["path"].(string)
	f, rest, err := t.h.split(p)
	if err != nil {
		return broker.Result{}, err
	}
	switch verb {
	case "list":
		dir, err := f.root.Open(rest)
		if err != nil {
			return broker.Result{}, plain(err)
		}
		defer dir.Close()
		entries, err := dir.ReadDir(-1)
		if err != nil {
			return broker.Result{}, plain(err)
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() {
				name += "/"
			}
			names = append(names, name)
		}
		sort.Strings(names)
		more := false
		if len(names) > MaxList {
			names, more = names[:MaxList], true
		}
		list := make([]any, len(names))
		for i, n := range names {
			list[i] = n
		}
		// File names are chosen by whoever made the file, so they are content too.
		return broker.Result{Output: map[string]any{"count": len(entries), "truncated": more},
			Untrusted: map[string]any{"names": list}, Summary: fmt.Sprintf("Listed %d entries in %s", len(entries), p)}, nil
	case "read":
		file, err := f.root.Open(rest)
		if err != nil {
			return broker.Result{}, plain(err)
		}
		defer file.Close()
		if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
			return broker.Result{}, errors.New("not a regular file")
		}
		data, err := io.ReadAll(io.LimitReader(file, MaxRead+1))
		if err != nil {
			return broker.Result{}, plain(err)
		}
		if len(data) > MaxRead {
			return broker.Result{}, fmt.Errorf("the file is larger than %d bytes; a read returns a whole file or nothing", MaxRead)
		}
		if !utf8.Valid(data) {
			return broker.Result{}, errors.New("the file is not text")
		}
		return broker.Result{Output: map[string]any{"bytes": len(data)}, Untrusted: map[string]any{"text": string(data)},
			Summary: "Read " + p, Sources: []receipt.Source{{Ref: "files:" + p, Digest: journal.Digest(data)}}}, nil
	case "write":
		text, _ := args["text"].(string)
		if dir := path.Dir(rest); dir != "." {
			if err := f.root.MkdirAll(dir, 0o750); err != nil {
				return broker.Result{}, plain(err)
			}
		}
		if err := f.root.WriteFile(rest, []byte(text), 0o640); err != nil {
			return broker.Result{}, plain(err)
		}
		return broker.Result{Output: map[string]any{"bytes": len(text)}, Summary: "Wrote " + p,
			Outputs: []receipt.Source{{Ref: "files:" + p, Digest: journal.Digest([]byte(text))}}}, nil
	}
	return broker.Result{}, fmt.Errorf("files has no verb %q", verb)
}

// ---- transfer

type transfer struct{ h *Host }

func (transfer) Name() string { return "transfer" }

var sumRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Describe expects three arguments: the file, the queue, and the SHA-256 of
// the file as the caller saw it. The digest is part of the call, so it is in
// the log and in front of the person who approves, and Execute refuses to
// copy bytes that no longer match it.
func (t transfer) Describe(verb string, args map[string]any) (broker.Action, error) {
	if verb != "export" {
		return broker.Action{}, fmt.Errorf("transfer has no verb %q", verb)
	}
	p, err := str(args, "file")
	if err != nil {
		return broker.Action{}, err
	}
	also, err := t.h.beyond(p, "read")
	if err != nil {
		return broker.Action{}, err
	}
	to, err := str(args, "to")
	if err != nil {
		return broker.Action{}, err
	}
	if !nameRE.MatchString(to) {
		return broker.Action{}, errors.New("to must be the name of an outbound queue")
	}
	if _, ok := t.h.queues[to]; !ok {
		return broker.Action{}, fmt.Errorf("this machine has no outbound queue called %q", to)
	}
	sum, err := str(args, "sha256")
	if err != nil || !sumRE.MatchString(sum) {
		return broker.Action{}, errors.New("sha256 must be the file's SHA-256, as 64 lowercase hex digits")
	}
	size := "unknown"
	if n, ok := args["bytes"].(float64); ok && n >= 0 {
		if size = fmt.Sprintf("%d bytes", int64(n)); n == 1 {
			size = "1 byte"
		}
	}
	return broker.Action{
		Resource: "transfer:" + to,
		// It leaves the machine, so it always waits for a person.
		Effect: policy.Send,
		// Exporting a file is also a read of that file, and needs its own grant.
		Also: append([]broker.Access{{Resource: "files:" + p, Verb: "read"}}, also...),
		Preview: broker.Preview{Title: "Export " + p + " to " + to, Reversible: false, Fields: slices.Concat(
			[]broker.Field{{Label: "File", Value: p}}, leadsTo(also),
			[]broker.Field{{Label: "Size", Value: size}, {Label: "SHA-256", Value: sum}, {Label: "Goes to", Value: "outbound queue " + to}})},
	}, nil
}

func (t transfer) Execute(_ context.Context, _ string, args map[string]any) (broker.Result, error) {
	p, _ := args["file"].(string)
	to, _ := args["to"].(string)
	want, _ := args["sha256"].(string)
	f, rest, err := t.h.split(p)
	if err != nil {
		return broker.Result{}, err
	}
	queue, ok := t.h.queues[to]
	if !ok {
		return broker.Result{}, fmt.Errorf("this machine has no outbound queue called %q", to)
	}
	src, err := f.root.Open(rest)
	if err != nil {
		return broker.Result{}, plain(err)
	}
	defer src.Close()
	if info, err := src.Stat(); err != nil || !info.Mode().IsRegular() {
		return broker.Result{}, errors.New("not a regular file")
	}

	// Copy to a hidden name first, hashing as it goes, and only give the file
	// its real name once the bytes are known to be the ones that were approved.
	name := path.Base(rest)
	if _, err := queue.Lstat(name); err == nil {
		return broker.Result{}, errors.New("a file with that name is already waiting in the queue; nothing was overwritten")
	}
	tmp := ".partial-" + name
	dst, err := queue.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return broker.Result{}, plain(err)
	}
	hash := sha256.New()
	_, err = io.Copy(io.MultiWriter(dst, hash), src)
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	got := hex.EncodeToString(hash.Sum(nil))
	if err == nil && got != want {
		err = errors.New("the file changed after it was shown for approval; nothing was exported")
	}
	if err == nil {
		err = queue.Rename(tmp, name)
	}
	if err != nil {
		queue.Remove(tmp)
		return broker.Result{}, plain(err)
	}
	return broker.Result{Summary: "Exported " + p + " to " + to,
		Outputs: []receipt.Source{{Ref: "transfer:" + to + "/" + name, Digest: "sha256:" + got}}}, nil
}
