// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package crosscheck_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/torchwood"
	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/receipt"
	"golang.org/x/mod/sumdb/tlog"
)

// party can sign checkpoints: a box, or a witness.
type party struct {
	name   string
	key    ed25519.PrivateKey
	public string // its public key as people pass it on
	id     []byte
	alg    byte
}

func newParty(name string, alg byte) party {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{alg, byte(len(name))}, 16))
	data := append([]byte{alg}, key.Public().(ed25519.PublicKey)...)
	id := sha256.Sum256(append([]byte(name+"\n"), data...))
	return party{name: name, key: key, alg: alg, id: id[:4], public: fmt.Sprintf("%s+%x+%s", name, id[:4], base64.StdEncoding.EncodeToString(data))}
}

func (p party) line(signature []byte) string {
	return "— " + p.name + " " + base64.StdEncoding.EncodeToString(slices.Concat(p.id, signature)) + "\n"
}

// sign makes the line for a text, whatever the text is. A witness signs at the time given.
func (p party) sign(text string, at ...uint64) string {
	if p.alg == 1 {
		return p.line(ed25519.Sign(p.key, []byte(text)))
	}
	when := append(at, 1800000000)[0]
	signature := ed25519.Sign(p.key, fmt.Appendf(nil, "cosignature/v1\ntime %d\n%s", when, text))
	return p.line(append(binary.BigEndian.AppendUint64(nil, when), signature...))
}

// tree is a log's records with all the hashes of its tree.
type tree struct {
	records [][]byte
	hashes  []tlog.Hash
}

func (l *tree) ReadHashes(at []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(at))
	for i, x := range at {
		out[i] = l.hashes[x]
	}
	return out, nil
}

func newTree(t testing.TB, records [][]byte) *tree {
	t.Helper()
	l := &tree{records: records}
	for i, r := range records {
		h, err := tlog.StoredHashes(int64(i), r, l)
		if err != nil {
			t.Fatal(err)
		}
		l.hashes = append(l.hashes, h...)
	}
	return l
}

func (l *tree) root(t testing.TB, size int) tlog.Hash {
	t.Helper()
	if size == 0 {
		return sha256.Sum256(nil)
	}
	h, err := tlog.TreeHash(int64(size), l)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// text is the text of a checkpoint for the first records.
func (l *tree) text(t testing.TB, size int) string {
	return torchwood.Checkpoint{Origin: origin, Tree: tlog.Tree{N: int64(size), Hash: l.root(t, size)}}.String()
}

// files lays the first records out as a log's directory, without a checkpoint.
func (l *tree) files(t testing.TB, size int) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for level, entries := 0, size; entries > 0; level, entries = level+1, entries/256 {
		for at := 0; at < entries; at += 256 {
			tile := tlog.Tile{H: 8, L: level, N: int64(at / 256), W: min(256, entries-at)}
			data, err := tlog.ReadTileData(tile, l)
			if err != nil {
				t.Fatal(err)
			}
			out[torchwood.TilePath(tile)] = data
		}
	}
	for at := 0; at < size; at += 256 {
		var data []byte
		width := min(256, size-at)
		for _, r := range l.records[at : at+width] {
			data = append(binary.BigEndian.AppendUint16(data, uint16(len(r))), r...)
		}
		out[torchwood.TilePath(tlog.Tile{H: 8, L: -1, N: int64(at / 256), W: width})] = data
	}
	return out
}

// records are n records of a type nobody knows, which take no replaying.
func records(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = fmt.Appendf(nil, `{"type":"test/v1","n":%d}`, i)
	}
	return out
}

func write(t testing.TB, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// checkLog does with this repository's packages what "trustcore-verify log" does.
func checkLog(q question) (*audit.Report, error) {
	policy, _, err := audit.KeyPolicy(q.Key)
	if err != nil {
		return nil, err
	}
	l, err := audit.Open(os.DirFS(q.Log), policy)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	rep, err := l.Check(ctx)
	if err != nil {
		return nil, err
	}
	var failures []error
	for _, w := range q.Witnesses {
		failures = append(failures, countersigned(w, l.Signed))
	}
	if q.Since != nil {
		_, err := l.Extends(ctx, q.Since)
		failures = append(failures, err)
	}
	return rep, errors.Join(failures...)
}

func countersigned(ask string, signed []byte) error {
	w, err := audit.ParseWitnesses(ask)
	if err != nil {
		return err
	}
	_, err = w.Check(signed)
	return err
}

// checkReceipt does what "trustcore-verify receipt" does.
func checkReceipt(q question) error {
	policy, _, err := audit.KeyPolicy(q.Key)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(q.Receipt)
	if err != nil {
		return err
	}
	r, err := receipt.Parse(data)
	if err != nil {
		return err
	}
	res, err := r.Verify(policy)
	if err != nil {
		return err
	}
	signed, err := r.Checkpoint()
	if err != nil {
		return err
	}
	for _, w := range q.Witnesses {
		if err := countersigned(w, signed); err != nil {
			return err
		}
	}
	if q.Log == "" {
		return nil
	}
	l, err := audit.Open(os.DirFS(q.Log), policy)
	if err != nil {
		return err
	}
	if _, err := l.CheckReceipt(context.Background(), r); err != nil {
		return err
	}
	for _, w := range q.Witnesses {
		if err := countersigned(w, l.Signed); err != nil {
			return err
		}
	}
	rep, err := l.Check(context.Background())
	if err != nil {
		return err
	}
	for _, p := range rep.Problems {
		if p.Index == res.Index {
			return errors.New(p.String())
		}
	}
	return nil
}

// agree asks both about a log or a receipt. want says what the answer should be.
func (s *second) agree(t testing.TB, what string, q question, want bool) {
	t.Helper()
	var rep *audit.Report
	var err error
	if q.Receipt != "" {
		err = checkReceipt(q)
	} else {
		rep, err = checkLog(q)
	}
	a := s.ask(t, q)
	good := err == nil && (rep == nil || rep.OK())
	switch {
	case good != a.OK || (rep == nil && q.Receipt == "") != (a.Root == "" && q.Receipt == ""):
		t.Errorf("%s: they disagree\n  trustcore-verify: %v\n  second checker:   %q %v", what, err, a.Failures, a.Problems)
	case good != want:
		t.Errorf("%s: both say %v, which is wrong: %v", what, good, err)
	case rep != nil:
		if err := differ(rep, a); err != nil || rep.Root != a.Root {
			t.Errorf("%s: root %s and %s: %v", what, rep.Root, a.Root, err)
		}
	}
}

func TestBothAgreeAboutLogsOfEverySize(t *testing.T) {
	t.Parallel()
	s, box := startSecond(t), newParty(origin, 1)
	sizes := []int{0, 1, 2, 3, 7, 255, 256, 257, 511, 512, 513, 70000}
	l := newTree(t, records(slices.Max(sizes)))
	for _, n := range sizes {
		files, text := l.files(t, n), l.text(t, n)
		files["checkpoint"] = []byte(text + "\n" + box.sign(text))
		q := question{Log: write(t, files), Key: box.public}
		s.agree(t, fmt.Sprintf("%d records", n), q, true)
	}
	recs := day(t)
	l = newTree(t, recs)
	files, text := l.files(t, len(recs)), l.text(t, len(recs))
	files["checkpoint"] = []byte(text + "\n" + box.sign(text))
	s.agree(t, "the day", question{Log: write(t, files), Key: box.public}, true)
}

func TestBothAgreeAboutTamperedFiles(t *testing.T) {
	t.Parallel()
	s, box := startSecond(t), newParty(origin, 1)
	const n = 600
	l := newTree(t, records(900))
	good := l.files(t, n)
	good["checkpoint"] = []byte(l.text(t, n) + "\n" + box.sign(l.text(t, n)))
	if len(good) != 8 { // 3 bundles, 3 tiles of leaves, 1 tile above, and the checkpoint
		t.Fatalf("the log has %d files: %v", len(good), slices.Sorted(maps.Keys(good)))
	}
	try := func(what string, want bool, do func(files map[string][]byte)) {
		t.Helper()
		files := maps.Clone(good)
		do(files)
		s.agree(t, what, question{Log: write(t, files), Key: box.public}, want)
	}
	for _, name := range slices.Sorted(maps.Keys(good)) {
		flip := func(i int) func(map[string][]byte) {
			return func(f map[string][]byte) { f[name] = slices.Clone(f[name]); f[name][i] ^= 1 }
		}
		size := len(good[name])
		try(name+" is gone", false, func(f map[string][]byte) { delete(f, name) })
		try(name+" is empty", false, func(f map[string][]byte) { f[name] = nil })
		try(name+" ends early", false, func(f map[string][]byte) { f[name] = f[name][:size-1] })
		try(name+" goes on", false, func(f map[string][]byte) { f[name] = append(slices.Clone(f[name]), 0) })
		try(name+" begins with another byte", false, flip(0))
		try(name+" has another byte in the middle", false, flip(size/2))
		try(name+" ends with another byte", false, flip(size-2))
	}
	// The log grew after its checkpoint was read, and the partial tiles are gone.
	grown := func(f map[string][]byte) {
		for name := range f {
			if strings.Contains(name, "002.p/") {
				delete(f, name)
			}
		}
		for name, data := range l.files(t, 900) {
			if strings.HasSuffix(name, "/002") {
				f[name] = data
			}
		}
	}
	try("the log grew", true, grown)
	try("the log grew, and what came after is damaged", true, func(f map[string][]byte) {
		grown(f)
		f["tile/0/002"] = f["tile/0/002"][:89*32-1]
		f["tile/entries/002"] = f["tile/entries/002"][:len(f["tile/entries/002"])-1]
	})
	try("the log grew, and a needed hash is damaged", false, func(f map[string][]byte) {
		grown(f)
		f["tile/0/002"] = f["tile/0/002"][:88*32-1]
	})
	try("a partial tile that is wrong next to a full one that is right", false, func(f map[string][]byte) {
		old := f["tile/0/002.p/88"]
		grown(f)
		f["tile/0/002.p/88"] = old[:len(old)-1]
	})
	try("a partial bundle that is wrong next to a full one that is right", false, func(f map[string][]byte) {
		old := f["tile/entries/002.p/88"]
		grown(f)
		f["tile/entries/002.p/88"] = append(slices.Clone(old), 0)
	})
	try("a file nobody asked for", true, func(f map[string][]byte) { f["tile/0/003"] = []byte("x") })
}

func TestBothAgreeAboutCheckpoints(t *testing.T) {
	t.Parallel()
	s, box, other := startSecond(t), newParty(origin, 1), newParty("else.test/activity", 1)
	same := newParty(origin, 1) // the box's name, another key
	same.key = other.key
	same.id = []byte{1, 2, 3, 4}
	const n = 3
	l := newTree(t, records(n))
	files := l.files(t, n)
	text := l.text(t, n)
	hash := l.root(t, n)
	root := base64.StdEncoding.EncodeToString(hash[:])
	try := func(what string, want bool, note string) {
		t.Helper()
		f := maps.Clone(files)
		f["checkpoint"] = []byte(note)
		s.agree(t, what, question{Log: write(t, f), Key: box.public}, want)
	}
	signed := func(text string) string { return text + "\n" + box.sign(text) }

	for what, c := range map[string]struct {
		text string
		want bool
	}{
		"as it should be":        {text, true},
		"another line":           {text + "more\n", true},
		"a line with a space":    {text + " \n", true},
		"a line with a delete":   {text + "\x7f\n", true},
		"a line in another way":  {text + "ü\u2028\n", true},
		"an empty line":          {text + "\nmore\n", false},
		"a line without an end":  {text + "more", false},
		"a tab":                  {text + "\t\n", false},
		"a carriage return":      {strings.ReplaceAll(text, "\n", "\r\n"), false},
		"bytes that are no text": {text + "\xff\n", false},
		"a plus":                 {origin + "\n+3\n" + root + "\n", false},
		"a zero in front":        {origin + "\n03\n" + root + "\n", false},
		"a space after":          {origin + "\n3 \n" + root + "\n", false},
		"other digits":           {origin + "\n٣\n" + root + "\n", false},
		"no number":              {origin + "\n\n" + root + "\n", false},
		"a minus":                {origin + "\n-3\n" + root + "\n", false},
		"too large a number":     {origin + "\n9223372036854775808\n" + root + "\n", false},
		"more than there is":     {origin + "\n4\n" + root + "\n", false},
		"less than there is":     {origin + "\n2\n" + root + "\n", false},
		"none, with a root":      {origin + "\n0\n" + root + "\n", false},
		"no root":                {origin + "\n3\n\n", false},
		"two lines":              {origin + "\n3\n", false},
		"half a root":            {origin + "\n3\n" + root[:20] + "\n", false},
		"no padding":             {origin + "\n3\n" + strings.TrimRight(root, "=") + "\n", false},
		"too much padding":       {origin + "\n3\n" + root + "=\n", false},
		"another alphabet":       {origin + "\n3\n" + strings.Repeat("_", 43) + "=\n", false},
		"another root":           {origin + "\n3\n" + strings.Repeat("A", 43) + "=\n", false},
		"another name":           {"else.test/activity\n3\n" + root + "\n", false},
		"no name":                {"\n3\n" + root + "\n", false},
		"too long":               {text + strings.Repeat("a line\n", 150000), false},
		"long":                   {text + strings.Repeat("a line\n", 100000), true},
	} {
		try("a checkpoint with "+what, c.want, signed(c.text))
	}

	bad := box.line(make([]byte, 64))
	mine := box.sign(text)
	// The same signature with the order of the group added to its second
	// half. It would pass a check that does not look at that half's size.
	raw := ed25519.Sign(box.key, []byte(text))
	order, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	half := slices.Clone(raw[32:])
	slices.Reverse(half)
	sum := new(big.Int).Add(new(big.Int).SetBytes(half), order).FillBytes(make([]byte, 32))
	slices.Reverse(sum)
	for what, c := range map[string]struct {
		lines string
		want  bool
	}{
		"nothing":                         {"", false},
		"an empty line":                   {"\n", false},
		"another box":                     {other.sign(text), false},
		"the box, for another text":       {box.sign(text + "x\n"), false},
		"another box and the box":         {other.sign(text) + mine, true},
		"the box and one with its name":   {mine + same.sign(text), true},
		"only one with its name":          {same.sign(text), false},
		"a bad one by a name not known":   {other.line(make([]byte, 64)) + mine, true},
		"a bad one by the box":            {bad, false},
		"a bad one and then a good one":   {bad + mine, false},
		"a good one and then a bad one":   {mine + bad, true},
		"a good one twice":                {mine + mine, true},
		"the order added":                 {box.line(slices.Concat(raw[:32], sum)), false},
		"half a signature":                {box.line(raw[:32]), false},
		"a signature with a byte more":    {box.line(append(slices.Clone(raw), 0)), false},
		"100 lines":                       {strings.Repeat(other.sign(text), 99) + mine, true},
		"101 lines":                       {strings.Repeat(other.sign(text), 100) + mine, false},
		"a line without an end":           {strings.TrimSuffix(mine, "\n"), false},
		"a line of another kind":          {mine + "signed by nobody\n", false},
		"a hyphen":                        {strings.Replace(mine, "—", "-", 1), false},
		"two spaces":                      {strings.Replace(mine, origin+" ", origin+"  ", 1), false},
		"a space at the end":              {strings.Replace(mine, "\n", " \n", 1), false},
		"a carriage return":               {strings.Replace(mine, "\n", "\r\n", 1), false},
		"a name with a space in it":       {"— a\u00a0b AAAAAAA=\n" + mine, false},
		"a name with another space in it": {"— a\u3000b AAAAAAA=\n" + mine, false},
		"a name with a plus in it":        {"— a+b AAAAAAA=\n" + mine, false},
		"a name that is odd":              {"— a\u200bb\u180e\x7f AAAAAAA=\n" + mine, true},
		"no name":                         {"—  AAAAAAA=\n" + mine, false},
		"four bytes":                      {"— ab AAAAAA==\n" + mine, false},
		"five bytes":                      {"— ab AAAAAAA=\n" + mine, true},
		"bits left over":                  {"— ab AAAAAAB=\n" + mine, true},
		"no base64":                       {"— ab AAAA*AA=\n" + mine, false},
		"no signature":                    {"— ab\n" + mine, false},
		"an empty line inside":            {other.sign(text) + "\n" + mine, false},
	} {
		try("a checkpoint signed with "+what, c.want, text+"\n"+c.lines)
	}
	try("a file that is empty", false, "")
	try("a file without signatures", false, text)
	try("a file with two texts", false, text+"\n"+signed(text))

	dir := func() string {
		f := maps.Clone(files)
		f["checkpoint"] = []byte(signed(text))
		return write(t, f)
	}()
	name, rest, _ := strings.Cut(box.public, "+")
	id, data, _ := strings.Cut(rest, "+")
	for what, c := range map[string]struct {
		key  string
		want bool
	}{
		"as it should be":  {box.public, true},
		"in capitals":      {name + "+" + strings.ToUpper(id) + "+" + data, true},
		"of another box":   {other.public, false},
		"with another id":  {name + "+01020304+" + data, false},
		"with a short id":  {name + "+" + id[1:] + "+" + data, false},
		"without a name":   {"+" + id + "+" + data, false},
		"without its data": {name + "+" + id + "+", false},
		"cut short":        {box.public[:len(box.public)-4], false},
		"with more":        {box.public + "AAAA", false},
		"of a witness":     {newParty(origin, 4).public, false},
		"of another kind":  {newParty(origin, 2).public, false},
		"that is nothing":  {"", false},
	} {
		s.agree(t, "a key "+what, question{Log: dir, Key: c.key}, c.want)
	}
}

func TestBothAgreeAboutWitnesses(t *testing.T) {
	t.Parallel()
	s, box := startSecond(t), newParty(origin, 1)
	one, two, three := newParty("one.example", 4), newParty("two.test.example", 4), newParty("three.example", 4)
	impostor := newParty("one.example", 4)
	impostor.key = two.key
	l := newTree(t, records(3))
	files, text := l.files(t, 3), l.text(t, 3)

	who := "witness 1 " + one.public + " http://10.0.4.2:8770\n witness 2\t" + two.public + " # the auditor\n\n# more\nwitness 3 " + three.public + "\n"
	asks := map[string]string{
		"one": one.public, "two of three": who + "group g 2 1 2 3\nquorum g", "all of three": who + "group g all 1 2 3\nquorum g",
		"any of three": who + "group g any 1 2 3\nquorum g", "one by name": who + "quorum 1", "groups": who + "group a any 1 2\ngroup b all a 3\nquorum b\n",
		"quorum first": "quorum 1\n" + who,
	}
	refused := map[string]string{
		"nothing": "", "no quorum": who, "quorum none": who + "quorum none", "two quorums": who + "quorum 1\nquorum 2", "a stranger": who + "quorum 4",
		"zero of three": who + "group g 0 1 2 3\nquorum g", "four of three": who + "group g 4 1 2 3\nquorum g", "a word of three": who + "group g most 1 2 3\nquorum g",
		"one twice": who + "group g 2 1 1\nquorum g", "one in two groups": who + "group a any 1\ngroup b any 1 2\ngroup g all a b\nquorum g",
		"one key twice": who + "witness 4 " + one.public + "\nquorum 4", "one name twice": who + "witness 1 " + newParty("four.example", 4).public + "\nquorum 1",
		"a group before its members": "group g any 1 2\n" + who + "quorum g", "a group in itself": who + "group g any g\nquorum g",
		"a group with a name that is taken": who + "group 1 any 2 3\nquorum 1", "a log": "log " + box.public + "\n" + who + "quorum 1",
		"a group of nobody": who + "group g any\nquorum g", "a line of another kind": who + "quorum 1\nplease", "a log's key": box.public,
		"a key cut short": one.public[:len(one.public)-4], "a key with another id": strings.Replace(one.public, "one.", "won.", 1),
	}
	future := one.sign(text, 1<<63)
	signers := map[string]string{
		"nobody": "", "1": one.sign(text), "2": two.sign(text), "1 and 2": one.sign(text) + two.sign(text), "2 and 3": two.sign(text) + three.sign(text),
		"everybody": three.sign(text) + two.sign(text) + one.sign(text), "1 twice": one.sign(text) + one.sign(text), "somebody else": impostor.line(make([]byte, 72)),
		"1 badly": one.line(make([]byte, 72)) + two.sign(text), "1 for another text": one.sign(text + "x\n"), "1 in short": one.line(make([]byte, 71)),
		"1 after the end of time": future, "1 at the end of time": one.sign(text, 1<<63-1), "1 at the beginning": one.sign(text, 0),
		"1 as a log would": one.line(ed25519.Sign(one.key, []byte(text))),
	}
	met := map[string][]string{
		"one": {"1", "1 and 2", "everybody", "1 twice", "1 at the end of time", "1 at the beginning"}, "two of three": {"1 and 2", "2 and 3", "everybody"},
		"all of three": {"everybody"}, "any of three": {"1", "2", "1 and 2", "2 and 3", "everybody", "1 twice", "1 at the end of time", "1 at the beginning"},
		"groups": {"2 and 3", "everybody"},
	}
	met["one by name"], met["quorum first"] = met["one"], met["one"]
	for by, lines := range signers {
		f := maps.Clone(files)
		f["checkpoint"] = []byte(text + "\n" + box.sign(text) + lines)
		dir := write(t, f)
		s.agree(t, by+" signed, nobody asked", question{Log: dir, Key: box.public}, true)
		for what, ask := range asks {
			s.agree(t, by+" signed, asked for "+what, question{Log: dir, Key: box.public, Witnesses: []string{ask}}, slices.Contains(met[what], by))
		}
		if by == "everybody" {
			for what, ask := range refused {
				s.agree(t, "asked for "+what, question{Log: dir, Key: box.public, Witnesses: []string{ask}}, false)
			}
			s.agree(t, "asked for two", question{Log: dir, Key: box.public, Witnesses: []string{one.public, two.public}}, true)
			s.agree(t, "asked for two, one unknown", question{Log: dir, Key: box.public, Witnesses: []string{one.public, impostor.public, newParty("four.example", 4).public}}, false)
		}
	}
}

func TestBothAgreeAboutGrowth(t *testing.T) {
	t.Parallel()
	s, box, other := startSecond(t), newParty(origin, 1), newParty("else.test/activity", 1)
	l := newTree(t, records(700))
	changed := records(700)
	changed[0] = []byte(`{}`)
	fork := newTree(t, changed)
	for _, n := range []int{0, 1, 256, 300, 700} {
		files, text := l.files(t, n), l.text(t, n)
		files["checkpoint"] = []byte(text + "\n" + box.sign(text))
		q := question{Log: write(t, files), Key: box.public}
		for _, m := range []int{0, 1, 2, 255, 256, 257, 300, 513, 700} {
			text := l.text(t, m)
			q.Since = []byte(text + "\n" + box.sign(text))
			s.agree(t, fmt.Sprintf("%d records now, %d before", n, m), q, m <= n)
			text = fork.text(t, m)
			q.Since = []byte(text + "\n" + box.sign(text))
			s.agree(t, fmt.Sprintf("%d records now, %d others before", n, m), q, m == 0)
		}
		q.Since = []byte(text + "\n" + other.sign(text))
		s.agree(t, "an older checkpoint by somebody else", q, false)
		text = torchwood.Checkpoint{Origin: origin, Tree: tlog.Tree{}}.String()
		q.Since = []byte(text + "\n" + box.sign(text))
		s.agree(t, "an older checkpoint with an impossible root", q, false)
	}
}

func TestBothAgreeAboutReceipts(t *testing.T) {
	t.Parallel()
	s, box, other := startSecond(t), newParty(origin, 1), newParty("else.test/activity", 1)
	recs := day(t)
	l := newTree(t, recs)
	dir := t.TempDir()
	try := func(what string, want bool, file []byte, q question) {
		t.Helper()
		q.Receipt = filepath.Join(dir, "receipt.txt")
		if err := os.WriteFile(q.Receipt, file, 0o644); err != nil {
			t.Fatal(err)
		}
		if q.Key == "" {
			q.Key = box.public
		}
		s.agree(t, what, q, want)
	}
	make := func(l *tree, i, n int) []byte {
		t.Helper()
		proof, err := tlog.ProveRecord(int64(n), int64(i), l)
		if err != nil {
			t.Fatal(err)
		}
		text := l.text(t, n)
		return slices.Concat(l.records[i], []byte("\n\n"), torchwood.FormatProof(int64(i), proof, []byte(text+"\n"+box.sign(text))))
	}
	log := func(recs [][]byte) string {
		l := newTree(t, recs)
		files, text := l.files(t, len(recs)), l.text(t, len(recs))
		files["checkpoint"] = []byte(text + "\n" + box.sign(text))
		return write(t, files)
	}

	var at []int
	for i, r := range recs {
		if bytes.Contains(r, []byte(`"type":"`+receipt.StatementType)) {
			at = append(at, i)
			for n := i + 1; n <= len(recs); n++ {
				try(fmt.Sprintf("record %d of %d", i, n), true, make(l, i, n), question{})
			}
			try(fmt.Sprintf("record %d, with the log", i), true, make(l, i, len(recs)), question{Log: log(recs)})
		} else if i < 5 {
			try(fmt.Sprintf("record %d, which is no receipt", i), false, make(l, i, len(recs)), question{})
		}
	}
	i, n := at[0], len(recs)
	good := string(make(l, i, n))
	head, tail, _ := strings.Cut(good, "\n\n")
	statement := string(recs[i])
	index := fmt.Sprintf("\nindex %d\n", i)
	hashes := strings.Split(strings.SplitN(tail, "\n\n", 2)[0], "\n")[2:]

	try("by another box", false, []byte(good), question{Key: other.public})
	try("a witness who did not sign", false, []byte(good), question{Witnesses: []string{newParty("one.example", 4).public}})
	for what, c := range map[string]struct{ from, to string }{
		"another person":           {`"who":"dana"`, `"who":"sam"`},
		"another log":              {`"log":"box.test/activity"`, `"log":"else.test/activity"`},
		"a space more":             {`{"type"`, `{ "type"`},
		"a carriage return":        {"}\n\n", "}\r\n\r\n"},
		"no empty line":            {"\n\nc2sp", "\nc2sp"},
		"a line more":              {"\n\nc2sp", "\n\n\nc2sp"},
		"another header":           {"tlog-proof@v1", "tlog-proof@v2"},
		"a header with more":       {"tlog-proof@v1", "tlog-proof@v1 "},
		"no index":                 {index, "\n"},
		"the index before":         {index, fmt.Sprintf("\nindex %d\n", i-1)},
		"the index after":          {index, fmt.Sprintf("\nindex %d\n", i+1)},
		"an index far off":         {index, "\nindex 5000\n"},
		"an index too large":       {index, "\nindex 9223372036854775808\n"},
		"an index below zero":      {index, "\nindex -1\n"},
		"an index with a plus":     {index, fmt.Sprintf("\nindex +%d\n", i)},
		"an index with a zero":     {index, fmt.Sprintf("\nindex 0%d\n", i)},
		"an index and more":        {index, fmt.Sprintf("\nindex %d x\n", i)},
		"two indexes":              {index, index + index[1:]},
		"extra that is no base64":  {index, "\nextra !" + index},
		"extra after the index":    {index, index + "extra AAAA\n"},
		"one hash less":            {"\n" + hashes[0] + "\n", "\n"},
		"one hash twice":           {"\n" + hashes[0] + "\n", "\n" + hashes[0] + "\n" + hashes[0] + "\n"},
		"two hashes changed round": {hashes[0] + "\n" + hashes[1], hashes[1] + "\n" + hashes[0]},
		"a hash more at the end":   {hashes[len(hashes)-1] + "\n", hashes[len(hashes)-1] + "\n" + hashes[0] + "\n"},
		"half a hash":              {hashes[0], hashes[0][:20]},
		"a hash with a space":      {hashes[0], hashes[0] + " "},
		"another size":             {fmt.Sprintf("\n%d\n", n), fmt.Sprintf("\n%d\n", n-1)},
	} {
		if !strings.Contains(good, c.from) {
			t.Fatalf("%s: the receipt has no %q", what, c.from)
		}
		try("a receipt with "+what, false, []byte(strings.Replace(good, c.from, c.to, 1)), question{})
	}
	for _, extra := range []string{"\nextra ", "\nextra AAAA"} {
		try("a receipt with extra", true, []byte(strings.Replace(good, index, extra+index, 1)), question{})
	}
	try("nothing", false, nil, question{})
	try("a statement", false, []byte(head), question{})
	try("a proof", false, []byte(tail), question{})

	// Statements that are in the log and are none, or cannot be read.
	for what, st := range map[string]string{
		"a name twice":       strings.Replace(statement, "{", `{"who":"sam",`, 1),
		"another type":       strings.Replace(statement, receipt.StatementType, "ai-receipt/v2", 1),
		"another log's name": strings.Replace(statement, `"log":"box`, `"log":"fox`, 1),
		"a wrong member":     strings.Replace(statement, `"who":"dana"`, `"who":5`, 1),
		"more after it":      statement + " 1",
		"only an array":      "[]",
	} {
		other := slices.Clone(recs)
		other[i] = []byte(st)
		try("a statement with "+what, false, make(newTree(t, other), i, n), question{})
	}
	try("a statement with a member that is not known", true, func() []byte {
		other := slices.Clone(recs)
		other[i] = []byte(strings.Replace(statement, "{", `{"more":[{}],`, 1))
		return make(newTree(t, other), i, n)
	}(), question{})

	// A good receipt next to another log.
	other2 := slices.Clone(recs)
	other2[i], other2[i-1] = other2[i-1], other2[i]
	try("a log that has it elsewhere", false, []byte(good), question{Log: log(other2)})
	try("a log that is too short", false, []byte(good), question{Log: log(recs[:i])})
	try("a log that goes on", true, []byte(good), question{Log: log(slices.Concat(recs, recs[:1]))})
	// The statement is in the log, and does not fit the task's records.
	other3 := slices.Clone(recs)
	each(other3[2:3], func(fields) bool { return true }, set("who", "kim"))
	each(other3[3:4], func(fields) bool { return true }, set("reason", "nothing"))
	l3 := newTree(t, other3)
	try("a log with another record of the task", false, make(l3, i, n), question{Log: log(other3)})
	try("the same without the log", true, make(l3, i, n), question{})
}

// TestBothAgreeAboutDamage changes bytes at random. A text that is changed
// is signed again, so that the two get further than the signature.
func TestBothAgreeAboutDamage(t *testing.T) {
	t.Parallel()
	s, box, other := startSecond(t), newParty(origin, 1), newParty("else.test/activity", 1)
	r := rand.New(rand.NewPCG(*seed, 1))
	l := newTree(t, records(3))
	files, text := l.files(t, 3), l.text(t, 3)
	dir := write(t, files)
	damage := func(s string) string {
		b := []byte(s)
		for range 1 + r.IntN(2) {
			i := r.IntN(len(b))
			c := pick(&maker{Rand: r}, []byte("\n\n\n \r\t+=-0123AZaz—\x00\x7f\x80\xc2\xa0\xff"))
			switch r.IntN(4) {
			case 0:
				b[i] = c
			case 1:
				b = slices.Insert(b, i, c)
			case 2:
				b = slices.Delete(b, i, i+1)
			case 3:
				j := r.IntN(len(b))
				b[i], b[j] = b[j], b[i]
			}
		}
		return string(b)
	}
	good := 0
	for n := range *rounds {
		var file string
		if n%2 == 0 {
			changed := damage(text)
			file = changed + "\n" + box.sign(changed)
		} else {
			file = text + "\n" + damage(other.sign(text)+box.sign(text))
		}
		if err := os.WriteFile(filepath.Join(dir, "checkpoint"), []byte(file), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := checkLog(question{Log: dir, Key: box.public})
		if err == nil {
			good++
		}
		if a := s.ask(t, question{Log: dir, Key: box.public}); (err == nil) != (len(a.Failures) == 0) {
			t.Errorf("they disagree\n  trustcore-verify: %v\n  second checker:   %q\n%q", err, a.Failures, file)
		}
	}
	t.Logf("%d checkpoints were still good", good)
}

// The second checker is also a program that a person can run.
func TestTheSecondCheckerAsACommand(t *testing.T) {
	t.Parallel()
	box, one := newParty(origin, 1), newParty("one.example", 4)
	recs := day(t)
	l := newTree(t, recs)
	files, text := l.files(t, len(recs)), l.text(t, len(recs))
	files["checkpoint"] = []byte(text + "\n" + box.sign(text) + one.sign(text))
	files["older"] = []byte(l.text(t, 9) + "\n" + box.sign(l.text(t, 9)))
	files["box.pub"], files["one.pub"] = []byte(box.public+"\n"), []byte(one.public+"\n")
	at := slices.IndexFunc(recs, func(r []byte) bool { return bytes.Contains(r, []byte(receipt.StatementType)) })
	proof, err := tlog.ProveRecord(int64(len(recs)), int64(at), l)
	if err != nil {
		t.Fatal(err)
	}
	files["receipt.txt"] = slices.Concat(recs[at], []byte("\n\n"), torchwood.FormatProof(int64(at), proof, files["checkpoint"]))
	dir := write(t, files)
	in := func(name string) string { return filepath.Join(dir, name) }
	run := func(want int, says string, args ...string) {
		t.Helper()
		cmd := python(t, args...)
		out, _ := cmd.CombinedOutput()
		out = bytes.ReplaceAll(out, []byte("\r\n"), []byte("\n")) // as Python writes a new line on Windows
		if cmd.ProcessState.ExitCode() != want || !strings.Contains(string(out), says) {
			t.Errorf("%v: exit status %d, want %d and %q\n%s", args, cmd.ProcessState.ExitCode(), want, says, out)
		}
	}
	run(0, "OK\n", "log", dir, "--key", box.public)
	run(0, "OK\n", "log", dir, "--key", in("box.pub"), "--witness", in("one.pub"), "--since", in("older"))
	run(0, `"ok": true`, "log", dir, "--key", in("box.pub"), "--json")
	run(0, "OK\n", "receipt", in("receipt.txt"), "--key", in("box.pub"), "--witness", in("one.pub"), "--log", dir)
	run(1, "FAILED\n", "log", dir, "--key", newParty("else.test/activity", 1).public)
	run(1, "FAILED\n", "log", dir, "--key", in("box.pub"), "--witness", newParty("two.example", 4).public)
	run(1, "FAILED\n", "receipt", in("receipt.txt"), "--key", newParty("else.test/activity", 1).public)
	run(2, "that is not a key", "log", dir, "--key", "nothing")
	run(2, "No such file", "receipt", in("nothing"), "--key", in("box.pub"))
	if err := os.WriteFile(in("tile/entries/000.p/"+fmt.Sprint(len(recs))), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	run(1, "FAILED\n", "log", dir, "--key", in("box.pub"))
}
