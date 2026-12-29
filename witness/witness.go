// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package witness is a witness for activity logs: a program that runs
// somewhere the box cannot reach into, remembers how far each log had got,
// and countersigns a log's newest checkpoint only if it continues the one it
// countersigned before.
//
// A log's own signature shows who wrote it. It does not show that the log
// was never cut short, rewritten, or shown to two people in two versions,
// because whoever holds the key can sign all of those. A witness will not
// put its name to any of them, so a reader who asks for its signature finds
// out.
//
// It speaks the add-checkpoint call of https://c2sp.org/tlog-witness and
// signs as https://c2sp.org/tlog-cosignature says. Both are published
// formats: a log that is not ours can use this witness, and our log can use
// a witness that is not this one.
//
// What a witness is told is a log's name, its number of records, a hash, and
// the moment it grew. No record is ever sent to it.
package witness

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"filippo.io/torchwood"
	"github.com/bazylhorsey/trustcore-open/internal/durable"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// Files in a witness's directory.
const (
	KeyFile    = "witness.key" // the private key it countersigns with
	PublicFile = "witness.pub" // the public key, to hand to whoever checks logs
	LogsDir    = "logs"        // one file per log it countersigns
	lockFile   = "lock"
)

const recordFormat = "trustcore-witness/v1"

// The first byte of a cosignature key, from c2sp.org/tlog-cosignature.
const algCosignature = 4

// maxRequest bounds one request: 63 hashes and a checkpoint with a few
// signatures fit in a small part of it.
const maxRequest = 64 << 10

// Init creates a witness: a directory with a new key. The name is what
// appears next to its signatures, for example "witness.it-provider.example".
// It returns the public key.
func Init(dir, name string) (string, error) {
	if name == "" {
		return "", errors.New("a witness needs a name, for example witness.it-provider.example")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	v, err := torchwood.NewCosignatureVerifierFromKey(name, public)
	if err != nil {
		return "", fmt.Errorf("%q cannot be a witness's name: use letters, digits, dots, dashes and slashes", name)
	}
	if err := os.MkdirAll(filepath.Join(dir, LogsDir), 0o700); err != nil {
		return "", err
	}
	if _, err := os.Lstat(filepath.Join(dir, KeyFile)); err == nil {
		return "", fmt.Errorf("%s already holds a witness's key; nothing was changed", dir)
	}
	secret := fmt.Sprintf("PRIVATE+KEY+%s+%08x+%s\n", name, v.KeyHash(),
		base64.StdEncoding.EncodeToString(append([]byte{algCosignature}, private.Seed()...)))
	if err := durable.Write(filepath.Join(dir, KeyFile), []byte(secret), 0o600); err != nil {
		return "", err
	}
	return v.String(), durable.Write(filepath.Join(dir, PublicFile), []byte(v.String()+"\n"), 0o644)
}

func loadSigner(dir string) (*torchwood.CosignatureSigner, error) {
	path := filepath.Join(dir, KeyFile)
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("no witness key: %w (run \"trustcore-witness init\" first)", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by other accounts; restrict it with chmod 600", path)
	}
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	bad := fmt.Errorf("%s does not hold a witness's key", path)
	parts := strings.SplitN(strings.TrimSpace(string(text)), "+", 5)
	if len(parts) != 5 || parts[0] != "PRIVATE" || parts[1] != "KEY" {
		return nil, bad
	}
	raw, err := base64.StdEncoding.DecodeString(parts[4])
	if err != nil || len(raw) != 1+ed25519.SeedSize || raw[0] != algCosignature {
		return nil, bad
	}
	s, err := torchwood.NewCosignatureSigner(parts[2], ed25519.NewKeyFromSeed(raw[1:]))
	if err != nil || fmt.Sprintf("%08x", s.KeyHash()) != parts[3] {
		return nil, bad
	}
	return s, nil
}

// A record is what the witness remembers about one log. Checkpoint is the
// newest one it countersigned, exactly as the log signed it.
type record struct {
	Format     string   `json:"format"`
	Log        string   `json:"log"` // the log's public key
	Checkpoint string   `json:"checkpoint,omitempty"`
	Signed     string   `json:"signed,omitempty"` // when, by the witness's clock
	Refused    *Refusal `json:"refused,omitempty"`
}

// A Refusal is the last thing a witness was offered for a log and would not
// sign. It is cleared when the log next offers something it can sign.
type Refusal struct {
	Time string `json:"time"`
	Why  string `json:"why"`
}

// fileFor names the file for a log. Names of logs hold slashes and the like,
// so the file is named after a hash of it.
func fileFor(dir, origin string) string {
	h := sha256.Sum256([]byte(origin))
	return filepath.Join(dir, LogsDir, hex.EncodeToString(h[:16])+".json")
}

func proofFor(dir, origin string) string {
	return strings.TrimSuffix(fileFor(dir, origin), ".json") + ".two-histories.txt"
}

func load(dir, origin string) (*record, error) {
	data, err := os.ReadFile(fileFor(dir, origin))
	if err != nil {
		return nil, err
	}
	var r record
	if err := json.Unmarshal(data, &r); err != nil || r.Format != recordFormat {
		return nil, fmt.Errorf("%s is damaged, or from another version", fileFor(dir, origin))
	}
	if name, _, _ := strings.Cut(r.Log, "+"); name != origin {
		return nil, fmt.Errorf("%s is for another log", fileFor(dir, origin))
	}
	return &r, nil
}

func (r *record) save(dir string) error {
	name, _, _ := strings.Cut(r.Log, "+")
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return durable.Write(fileFor(dir, name), append(data, '\n'), 0o600)
}

// newest reads back the checkpoint that was countersigned last. The zero
// Checkpoint stands for a log that was never countersigned.
func (r *record) newest() (torchwood.Checkpoint, error) {
	if r.Checkpoint == "" {
		return torchwood.Checkpoint{}, nil
	}
	text, _, ok := strings.Cut(r.Checkpoint, "\n\n")
	if !ok {
		return torchwood.Checkpoint{}, errors.New("the remembered checkpoint is damaged")
	}
	return torchwood.ParseCheckpoint(text + "\n")
}

// Add tells the witness in dir to countersign the log with this public key.
// It can be done while the witness runs. It returns the log's name.
func Add(dir, logKey string) (string, error) {
	logKey = strings.TrimSpace(logKey)
	v, err := torchwood.NewLogVerifier(logKey)
	if err != nil {
		return "", fmt.Errorf("that is not a log's public key: %w", err)
	}
	if _, err := os.Stat(filepath.Join(dir, KeyFile)); err != nil {
		return "", fmt.Errorf("no witness key: %w (run \"trustcore-witness init\" first)", err)
	}
	switch old, err := load(dir, v.Name()); {
	case err == nil && old.Log == logKey:
		return v.Name(), nil
	case err == nil:
		// Taking the new key would throw away what is remembered under the
		// old one, which is what someone replacing a log would want.
		return "", fmt.Errorf("the log %s is already known under another key (%s). A box that was set up again needs a new name for its log", v.Name(), old.Log)
	case !errors.Is(err, os.ErrNotExist):
		return "", err
	}
	return v.Name(), (&record{Format: recordFormat, Log: logKey}).save(dir)
}

// Seen is what a witness knows about one log.
type Seen struct {
	Log     string    // its name
	Key     string    // its public key
	Records int64     // how many records the newest countersigned checkpoint covers
	Signed  time.Time // when that was; zero if it never was
	Refused *Refusal
	// TwoHistories is the path of a file with two checkpoints the log's key
	// signed that cannot both be true. Empty if there is none.
	TwoHistories string
}

// Logs lists what the witness in dir knows, sorted by name.
func Logs(dir string) ([]Seen, error) {
	files, err := filepath.Glob(filepath.Join(dir, LogsDir, "*.json"))
	if err != nil {
		return nil, err
	}
	var out []Seen
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var r record
		if err := json.Unmarshal(data, &r); err != nil || r.Format != recordFormat {
			return nil, fmt.Errorf("%s is damaged, or from another version", f)
		}
		cp, err := r.newest()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		s := Seen{Key: r.Log, Records: cp.N, Refused: r.Refused}
		s.Log, _, _ = strings.Cut(r.Log, "+")
		s.Signed, _ = time.Parse(time.RFC3339, r.Signed)
		if p := proofFor(dir, s.Log); exists(p) {
			s.TwoHistories = p
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Seen) int { return strings.Compare(a.Log, b.Log) })
	return out, nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// Witness answers requests to countersign. It is an http.Handler.
type Witness struct {
	dir     string
	signer  *torchwood.CosignatureSigner
	release func()
	busy    sync.Map // *sync.Mutex by log name: one request at a time for each log

	// Note, when set, is told about everything worth telling a person: each
	// refusal, once, and each log that signs again after one.
	Note func(log, what string)
}

// Open prepares the witness in dir to answer requests. Only one process may
// have it open, because two that each remember a different state could
// between them countersign two histories.
func Open(dir string) (*Witness, error) {
	s, err := loadSigner(dir)
	if err != nil {
		return nil, err
	}
	release, err := lock(filepath.Join(dir, lockFile))
	if err != nil {
		return nil, fmt.Errorf("another process is running this witness: %w", err)
	}
	return &Witness{dir: dir, signer: s, release: release}, nil
}

// Close lets another process open the witness.
func (w *Witness) Close() { w.release() }

// Name is what appears next to the witness's signatures.
func (w *Witness) Name() string { return w.signer.Name() }

// Key is the witness's public key.
func (w *Witness) Key() string { return w.signer.Verifier().String() }

// refusal is an answer other than a signature.
type refusal struct {
	status int
	text   string
	size   int64 // with StatusConflict: how many records the witness knows of
}

func (r *refusal) Error() string { return r.text }

func no(status int, format string, a ...any) *refusal {
	return &refusal{status: status, text: fmt.Sprintf(format, a...)}
}

// ServeHTTP implements http.Handler.
func (w *Witness) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if !strings.HasSuffix(r.URL.Path, "/add-checkpoint") {
		http.NotFound(rw, r)
		return
	}
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		http.Error(rw, "send a checkpoint with POST", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, maxRequest))
	if err != nil {
		http.Error(rw, "the request is too long, or was cut off", http.StatusBadRequest)
		return
	}
	sigs, err := w.countersign(body)
	var refused *refusal
	switch {
	case err == nil:
		rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = rw.Write(sigs)
	case errors.As(err, &refused) && refused.status == http.StatusConflict:
		rw.Header().Set("Content-Type", "text/x.tlog.size")
		rw.WriteHeader(refused.status)
		fmt.Fprintf(rw, "%d\n", refused.size)
	case errors.As(err, &refused):
		http.Error(rw, refused.text, refused.status)
	default:
		w.tell("", "could not answer: "+err.Error())
		http.Error(rw, "the witness could not do its work", http.StatusInternalServerError)
	}
}

// request is the body of an add-checkpoint call.
type request struct {
	old    int64
	proof  tlog.TreeProof
	origin string
	signed []byte
}

func parse(body []byte) (request, *refusal) {
	var q request
	head, signed, ok := bytes.Cut(body, []byte("\n\n"))
	if !ok {
		return q, no(http.StatusBadRequest, "the request holds no checkpoint")
	}
	lines := strings.Split(string(head), "\n")
	size, ok := strings.CutPrefix(lines[0], "old ")
	old, err := strconv.ParseInt(size, 10, 64)
	if !ok || err != nil || old < 0 || strconv.FormatInt(old, 10) != size {
		return q, no(http.StatusBadRequest, "the first line must be \"old\" and a number of records")
	}
	if len(lines)-1 > 63 {
		return q, no(http.StatusBadRequest, "a proof has at most 63 lines")
	}
	for _, l := range lines[1:] {
		h, err := base64.StdEncoding.Strict().DecodeString(l)
		if err != nil || len(h) != tlog.HashSize {
			return q, no(http.StatusBadRequest, "a proof line is not a hash")
		}
		q.proof = append(q.proof, tlog.Hash(h))
	}
	q.old, q.signed = old, signed
	q.origin, _, _ = strings.Cut(string(signed), "\n")
	return q, nil
}

// countersign answers one request. Everything the protocol asks a witness to
// check is checked here, in the order it gives.
func (w *Witness) countersign(body []byte) ([]byte, error) {
	q, bad := parse(body)
	if bad != nil {
		return nil, bad
	}
	// A log is only made known by a person, so the names in busy are bounded
	// by the files in the logs directory.
	if !exists(fileFor(w.dir, q.origin)) {
		return nil, no(http.StatusNotFound, "this witness does not know that log")
	}
	m, _ := w.busy.LoadOrStore(q.origin, new(sync.Mutex))
	m.(*sync.Mutex).Lock()
	defer m.(*sync.Mutex).Unlock()

	rec, err := load(w.dir, q.origin)
	if err != nil {
		return nil, err
	}
	key, err := torchwood.NewLogVerifier(rec.Log)
	if err != nil {
		return nil, err
	}
	n, err := note.Open(q.signed, note.VerifierList(key))
	var unverified *note.UnverifiedNoteError
	var invalid *note.InvalidSignatureError
	switch {
	case errors.As(err, &unverified), errors.As(err, &invalid):
		return nil, no(http.StatusForbidden, "the checkpoint is not signed with the key this witness knows for that log")
	case err != nil:
		return nil, no(http.StatusBadRequest, "the checkpoint cannot be read")
	}
	cp, err := torchwood.ParseCheckpoint(n.Text)
	if err != nil {
		return nil, no(http.StatusBadRequest, "the checkpoint cannot be read")
	}
	if q.old > cp.N {
		return nil, no(http.StatusBadRequest, "the old size is larger than the checkpoint's")
	}

	// From here on the log's key is known to have signed the checkpoint, so
	// a refusal is about the log and is written down.
	known, err := rec.newest()
	if err != nil {
		return nil, err
	}
	refuse := func(r *refusal, why string) ([]byte, error) {
		return nil, errors.Join(r, w.remember(rec, why))
	}
	if known.N != q.old {
		conflict := &refusal{status: http.StatusConflict, text: "the witness knows another size", size: known.N}
		if cp.N < known.N {
			return refuse(conflict, fmt.Sprintf("it offered %d records after %d had been countersigned: records are gone, an old copy was put back, or someone sent an old checkpoint", cp.N, known.N))
		}
		return nil, conflict // the log asks again, with a proof from the size it is told here
	}
	unprovable := no(http.StatusUnprocessableEntity, "the checkpoint does not continue the one this witness countersigned before")
	const broken = "it offered %d records that do not continue the %d countersigned before: what was in the log was changed"
	switch {
	case cp.N == 0:
		if empty, _ := tlog.TreeHash(0, nil); cp.Hash != empty || len(q.proof) != 0 {
			return nil, no(http.StatusUnprocessableEntity, "an empty log has one possible hash, and this is not it")
		}
	case q.old == 0:
		if len(q.proof) != 0 {
			return nil, no(http.StatusUnprocessableEntity, "a first checkpoint needs no proof")
		}
	case q.old == cp.N && cp.Hash != known.Hash:
		// The log's key signed two different logs of the same length. That
		// is proof on its own, whoever sent it here, so it is kept.
		if err := w.keepProof(q.origin, rec.Checkpoint, string(q.signed)); err != nil {
			return nil, err
		}
		return refuse(unprovable, fmt.Sprintf("it signed two different logs of %d records", cp.N))
	default:
		if err := tlog.CheckTree(q.proof, cp.N, cp.Hash, q.old, known.Hash); err != nil {
			return refuse(unprovable, fmt.Sprintf(broken, cp.N, known.N))
		}
	}

	// Remember first, sign second. The other way round, a power cut between
	// the two could leave a signature on a state the witness has forgotten.
	if rec.Refused != nil {
		w.tell(q.origin, "countersigning again")
	}
	rec.Checkpoint, rec.Signed, rec.Refused = string(q.signed), now(), nil
	if err := rec.save(w.dir); err != nil {
		return nil, err
	}
	signed, err := note.Sign(&note.Note{Text: n.Text}, w.signer)
	if err != nil {
		return nil, err
	}
	return bytes.TrimPrefix(signed, []byte(n.Text+"\n")), nil
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// remember writes down why a log was refused. A box keeps asking for as long
// as it is refused, so this says it once and writes at most once a minute.
func (w *Witness) remember(rec *record, why string) error {
	if rec.Refused == nil {
		name, _, _ := strings.Cut(rec.Log, "+")
		w.tell(name, "REFUSED: "+why)
	} else if t, err := time.Parse(time.RFC3339, rec.Refused.Time); err == nil && time.Since(t) < time.Minute {
		return nil
	}
	rec.Refused = &Refusal{Time: now(), Why: why}
	return rec.save(w.dir)
}

func (w *Witness) keepProof(origin, one, other string) error {
	path := proofFor(w.dir, origin)
	if exists(path) {
		return nil // one is proof enough, and more would let a log fill the disk
	}
	return durable.Write(path, []byte("Two checkpoints signed with the key of the log "+origin+".\n"+
		"They are for the same number of records and have different hashes. A log\n"+
		"that only ever grows cannot have signed both.\n\n--- one\n"+one+"\n--- the other\n"+other), 0o600)
}

func (w *Witness) tell(log, what string) {
	if w.Note != nil {
		w.Note(log, what)
	}
}
