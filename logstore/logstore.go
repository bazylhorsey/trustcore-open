// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

// Package logstore keeps the activity log on disk as a tile-based
// transparency log, using Tessera (github.com/transparency-dev/tessera) with
// its plain-filesystem driver.
//
// The directory it writes follows https://c2sp.org/tlog-tiles: a signed
// "checkpoint" file and a "tile" tree. That layout is a published standard,
// so the log can be read and checked by software that does not contain this
// package or Tessera. The verifier in this repository is one such reader.
//
// This is the only package in the repository that imports Tessera. It builds
// on Unix systems only; the verifier builds everywhere.
package logstore

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/receipt"
	"github.com/transparency-dev/formats/proof"
	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/client"
	"github.com/transparency-dev/tessera/storage/posix"
	"golang.org/x/mod/sumdb/note"
	"k8s.io/klog/v2"
)

// minInterval is the shortest checkpoint interval the storage driver accepts.
const minInterval = 100 * time.Millisecond

// Options tune a Store. The zero value is fine.
type Options struct {
	// CheckpointInterval is how often a new signed checkpoint is published
	// when the log has grown. A record can be proven only once a checkpoint
	// covers it. Default: one second. Minimum: 100 milliseconds.
	CheckpointInterval time.Duration

	// Witnesses, when set, is a witness policy: who is asked to countersign
	// each checkpoint, and where they are. audit.ParseWitnesses describes the
	// format. A checkpoint waits up to five seconds for them and is then
	// published with the countersignatures it has.
	Witnesses []byte
}

// Store is an activity log on disk. It implements journal.Log.
type Store struct {
	origin   string
	app      *tessera.Appender
	reader   tessera.LogReader
	shutdown func(context.Context) error
	cancel   context.CancelFunc
	interval time.Duration
	asker    *asker // nil without witnesses

	mu     sync.Mutex
	closed bool
}

var _ journal.Log = (*Store)(nil)

// GenerateKey makes a new Ed25519 signing key for a log. The origin names the
// log, for example "frontdesk.example-office.test/activity". The private key
// must stay on the box. The public key is what customers, IT providers and
// auditors use to check the log and its receipts.
func GenerateKey(origin string) (privateKey, publicKey string, err error) {
	return note.GenerateKey(rand.Reader, origin)
}

// PublicKey derives the public key from a private key made by GenerateKey.
func PublicKey(privateKey string) (string, error) {
	parts := strings.SplitN(privateKey, "+", 5)
	if len(parts) != 5 || parts[0] != "PRIVATE" || parts[1] != "KEY" {
		return "", errors.New("logstore: not a log private key")
	}
	raw, err := base64.StdEncoding.DecodeString(parts[4])
	if err != nil || len(raw) != 1+ed25519.SeedSize || raw[0] != 1 {
		return "", errors.New("logstore: not an Ed25519 log private key")
	}
	pub := ed25519.NewKeyFromSeed(raw[1:]).Public().(ed25519.PublicKey)
	return note.NewEd25519VerifierKey(parts[2], pub)
}

// Open opens the log in dir, creating it if needed, and starts signing
// checkpoints with privateKey. Only one process may have a log open for
// writing. The directory is created readable by its owner only, because the
// log names people, tasks and resources.
func Open(ctx context.Context, dir, privateKey string, opts Options) (*Store, error) {
	signer, err := note.NewSigner(privateKey)
	if err != nil {
		return nil, fmt.Errorf("logstore: bad private key: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("logstore: %w", err)
	}
	if existing, err := os.ReadFile(dir + "/checkpoint"); err == nil {
		// Refuse to continue someone else's log under a different name.
		if origin, _, _ := strings.Cut(string(existing), "\n"); origin != signer.Name() {
			return nil, fmt.Errorf("logstore: %s holds the log %q, but the key is for %q", dir, origin, signer.Name())
		}
	}
	interval := opts.CheckpointInterval
	if interval <= 0 {
		interval = time.Second
	}
	if interval < minInterval {
		interval = minInterval
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	config := posix.Config{Path: dir}
	options := tessera.NewAppendOptions().
		WithCheckpointSigner(signer).
		WithCheckpointInterval(interval).
		WithBatching(1, 10*time.Millisecond)
	var ask *asker
	if len(opts.Witnesses) > 0 {
		if ask, err = askWitnesses(opts.Witnesses, interval, options); err != nil {
			cancel()
			return nil, err
		}
		config.HTTPClient = ask.client()
	}
	driver, err := posix.New(runCtx, config)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("logstore: %w", err)
	}
	app, shutdown, reader, err := tessera.NewAppender(runCtx, driver, options)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("logstore: %w", err)
	}
	return &Store{origin: signer.Name(), app: app, reader: reader, shutdown: shutdown, cancel: cancel, interval: interval, asker: ask}, nil
}

// SetLibraryLogOutput redirects the operational log lines that Tessera writes
// (through klog) to w. By default they go to standard error. Pass io.Discard
// in tests and command-line tools that should stay quiet.
func SetLibraryLogOutput(w io.Writer) {
	klog.LogToStderr(false)
	klog.SetOutput(w)
}

// Origin is the log's name, as it appears on the first line of every checkpoint.
func (s *Store) Origin() string { return s.origin }

// Append adds a record and returns its index once it is durably part of the log.
func (s *Store) Append(ctx context.Context, record []byte) (uint64, error) {
	if len(record) == 0 || len(record) > journal.MaxRecord {
		return 0, fmt.Errorf("logstore: record is %d bytes; it must be between 1 and %d", len(record), journal.MaxRecord)
	}
	if bytes.ContainsAny(record, "\r\n") {
		return 0, errors.New("logstore: a record must be a single line")
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return 0, errors.New("logstore: the log is closed")
	}
	idx, err := s.app.Add(ctx, tessera.NewEntry(record))()
	if err != nil {
		return 0, fmt.Errorf("logstore: append failed: %w", err)
	}
	return idx.Index, nil
}

// Checkpoint returns the latest signed checkpoint and the log size it commits to.
func (s *Store) Checkpoint(ctx context.Context) (signed []byte, size uint64, err error) {
	signed, err = s.reader.ReadCheckpoint(ctx)
	if err != nil {
		return nil, 0, err
	}
	sc := bufio.NewScanner(bytes.NewReader(signed))
	sc.Scan() // origin
	if !sc.Scan() {
		return nil, 0, errors.New("logstore: malformed checkpoint")
	}
	size, err = strconv.ParseUint(sc.Text(), 10, 64)
	if err != nil {
		return nil, 0, errors.New("logstore: malformed checkpoint")
	}
	return signed, size, nil
}

// waitFor blocks until a published checkpoint covers the record at index.
func (s *Store) waitFor(ctx context.Context, index uint64) ([]byte, uint64, error) {
	tick := s.interval / 10
	if tick < 5*time.Millisecond {
		tick = 5 * time.Millisecond
	}
	for {
		signed, size, err := s.Checkpoint(ctx)
		if err == nil && size > index {
			return signed, size, nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, 0, err
		}
		select {
		case <-ctx.Done():
			return nil, 0, fmt.Errorf("logstore: no checkpoint covers record %d yet: %w", index, ctx.Err())
		case <-time.After(tick):
		}
	}
}

// Size is the number of records in the log, including any that no checkpoint
// covers yet.
func (s *Store) Size(ctx context.Context) (uint64, error) { return s.reader.IntegratedSize(ctx) }

// Settle returns once a published checkpoint covers the first size records.
func (s *Store) Settle(ctx context.Context, size uint64) error {
	if size == 0 {
		return nil
	}
	_, _, err := s.waitFor(ctx, size-1)
	return err
}

// Record reads back the record at index, once a checkpoint covers it.
func (s *Store) Record(ctx context.Context, index uint64) ([]byte, error) {
	_, size, err := s.waitFor(ctx, index)
	if err != nil {
		return nil, err
	}
	return s.record(ctx, index, size)
}

func (s *Store) record(ctx context.Context, index, size uint64) ([]byte, error) {
	const width = 256 // records per bundle, fixed by the tile format
	bundle, err := client.GetEntryBundle(ctx, s.reader.ReadEntryBundle, index/width, size)
	if err != nil {
		return nil, fmt.Errorf("logstore: reading record %d: %w", index, err)
	}
	if int(index%width) >= len(bundle.Entries) {
		return nil, fmt.Errorf("logstore: record %d is missing from its bundle", index)
	}
	return bundle.Entries[index%width], nil
}

// Prove returns a proof, in c2sp.org/tlog-proof@v1 format, that the record at
// index is in the log. It waits until a signed checkpoint covers the record.
func (s *Store) Prove(ctx context.Context, index uint64) ([]byte, error) {
	signed, size, err := s.waitFor(ctx, index)
	if err != nil {
		return nil, err
	}
	pb, err := client.NewProofBuilder(ctx, size, s.reader.ReadTile)
	if err != nil {
		return nil, fmt.Errorf("logstore: %w", err)
	}
	path, err := pb.InclusionProof(ctx, index)
	if err != nil {
		return nil, fmt.Errorf("logstore: %w", err)
	}
	p := proof.TLogProof{Index: index, Checkpoint: signed}
	for _, h := range path {
		if len(h) != 32 {
			return nil, errors.New("logstore: unexpected hash size in proof")
		}
		p.Hashes = append(p.Hashes, [32]byte(h))
	}
	return p.Marshal(), nil
}

// Receipt returns the receipt for the statement at index, which is the value
// broker.EndTask returns: the statement exactly as logged, with a proof that
// it is in the log. It waits until a signed checkpoint covers the statement.
func (s *Store) Receipt(ctx context.Context, index uint64) (receipt.Receipt, error) {
	record, err := s.Record(ctx, index)
	if err != nil {
		return receipt.Receipt{}, err
	}
	proof, err := s.Prove(ctx, index)
	if err != nil {
		return receipt.Receipt{}, err
	}
	return receipt.New(record, proof)
}

// Close publishes a final checkpoint covering every appended record and stops the log.
func (s *Store) Close(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	err := s.shutdown(ctx)
	s.cancel()
	return err
}
