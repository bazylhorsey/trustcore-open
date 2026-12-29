// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package audit reads an activity log and checks it, independently of the
// software that wrote it.
//
// It does three things. It checks that the log is the one the box signed:
// the checkpoint carries the box's signature, and every record hashes into
// the checkpoint's Merkle root. It checks that the log only ever grew, by
// comparing it with an older checkpoint the reader kept. And it replays the
// records against the rules the broker is supposed to enforce, for example
// that nothing was sent outside the office without a named person's approval.
//
// The reading and proof checking is done with filippo.io/torchwood and
// golang.org/x/mod. This package does not import the code that writes the
// log, and it builds on every platform.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"path"
	"strconv"
	"strings"

	"filippo.io/torchwood"
	"github.com/bazylhorsey/trustcore-open/receipt"
	"golang.org/x/mod/sumdb/tlog"
)

// KeyPolicy is the trust policy for one box with no witnesses: a checkpoint
// counts only if it names the log the key belongs to and carries that key's
// signature. It returns the policy and the log's name.
func KeyPolicy(publicKey string) (torchwood.Policy, string, error) {
	publicKey = strings.TrimSpace(publicKey)
	v, err := torchwood.NewLogVerifier(publicKey)
	if err != nil {
		return nil, "", fmt.Errorf("audit: that is not a log public key: %w", err)
	}
	return torchwood.ThresholdPolicy(2, torchwood.OriginPolicy(v.Name()), torchwood.SingleVerifierPolicy(v)), v.Name(), nil
}

// Log is an activity log opened for checking.
type Log struct {
	// Signed is the checkpoint exactly as it was read.
	Signed []byte
	// Checkpoint is Signed after its signatures were checked.
	Checkpoint torchwood.Checkpoint

	policy torchwood.Policy
	tiles  *torchwood.TileFS
	client *torchwood.Client
}

// Open reads the checkpoint of the log stored in fsys (a directory holding
// "checkpoint" and "tile/") and checks its signatures against policy.
// Nothing else is trusted: every record read later is checked against this
// checkpoint.
func Open(fsys fs.FS, policy torchwood.Policy) (*Log, error) {
	signed, err := fs.ReadFile(fsys, "checkpoint")
	if err != nil {
		return nil, fmt.Errorf("audit: cannot read the checkpoint: %w", err)
	}
	cp, _, err := torchwood.VerifyCheckpoint(signed, policy)
	if err != nil {
		return nil, fmt.Errorf("audit: the checkpoint is not signed by the expected key: %w", err)
	}
	if err := emptyRoot(cp); err != nil {
		return nil, err
	}
	tiles, err := torchwood.NewTileFS(tileFS{fsys})
	if err != nil {
		return nil, err
	}
	client, err := torchwood.NewClient(tiles)
	if err != nil {
		return nil, err
	}
	return &Log{Signed: signed, Checkpoint: cp, policy: policy, tiles: tiles, client: client}, nil
}

// emptyRoot checks the one root that no record can be checked against: a log
// with nothing in it has the hash of nothing as its root.
func emptyRoot(cp torchwood.Checkpoint) error {
	if cp.N == 0 && cp.Hash != sha256.Sum256(nil) {
		return errors.New("audit: the checkpoint says the log is empty, but its root is not that of an empty log")
	}
	return nil
}

// tileFS serves a log directory to the tile reader.
//
// A checkpoint of a log that is not a multiple of 256 records long points at
// partial tiles. Once a tile fills up, the writer removes its partial
// versions. So a log that grew after its checkpoint was read, or while its
// directory was being copied, may no longer hold the partial tiles that
// checkpoint needs. The format lets a reader use the start of the full tile
// instead (https://c2sp.org/tlog-tiles), and this does that.
//
// Whatever is read this way is still checked against the signed checkpoint,
// so the fallback cannot make a bad log look good.
type tileFS struct{ fs.FS }

func (t tileFS) ReadFile(name string) ([]byte, error) {
	data, err := fs.ReadFile(t.FS, name)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return data, err
	}
	// "tile/0/001.p/44" is the first 44 hashes of "tile/0/001".
	dir, last := path.Split(name)
	full, isPartial := strings.CutSuffix(dir, ".p/")
	width, werr := strconv.Atoi(last)
	if !isPartial || werr != nil || width < 1 || width > 255 {
		return nil, err
	}
	whole, ferr := fs.ReadFile(t.FS, full)
	if ferr != nil {
		return nil, err
	}
	if !strings.HasPrefix(name, "tile/entries/") {
		if len(whole) < width*sha256.Size {
			return nil, err
		}
		return whole[:width*sha256.Size], nil
	}
	// An entry bundle is a run of records, each after its two-byte length.
	end := 0
	for range width {
		if len(whole) < end+2 {
			return nil, err
		}
		end += 2 + int(binary.BigEndian.Uint16(whole[end:]))
		if len(whole) < end {
			return nil, err
		}
	}
	return whole[:end], nil
}

// Size is the number of records the checkpoint commits to.
func (l *Log) Size() int64 { return l.Checkpoint.N }

// Root is the Merkle root the checkpoint commits to, in base64.
func (l *Log) Root() string { return base64.StdEncoding.EncodeToString(l.Checkpoint.Hash[:]) }

// Records yields every record with its index, in order. Each one is checked
// against the checkpoint before it is yielded. Call Err when the loop ends.
func (l *Log) Records(ctx context.Context) iter.Seq2[int64, []byte] { return l.RecordsFrom(ctx, 0) }

// RecordsFrom is Records, starting at the given index.
func (l *Log) RecordsFrom(ctx context.Context, index int64) iter.Seq2[int64, []byte] {
	if index >= l.Checkpoint.N {
		return func(func(int64, []byte) bool) {}
	}
	return l.client.AllEntries(ctx, l.Checkpoint.Tree, index)
}

// Err reports whether the last Records loop stopped because of an error,
// such as a record that does not match the checkpoint.
func (l *Log) Err() error {
	if err := l.client.Err(); err != nil {
		return fmt.Errorf("audit: the log does not match its checkpoint: %w", err)
	}
	return nil
}

// Record returns one record, checked against the checkpoint.
func (l *Log) Record(ctx context.Context, index int64) ([]byte, error) {
	if index < 0 || index >= l.Checkpoint.N {
		return nil, fmt.Errorf("audit: the log has no record %d", index)
	}
	rec, _, err := l.client.Entry(ctx, l.Checkpoint.Tree, index)
	if err != nil {
		return nil, fmt.Errorf("audit: record %d does not match the checkpoint: %w", index, err)
	}
	return rec, nil
}

// hashes adapts the tile reader to x/mod's verified hash reader.
type hashes struct {
	ctx context.Context
	tr  torchwood.TileReader
}

func (h hashes) Height() int { return torchwood.TileHeight }
func (h hashes) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	return h.tr.ReadTiles(h.ctx, tiles)
}
func (h hashes) SaveTiles(tiles []tlog.Tile, data [][]byte) { h.tr.SaveTiles(tiles, data) }

// Extends checks that this log is an append-only continuation of an older
// signed checkpoint of the same log: every record the old checkpoint
// committed to is still there, unchanged and in the same place. Keep a
// checkpoint somewhere the box cannot reach, and this check shows whether
// history was rewritten or cut short since. It returns the number of records
// the older checkpoint committed to.
func (l *Log) Extends(ctx context.Context, olderSigned []byte) (int64, error) {
	old, _, err := torchwood.VerifyCheckpoint(olderSigned, l.policy)
	if err != nil {
		return 0, fmt.Errorf("audit: the older checkpoint is not signed by the expected key: %w", err)
	}
	if err := emptyRoot(old); err != nil {
		return 0, err
	}
	if old.Origin != l.Checkpoint.Origin {
		return 0, fmt.Errorf("audit: the older checkpoint is for %q, this log is %q", old.Origin, l.Checkpoint.Origin)
	}
	switch {
	case old.N > l.Checkpoint.N:
		return old.N, fmt.Errorf("audit: the log has %d records but the older checkpoint already had %d: records were removed", l.Checkpoint.N, old.N)
	case old.N == 0:
		return 0, nil
	case old.N == l.Checkpoint.N:
		if old.Hash != l.Checkpoint.Hash {
			return old.N, errors.New("audit: same size, different contents: history was rewritten")
		}
		return old.N, nil
	}
	// Hashes read here are authenticated against the current checkpoint, so
	// rebuilding the old root from them proves the old tree is a prefix.
	hr := tlog.TileHashReader(l.Checkpoint.Tree, hashes{ctx, l.tiles})
	got, err := tlog.TreeHash(old.N, hr)
	if err != nil {
		return old.N, fmt.Errorf("audit: the log does not match its checkpoint: %w", err)
	}
	if got != old.Hash {
		return old.N, fmt.Errorf("audit: the first %d records are not the ones the older checkpoint committed to: history was rewritten", old.N)
	}
	return old.N, nil
}

// CheckReceipt checks a receipt against this log: the proof must verify
// under the same trust policy, and the statement must be, byte for byte, the
// record at the index the proof names. To also check what the statement says
// about its task, run Check and look for problems at that index.
func (l *Log) CheckReceipt(ctx context.Context, r receipt.Receipt) (receipt.Result, error) {
	res, err := r.Verify(l.policy)
	if err != nil {
		return res, err
	}
	if res.Checkpoint.Origin != l.Checkpoint.Origin {
		return res, fmt.Errorf("audit: the receipt is for log %q, this log is %q", res.Checkpoint.Origin, l.Checkpoint.Origin)
	}
	rec, err := l.Record(ctx, res.Index)
	if err != nil {
		return res, err
	}
	if !bytes.Equal(rec, r.Record) {
		return res, fmt.Errorf("audit: record %d in this log is not the receipt's statement", res.Index)
	}
	return res, nil
}

// Check reads the whole log and replays it against the rules.
func (l *Log) Check(ctx context.Context) (*Report, error) {
	rep := Replay(l.Checkpoint.Origin, l.Records(ctx))
	if err := l.Err(); err != nil {
		return nil, err
	}
	if rep.Records != l.Checkpoint.N {
		return nil, fmt.Errorf("audit: read %d records but the checkpoint commits to %d", rep.Records, l.Checkpoint.N)
	}
	rep.Size, rep.Root = l.Checkpoint.N, l.Root()
	return rep, nil
}
