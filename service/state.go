// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"filippo.io/torchwood"
	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/logstore"
)

// StateFile holds what a running grant needs to survive a restart. It exists
// only while a grant is active and "resume" is on.
const StateFile = "resume.json"

// state keeps the broker's state in one file.
//
// The file is authenticated with a key derived from the log's signing key,
// so changing it takes the same secret as changing the log. It also holds
// the log's checkpoint from when it was written, and the log has to be a
// continuation of that. Between them, someone who can write to the disk but
// has no key can take the machine back to an earlier moment as a whole. They
// cannot mix an old grant with a newer log. A copy of a checkpoint kept
// elsewhere, or a witness, catches the first.
type state struct {
	path   string
	key    []byte
	logDir string
	store  *logstore.Store
	policy torchwood.Policy

	mu     sync.Mutex
	latest []byte // the checkpoint in the file that was loaded
	warned bool
}

var _ broker.State = (*state)(nil)

func newState(dir, privateKey string, store *logstore.Store) (*state, error) {
	public, err := logstore.PublicKey(privateKey)
	if err != nil {
		return nil, err
	}
	policy, _, err := audit.KeyPolicy(public)
	if err != nil {
		return nil, err
	}
	return &state{path: filepath.Join(dir, StateFile), key: seal([]byte(privateKey), []byte("trustcore-broker saved state v1")),
		logDir: filepath.Join(dir, LogDir), store: store, policy: policy}, nil
}

func seal(key, text []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(text)
	return h.Sum(nil)
}

// sealed is the file. Body is the JSON of an inner.
type sealed struct {
	Body []byte `json:"body"`
	Seal []byte `json:"seal"`
}

type inner struct {
	Origin     string          `json:"origin"`
	Checkpoint []byte          `json:"checkpoint,omitempty"`
	Broker     json.RawMessage `json:"broker"`
}

// Save implements broker.State.
func (s *state) Save(data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.save(data)
	if err != nil && !s.warned {
		s.warned = true // once is enough; the grant works either way
		fmt.Fprintf(os.Stderr, "trustcore-broker: the grant will not survive a restart: %v\n", err)
	}
	return err
}

func (s *state) save(data []byte) error {
	in := inner{Origin: s.store.Origin(), Broker: data}
	if signed, _, err := s.store.Checkpoint(context.Background()); err == nil {
		in.Checkpoint = signed
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	text, err := json.Marshal(sealed{Body: body, Seal: seal(s.key, body)})
	if err != nil {
		return err
	}
	return writeDurably(s.path, text)
}

// writeDurably replaces a file so that after a power cut it holds either
// what it held before or all of what is written now.
func writeDurably(path string, text []byte) error {
	tmp := path + ".new"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(text)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Load implements broker.State.
func (s *state) Load() ([]byte, error) {
	text, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("the saved state cannot be read")
	}
	var out sealed
	var in inner
	if json.Unmarshal(text, &out) != nil || !hmac.Equal(out.Seal, seal(s.key, out.Body)) || json.Unmarshal(out.Body, &in) != nil || in.Origin != s.store.Origin() {
		return nil, errors.New("the saved state was changed, or belongs to another log")
	}
	s.mu.Lock()
	s.latest = in.Checkpoint
	s.mu.Unlock()
	return in.Broker, nil
}

// History implements broker.State. It reads the log the way the verifier
// does: every record is checked against the signed checkpoint.
func (s *state) History(ctx context.Context, from uint64, each func(uint64, []byte) error) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	size, err := s.store.Size(ctx)
	if err != nil {
		return errors.New("the log cannot be read")
	}
	if from >= size {
		return errors.New("the log is shorter than it was")
	}
	// A crash can leave records that no checkpoint covers yet.
	if err := s.store.Settle(ctx, size); err != nil {
		return errors.New("the log cannot be read")
	}
	log, err := audit.Open(os.DirFS(s.logDir), s.policy)
	if err != nil {
		return errors.New("the log cannot be read")
	}
	s.mu.Lock()
	latest := s.latest
	s.mu.Unlock()
	if len(latest) > 0 {
		if _, err := log.Extends(ctx, latest); err != nil {
			return errors.New("the log is not a continuation of the one the saved state belongs to")
		}
	}
	next := from
	for i, rec := range log.RecordsFrom(ctx, int64(from)) {
		if err := each(uint64(i), rec); err != nil {
			return err
		}
		next = uint64(i) + 1
	}
	if log.Err() != nil || next < size {
		return errors.New("the log does not match its checkpoint")
	}
	return nil
}
