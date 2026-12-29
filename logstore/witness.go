// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package logstore

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/transparency-dev/tessera"
)

// witnessTimeout is how long a new checkpoint waits for its
// countersignatures before it is published without them.
const witnessTimeout = 5 * time.Second

// republish is how often an unchanged log asks its witnesses again. It is
// what brings a log back in order after a witness was out of reach, and it
// keeps the time on the countersignature recent.
const republish = time.Minute

// WitnessState is how a witness last answered.
type WitnessState struct {
	Name    string
	Address string
	Problem string // empty if nothing is wrong
	Refused bool   // the problem is that this log is not the one it knows
}

// askWitnesses sets the log up to ask the witnesses of a policy to
// countersign each checkpoint.
//
// A checkpoint is published either way. The box does not stop because a
// witness is out of reach, and it does not have to: it is the reader who
// decides which countersignatures to insist on, and who sees when they are
// missing.
func askWitnesses(policy []byte, interval time.Duration, opts *tessera.AppendOptions) (*asker, error) {
	group, err := tessera.NewWitnessGroupFromPolicy(policy)
	if err != nil {
		return nil, fmt.Errorf("logstore: witnesses: %w", err)
	}
	a := &asker{next: &http.Transport{MaxIdleConnsPerHost: 1, IdleConnTimeout: 2 * republish}, state: map[string]WitnessState{}}
	for address, key := range group.Endpoints() {
		a.state[address] = WitnessState{Name: key.Name(), Address: strings.TrimSuffix(address, "/add-checkpoint")}
	}
	opts.WithWitnesses(group, &tessera.WitnessOptions{Timeout: witnessTimeout, FailOpen: true}).
		WithCheckpointRepublishInterval(max(republish, interval))
	return a, nil
}

// client is what witnesses are asked with. It goes to the addresses in the
// policy and nowhere else: it follows no redirect and uses no proxy.
func (a *asker) client() *http.Client {
	return &http.Client{Transport: a, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// asker carries requests to witnesses, bounds what they can send back, and
// keeps what went wrong last in words a person can act on.
type asker struct {
	next http.RoundTripper

	mu    sync.Mutex
	state map[string]WitnessState // by address
}

// maxAnswer bounds a witness's answer. A few signatures fit in far less.
const maxAnswer = 32 << 10

// RoundTrip implements http.RoundTripper.
func (a *asker) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := a.next.RoundTrip(req)
	if err != nil {
		switch ctxErr := req.Context().Err(); {
		case errors.Is(ctxErr, context.Canceled):
			// The others were enough, or the log is closing.
		case ctxErr != nil:
			a.set(req, "it did not answer in time")
		default:
			a.set(req, "it cannot be reached: "+err.Error())
		}
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	resp.Body.Close()
	if err == nil && len(body) > maxAnswer {
		err = errors.New("the answer is too long")
	}
	if err != nil {
		a.set(req, "its answer cannot be read: "+err.Error())
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	switch resp.StatusCode {
	case http.StatusOK:
		a.set(req, "")
	case http.StatusConflict:
		// Usually the witness only says where to start the proof, and the
		// request is made again. It is serious when it knows more records
		// than there are.
		theirs, err := strconv.ParseInt(strings.TrimSpace(string(body)), 10, 64)
		if ours := offered(req); err == nil && theirs > ours {
			a.refused(req, fmt.Sprintf("it has countersigned %d records of this log, and there are %d here: records are gone, or an old copy was put back", theirs, ours))
		}
	case http.StatusNotFound:
		a.set(req, "it does not know this log. Its operator has to add the log's public key")
	case http.StatusForbidden:
		a.refused(req, "it knows this log under another key")
	case http.StatusUnprocessableEntity:
		a.refused(req, "this log does not continue the one it countersigned before: what was in the log was changed")
	default:
		a.set(req, fmt.Sprintf("it answered with status %d", resp.StatusCode))
	}
	return resp, nil
}

func (a *asker) set(req *http.Request, problem string) { a.keep(req, problem, false) }

func (a *asker) refused(req *http.Request, why string) { a.keep(req, "it REFUSED: "+why, true) }

func (a *asker) keep(req *http.Request, problem string, refused bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.state[req.URL.String()]
	s.Problem, s.Refused = problem, refused
	a.state[req.URL.String()] = s
}

// offered is the number of records of the checkpoint in a request.
func offered(req *http.Request) int64 {
	if req.GetBody == nil {
		return 0
	}
	body, err := req.GetBody()
	if err != nil {
		return 0
	}
	defer body.Close()
	sc := bufio.NewScanner(body)
	for sc.Scan() && sc.Text() != "" { // the old size and the proof
	}
	sc.Scan() // the log's name
	sc.Scan()
	n, _ := strconv.ParseInt(sc.Text(), 10, 64)
	return n
}

// AskWitnesses asks every witness about the log as it stands, without waiting
// for it to grow, and returns once they have answered or their time is up.
// Witnesses then says whether one of them knows a longer log than this.
func (s *Store) AskWitnesses(ctx context.Context) error {
	if s.asker == nil {
		return nil
	}
	signed, size, err := s.Checkpoint(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, witnessTimeout)
	defer cancel()
	// Asking as if it had countersigned this very size takes no proof. A
	// witness that is behind says where it is, and there is nothing wrong
	// with that.
	body := fmt.Sprintf("old %d\n\n%s", size, signed)
	client := s.asker.client()
	var wg sync.WaitGroup
	for _, w := range s.Witnesses() {
		wg.Go(func() {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.Address+"/add-checkpoint", strings.NewReader(body))
			if err != nil {
				return
			}
			if resp, err := client.Do(req); err == nil {
				resp.Body.Close()
			}
		})
	}
	wg.Wait()
	return nil
}

// Witnesses reports how each witness last answered, by name.
func (s *Store) Witnesses() []WitnessState {
	if s.asker == nil {
		return nil
	}
	s.asker.mu.Lock()
	defer s.asker.mu.Unlock()
	out := make([]WitnessState, 0, len(s.asker.state))
	for _, w := range s.asker.state {
		out = append(out, w)
	}
	slices.SortFunc(out, func(a, b WitnessState) int { return strings.Compare(a.Name+a.Address, b.Name+b.Address) })
	return out
}
