// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package service

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strconv"

	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/egress"
)

// loadWitnesses reads the witness policy, if there is one. It returns it for
// checking and as the text the log writer wants.
func loadWitnesses(cfg Config, manifest *egress.Manifest) (*audit.Witnesses, []byte, error) {
	if cfg.Witnesses == "" {
		return nil, nil, nil
	}
	text, err := os.ReadFile(cfg.Witnesses)
	if err != nil {
		return nil, nil, err
	}
	bad := func(format string, a ...any) (*audit.Witnesses, []byte, error) {
		return nil, nil, fmt.Errorf("%s: %s", cfg.Witnesses, fmt.Sprintf(format, a...))
	}
	w, err := audit.ParseWitnesses(string(text))
	if err != nil {
		return bad("%v", err)
	}
	if len(w.Addresses()) == 0 {
		return bad("no witness has an address to ask it at")
	}
	for _, a := range w.Addresses() {
		u, err := url.Parse(a)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return bad("%q is not an http or https address", a)
		}
		if manifest == nil {
			continue
		}
		// A machine that publishes where it connects must publish this too.
		port, _ := strconv.Atoi(u.Port())
		if u.Port() == "" {
			port = map[string]int{"http": 80, "https": 443}[u.Scheme]
		}
		if _, ok := manifest.Allows(u.Hostname(), port); !ok {
			return bad("%s, port %d, is not in the egress manifest", u.Hostname(), port)
		}
	}
	return w, text, nil
}

// witness says how the log stands with its witnesses right now: who signed
// the newest checkpoint, and what went wrong with the others.
func (s *Service) witness() *Witness {
	if s.witnesses == nil {
		return nil
	}
	out := &Witness{Lines: []string{}}
	signed, size, err := s.store.Checkpoint(context.Background())
	if err != nil {
		out.Lines = append(out.Lines, "there is no checkpoint yet")
		return out
	}
	by, err := s.witnesses.Check(signed)
	out.Enough = err == nil
	at := map[string]string{}
	for _, c := range by {
		at[c.Witness] = c.Time.Format("2006-01-02 15:04:05 UTC")
	}
	for _, w := range s.store.Witnesses() {
		switch t, ok := at[w.Name]; {
		case w.Refused:
			// A countersignature from before may still be on the checkpoint.
			out.Enough = false
			out.Lines = append(out.Lines, fmt.Sprintf("%s did not countersign: %s", w.Name, w.Problem))
		case ok:
			out.Lines = append(out.Lines, fmt.Sprintf("%s countersigned the log at %d records on %s", w.Name, size, t))
		case w.Problem != "":
			out.Lines = append(out.Lines, fmt.Sprintf("%s did not countersign: %s", w.Name, w.Problem))
		default:
			out.Lines = append(out.Lines, fmt.Sprintf("%s has not countersigned the newest checkpoint", w.Name))
		}
	}
	return out
}
