// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"filippo.io/torchwood"
	"github.com/bazylhorsey/trustcore-open/audit"
)

// witnesses collects the --witness options. Every one of them has to be
// satisfied.
type witnesses []*audit.Witnesses

func (w *witnesses) String() string { return "" }

func (w *witnesses) Set(arg string) error {
	text := arg
	if info, err := os.Stat(arg); err == nil && !info.IsDir() {
		data, err := os.ReadFile(arg)
		if err != nil {
			return err
		}
		text = string(data)
	}
	one, err := audit.ParseWitnesses(text)
	if err != nil {
		return errors.New(plain(err))
	}
	*w = append(*w, one)
	return nil
}

type cosigner struct {
	Witness string `json:"witness"`
	Time    string `json:"time"` // by the witness's clock
}

// countersigned is what was found out about the signatures on a checkpoint
// other than the box's own.
type countersigned struct {
	By        []cosigner `json:"by,omitempty"`          // valid, by a witness named with --witness
	Problem   string     `json:"problem,omitempty"`     // set if they are not enough
	Unchecked []string   `json:"not_checked,omitempty"` // names on signatures nobody gave a key for
}

func (c *countersigned) bad() bool { return c != nil && c.Problem != "" }

// check looks at the countersignatures on a checkpoint whose own signature
// has been checked against box. It returns nil if there is nothing to say.
func (w witnesses) check(signed []byte, box torchwood.Policy) *countersigned {
	c := &countersigned{}
	var problems []string
	for _, one := range w {
		by, err := one.Check(signed)
		if err != nil && !slices.Contains(problems, plain(err)) {
			problems = append(problems, plain(err))
		}
		for _, s := range by {
			if s := (cosigner{s.Witness, s.Time.Format(time.RFC3339)}); !slices.Contains(c.By, s) {
				c.By = append(c.By, s)
			}
		}
	}
	c.Problem = strings.Join(problems, "; ")
	for _, name := range audit.OtherSigners(signed, box) {
		if !slices.ContainsFunc(c.By, func(s cosigner) bool { return s.Witness == name }) && !slices.Contains(c.Unchecked, name) {
			c.Unchecked = append(c.Unchecked, name)
		}
	}
	if len(w) == 0 && len(c.Unchecked) == 0 {
		return nil
	}
	return c
}

func (c *countersigned) print(w io.Writer) {
	if c == nil {
		return
	}
	head := "Countersigned "
	for _, s := range c.By {
		at := s.Time
		if t, err := time.Parse(time.RFC3339, s.Time); err == nil {
			at = t.Format("2006-01-02 15:04:05 UTC")
		}
		fmt.Fprintf(w, "%sby %s at %s, by its own clock\n", head, s.Witness, at)
		head = "              "
	}
	if c.Problem != "" {
		fmt.Fprintf(w, "Countersigned NOT AS YOU ASKED: %s\n", c.Problem)
	}
	if len(c.Unchecked) > 0 {
		fmt.Fprintf(w, "Not checked   the checkpoint also carries the name of %s. Give its key with --witness to check that signature.\n",
			strings.Join(c.Unchecked, " and "))
	}
}
