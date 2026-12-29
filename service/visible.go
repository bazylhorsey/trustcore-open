// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package service

import "github.com/bazylhorsey/trustcore-open/journal"

// Visible returns st with every text a person reads passed through
// journal.Visible, so that they decide on what is there and not on what it
// looks like. Ids, times and states are left as they are. A field's value may
// be a whole message, so it keeps its line breaks and tabs.
func (st Status) Visible() Status {
	lines := func(in []string) []string {
		out := make([]string, len(in))
		for i, s := range in {
			out[i] = journal.Visible(s)
		}
		return out
	}
	st.Origin, st.You = journal.Visible(st.Origin), journal.Visible(st.You)
	st.Folders, st.Queues, st.Uses = lines(st.Folders), lines(st.Queues), lines(st.Uses)
	if st.Witness != nil {
		st.Witness = &Witness{Enough: st.Witness.Enough, Lines: lines(st.Witness.Lines)}
	}
	if st.Rules != nil {
		r := *st.Rules
		r.Notes = lines(r.Notes)
		st.Rules = &r
	}
	if st.Active != nil {
		a := *st.Active
		a.Who, a.Request, a.Allowed = journal.Visible(a.Who), journal.Visible(a.Request), lines(a.Allowed)
		st.Active = &a
	}
	pending := make([]Waiting, len(st.Pending))
	for i, p := range st.Pending {
		p.Title, p.Why = journal.Visible(p.Title), journal.Visible(p.Why)
		fields := p.Fields
		p.Fields = nil
		for _, f := range fields {
			f.Label, f.Value = journal.Visible(f.Label), journal.VisibleText(f.Value)
			p.Fields = append(p.Fields, f)
		}
		pending[i] = p
	}
	st.Pending = pending
	return st
}
