// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/label"
	"github.com/bazylhorsey/trustcore-open/receipt"
	"github.com/bazylhorsey/trustcore-open/token"
)

// cmdRecords lists the records of a log. Each record is checked against the
// signed checkpoint before it is printed, so nothing shown here is taken on
// the box's word. It lists; it does not judge. The "log" command replays the
// records against the rules.
func cmdRecords(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("records", flag.ContinueOnError)
	key := fs.String("key", "", "")
	task := fs.String("task", "", "")
	raw := fs.Bool("raw", false, "")
	rest, err := parse(fs, args)
	if err != nil {
		return badUsage(stdout, stderr, err)
	}
	if len(rest) != 1 {
		return badUsage(stdout, stderr, errors.New("name one log directory"))
	}
	dir := rest[0]
	vkey, err := readKey(*key)
	if err != nil {
		return badUsage(stdout, stderr, err)
	}
	policy, origin, err := audit.KeyPolicy(vkey)
	if err != nil {
		return badUsage(stdout, stderr, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "checkpoint")); err != nil {
		return badUsage(stdout, stderr, fmt.Errorf("%s does not hold a log: there is no checkpoint file in it", dir))
	}

	// With --raw, standard output carries records and nothing else, so that it
	// can be piped into another program. Everything said about them goes to
	// standard error.
	notes := stdout
	if *raw {
		notes = stderr
	}
	fail := func(err error) int {
		fmt.Fprintf(notes, "\nThis log cannot be trusted as it stands.\n  %s\n\nFAILED\n", plain(err))
		return exitProblem
	}

	if !*raw {
		fmt.Fprintf(stdout, "Activity log  %s\n", origin)
	}
	l, err := audit.Open(os.DirFS(dir), policy)
	if err != nil {
		return fail(err)
	}
	if !*raw {
		fmt.Fprintf(stdout, "Signature     valid, made with the key you supplied (%s)\n", keyName(vkey))
		fmt.Fprintf(stdout, "Records       %d, each one checked against the signed checkpoint before it is shown\n", l.Size())
		if *task != "" {
			fmt.Fprintf(stdout, "Showing       only the records of %s\n", *task)
		}
	}

	width := len(fmt.Sprint(l.Size()))
	shown := 0
	for i, rec := range l.Records(ctx) {
		if *task != "" && taskOf(rec) != *task {
			continue
		}
		shown++
		if *raw {
			fmt.Fprintf(stdout, "%s\n", rec)
			continue
		}
		printRecord(stdout, width, i, rec)
	}
	if err := l.Err(); err != nil {
		return fail(err)
	}
	if !*raw {
		if shown == 0 {
			fmt.Fprintf(stdout, "\nNo records to show.\n")
		}
		fmt.Fprintf(stdout, "\nOK\n")
	}
	return exitOK
}

// taskOf returns the task a record belongs to, for either kind of record.
func taskOf(rec []byte) string {
	var head struct {
		Task string `json:"task"`
	}
	if journal.Unmarshal(rec, &head) != nil {
		return ""
	}
	return head.Task
}

// shortDigest shortens "sha256:<64 hex>" for a listing. The full value is in
// the record itself (--raw).
func shortDigest(d string) string {
	if len(d) > len("sha256:")+12 {
		return d[:len("sha256:")+12] + "..."
	}
	return d
}

// printRecord prints one record for a person to read.
func printRecord(w io.Writer, width int, i int64, rec []byte) {
	head := func(what, rest string) {
		fmt.Fprintf(w, "\n%*d  %s\n", width, i, journal.Visible(strings.TrimRight(what+"  "+rest, " ")))
	}
	line := func(format string, a ...any) {
		fmt.Fprintf(w, "%*s    %s\n", width, "", journal.Visible(fmt.Sprintf(format, a...)))
	}

	switch journal.TypeOf(rec) {
	case journal.EntryType:
	case receipt.StatementType:
		var st receipt.Statement
		if journal.Unmarshal(rec, &st) != nil {
			head("unreadable receipt", "")
			return
		}
		who := ""
		if st.Who != "" {
			who = "for " + st.Who
		}
		head(fmt.Sprintf("%s  %-14s", when(st.Time), "receipt"), strings.TrimSpace(who+"  ["+st.Task+"]"))
		line("%s (%d to %d), %s read, %s produced, %s", plural(int64(st.Entries.Count), "record", "records"),
			st.Entries.First, st.Entries.Last, plural(int64(len(st.Sources)), "source", "sources"),
			plural(int64(len(st.Outputs)), "output", "outputs"), plural(int64(len(st.Approvals)), "approval", "approvals"))
		return
	default:
		head("a record of a kind this version does not know", "")
		return
	}

	e, err := journal.Decode(rec)
	if err != nil {
		head("unreadable record", plain(err))
		return
	}
	by := e.Actor
	switch {
	case e.Actor == journal.Person && e.Who != "":
		by = e.Who
	case e.Actor == journal.Person:
		by = "a person, not named"
	case e.Who != "":
		by = e.Actor + ", for " + e.Who
	}
	var rest []string
	rest = append(rest, by)
	if e.Verb != "" || e.Resource != "" {
		rest = append(rest, strings.TrimSpace(e.Verb+" "+e.Resource))
	}
	if e.Ref != nil {
		rest = append(rest, fmt.Sprintf("(answers %d)", *e.Ref))
	}
	if e.Task != "" {
		rest = append(rest, "["+e.Task+"]")
	}
	head(fmt.Sprintf("%s  %-14s", when(e.Time), strings.ReplaceAll(e.Decision, "_", " ")), strings.Join(rest, "  "))
	if e.Reason != "" {
		line("%s", e.Reason)
	}
	if list, ok := e.Detail["scopes"].([]any); ok {
		for _, item := range list {
			var scope token.Scope
			if raw, err := json.Marshal(item); err != nil || json.Unmarshal(raw, &scope) != nil || scope.Resource == "" {
				line("  may ... (a grant this version cannot read)")
				continue
			}
			line("  may %s", scope.Describe())
		}
	}
	if until, ok := e.Detail["expires"].(string); ok {
		line("  until %s", when(until))
	}
	// A record that answers another repeats its arguments. Show them once.
	if e.Ref == nil {
		printArgs(line, e)
		for _, also := range e.Also {
			line("  along with it: %s %s", also.Verb, also.Resource)
		}
	}
}

// printArgs lists a call's arguments: the value where the log holds it, the
// size and digest where it does not, and where the value came from when that
// was content.
func printArgs(line func(string, ...any), e journal.Entry) {
	if journal.IsCommitment(map[string]any(e.Args)) {
		line("  arguments not copied: %v bytes in all, %s", e.Args["$bytes"], shortDigest(fmt.Sprint(e.Args["$digest"])))
		return
	}
	names := make([]string, 0, len(e.Args))
	longest := 0
	for name := range e.Args {
		names = append(names, name)
		if len(name) > longest {
			longest = len(name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		var value string
		if v := e.Args[name]; journal.IsCommitment(v) {
			m := v.(map[string]any)
			value = fmt.Sprintf("not copied: %v bytes, %s", m["$bytes"], shortDigest(fmt.Sprint(m["$digest"])))
		} else {
			raw, _ := journal.Encode(v)
			value = string(raw)
		}
		from := ""
		if l, ok := e.Labels[name]; ok && l.IsUntrusted() {
			kind := "content"
			if l.Kind == label.Sender {
				kind = "the sender of a message"
			}
			from = fmt.Sprintf("   <- %s, from %s", kind, l.Source)
			if l.Sensitivity == label.Private {
				from += ", private"
			}
		} else if ok && l.Sensitivity == label.Private {
			from = "   <- private"
		}
		line("  %-*s  %s%s", longest, name, value, from)
	}
}
